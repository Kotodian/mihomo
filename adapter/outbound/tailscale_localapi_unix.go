//go:build with_gvisor && !no_tailscale && unix

package outbound

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/tailscale/paths"
)

const (
	tailscaleLocalAPIDialTarget  = "local-tailscaled.sock:80"
	tailscaleLocalAPIDialTimeout = 10 * time.Second
	tailscaleLocalAPIProbeWait   = 200 * time.Millisecond
)

var (
	localAPISocketsMu     sync.Mutex
	activeLocalAPISockets = make(map[string]*tailscaleLocalAPIServer)
)

type tailscaleLocalAPIServer struct {
	name      string
	path      string
	key       string
	ctx       context.Context
	cancel    context.CancelFunc
	listener  *net.UnixListener
	dial      func(context.Context, string, string) (net.Conn, error)
	closeOnce sync.Once
	closeErr  error
}

func resolveTailscaleLocalAPISocket(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	defaultPath := filepath.Clean(paths.DefaultTailscaledSocket())
	switch strings.ToLower(raw) {
	case "auto", "default":
		if defaultPath == "" {
			return "", errors.New("tailscale local-api-socket has no default path on this platform")
		}
		return defaultPath, nil
	}
	resolved := filepath.Clean(C.Path.Resolve(raw))
	if resolved != defaultPath &&
		canonicalSocketKey(resolved) != canonicalSocketKey(defaultPath) &&
		!C.Path.IsSafePath(resolved) {
		return "", C.Path.ErrNotSafePath(resolved)
	}
	return resolved, nil
}

func canonicalSocketKey(path string) string {
	dir, base := filepath.Split(filepath.Clean(path))
	if dir == "" {
		return base
	}
	if realDir, err := filepath.EvalSymlinks(dir); err == nil {
		return filepath.Join(realDir, base)
	}
	return filepath.Join(dir, base)
}

func startTailscaleLocalAPI(
	parent context.Context,
	name, path string,
	dial func(context.Context, string, string) (net.Conn, error),
) (*tailscaleLocalAPIServer, error) {
	if dial == nil {
		return nil, errors.New("tailscale local-api-socket dialer is nil")
	}
	path = filepath.Clean(path)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("create local-api-socket directory: %w", err)
	}
	key := canonicalSocketKey(path)

	localAPISocketsMu.Lock()
	defer localAPISocketsMu.Unlock()

	prev := activeLocalAPISockets[key]
	if prev != nil {
		prev.retireLocked()
	}

	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("refusing to overwrite non-socket file %s", path)
		}
		if prev == nil {
			if conn, dialErr := net.DialTimeout("unix", path, tailscaleLocalAPIProbeWait); dialErr == nil {
				_ = conn.Close()
				return nil, fmt.Errorf("local-api-socket %s is already in use", path)
			}
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return nil, fmt.Errorf("remove stale socket %s: %w", path, err)
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	ul, ok := ln.(*net.UnixListener)
	if !ok {
		_ = ln.Close()
		return nil, fmt.Errorf("unexpected listener type %T", ln)
	}
	// Ownership is tracked explicitly in activeLocalAPISockets so an old
	// outbound closing after a hot reload never unlinks the new socket.
	ul.SetUnlinkOnClose(false)

	if err := configureTailscaleLocalAPISocketPerms(path); err != nil {
		_ = ul.Close()
		_ = os.Remove(path)
		return nil, err
	}

	ctx, cancel := context.WithCancel(parent)
	s := &tailscaleLocalAPIServer{
		name:     name,
		path:     path,
		key:      key,
		ctx:      ctx,
		cancel:   cancel,
		listener: ul,
		dial:     dial,
	}
	activeLocalAPISockets[key] = s
	go s.serve()
	return s, nil
}

func configureTailscaleLocalAPISocketPerms(path string) error {
	euid := os.Geteuid()
	ruid := os.Getuid()
	rgid := os.Getgid()
	mode := os.FileMode(0o600)
	if euid == 0 && ruid != 0 {
		if err := os.Chown(path, ruid, rgid); err != nil {
			return fmt.Errorf("chown socket %s to %d:%d: %w", path, ruid, rgid, err)
		}
	} else if euid == 0 {
		mode = 0o660
	}
	if err := os.Chmod(path, mode); err != nil {
		return fmt.Errorf("chmod socket %s to %#o: %w", path, mode, err)
	}
	return nil
}

func (s *tailscaleLocalAPIServer) serve() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			if s.ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
				log.Debugln("[Tailscale](%s) local-api-socket accept error: %v", s.name, err)
			}
			return
		}
		go s.handleConn(conn)
	}
}

func (s *tailscaleLocalAPIServer) handleConn(client net.Conn) {
	dialCtx, cancel := context.WithTimeout(s.ctx, tailscaleLocalAPIDialTimeout)
	backend, err := s.dial(dialCtx, "tcp", tailscaleLocalAPIDialTarget)
	cancel()
	if err != nil {
		_ = client.Close()
		if s.ctx.Err() == nil {
			log.Debugln("[Tailscale](%s) local-api-socket dial failed: %v", s.name, err)
		}
		return
	}

	done := make(chan struct{})
	go func() {
		select {
		case <-s.ctx.Done():
			_ = client.Close()
			_ = backend.Close()
		case <-done:
		}
	}()
	defer close(done)

	N.Relay(client, backend)
}

func (s *tailscaleLocalAPIServer) retireLocked() {
	s.closeOnce.Do(func() {
		s.cancel()
		var errs []error
		if s.listener != nil {
			if err := s.listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				errs = append(errs, err)
			}
		}
		if activeLocalAPISockets[s.key] == s {
			delete(activeLocalAPISockets, s.key)
			if err := os.Remove(s.path); err != nil && !os.IsNotExist(err) {
				errs = append(errs, err)
			}
		}
		s.closeErr = errors.Join(errs...)
	})
}

func (s *tailscaleLocalAPIServer) Close() error {
	localAPISocketsMu.Lock()
	defer localAPISocketsMu.Unlock()
	s.retireLocked()
	return s.closeErr
}
