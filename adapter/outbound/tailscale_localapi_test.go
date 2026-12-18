//go:build with_gvisor && !no_tailscale && unix

package outbound

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/metacubex/mihomo/common/structure"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/tailscale/paths"
)

func TestTailscaleLocalAPISocketResolve(t *testing.T) {
	oldHome := C.Path.HomeDir()
	tmp := t.TempDir()
	C.SetHomeDir(tmp)
	t.Cleanup(func() { C.SetHomeDir(oldHome) })

	decoder := structure.NewDecoder(structure.Option{TagName: "proxy", WeaklyTypedInput: true})
	var opt TailscaleOption
	if err := decoder.Decode(map[string]any{
		"name":             "ts",
		"local-api-socket": "auto",
	}, &opt); err != nil {
		t.Fatal(err)
	}
	if opt.LocalAPISocket != "auto" {
		t.Fatalf("LocalAPISocket = %q, want auto", opt.LocalAPISocket)
	}

	if got, err := resolveTailscaleLocalAPISocket(""); err != nil || got != "" {
		t.Fatalf("empty: got=%q err=%v", got, err)
	}
	wantDefault := filepath.Clean(paths.DefaultTailscaledSocket())
	for _, alias := range []string{"auto", "default", " AUTO "} {
		got, err := resolveTailscaleLocalAPISocket(alias)
		if err != nil || got != wantDefault {
			t.Fatalf("alias %q: got=%q want=%q err=%v", alias, got, wantDefault, err)
		}
	}
	if got, err := resolveTailscaleLocalAPISocket(wantDefault); err != nil || got != wantDefault {
		t.Fatalf("explicit default: got=%q want=%q err=%v", got, wantDefault, err)
	}

	relWant := filepath.Join(tmp, "run", "ts.sock")
	if got, err := resolveTailscaleLocalAPISocket("run/ts.sock"); err != nil || got != relWant {
		t.Fatalf("relative safe path: got=%q want=%q err=%v", got, relWant, err)
	}
	if _, err := resolveTailscaleLocalAPISocket("/tmp/outside-unsafe-tailscale.sock"); err == nil {
		t.Fatal("expected unsafe path outside home dir to be rejected")
	}
}

func startFakeBackendHTTP(t *testing.T, body string) func(context.Context, string, string) (net.Conn, error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Host != "local-tailscaled.sock" {
				http.Error(w, "unexpected host: "+r.Host, http.StatusBadRequest)
				return
			}
			_, _ = io.WriteString(w, body)
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	addr := ln.Addr().String()
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	}
}

func getOverUnixSocket(t *testing.T, sockPath string) string {
	t.Helper()
	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		},
	}
	defer client.CloseIdleConnections()
	resp, err := client.Get("http://local-tailscaled.sock/localapi/v0/status")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.StatusCode, data)
	}
	return string(data)
}

func TestTailscaleLocalAPISocketRelayAndHotReload(t *testing.T) {
	// Use a short directory under /tmp to stay well within macOS 104-byte sockaddr_un.sun_path limit.
	dir, err := os.MkdirTemp("", "tsapi-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sockPath := filepath.Join(dir, "ts.sock")

	s1, err := startTailscaleLocalAPI(context.Background(), "ts", sockPath, startFakeBackendHTTP(t, "v1"))
	if err != nil {
		t.Fatal(err)
	}
	if got := getOverUnixSocket(t, sockPath); got != "v1" {
		t.Fatalf("s1 response = %q, want v1", got)
	}

	// Simulate hot reload: new server binds the same socket before old server closes.
	s2, err := startTailscaleLocalAPI(context.Background(), "ts", sockPath, startFakeBackendHTTP(t, "v2"))
	if err != nil {
		t.Fatal(err)
	}
	if got := getOverUnixSocket(t, sockPath); got != "v2" {
		t.Fatalf("s2 response = %q, want v2", got)
	}

	// Closing the retired server must not remove the active server's socket.
	if err := s1.Close(); err != nil {
		t.Fatal(err)
	}
	if got := getOverUnixSocket(t, sockPath); got != "v2" {
		t.Fatalf("s2 response after s1.Close = %q, want v2", got)
	}

	// Closing the active server must remove the socket file.
	if err := s2.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(sockPath); !os.IsNotExist(err) {
		t.Fatalf("expected socket to be removed after s2.Close, lstat err=%v", err)
	}
}

func TestTailscaleLocalAPISocketGuards(t *testing.T) {
	dir, err := os.MkdirTemp("", "tsapi-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	// Refuse to overwrite a regular file.
	regFile := filepath.Join(dir, "regular")
	if err := os.WriteFile(regFile, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := startTailscaleLocalAPI(context.Background(), "ts", regFile, startFakeBackendHTTP(t, "ok")); err == nil {
		t.Fatal("expected regular file overwrite to be refused")
	}

	// Refuse to steal a live external Unix socket.
	extSock := filepath.Join(dir, "ext.sock")
	extLn, err := net.Listen("unix", extSock)
	if err != nil {
		t.Fatal(err)
	}
	extUL := extLn.(*net.UnixListener)
	extUL.SetUnlinkOnClose(false)
	go func() {
		for {
			c, err := extLn.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	if _, err := startTailscaleLocalAPI(context.Background(), "ts", extSock, startFakeBackendHTTP(t, "ok")); err == nil {
		t.Fatal("expected live external socket takeover to be refused")
	}

	// Once external listener stops (leaving a stale socket file), takeover succeeds.
	_ = extLn.Close()
	s, err := startTailscaleLocalAPI(context.Background(), "ts", extSock, startFakeBackendHTTP(t, "recovered"))
	if err != nil {
		t.Fatalf("expected stale socket cleanup to succeed: %v", err)
	}
	defer s.Close()
	if got := getOverUnixSocket(t, extSock); got != "recovered" {
		t.Fatalf("recovered response = %q, want recovered", got)
	}
}
