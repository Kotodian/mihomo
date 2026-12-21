package tsubasa

import (
	"context"
	"errors"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

type Config struct {
	Server, Password string
	Transport, SNI   string
	SkipCertVerify   bool
	Obfs             bool
	ObfsPrefix       string
	Look, LookName   string
	Calibrate        bool
	UDPOverStream    bool
	Paths            int
	Keepalive        time.Duration
	DialContext      func(context.Context, string, string) (net.Conn, error)
}

func (c Config) Validate() error {
	host, port, err := net.SplitHostPort(c.Server)
	n, e := strconv.ParseUint(port, 10, 16)
	switch {
	case err != nil || host == "" || e != nil || n == 0:
		return errors.New("tsubasa: invalid server or port")
	case c.Password == "":
		return errors.New("tsubasa: missing password")
	case c.Transport != "" && c.Transport != "udp" && c.Transport != "tcp" && c.Transport != "tls":
		return errors.New("tsubasa: invalid transport")
	case c.Paths < 0 || c.Paths > 16 || c.Keepalive < 0:
		return errors.New("tsubasa: invalid paths or keepalive")
	case c.reliable() && (c.Paths > 1 || c.Obfs || c.Calibrate):
		return errors.New("tsubasa: multipath, Obfs and calibration require UDP")
	case c.ObfsPrefix != "" && c.ObfsPrefix != "none" && c.ObfsPrefix != "tls":
		return errors.New("tsubasa: invalid Obfs prefix")
	case c.Look != "" && (c.Obfs || c.LookName == "" || !(c.Look == "quic" && !c.reliable() || c.Look == "tls" && c.Transport == "tcp")):
		return errors.New("tsubasa: Look requires a name, matching transport and disabled Obfs")
	case c.SkipCertVerify && c.Transport != "tls":
		return errors.New("tsubasa: skip-cert-verify requires TLS")
	}
	return nil
}

func (c Config) reliable() bool { return c.Transport == "tcp" || c.Transport == "tls" }

func (c Config) capabilities() uint64 {
	caps := uint64(1 | 8)
	if c.UDPOverStream {
		caps |= 16
	}
	return caps
}

type Client struct {
	cfg      Config
	keyMu    sync.Mutex
	psk      []byte
	previous atomic.Pointer[session]
}

// Cap concurrent 64 MiB Argon2 allocations during subscription health checks.
var derivations = make(chan struct{}, 2)

func New(cfg Config) *Client {
	if cfg.Transport == "" {
		cfg.Transport = "udp"
	}
	if cfg.Keepalive == 0 {
		cfg.Keepalive = 15 * time.Second
	}
	if cfg.Paths == 0 {
		cfg.Paths = 1
	}
	if cfg.DialContext == nil {
		cfg.DialContext = (&net.Dialer{}).DialContext
	}
	return &Client{cfg: cfg}
}

func (c *Client) prepareKey(ctx context.Context) error {
	c.keyMu.Lock()
	defer c.keyMu.Unlock()
	if c.psk == nil {
		select {
		case derivations <- struct{}{}:
			defer func() { <-derivations }()
		case <-ctx.Done():
			return ctx.Err()
		}
		c.psk = derivePSK(c.cfg.Password)
	}
	return ctx.Err()
}
