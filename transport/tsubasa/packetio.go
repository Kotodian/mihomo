package tsubasa

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"

	"github.com/metacubex/mihomo/transport/tsubasa/look"
)

type wire struct {
	net.Conn
	framed    bool
	obfsKey   []byte
	tlsPrefix bool
}

func (c *Client) wire(raw net.Conn) *wire {
	w := &wire{Conn: raw, framed: c.cfg.reliable() && c.cfg.Look == ""}
	if c.cfg.Obfs {
		w.obfsKey = c.psk
		w.tlsPrefix = c.cfg.ObfsPrefix == "tls"
	}
	return w
}

func (w *wire) send(b []byte) error {
	if len(b) == 0 || len(b) > 65535 {
		return errors.New("tsubasa: invalid record size")
	}
	switch {
	case w.framed:
		b = append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...)
	case w.obfsKey != nil:
		b = wrapObfs(w.obfsKey, b, w.tlsPrefix)
	}
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n == 0 || (!w.framed && n != len(b)) {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

func (w *wire) read(buf []byte) ([]byte, error) {
	if w.framed {
		if _, err := io.ReadFull(w, buf[:2]); err != nil {
			return nil, err
		}
		n := int(binary.BigEndian.Uint16(buf))
		if n == 0 || n > len(buf) {
			return nil, errors.New("tsubasa: invalid record length")
		}
		_, err := io.ReadFull(w, buf[:n])
		return buf[:n], err
	}
	for {
		n, err := w.Read(buf)
		if err != nil {
			return nil, err
		}
		if w.obfsKey == nil {
			return buf[:n], nil
		}
		if n >= 17 {
			return unwrapObfs(w.obfsKey, buf[:n])
		}
	}
}

func (c *Client) establish(ctx context.Context, raw net.Conn) (*wire, *session, error) {
	cfg := c.cfg
	if cfg.Look != "" {
		wrapped, keys, err := look.Handshake(ctx, raw, cfg.Look, cfg.LookName, c.psk, cfg.capabilities())
		if err != nil {
			return nil, nil, err
		}
		s, err := sessionFromLook(keys.ID, keys.Send, keys.Receive, keys.Caps, keys.Phase)
		return c.wire(wrapped), s, err
	}
	if cfg.Transport == "tls" {
		name := cfg.SNI
		if name == "" {
			name, _, _ = net.SplitHostPort(cfg.Server)
		}
		conn := tls.Client(raw, &tls.Config{ServerName: name, InsecureSkipVerify: cfg.SkipCertVerify, MinVersion: tls.VersionTLS12})
		if err := conn.HandshakeContext(ctx); err != nil {
			return nil, nil, err
		}
		raw = conn
	}
	w := c.wire(raw)
	buf := make([]byte, 65535)
	recv := func(until time.Time) ([]byte, error) {
		if err := w.SetReadDeadline(until); err != nil {
			return nil, err
		}
		return w.read(buf)
	}
	end := time.Now().Add(5 * time.Second)
	for delay := 250 * time.Millisecond; time.Now().Before(end); delay *= 2 {
		attempt, packet, err := newHello(c.psk, cfg.capabilities())
		if err != nil {
			return nil, nil, err
		}
		if err = w.send(packet); err != nil {
			return nil, nil, err
		}
		until := time.Now().Add(delay)
		if cfg.reliable() || until.After(end) {
			until = end
		}
		for time.Now().Before(until) {
			reply, err := recv(until)
			if err != nil {
				var timeout net.Error
				if !cfg.reliable() && errors.As(err, &timeout) && timeout.Timeout() {
					break
				}
				return nil, nil, err
			}
			s, err := attempt.finish(reply)
			if err != nil {
				if cfg.reliable() || errors.Is(err, errVersion) {
					return nil, nil, err
				}
				continue
			}
			if err := runKEM(ctx, s, cfg.reliable(), w.send, recv); err != nil {
				return nil, nil, err
			}
			return w, s, nil
		}
	}
	return nil, nil, errors.New("tsubasa: handshake timed out")
}
