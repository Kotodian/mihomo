package tsubasa

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/metacubex/mihomo/transport/tsubasa/stream"
)

// Conn owns one authenticated session and the carrier sockets for its paths.
type Conn struct {
	client   *Client
	session  *session
	mux      *stream.Mux
	ctx      context.Context
	cancel   context.CancelFunc
	once     sync.Once
	mu       sync.Mutex
	paths    [16]*path
	dialing  [16]bool
	lastRead time.Time
	sizing   sizing
}

func (c *Client) Connect(ctx context.Context) (*Conn, error) {
	if err := c.cfg.Validate(); err != nil {
		return nil, err
	}
	if err := c.prepareKey(ctx); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	network := "udp"
	if c.cfg.reliable() {
		network = "tcp"
	}
	raw, err := c.cfg.DialContext(ctx, network, c.cfg.Server)
	if err != nil {
		return nil, err
	}
	// The handshake belongs to the caller. Its cancellation must stop blocked I/O
	// without closing a session after ownership has moved to the adapter.
	stopClose := context.AfterFunc(ctx, func() { raw.Close() })
	deadline, _ := ctx.Deadline()
	if err := raw.SetDeadline(deadline); err != nil {
		stopClose()
		raw.Close()
		return nil, err
	}
	w, s, err := c.establish(ctx, raw)
	stopClose()
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		raw.Close()
		return nil, fmt.Errorf("tsubasa handshake: %w", err)
	}
	if s.caps&8 == 0 {
		raw.Close()
		return nil, errors.New("tsubasa: server requires native stream support (-streams)")
	}
	if old := c.previous.Load(); old != nil && old.id != s.id {
		proof := old.seal(0, binary.BigEndian.AppendUint32([]byte{3, 1}, s.id))
		if len(proof) > 0 {
			frame := binary.BigEndian.AppendUint16([]byte{3, 2}, uint16(len(proof)))
			if err = w.send(s.seal(0, append(frame, proof...))); err != nil {
				raw.Close()
				return nil, err
			}
		}
	}
	if err = w.SetDeadline(time.Time{}); err != nil {
		raw.Close()
		return nil, err
	}
	life, stop := context.WithCancel(context.Background())
	conn := &Conn{client: c, session: s, ctx: life, cancel: stop, lastRead: time.Now()}
	conn.paths[0] = &path{wire: w}
	// 1452 is the reference UDP payload limit (1500 minus IPv6 and UDP).
	conn.mux = stream.New(conn.sendStream, 1452-conn.overhead())
	go conn.readLoop(0, conn.paths[0])
	go conn.maintain()
	if c.cfg.reliable() {
		// Some listeners announce the server's capabilities but only
		// dispatch STREAM on UDP. Check before returning a usable dialer.
		conn.mux.Ping()
		timer := time.NewTimer(3 * time.Second)
		defer timer.Stop()
		select {
		case <-conn.mux.Ready():
		case <-ctx.Done():
			conn.Close()
			return nil, ctx.Err()
		case <-conn.Done():
			return nil, net.ErrClosed
		case <-timer.C:
			conn.Close()
			return nil, errors.New("tsubasa: no native STREAM response on TCP carrier, check server support or use UDP")
		}
	}
	c.previous.Store(s)
	return conn, nil
}

func (c *Conn) SupportsStreams() bool   { return c.session.caps&8 != 0 }
func (c *Conn) SupportsDatagrams() bool { return c.session.caps&24 == 24 }
func (c *Conn) Done() <-chan struct{}   { return c.ctx.Done() }
func (c *Conn) Close() error {
	c.once.Do(func() {
		c.cancel()
		c.mu.Lock()
		paths := c.paths
		c.mu.Unlock()
		for _, p := range paths {
			if p != nil {
				p.Close()
			}
		}
		c.mux.Close()
	})
	return nil
}

func (c *Conn) OpenStream(ctx context.Context, addr string) (net.Conn, error) {
	return c.mux.OpenStream(ctx, addr)
}
func (c *Conn) OpenUDP(ctx context.Context, addr string) (net.PacketConn, error) {
	if !c.SupportsDatagrams() {
		return nil, errors.New("tsubasa: server does not support native datagrams")
	}
	return c.mux.OpenUDP(ctx, addr)
}

func (c *Conn) readLoop(id byte, p *path) {
	buf := make([]byte, 65535)
	for {
		packet, err := p.read(buf)
		if err != nil {
			c.failed(id, p)
			return
		}
		pathID, counter, frame, err := c.session.open(packet)
		if err != nil || pathID != id {
			continue
		}
		now := time.Now()
		c.mu.Lock()
		c.lastRead = now
		p.record(counter, len(packet), frame[0], now)
		c.mu.Unlock()
		switch frame[0] {
		case 15:
			c.mux.Receive(frame)
		case 10:
			c.ack(id, p, frame, now)
		case 4, 5, 6:
			if !c.client.cfg.reliable() {
				c.shape(id, frame)
			}
		case 16:
			c.discover(frame)
		}
	}
}

func (c *Conn) failed(id byte, p *path) {
	c.mu.Lock()
	if c.paths[id] == p {
		c.paths[id] = nil
	}
	live := false
	for _, v := range c.paths {
		if v != nil {
			live = true
			break
		}
	}
	c.mu.Unlock()
	p.Close()
	if !live {
		c.Close()
	}
}

func (c *Conn) sendStream(frame []byte) error {
	for {
		c.mu.Lock()
		id := c.choosePath()
		c.mu.Unlock()
		if id < 0 || c.ctx.Err() != nil {
			return net.ErrClosed
		}
		if err := c.send(byte(id), frame, 0); err == nil {
			return nil
		}
	}
}

func (c *Conn) send(id byte, frame []byte, size int) error {
	c.mu.Lock()
	p := c.paths[id]
	if size == 0 && !c.client.cfg.reliable() {
		size = c.sizing.pad(len(frame) + c.overhead())
	}
	c.mu.Unlock()
	if p == nil {
		return net.ErrClosed
	}
	if n := size - c.overhead() - len(frame); n > 0 {
		frame = append(append([]byte(nil), frame...), make([]byte, n)...)
	}
	p.writer.Lock()
	packet := c.session.seal(id, frame)
	err := p.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if err == nil {
		err = p.send(packet)
	}
	p.writer.Unlock()
	if err != nil {
		c.failed(id, p)
		return err
	}
	c.mu.Lock()
	p.sent++
	c.mu.Unlock()
	return nil
}
