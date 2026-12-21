// Package stream multiplexes client TCP and connected UDP over Tsubasa STREAM frames.
package stream

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"time"
)

const (
	streamWindow      = 8 << 20
	initialReadWindow = 256 << 10
	connWindow        = 32 << 20
	queueLimit        = 256
	idleInterval      = 10 * time.Second
	// Reserve two packet varints and the largest MEMBER trailer.
	packetRoom = header + 20 + 5
)

var ErrDatagramTooLarge = errors.New("tsubasa: datagram exceeds stream MTU")
var ErrReset = errors.New("tsubasa: stream reset by peer")

type limit struct {
	max      uint64
	explicit bool
}

func (l *limit) update(v uint64) {
	if !l.explicit || v > l.max {
		l.max = v
	}
	l.explicit = true
}

type Mux struct {
	mu                        sync.Mutex
	changed                   *sync.Cond
	wake                      chan struct{}
	done                      chan struct{}
	ready                     chan struct{}
	lastActivity              time.Time
	pinging                   bool
	err                       error
	send                      func([]byte) error
	mtu                       int
	token                     [4]byte
	channels                  map[uint64]*channel
	lastID                    uint64
	initial                   uint64
	limit                     limit
	written, read, advertised uint64

	queue [][]byte
	sender
	rx         receiver
	reportSent bool
}

func New(send func([]byte) error, maxPayload int) *Mux {
	if maxPayload > 65535+header {
		maxPayload = 65535 + header
	}
	m := &Mux{
		send: send, mtu: maxPayload, done: make(chan struct{}), ready: make(chan struct{}), wake: make(chan struct{}, 1),
		channels: make(map[uint64]*channel), initial: streamWindow, limit: limit{max: connWindow},
		sender: sender{cc: bbr{mss: maxPayload - header, gain: startupGain}, flight: make(map[uint64]sentPacket), front: 1},
		rx:     receiver{next: 1, base: 1, ackEvery: 8, ackDelay: 5 * time.Millisecond, received: make(map[uint64]bool), groups: make(map[uint64]*group)},
	}
	m.changed = sync.NewCond(&m.mu)
	if _, err := rand.Read(m.token[:]); err != nil {
		m.stop(err)
	} else if maxPayload < 64 || send == nil {
		m.stop(errors.New("tsubasa: invalid stream transport"))
	} else {
		go m.run()
	}
	return m
}

func (m *Mux) stop(err error) {
	if m.err == nil {
		m.err = err
		close(m.done)
		m.changed.Broadcast()
	}
}

func (m *Mux) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stop(net.ErrClosed)
	return nil
}

// Done closes when the underlying transport fails or the mux closes.
func (m *Mux) Done() <-chan struct{} { return m.done }

// Ready closes on the first valid reply for this connection token.
func (m *Mux) Ready() <-chan struct{} { return m.ready }

// SetMaxPayload changes the envelope budget for newly queued frames.
// Existing transmissions keep their original packet boundaries.
func (m *Mux) SetMaxPayload(size int) {
	if size < 64 {
		return
	}
	if size > header+65535 {
		size = header + 65535
	}
	m.mu.Lock()
	m.mtu = size
	m.cc.mss = size - header
	m.signal()
	m.changed.Broadcast()
	m.mu.Unlock()
}

// Ping probes the carrier even before the first stream opens.
func (m *Mux) Ping() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err == nil && !m.pinging {
		m.pinging = true
		m.enqueue([]byte{ping})
	}
}

func (m *Mux) OpenStream(ctx context.Context, addr string) (net.Conn, error) {
	s, err := m.start(ctx, addr, false)
	if err != nil {
		return nil, err
	}
	return s, nil
}

func (m *Mux) OpenUDP(ctx context.Context, addr string) (net.PacketConn, error) {
	s, err := m.start(ctx, addr, true)
	if err != nil {
		return nil, err
	}
	return &socket{s}, nil
}

func (m *Mux) start(ctx context.Context, addr string, udp bool) (*channel, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if m.err != nil {
		return nil, m.err
	}
	target := addr
	if udp {
		target = "udp:" + addr
	}
	id := m.lastID + 1
	b := numbers([]byte{open}, id)
	if addr == "" || len(target) > 255 || packetRoom+len(b)+1+len(target) > m.mtu {
		return nil, errors.New("tsubasa: invalid stream destination length")
	}
	if len(m.channels) >= 1024 || len(m.queue) >= queueLimit {
		return nil, errors.New("tsubasa: stream queue full")
	}
	s := &channel{mux: m, id: id, remote: address(addr), limit: limit{max: m.initial}, udp: udp}
	m.lastID = id + 1
	b = append(append(b, byte(len(target))), target...)
	if !udp {
		s.readWindow = initialReadWindow
		s.readLimit = initialReadWindow
		// Send the initial credit with OPEN so it cannot arrive before the stream.
		if creditFrame := numbers([]byte{credit}, id, s.readLimit); len(b)+len(creditFrame)+packetRoom <= m.mtu {
			b = append(b, creditFrame...)
		} else {
			s.readWindow, s.readLimit = streamWindow, streamWindow
		}
	}
	m.channels[id] = s
	m.enqueue(b)
	return s, nil
}

func (m *Mux) signal() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

func (m *Mux) enqueue(b []byte) {
	m.queue = append(m.queue, b)
	m.signal()
}

// One goroutine serializes writes. The callback can synchronously feed
// replies back to Receive, so it must run outside the mux lock.
func (m *Mux) run() {
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		m.mu.Lock()
		if m.err != nil {
			m.mu.Unlock()
			return
		}
		now := time.Now()
		active := len(m.channels) > 0 && !m.pinging && len(m.queue) == 0
		if active && now.Sub(m.lastActivity) >= idleInterval {
			m.pinging = true
			m.enqueue([]byte{ping})
			active = false
		}
		b := m.outgoing(now)
		if b == nil {
			due := m.wakeup
			if active {
				due = earlier(due, m.lastActivity.Add(idleInterval))
			}
			if !due.IsZero() {
				if timer == nil {
					timer = time.AfterFunc(time.Until(due), m.signal)
				} else {
					timer.Reset(time.Until(due))
				}
			}
			m.mu.Unlock()
			select {
			case <-m.done:
				return
			case <-m.wake:
			}
			continue
		}
		m.lastActivity = now
		m.mu.Unlock()
		frame := make([]byte, header, len(b)+header)
		frame[0] = 15
		binary.BigEndian.PutUint16(frame[1:], uint16(len(b)))
		copy(frame[3:], m.token[:])
		if err := m.send(append(frame, b...)); err != nil {
			m.mu.Lock()
			m.stop(err)
			m.mu.Unlock()
			return
		}
	}
}
