package stream

import (
	"bytes"
	"io"
	"net"
	"net/netip"
	"os"
	"sort"
	"time"
)

type address string

func (a address) Network() string { return "tsubasa" }
func (a address) String() string  { return string(a) }

type segment struct {
	start uint64
	buf   []byte
}

// All channel state is guarded by mux.mu.
type channel struct {
	mux                   *Mux
	id                    uint64
	remote                address
	udp                   bool
	limit                 limit
	sent, consumed        uint64
	readWindow, readLimit uint64
	in                    bytes.Buffer
	pending               []segment
	messages              [][]byte
	fin                   bool
	end                   uint64
	writeClosed           bool
	err                   error
	rd, wd                time.Time
}

func (s *channel) LocalAddr() net.Addr  { return address("local") }
func (s *channel) RemoteAddr() net.Addr { return s.remote }

func (s *channel) SetDeadline(t time.Time) error      { return s.deadline(t, true, true) }
func (s *channel) SetReadDeadline(t time.Time) error  { return s.deadline(t, true, false) }
func (s *channel) SetWriteDeadline(t time.Time) error { return s.deadline(t, false, true) }

func (s *channel) deadline(t time.Time, read, write bool) error {
	m := s.mux
	m.mu.Lock()
	defer m.mu.Unlock()
	if read {
		s.rd = t
	}
	if write {
		s.wd = t
	}
	m.changed.Broadcast()
	return s.failure()
}

func (s *channel) failure() error {
	if s.err != nil {
		return s.err
	}
	return s.mux.err
}

func expired(t time.Time) bool { return !t.IsZero() && !time.Now().Before(t) }

func (m *Mux) wait(until time.Time) {
	if !until.IsZero() {
		timer := time.AfterFunc(time.Until(until), func() {
			m.mu.Lock()
			m.changed.Broadcast()
			m.mu.Unlock()
		})
		defer timer.Stop()
	}
	m.changed.Wait()
}

func (s *channel) Write(p []byte) (int, error) {
	m := s.mux
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for {
		if err := s.failure(); err != nil {
			return n, err
		}
		if s.writeClosed {
			return n, net.ErrClosed
		}
		if expired(s.wd) {
			return n, os.ErrDeadlineExceeded
		}
		if len(p) == 0 {
			return n, nil
		}
		if len(m.queue) >= queueLimit || s.sent >= s.limit.max || m.written >= m.limit.max {
			m.wait(s.wd)
			continue
		}
		b := numbers([]byte{data, 0}, s.id, s.sent)
		size := uint64(m.mtu - packetRoom - len(b) - 3)
		for _, bound := range []uint64{uint64(len(p)), s.limit.max - s.sent, m.limit.max - m.written} {
			if bound < size {
				size = bound
			}
		}
		m.enqueue(append(numbers(b, size), p[:size]...))
		s.sent += size
		m.written += size
		n += int(size)
		p = p[size:]
	}
}

func (s *channel) Read(p []byte) (int, error) {
	m := s.mux
	m.mu.Lock()
	defer m.mu.Unlock()
	for {
		if err := s.failure(); err != nil {
			return 0, err
		}
		if expired(s.rd) {
			return 0, os.ErrDeadlineExceeded
		}
		if len(p) == 0 {
			return 0, nil
		}
		if s.in.Len() > 0 {
			n, _ := s.in.Read(p)
			s.consumed += uint64(n)
			m.release(uint64(n))
			if s.consumed+s.readWindow*3/4 >= s.readLimit {
				s.updateCredit(time.Now())
			}
			return n, nil
		}
		if s.fin && s.consumed == s.end {
			return 0, io.EOF
		}
		m.wait(s.rd)
	}
}

// Keep slow, lossy paths from filling the repair backlog.
func (s *channel) updateCredit(now time.Time) {
	m := s.mux
	// A full report cannot tell the sender which later stripes need repair.
	// Otherwise allow the full window on fast paths or after observing at
	// most 5% loss over at least 128 settled packets.
	lowLoss := m.rx.settled > 128 && m.rx.missing <= (m.rx.settled-1)/20
	s.readWindow = initialReadWindow
	if now.Before(m.rx.fastUntil) || lowLoss && len(m.rx.groups) < maxReportGroups {
		s.readWindow = streamWindow
	}
	// Let outstanding credit drain without retracting bytes already granted.
	if limit := s.consumed + s.readWindow; limit > s.readLimit {
		s.readLimit = limit
		m.enqueue(numbers([]byte{credit}, s.id, limit))
	}
}

func (m *Mux) release(n uint64) {
	m.read += n
	if m.read-m.advertised >= connWindow/4 {
		m.advertised = m.read
		m.enqueue(numbers([]byte{credit}, 0, m.read+connWindow))
	}
}

func (s *channel) ingest(f item) {
	end := f.offset + uint64(len(f.body))
	next := s.consumed + uint64(s.in.Len())
	if end > s.readLimit || (s.fin && end > s.end) || (f.flag&1 != 0 && (end < next || s.fin && end != s.end)) {
		s.abort(ErrReset)
		s.mux.enqueue(numbers([]byte{reset}, s.id, 1))
		return
	}
	if f.flag&1 != 0 {
		s.fin = true
		s.end = end
	}
	if end <= next || len(f.body) == 0 {
		return
	}
	if f.offset <= next {
		s.in.Write(f.body[next-f.offset:])
		next = end
	} else {
		i := sort.Search(len(s.pending), func(i int) bool { return s.pending[i].start >= f.offset })
		if i < len(s.pending) && s.pending[i].start == f.offset {
			if len(s.pending[i].buf) < len(f.body) {
				s.pending[i].buf = bytes.Clone(f.body)
			}
			return
		}
		s.pending = append(s.pending, segment{})
		copy(s.pending[i+1:], s.pending[i:])
		s.pending[i] = segment{f.offset, bytes.Clone(f.body)}
		return
	}
	for len(s.pending) > 0 && s.pending[0].start <= next {
		part := s.pending[0]
		s.pending[0] = segment{}
		s.pending = s.pending[1:]
		if skip := next - part.start; skip < uint64(len(part.buf)) {
			next += uint64(len(part.buf)) - skip
			s.in.Write(part.buf[skip:])
		}
	}
}

func (s *channel) finish() {
	if !s.writeClosed && s.failure() == nil {
		s.writeClosed = true
		s.mux.enqueue(numbers([]byte{data, 1}, s.id, s.sent, 0))
		s.mux.changed.Broadcast()
	}
}

func (s *channel) CloseWrite() error {
	s.mux.mu.Lock()
	defer s.mux.mu.Unlock()
	s.finish()
	return s.failure()
}

func (s *channel) abort(err error) {
	s.err = err
	delete(s.mux.channels, s.id)
	s.mux.release(uint64(s.in.Len()))
	for _, part := range s.pending {
		s.mux.release(uint64(len(part.buf)))
	}
	s.in = bytes.Buffer{}
	s.pending = nil
	s.messages = nil
	s.mux.changed.Broadcast()
}

func (s *channel) Close() error {
	s.mux.mu.Lock()
	defer s.mux.mu.Unlock()
	if s.err == nil {
		s.finish()
		s.abort(net.ErrClosed)
	}
	return nil
}

type socket struct{ *channel }

func (s *socket) WriteTo(p []byte, _ net.Addr) (int, error) {
	m := s.mux
	m.mu.Lock()
	defer m.mu.Unlock()
	for {
		if err := s.failure(); err != nil {
			return 0, err
		}
		if s.writeClosed {
			return 0, net.ErrClosed
		}
		if expired(s.wd) {
			return 0, os.ErrDeadlineExceeded
		}
		// Reserve the peer's allowance for packet metadata and reports.
		if len(p) > m.mtu-header-64 {
			return 0, ErrDatagramTooLarge
		}
		if len(m.queue) < queueLimit {
			b := numbers([]byte{datagram}, s.id, uint64(len(p)))
			m.enqueue(append(b, p...))
			return len(p), nil
		}
		m.wait(s.wd)
	}
}

func (s *socket) ReadFrom(p []byte) (int, net.Addr, error) {
	m := s.mux
	m.mu.Lock()
	defer m.mu.Unlock()
	for {
		if err := s.failure(); err != nil {
			return 0, nil, err
		}
		if expired(s.rd) {
			return 0, nil, os.ErrDeadlineExceeded
		}
		if len(s.messages) > 0 {
			n := copy(p, s.messages[0])
			s.messages[0] = nil
			s.messages = s.messages[1:]
			var from net.Addr = s.remote
			if ap, err := netip.ParseAddrPort(s.remote.String()); err == nil {
				from = net.UDPAddrFromAddrPort(ap)
			}
			return n, from, nil
		}
		if s.fin {
			return 0, nil, io.EOF
		}
		m.wait(s.rd)
	}
}
