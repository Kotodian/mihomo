package stream

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

func testMux(t *testing.T) (*Mux, <-chan []byte) {
	t.Helper()
	out := make(chan []byte, 64)
	m := New(func(b []byte) error {
		if len(b) > 128 || b[0] != 15 || int(binary.BigEndian.Uint16(b[1:])) != len(b)-7 {
			t.Errorf("bad envelope %x", b)
		}
		select {
		case out <- b:
		default:
			return errors.New("unexpected send backlog")
		}
		return nil
	}, 128)
	t.Cleanup(func() { m.Close() })
	return m, out
}

func sent(t *testing.T, out <-chan []byte) []byte {
	t.Helper()
	select {
	case b := <-out:
		return b[7:]
	case <-time.After(2 * time.Second):
		t.Fatal("send timeout")
	}
	return nil
}

func incoming(m *Mux, p []byte) []byte {
	b := make([]byte, header+len(p)+8)
	b[0] = 15
	binary.BigEndian.PutUint16(b[1:], uint16(len(p)))
	copy(b[3:], m.token[:])
	copy(b[7:], p)
	return b
}

func TestRepairBeforeData(t *testing.T) {
	m, out := testMux(t)
	c, err := m.OpenStream(context.Background(), "a:1")
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(time.Second))
	if b := sent(t, out); !bytes.Equal(b, []byte{1, 0, 5, 1, 3, 'a', ':', '1', 3, 1, 0x80, 0x80, 0x10, 11, 0, 0}) {
		t.Fatalf("open %x", b)
	}
	// Independent wire vectors for two members containing "abc" and "de".
	for _, p := range [][]byte{
		{3, 2, 7, 1, 1, 2, 0, 0, 0, 0, 9, 0, 0xb7, 0x1b, 0xae, 0xb7, 3, 0xc9, 0x5c, 0xec},
		{4, 3, 7, 1, 1, 2, 0x34, 0xc2, 0xcb, 0x2c, 9, 0, 0xc3, 0xcc, 0x61, 0xb5, 0xe3, 0x8a, 8, 0xd7},
		{2, 1, 1, 1, 1, 3, 2, 'd', 'e', 11, 1, 1},
	} {
		frame := incoming(m, p)
		m.Receive(frame)
		for i := range frame {
			frame[i] = 0
		}
	}
	got, err := io.ReadAll(c)
	if err != nil || string(got) != "abcde" {
		t.Fatalf("read %q, %v", got, err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.rx.next != 5 || !m.rx.groups[1].done {
		t.Fatal("lost packet was not recovered")
	}
}

func TestReceiveCreditFollowsRepairBacklog(t *testing.T) {
	m := &Mux{}
	m.rx.settled, m.rx.missing = 201, 30
	s := &channel{mux: m, id: 1, readWindow: initialReadWindow, readLimit: initialReadWindow}
	now := time.Unix(10, 0)
	s.consumed = initialReadWindow / 4
	s.updateCredit(now)
	s.consumed += initialReadWindow
	s.updateCredit(now.Add(time.Second))
	if s.readWindow != initialReadWindow {
		t.Fatal("slow high-loss stream grew its window")
	}
	var rx receiver
	for pn := uint64(1); pn <= 100; pn++ {
		rx.arrive(pn, 1300, now.Add(time.Duration(pn)*time.Millisecond))
	}
	m.rx.fastUntil = rx.fastUntil
	m.lastActivity = now.Add(1200 * time.Millisecond)
	m.channels = map[uint64]*channel{s.id: s}
	m.apply(item{kind: data, id: s.id, offset: s.consumed + 1, body: []byte("x")})
	if s.readWindow != streamWindow || s.in.Len() != 0 || len(s.pending) != 1 {
		t.Fatal("fast path must regain full credit even while a gap blocks Read")
	}
	m.rx.groups = make(map[uint64]*group)
	for i := range uint64(maxReportGroups) {
		m.rx.groups[i+1] = &group{}
	}
	before, queued := s.readLimit, len(m.queue)
	s.consumed += streamWindow / 4
	s.updateCredit(now.Add(7 * time.Second))
	if s.readWindow != initialReadWindow || s.readLimit != before || len(m.queue) != queued {
		t.Fatal("backlog must slow new credit without retracting existing credit")
	}
	s.consumed = before
	s.updateCredit(now.Add(8 * time.Second))
	if s.readLimit != before+initialReadWindow {
		t.Fatal("stream stalled after draining the old window")
	}
	clear(m.rx.groups)
	m.rx.missing = 2
	s.consumed = s.readLimit
	s.updateCredit(now.Add(10 * time.Second))
	if s.readWindow != streamWindow {
		t.Fatal("low-loss stream did not regain full credit")
	}
}

func TestDatagram(t *testing.T) {
	m, out := testMux(t)
	c, err := m.OpenUDP(context.Background(), "127.0.0.1:53")
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(time.Second))
	if b := sent(t, out); !bytes.Contains(b, []byte("udp:127.0.0.1:53")) {
		t.Fatalf("open %x", b)
	}
	if _, err = c.WriteTo(make([]byte, 128), nil); !errors.Is(err, ErrDatagramTooLarge) {
		t.Fatal(err)
	}
	if _, err = c.WriteTo([]byte("hi"), nil); err != nil {
		t.Fatal(err)
	}
	if b := sent(t, out); !bytes.Equal(b, []byte{2, 1, 10, 1, 2, 'h', 'i', 11, 0, 0}) {
		t.Fatalf("datagram %x", b)
	}
	frame := incoming(m, []byte{1, 0, 10, 1, 3, 1, 2, 3, 10, 1, 1, 4})
	frame[4] ^= 1
	m.Receive(frame)
	frame[4] ^= 1
	m.Receive(frame[:8])
	m.Receive(frame)
	m.Receive(frame)
	buf := make([]byte, 2)
	for _, want := range [][]byte{{1, 2}, {4}} {
		n, from, err := c.ReadFrom(buf)
		if err != nil || from.String() != "127.0.0.1:53" || !bytes.Equal(buf[:n], want) {
			t.Fatalf("read %x %v %v", buf[:n], from, err)
		}
	}
	c.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
	if _, _, err = c.ReadFrom(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
}

func TestRepairProbeAndCredit(t *testing.T) {
	m, out := testMux(t)
	c, err := m.OpenStream(context.Background(), "example:80")
	if err != nil {
		t.Fatal(err)
	}
	first := sent(t, out)
	g := group{first: 1, sources: make(map[uint64][]byte)}
	var recovered []packet
	for range 4 {
		q, ok := decode(sent(t, out))
		if !ok || len(q.items) != 1 || q.items[0].kind != repair {
			t.Fatal("expected coded probe")
		}
		recovered = append(recovered, g.add(q.items[0], nil)...)
	}
	if len(recovered) != 1 || !bytes.Equal(recovered[0].raw, first) {
		t.Fatal("could not recover OPEN")
	}
	m.Receive(incoming(m, []byte{0, 9, 13, 1, 0, 0, 0, 0, 20, 0, 0, 1, 0, 14, 2, 3}))
	c.SetWriteDeadline(time.Now().Add(30 * time.Millisecond))
	if n, err := c.Write([]byte("abc")); n != 2 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("wrote %d, %v", n, err)
	}
	m.Receive(incoming(m, []byte{2, 1, 3, 1, 3}))
	c.SetWriteDeadline(time.Now().Add(time.Second))
	if n, err := c.Write([]byte("c")); n != 1 || err != nil {
		t.Fatalf("wrote %d, %v", n, err)
	}
	m.Receive(incoming(m, []byte{3, 2, 4, 1, 2}))
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, ErrReset) {
		t.Fatal(err)
	}
}

func TestCloseAndCancel(t *testing.T) {
	m, _ := testMux(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := m.OpenStream(ctx, "x"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	c, err := m.OpenStream(context.Background(), "x")
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		_, err := c.Read(make([]byte, 1))
		result <- err
	}()
	m.Close()
	select {
	case err := <-result:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("read blocked after Close")
	}
}

func TestSendFailure(t *testing.T) {
	failure := errors.New("transport unavailable")
	m := New(func([]byte) error { return failure }, 1200)
	defer m.Close()
	c, err := m.OpenStream(context.Background(), "example:80")
	if err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	if _, err := m.OpenUDP(context.Background(), "example:53"); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	select {
	case <-m.Done():
	default:
		t.Fatal("send failure did not close Done")
	}
}

func TestProbeAndIdlePing(t *testing.T) {
	m, out := testMux(t)
	m.Ping()
	if b := sent(t, out); !bytes.Equal(b, []byte{1, 0, 6}) {
		t.Fatalf("probe %x", b)
	}
	reply := incoming(m, []byte{0, 9, 13, 1, 0, 0, 0, 0, 6, 0, 0})
	reply[3] ^= 1
	m.Receive(reply)
	m.Receive(incoming(m, []byte{0, 0}))
	m.Receive(incoming(m, []byte{1, 0, 1}))
	select {
	case <-m.Ready():
		t.Fatal("invalid packet marked carrier ready")
	default:
	}
	reply[3] ^= 1
	m.Receive(reply)
	select {
	case <-m.Ready():
	default:
		t.Fatal("valid tally did not mark carrier ready")
	}
	c, err := m.OpenStream(context.Background(), "example:80")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	sent(t, out)
	m.Receive(incoming(m, []byte{0, 9, 13, 2, 0, 0, 0, 0, 25, 0, 0}))
	m.mu.Lock()
	m.lastActivity = time.Now().Add(-idleInterval)
	m.signal()
	m.mu.Unlock()
	if p, ok := decode(sent(t, out)); !ok || p.number != 3 || len(p.items) != 1 || p.items[0].kind != ping {
		t.Fatalf("idle ping %+v", p)
	}
}

func TestDatagramLossReleasesWindow(t *testing.T) {
	m, out := testMux(t)
	c, err := m.OpenUDP(context.Background(), "example:53")
	if err != nil {
		t.Fatal(err)
	}
	sent(t, out)
	m.Receive(incoming(m, []byte{0, 9, 13, 1, 0, 0, 0, 0, 20, 0, 0}))
	if _, err := c.WriteTo([]byte("once"), nil); err != nil {
		t.Fatal(err)
	}
	sent(t, out)
	m.mu.Lock()
	defer m.mu.Unlock()
	window := m.cc.window()
	if b := m.outgoing(time.Now().Add(time.Second)); b != nil {
		t.Fatalf("repeated datagram %x", b)
	}
	if len(m.flight) != 0 || m.cc.window() != window || m.inFlight() != 0 {
		t.Fatalf("flight=%d window=%d", len(m.flight), m.cc.window())
	}
}

func TestPayloadChange(t *testing.T) {
	out := make(chan []byte, 16)
	m := New(func(b []byte) error {
		out <- b
		return nil
	}, 1452)
	defer m.Close()
	c, err := m.OpenUDP(context.Background(), "example:53")
	if err != nil {
		t.Fatal(err)
	}
	sent(t, out)
	m.SetMaxPayload(1407)
	if _, err := c.WriteTo(make([]byte, 1337), nil); !errors.Is(err, ErrDatagramTooLarge) {
		t.Fatal(err)
	}
	if n, err := c.WriteTo(make([]byte, 1336), nil); n != 1336 || err != nil {
		t.Fatalf("datagram boundary %d, %v", n, err)
	}
	sent(t, out)
	s, err := m.OpenStream(context.Background(), "example:80")
	if err != nil {
		t.Fatal(err)
	}
	sent(t, out)
	m.SetMaxPayload(256)
	if _, err := s.Write(make([]byte, 500)); err != nil {
		t.Fatal(err)
	}
	for total := 0; total < 500; {
		b := sent(t, out)
		p, ok := decode(b)
		if !ok || len(b)+header > 256 || p.items[0].kind != data || p.items[0].offset != uint64(total) {
			t.Fatalf("bad segment %x", b)
		}
		total += len(p.items[0].body)
	}
}
