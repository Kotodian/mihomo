package outbound

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

type testTsubasaLink struct {
	done               chan struct{}
	streams, datagrams bool
	target             string
	opened             []string
	closed             atomic.Int32
}

func newTestTsubasaLink() *testTsubasaLink {
	return &testTsubasaLink{done: make(chan struct{}), streams: true, datagrams: true}
}

func (l *testTsubasaLink) Close() error {
	if l.closed.Add(1) == 1 {
		select {
		case <-l.done:
		default:
			close(l.done)
		}
	}
	return nil
}

func (l *testTsubasaLink) Done() <-chan struct{}   { return l.done }
func (l *testTsubasaLink) SupportsStreams() bool   { return l.streams }
func (l *testTsubasaLink) SupportsDatagrams() bool { return l.datagrams }

func (l *testTsubasaLink) OpenStream(_ context.Context, addr string) (net.Conn, error) {
	l.target = addr
	client, peer := net.Pipe()
	_ = peer.Close()
	return client, nil
}

func (l *testTsubasaLink) OpenUDP(_ context.Context, addr string) (net.PacketConn, error) {
	l.opened = append(l.opened, addr)
	sock, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	return &testTsubasaPeer{PacketConn: sock, target: net.UDPAddrFromAddrPort(netip.MustParseAddrPort(addr))}, nil
}

// Loop each fixed-destination channel back with its configured source address.
type testTsubasaPeer struct {
	net.PacketConn
	target net.Addr
}

func (p *testTsubasaPeer) WriteTo(b []byte, _ net.Addr) (int, error) {
	return p.PacketConn.WriteTo(b, p.LocalAddr())
}

func (p *testTsubasaPeer) ReadFrom(b []byte) (int, net.Addr, error) {
	n, _, err := p.PacketConn.ReadFrom(b)
	return n, p.target, err
}

func testTsubasa(t *testing.T, udp bool) *Tsubasa {
	t.Helper()
	o, err := NewTsubasa(TsubasaOption{
		Name: "test", Server: "2001:db8::1", Port: 15300, Password: "test-password", UDP: udp,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = o.Close() })
	return o
}

func TestTsubasaReconnect(t *testing.T) {
	o := testTsubasa(t, false)
	var links []*testTsubasaLink
	o.connect = func(context.Context) (tsubasaLink, error) {
		link := newTestTsubasaLink()
		links = append(links, link)
		return link, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := o.ListenPacketContext(ctx, &C.Metadata{}); !errors.Is(err, C.ErrNotSupport) || len(links) != 0 {
		t.Fatal("disabled UDP should fail before connecting")
	}
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := o.run(ctx); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if len(links) != 1 {
		t.Fatalf("got %d connections", len(links))
	}
	close(links[0].done)
	conn, err := o.DialContext(ctx, &C.Metadata{Host: "example.test", DstIP: netip.IPv6Loopback(), DstPort: 443})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if len(links) != 2 || links[0].closed.Load() != 1 || links[1].target != "example.test:443" {
		t.Fatal("unexpected session or target after reconnect")
	}
	for i := 0; i < 2; i++ {
		if err := o.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if links[1].closed.Load() != 1 {
		t.Fatal("expected a single close of the replacement session")
	}
}

func TestTsubasaCloseDuringStartup(t *testing.T) {
	o := testTsubasa(t, false)
	started := make(chan struct{})
	o.connect = func(ctx context.Context) (tsubasaLink, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := o.run(ctx)
		result <- err
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	waiter, stop := context.WithCancel(ctx)
	stop()
	if _, err := o.run(waiter); !errors.Is(err, context.Canceled) {
		t.Fatalf("waiter cancellation returned %v", err)
	}
	if err := o.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatalf("startup returned %v", err)
	}
	if _, err := o.run(ctx); err == nil {
		t.Fatal("restarted a closed adapter")
	}
}

func TestTsubasaNegotiation(t *testing.T) {
	o := testTsubasa(t, true)
	link := newTestTsubasaLink()
	link.streams = false
	o.connect = func(context.Context) (tsubasaLink, error) { return link, nil }
	ctx := context.Background()
	dst := &C.Metadata{DstIP: netip.MustParseAddr("192.0.2.1"), DstPort: 443}
	if _, err := o.DialContext(ctx, dst); err == nil || link.closed.Load() != 1 {
		t.Fatal("missing stream negotiation should close the link")
	}
	link = newTestTsubasaLink()
	link.datagrams = false
	if _, err := o.ListenPacketContext(ctx, dst); err == nil || link.closed.Load() != 0 {
		t.Fatal("missing datagrams should reject UDP and preserve TCP")
	}
	o.connect = func(context.Context) (tsubasaLink, error) { return nil, errors.New("unexpected reconnect") }
	conn, err := o.DialContext(ctx, dst)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if link.target != "192.0.2.1:443" {
		t.Fatalf("stream destination %q", link.target)
	}
}

func TestTsubasaUDPMultipleTargets(t *testing.T) {
	o := testTsubasa(t, true)
	link := newTestTsubasaLink()
	o.connect = func(context.Context) (tsubasaLink, error) { return link, nil }
	ctx, cancel := context.WithCancel(context.Background())
	dst := &C.Metadata{DstIP: netip.MustParseAddr("192.0.2.1"), DstPort: 53}
	pc, err := o.ListenPacketContext(ctx, dst)
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	buf := make([]byte, 64)
	_ = pc.SetReadDeadline(time.Now().Add(-time.Second))
	if _, _, err := pc.ReadFrom(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expired deadline returned %v", err)
	}
	_ = pc.SetDeadline(time.Now().Add(3 * time.Second))
	for _, target := range []string{"192.0.2.1:53", "[2001:db8::2]:123", "192.0.2.1:53"} {
		addr := net.UDPAddrFromAddrPort(netip.MustParseAddrPort(target))
		if _, err := pc.WriteTo([]byte(target), addr); err != nil {
			t.Fatal(err)
		}
		n, from, err := pc.ReadFrom(buf)
		if err != nil || from.String() != target || string(buf[:n]) != target {
			t.Fatalf("echo to %s returned %d bytes from %v, error %v", target, n, from, err)
		}
	}
	if len(link.opened) != 2 {
		t.Fatalf("opened %v", link.opened)
	}
}

type testTsubasaDialer struct {
	C.Dialer
	calls   int
	network string
	address string
}

func (d *testTsubasaDialer) DialContext(_ context.Context, network, address string) (net.Conn, error) {
	d.calls++
	d.network, d.address = network, address
	return nil, net.ErrClosed
}

func TestTsubasaCarrierDial(t *testing.T) {
	for _, tc := range []struct{ transport, network string }{
		{"", "udp"}, {"tcp", "tcp"}, {"tls", "tcp"},
	} {
		t.Run(tc.network+"-"+tc.transport, func(t *testing.T) {
			d := &testTsubasaDialer{}
			o, err := NewTsubasa(TsubasaOption{
				BasicOption: BasicOption{DialerForAPI: d},
				Name:        "test", Server: "2001:db8::1", Port: 15300,
				Password: "test-password", Transport: tc.transport,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer o.Close()
			if d.calls != 0 {
				t.Fatal("constructor dialed the carrier")
			}
			for attempt := 1; attempt <= 2; attempt++ {
				_, err := o.DialContext(context.Background(), &C.Metadata{Host: "example.test", DstPort: 443})
				if !errors.Is(err, net.ErrClosed) || d.calls != attempt || d.network != tc.network || d.address != "[2001:db8::1]:15300" {
					t.Fatalf("attempt %d returned %v after %d calls to %s %s", attempt, err, d.calls, d.network, d.address)
				}
			}
		})
	}
}
