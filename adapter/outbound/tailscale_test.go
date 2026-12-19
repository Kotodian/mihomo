//go:build with_gvisor && !no_tailscale

package outbound

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func newTestTailscale(t *testing.T) *Tailscale {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return &Tailscale{
		Base:          NewBase(BaseOption{Name: "tailscale-test"}),
		ctx:           ctx,
		cancel:        cancel,
		backendInitCh: make(chan struct{}),
	}
}

func TestTailscaleHostForwardTCPHalfClose(t *testing.T) {
	for _, destination := range []string{"100.64.0.1", "fd7a:115c:a1e0::1"} {
		t.Run(destination, func(t *testing.T) {
			service, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer service.Close()
			request := []byte("request before half-close")
			response := []byte("response after half-close")
			serviceDone := make(chan error, 1)
			go func() {
				conn, err := service.Accept()
				if err != nil {
					serviceDone <- err
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				body, err := io.ReadAll(conn)
				if err == nil && !bytes.Equal(body, request) {
					err = errors.New("host received wrong request")
				}
				if err == nil {
					_, err = conn.Write(response)
				}
				serviceDone <- err
			}()

			// Use real TCP on the incoming side to verify half-close behavior.
			incoming, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer incoming.Close()
			client, err := net.Dial("tcp4", incoming.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			_ = client.SetDeadline(time.Now().Add(5 * time.Second))
			flow, err := incoming.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer flow.Close()
			outbound := newTestTailscale(t)
			dst := netip.AddrPortFrom(netip.MustParseAddr(destination), uint16(service.Addr().(*net.TCPAddr).Port))
			handler, intercept := testLoopbackForwarder(t, outbound).handleTCP(netip.MustParseAddrPort("100.64.0.2:12345"), dst)
			if !intercept || handler == nil {
				t.Fatal("incoming TCP flow was not intercepted")
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				handler(flow)
			}()
			if _, err := client.Write(request); err != nil {
				t.Fatal(err)
			}
			if err := client.(*net.TCPConn).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(client)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(body, response) {
				t.Fatalf("response = %q, want %q", body, response)
			}
			if err := <-serviceDone; err != nil {
				t.Fatal(err)
			}
			waitTailscaleForwarder(t, done)
		})
	}
}

type testTailscaleUDPFlow struct {
	*net.UDPConn
	peer *net.UDPAddr
}

func (c testTailscaleUDPFlow) Write(p []byte) (int, error) {
	return c.WriteToUDP(p, c.peer)
}

func TestTailscaleHostForwardUDPLargePacket(t *testing.T) {
	service, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	if err := service.SetWriteBuffer(65535); err != nil {
		t.Fatal(err)
	}
	if err := service.SetReadBuffer(256 * 1024); err != nil {
		t.Fatal(err)
	}
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, peer, err := service.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			if _, err := service.WriteToUDP(buffer[:n], peer); err != nil {
				return
			}
		}
	}()

	incoming, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer incoming.Close()
	// Darwin also limits datagrams sent by the simulated tailnet peer.
	if err := incoming.SetWriteBuffer(65535); err != nil {
		t.Fatal(err)
	}
	if err := incoming.SetReadBuffer(256 * 1024); err != nil {
		t.Fatal(err)
	}
	client, err := net.DialUDP("udp4", nil, incoming.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.SetWriteBuffer(65535); err != nil {
		t.Fatal(err)
	}
	if err := client.SetReadBuffer(256 * 1024); err != nil {
		t.Fatal(err)
	}
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))

	outbound := newTestTailscale(t)
	dst := netip.AddrPortFrom(netip.MustParseAddr("fd7a:115c:a1e0::1"), uint16(service.LocalAddr().(*net.UDPAddr).Port))
	handler, intercept := testLoopbackForwarder(t, outbound).handleUDP(netip.MustParseAddrPort("100.64.0.2:23456"), dst)
	if !intercept || handler == nil {
		t.Fatal("incoming UDP flow was not intercepted")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		handler(testTailscaleUDPFlow{UDPConn: incoming, peer: client.LocalAddr().(*net.UDPAddr)})
	}()
	for _, payload := range [][]byte{nil, []byte("first"), bytes.Repeat([]byte("x"), 60000), []byte("last")} {
		if _, err := client.Write(payload); err != nil {
			t.Fatal(err)
		}
		response := make([]byte, 65535)
		n, err := client.Read(response)
		if err != nil {
			t.Fatalf("read response for %d-byte datagram: %v", len(payload), err)
		}
		if !bytes.Equal(response[:n], payload) {
			t.Fatalf("UDP response length = %d, want %d; payload or packet boundaries changed", n, len(payload))
		}
	}

	outbound.cancel()
	waitTailscaleForwarder(t, done)
}

func TestTailscaleHostUDPIdleTimeout(t *testing.T) {
	client, remote := net.Pipe()
	defer remote.Close()
	host, service := net.Pipe()
	defer service.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		relayTailscaleHostUDP(context.Background(), testConnPacketConn{Conn: client}, host, 20*time.Millisecond)
	}()
	waitTailscaleForwarder(t, done)
	for _, conn := range []net.Conn{remote, service} {
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("idle connection read = %v, want EOF", err)
		}
	}
}

func TestTailscaleCloseBeforeStart(t *testing.T) {
	outbound := newTestTailscale(t)
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := outbound.Close(); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if _, err := outbound.Status(context.Background()); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Status after Close = %v, want net.ErrClosed", err)
	}
}

func waitTailscaleForwarder(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("forwarder did not shut down")
	}
}

func testLoopbackForwarder(t *testing.T, outbound *Tailscale) *tailscaleHostForwarder {
	t.Helper()
	f, err := newTailscaleHostForwarder(outbound.ctx, outbound.Name(), TailscaleHostForwardOption{Enabled: true}, func() (netip.Addr, netip.Addr) {
		return netip.MustParseAddr("100.64.0.1"), netip.MustParseAddr("fd7a:115c:a1e0::1")
	})
	if err != nil {
		t.Fatal(err)
	}
	return f
}
