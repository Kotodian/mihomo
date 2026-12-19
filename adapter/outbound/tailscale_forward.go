//go:build with_gvisor && !no_tailscale

package outbound

import (
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/metacubex/mihomo/common/contextutils"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/common/pool"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/tailscale/types/nettype"
)

const tailscaleHostUDPIdleTimeout = 2 * time.Minute

func (t *Tailscale) hostTCPHandler(src, dst netip.AddrPort) (func(net.Conn), bool) {
	return func(conn net.Conn) {
		t.forwardToHost("tcp", dst, conn)
	}, true
}

func (t *Tailscale) hostUDPHandler(src, dst netip.AddrPort) (func(nettype.ConnPacketConn), bool) {
	return func(conn nettype.ConnPacketConn) {
		t.forwardToHost("udp", dst, conn)
	}, true
}

func (t *Tailscale) forwardToHost(network string, dst netip.AddrPort, conn net.Conn) {
	defer conn.Close()

	// Match tailscaled's userspace host forwarding: both Tailnet address
	// families reach IPv4 loopback, with the original destination port.
	target := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), dst.Port())
	ctx, cancel := context.WithTimeout(t.ctx, C.DefaultTCPTimeout)
	// Host services must use local sockets, independently of dialer-proxy,
	// interface-name, and routing-mark used for Tailscale transport.
	host, err := (&net.Dialer{}).DialContext(ctx, network, target.String())
	cancel()
	if err != nil {
		if t.ctx.Err() == nil {
			log.Debugln("[Tailscale](%s) forward %s to host %s failed: %v", t.Name(), network, target, err)
		}
		return
	}
	defer host.Close()

	if network == "udp" {
		// Some hosts default to UDP send buffers smaller than a valid datagram.
		if udp, ok := host.(*net.UDPConn); ok {
			_ = udp.SetWriteBuffer(65535)
			_ = udp.SetReadBuffer(65535)
		}
		relayTailscaleHostUDP(t.ctx, conn, host, tailscaleHostUDPIdleTimeout)
	} else {
		_ = N.RelayContext(t.ctx, conn, host)
	}
}

func relayTailscaleHostUDP(parent context.Context, client, host net.Conn, idleTimeout time.Duration) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	stop := contextutils.AfterFunc(ctx, func() {
		_ = client.Close()
		_ = host.Close()
	})
	defer stop()
	timer := time.AfterFunc(idleTimeout, cancel)
	defer timer.Stop()

	copyPackets := func(dst, src net.Conn) {
		// UDP needs a full datagram buffer; stream relay buffers may truncate
		// packets, and io.Copy may bypass the per-packet idle timer.
		buffer := pool.Get(65535)
		defer pool.Put(buffer)
		for {
			n, err := src.Read(buffer)
			if err != nil {
				return
			}
			written, err := dst.Write(buffer[:n])
			if err != nil || written != n {
				return
			}
			timer.Reset(idleTimeout)
		}
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		copyPackets(client, host)
		cancel()
	}()
	copyPackets(host, client)
	cancel()
	<-done
}
