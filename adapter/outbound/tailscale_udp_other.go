//go:build with_gvisor && !no_tailscale && !darwin

package outbound

import (
	"context"
	"net"
	"net/netip"

	C "github.com/metacubex/mihomo/constant"
)

func listenTailscalePacket(ctx context.Context, d C.Dialer, _, network, address string) (net.PacketConn, error) {
	return d.ListenPacket(ctx, network, address, netip.AddrPort{})
}
