//go:build with_gvisor && !no_tailscale && darwin

package outbound

import (
	"context"
	"net"
	"net/netip"
	"strings"

	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/hosttun"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/tailscale/net/netmon"
)

var darwinTailscaleBenchmarkPrefix = netip.MustParsePrefix("198.18.0.0/15")

func init() {
	netmon.RegisterInterfaceGetter(darwinTailscaleInterfaces)
}

func listenTailscalePacket(ctx context.Context, d C.Dialer, explicitInterface, network, address string) (net.PacketConn, error) {
	if direct, ok := d.(dialer.Dialer); ok {
		if explicitInterface == "" && dialer.DefaultInterface.Load() == "" {
			if defIface, err := netmon.DefaultRouteInterface(); err == nil && defIface != "" && !shouldSkipDarwinTailscaleInterface(defIface, hosttun.DeviceName()) {
				direct = dialer.NewDialer(dialer.WithOption(direct.Opt), dialer.WithInterface(defIface))
			}
		}
		return direct.ListenPacketBound(ctx, network, address, netip.AddrPort{})
	}
	return d.ListenPacket(ctx, network, address, netip.AddrPort{})
}

// darwinTailscaleInterfaces hides mihomo's shared utun and other utun/fake-ip
// addresses from Tailscale's local endpoint discovery so peers in the same LAN
// do not probe tunnel addresses like 198.18.0.1 instead of physical interfaces.
func darwinTailscaleInterfaces() ([]netmon.Interface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	return filterDarwinTailscaleInterfaces(ifaces, hosttun.DeviceName()), nil
}

func filterDarwinTailscaleInterfaces(ifaces []net.Interface, sharedTUN string) []netmon.Interface {
	ret := make([]netmon.Interface, 0, len(ifaces))
	for i := range ifaces {
		iff := ifaces[i]
		if shouldSkipDarwinTailscaleInterface(iff.Name, sharedTUN) {
			continue
		}
		addrs, err := iff.Addrs()
		if err != nil {
			continue
		}
		filtered := filterDarwinTailscaleAddrs(addrs)
		ret = append(ret, netmon.Interface{
			Interface: &iff,
			AltAddrs:  filtered,
		})
	}
	return ret
}

func shouldSkipDarwinTailscaleInterface(name, sharedTUN string) bool {
	if sharedTUN != "" && name == sharedTUN {
		return true
	}
	return strings.HasPrefix(name, "utun")
}

func filterDarwinTailscaleAddrs(addrs []net.Addr) []net.Addr {
	filtered := make([]net.Addr, 0, len(addrs))
	for _, a := range addrs {
		if ipNet, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(ipNet.IP); ok {
				if darwinTailscaleBenchmarkPrefix.Contains(ip.Unmap()) {
					continue
				}
			}
		}
		filtered = append(filtered, a)
	}
	return filtered
}
