package hosttun

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/metacubex/mihomo/log"

	tun "github.com/metacubex/sing-tun"
	"github.com/metacubex/sing/common/buf"
	bsdroute "golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

const Supported = true

type device struct {
	tun.DarwinTUN
	name      string
	index     int
	mtuVal    int
	autoRoute bool
	routeSeq  atomic.Int32
	closeOnce sync.Once
	closeErr  error
}

var _ tun.DarwinTUN = (*device)(nil)

// Wrap retains the native TUN's single reader, batch IO and optional gVisor
// endpoint. Only the default listener calls Wrap; additional TUNs are untouched.
func Wrap(native tun.Tun, name string, autoRoute bool) (tun.Tun, error) {
	batch, ok := native.(tun.DarwinTUN)
	if !ok {
		return native, nil
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	mtu := iface.MTU
	if mtu <= 0 {
		mtu = 1500
	}
	d := &device{DarwinTUN: batch, name: name, index: iface.Index, mtuVal: mtu, autoRoute: autoRoute}
	if err := attach(d); err != nil {
		return nil, err
	}
	return wrapGVisor(d), nil
}

func (d *device) deviceName() string {
	return d.name
}

func (d *device) mtu() int {
	return d.mtuVal
}

func (d *device) Read(packet []byte) (int, error) {
	for {
		n, err := d.DarwinTUN.Read(packet)
		// Ordinary utun IO includes the four-byte address-family prefix.
		if n > tun.PacketOffset && dispatch(d, packet[tun.PacketOffset:n]) {
			if err != nil {
				return 0, err
			}
			continue
		}
		return n, err
	}
}

func (d *device) BatchRead() ([]*buf.Buffer, error) {
	for {
		packets, err := d.DarwinTUN.BatchRead()
		remaining := packets[:0]
		for _, packet := range packets {
			// Native batch buffers contain bare IP packets.
			if dispatch(d, packet.Bytes()) {
				packet.Release()
			} else {
				remaining = append(remaining, packet)
			}
		}
		for i := len(remaining); i < len(packets); i++ {
			packets[i] = nil
		}
		if len(remaining) != 0 || err != nil {
			return remaining, err
		}
	}
}

func (d *device) inject(packet []byte) error {
	// Native BatchWrite adds the AF prefix, uses nonblocking IO and shares
	// the native write lock with all the proxy stack's writers.
	return d.DarwinTUN.BatchWrite([]*buf.Buffer{buf.As(packet)})
}

func (d *device) addAddress(address netip.Addr) error {
	if !d.autoRoute {
		return fmt.Errorf("shared host stack requires tun.auto-route: true")
	}
	// Never adopt, move or later delete an address belonging to another owner,
	// including an existing alias on this same interface.
	interfaces, err := net.Interfaces()
	if err != nil {
		return err
	}
	found := false
	for _, iface := range interfaces {
		if iface.Name == d.name && iface.Index == d.index {
			found = true
		}
		addresses, err := iface.Addrs()
		if err != nil {
			return err
		}
		for _, existing := range addresses {
			prefix, err := netip.ParsePrefix(existing.String())
			if err == nil && prefix.Addr().Unmap() == address {
				return fmt.Errorf("overlay address %s is already assigned to %s", address, iface.Name)
			}
		}
	}
	if !found {
		return fmt.Errorf("shared TUN %s has been replaced or closed", d.name)
	}
	if err := d.ifconfig("inet", address.String(), address.String(), "netmask", "255.255.255.255", "alias"); err != nil {
		return err
	}
	log.Infoln("[TUN] added overlay alias %s/32 to %s", address, d.name)
	return nil
}

func (d *device) removeAddress(address netip.Addr) error {
	interfaces, err := net.Interfaces()
	if err != nil {
		return err
	}
	var iface *net.Interface
	for i := range interfaces {
		if interfaces[i].Name == d.name && interfaces[i].Index == d.index {
			iface = &interfaces[i]
			break
		}
	}
	if iface == nil {
		// Closing a TUN removes its addresses. Do not touch a replacement
		// interface which happens to reuse its name.
		return nil
	}
	addresses, err := iface.Addrs()
	if err != nil {
		return err
	}
	for _, existing := range addresses {
		prefix, err := netip.ParsePrefix(existing.String())
		if err == nil && prefix.Addr().Unmap() == address {
			if err := d.ifconfig("inet", address.String(), "-alias"); err != nil {
				return err
			}
			log.Infoln("[TUN] removed overlay alias %s/32 from %s", address, d.name)
			return nil
		}
	}
	return nil
}

func (d *device) addRoute(prefix netip.Prefix, source netip.Addr) error {
	if !d.autoRoute {
		return fmt.Errorf("shared host stack requires tun.auto-route: true")
	}
	prefix = prefix.Masked()
	interfaces, err := net.Interfaces()
	if err != nil {
		return err
	}
	found := false
	for _, iface := range interfaces {
		if iface.Name == d.name && iface.Index == d.index {
			found = true
			continue
		}
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, existing := range addresses {
			ifacePrefix, err := netip.ParsePrefix(existing.String())
			if err != nil {
				continue
			}
			addr := ifacePrefix.Addr().Unmap()
			if !addr.Is4() {
				continue
			}
			bits := ifacePrefix.Bits()
			if ifacePrefix.Addr().Is4In6() {
				bits -= 96
			}
			connected := netip.PrefixFrom(addr, bits).Masked()
			if connected.Overlaps(prefix) && prefix.Bits() >= connected.Bits() {
				return fmt.Errorf("overlay route %s conflicts with %s subnet %s", prefix, iface.Name, connected)
			}
		}
	}
	if !found {
		return fmt.Errorf("shared TUN %s has been replaced or closed", d.name)
	}
	if err := d.sendRouteMessage(unix.RTM_ADD, prefix, source, true); err != nil {
		return fmt.Errorf("add shared TUN route %s via %s on %s: %w", prefix, source, d.name, err)
	}
	log.Infoln("[TUN] added overlay route %s via %s on %s", prefix, source, d.name)
	return nil
}

func (d *device) removeRoute(prefix netip.Prefix, source netip.Addr) error {
	prefix = prefix.Masked()
	interfaces, err := net.Interfaces()
	if err != nil {
		return err
	}
	found := false
	for i := range interfaces {
		if interfaces[i].Name == d.name && interfaces[i].Index == d.index {
			found = true
			break
		}
	}
	if !found {
		return nil
	}
	if err := d.sendRouteMessage(unix.RTM_DELETE, prefix, source, false); err != nil {
		if errors.Is(err, unix.ESRCH) {
			return nil
		}
		return fmt.Errorf("remove shared TUN route %s via %s on %s: %w", prefix, source, d.name, err)
	}
	log.Infoln("[TUN] removed overlay route %s via %s on %s", prefix, source, d.name)
	return nil
}

func (d *device) sendRouteMessage(msgType int, prefix netip.Prefix, source netip.Addr, includeInterface bool) error {
	flags := unix.RTF_UP | unix.RTF_STATIC | unix.RTF_GATEWAY
	addrs := make([]bsdroute.Addr, syscall.RTAX_MAX)
	addrs[syscall.RTAX_DST] = &bsdroute.Inet4Addr{IP: prefix.Addr().As4()}
	addrs[syscall.RTAX_GATEWAY] = &bsdroute.Inet4Addr{IP: source.As4()}
	if prefix.Bits() == 32 {
		flags |= unix.RTF_HOST
	} else {
		mask := net.CIDRMask(prefix.Bits(), 32)
		addrs[syscall.RTAX_NETMASK] = &bsdroute.Inet4Addr{IP: [4]byte{mask[0], mask[1], mask[2], mask[3]}}
	}
	if includeInterface {
		addrs[syscall.RTAX_IFP] = &bsdroute.LinkAddr{Index: d.index, Name: d.name}
		addrs[syscall.RTAX_IFA] = &bsdroute.Inet4Addr{IP: source.As4()}
	}
	msg := bsdroute.RouteMessage{
		Version: unix.RTM_VERSION,
		Type:    msgType,
		Flags:   flags,
		Index:   d.index,
		ID:      uintptr(os.Getpid()),
		Seq:     int(d.routeSeq.Add(1)),
		Addrs:   addrs,
	}
	raw, err := msg.Marshal()
	if err != nil {
		return err
	}
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	_, err = unix.Write(fd, raw)
	return err
}

func (d *device) ifconfig(args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	args = append([]string{d.name}, args...)
	output, err := exec.CommandContext(ctx, "/sbin/ifconfig", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("configure shared TUN %s: %w: %s", d.name, err, output)
	}
	return nil
}

func (d *device) Close() error {
	d.closeOnce.Do(func() {
		detach(d)
		d.closeErr = d.DarwinTUN.Close()
	})
	return d.closeErr
}
