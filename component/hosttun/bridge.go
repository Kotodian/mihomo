// Package hosttun connects overlay IP packets to mihomo's existing default TUN.
package hosttun

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/metacubex/mihomo/log"
)

const packetQueueSize = 256

var (
	loopbackPrefix  = netip.MustParsePrefix("127.0.0.0/8")
	linkLocalPrefix = netip.MustParsePrefix("169.254.0.0/16")
	multicastPrefix = netip.MustParsePrefix("224.0.0.0/4")
	thisNetPrefix   = netip.MustParsePrefix("0.0.0.0/8")
	benchmarkPrefix = netip.MustParsePrefix("198.18.0.0/15")
)

// Binding owns one overlay instance's address, optional managed routes, and reply sender.
type Binding struct {
	name    string
	ctx     context.Context
	cancel  context.CancelFunc
	send    func(context.Context, []byte) error
	packets chan []byte
	done    chan struct{}

	// Protected by shared.Mutex.
	address netip.Addr
	routes  []netip.Prefix
	forward []netip.Prefix
	peers   netip.Prefix
	closed  bool
}

type packetDevice interface {
	deviceName() string
	mtu() int
	inject([]byte) error
	addAddress(netip.Addr) error
	removeAddress(netip.Addr) error
	addRoute(netip.Prefix, netip.Addr) error
	removeRoute(netip.Prefix, netip.Addr) error
}

type route struct {
	forward []netip.Prefix
	peers   netip.Prefix
	address netip.Addr
	binding *Binding
}

type routeTable struct {
	device     packetDevice
	deviceName string
	mtu        int
	routes     []route
}

var shared = struct {
	// Interface configuration can block. Neither packet direction takes this
	// control-plane lock; both use an immutable, atomically published table.
	sync.Mutex
	bindings      map[*Binding]struct{}
	device        packetDevice
	aliases       map[netip.Addr]struct{}
	managedRoutes map[netip.Prefix]netip.Addr
	table         atomic.Pointer[routeTable]
}{
	bindings:      make(map[*Binding]struct{}),
	aliases:       make(map[netip.Addr]struct{}),
	managedRoutes: make(map[netip.Prefix]netip.Addr),
}

// New registers an instance without creating a TUN. A reload of the same
// outbound retires its old binding even if existing proxy connections keep
// the old adapter alive. The old adapter cannot remove the new one's alias.
func New(ctx context.Context, name string, send func(context.Context, []byte) error) *Binding {
	ctx, cancel := context.WithCancel(ctx)
	b := &Binding{
		name:    name,
		ctx:     ctx,
		cancel:  cancel,
		send:    send,
		packets: make(chan []byte, packetQueueSize),
		done:    make(chan struct{}),
	}
	shared.Lock()
	for old := range shared.bindings {
		if old.name == name {
			old.cancel()
			old.closed = true
			delete(shared.bindings, old)
		}
	}
	shared.bindings[b] = struct{}{}
	if err := reconcileAddresses(); err != nil {
		log.Warnln("[TUN](%s) retire overlay address: %v", name, err)
	}
	shared.Unlock()
	go b.run()
	return b
}

func (b *Binding) run() {
	defer close(b.done)
	for {
		select {
		case <-b.ctx.Done():
			return
		case packet := <-b.packets:
			if b.ctx.Err() != nil {
				return
			}
			if err := b.send(b.ctx, packet); err != nil && b.ctx.Err() == nil {
				log.Debugln("[TUN](%s) overlay packet send failed: %v", b.name, err)
			}
		}
	}
}

// SetAddress updates the /32 alias on the existing TUN. An invalid address
// withdraws it, for example while DHCP has no lease. Repeated calls retry
// configuration failures, including aliases pending when a TUN attaches.
func (b *Binding) SetAddress(address netip.Addr) error {
	address = address.Unmap()
	if address.IsValid() && (!address.Is4() || address.IsUnspecified() || address.IsLoopback() || address.IsMulticast()) {
		return fmt.Errorf("invalid host TUN IPv4 address: %s", address)
	}
	shared.Lock()
	defer shared.Unlock()
	if b.closed || b.ctx.Err() != nil {
		return os.ErrClosed
	}
	// Withdraw the previous DHCP lease even if the new address conflicts.
	b.address = netip.Addr{}
	for existing := range shared.bindings {
		if existing != b && existing.ctx.Err() == nil && address.IsValid() && existing.address == address {
			_ = reconcileAddresses()
			return fmt.Errorf("host TUN address %s is already used by %s", address, existing.name)
		}
	}
	b.address = address
	return reconcileAddresses()
}

// MTU returns the attached shared TUN interface's MTU, or 0 if no TUN is attached.
func MTU() int {
	table := shared.table.Load()
	if table == nil {
		return 0
	}
	return table.mtu
}

// DeviceName returns the attached shared TUN interface name, or "" if none.
func DeviceName() string {
	table := shared.table.Load()
	if table == nil {
		return ""
	}
	return table.deviceName
}

// SetRoutes updates the IPv4 prefixes routed to the shared TUN with this
// binding's overlay alias as the preferred source address (-ifa). Passing nil
// or an empty slice withdraws all managed routes owned by this binding.
func (b *Binding) SetRoutes(prefixes []netip.Prefix) error {
	normalized, err := normalizeHostRoutes(prefixes)
	if err != nil {
		return err
	}
	shared.Lock()
	defer shared.Unlock()
	if b.closed || b.ctx.Err() != nil {
		return os.ErrClosed
	}
	b.routes = normalized
	return reconcileAddresses()
}

func normalizeHostRoutes(prefixes []netip.Prefix) ([]netip.Prefix, error) {
	if len(prefixes) == 0 {
		return nil, nil
	}
	out := make([]netip.Prefix, 0, len(prefixes))
	for _, raw := range prefixes {
		if !raw.IsValid() {
			return nil, fmt.Errorf("invalid host TUN route prefix: %s", raw)
		}
		addr := raw.Addr().Unmap()
		if !addr.Is4() {
			return nil, fmt.Errorf("invalid host TUN IPv4 route prefix: %s", raw)
		}
		bits := raw.Bits()
		if raw.Addr().Is4In6() {
			bits -= 96
		}
		if bits <= 0 || bits > 32 {
			return nil, fmt.Errorf("host TUN route prefix length out of range: %s", raw)
		}
		p := netip.PrefixFrom(addr, bits).Masked()
		if p.Overlaps(thisNetPrefix) ||
			p.Overlaps(loopbackPrefix) ||
			p.Overlaps(linkLocalPrefix) ||
			p.Overlaps(multicastPrefix) ||
			p.Overlaps(benchmarkPrefix) {
			return nil, fmt.Errorf("disallowed host TUN route prefix: %s", p)
		}
		out = append(out, p)
	}
	slices.SortFunc(out, comparePrefix)
	return slices.Compact(out), nil
}

func comparePrefix(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return a.Bits() - b.Bits()
}

// Caller holds shared.Mutex. Only aliases and routes actually installed by this
// bridge are published. Failed removals stay owned and are retried on the next update.
func reconcileAddresses() error {
	publishRoutes()
	if shared.device == nil {
		return nil
	}
	desired := make(map[netip.Addr]struct{}, len(shared.bindings))
	for b := range shared.bindings {
		if b.address.IsValid() && b.ctx.Err() == nil {
			desired[b.address] = struct{}{}
		}
	}

	desiredRoutes := make(map[netip.Prefix]netip.Addr)
	conflictingRoutes := make(map[netip.Prefix]struct{})
	var errs []error
	for b := range shared.bindings {
		if !b.address.IsValid() || b.ctx.Err() != nil || len(b.routes) == 0 {
			continue
		}
		for _, p := range b.routes {
			if _, conflicted := conflictingRoutes[p]; conflicted {
				continue
			}
			// Do not let one overlay binding's managed route hijack another binding's alias.
			overlapsOtherAlias := false
			for other := range shared.bindings {
				if other != b && other.address.IsValid() && other.ctx.Err() == nil && p.Contains(other.address) {
					overlapsOtherAlias = true
					errs = append(errs, fmt.Errorf("host TUN route %s for %s overlaps %s address %s", p, b.name, other.name, other.address))
					break
				}
			}
			if overlapsOtherAlias {
				conflictingRoutes[p] = struct{}{}
				delete(desiredRoutes, p)
				continue
			}
			if existingSrc, ok := desiredRoutes[p]; ok && existingSrc != b.address {
				conflictingRoutes[p] = struct{}{}
				delete(desiredRoutes, p)
				errs = append(errs, fmt.Errorf("host TUN route %s conflicts between %s and %s", p, existingSrc, b.address))
				continue
			}
			desiredRoutes[p] = b.address
		}
	}

	// Remove stale routes before withdrawing their source aliases.
	for prefix, installedSrc := range shared.managedRoutes {
		desiredSrc, ok := desiredRoutes[prefix]
		_, srcStillDesired := desired[installedSrc]
		if ok && desiredSrc == installedSrc && srcStillDesired {
			continue
		}
		if err := shared.device.removeRoute(prefix, installedSrc); err != nil {
			errs = append(errs, err)
		} else {
			delete(shared.managedRoutes, prefix)
		}
	}

	for address := range shared.aliases {
		if _, ok := desired[address]; ok {
			continue
		}
		if err := shared.device.removeAddress(address); err != nil {
			errs = append(errs, err)
		} else {
			delete(shared.aliases, address)
		}
	}
	for address := range desired {
		if _, ok := shared.aliases[address]; ok {
			continue
		}
		if err := shared.device.addAddress(address); err != nil {
			errs = append(errs, err)
		} else {
			shared.aliases[address] = struct{}{}
		}
	}

	// Install desired routes only after their source aliases are present on the TUN.
	for prefix, src := range desiredRoutes {
		if installedSrc, ok := shared.managedRoutes[prefix]; ok && installedSrc == src {
			continue
		}
		if _, ok := shared.aliases[src]; !ok {
			continue
		}
		if err := shared.device.addRoute(prefix, src); err != nil {
			errs = append(errs, err)
		} else {
			shared.managedRoutes[prefix] = src
		}
	}

	publishRoutes()
	return errors.Join(errs...)
}

func publishRoutes() {
	table := &routeTable{device: shared.device}
	if shared.device != nil {
		table.deviceName = shared.device.deviceName()
		table.mtu = shared.device.mtu()
		for b := range shared.bindings {
			if _, ok := shared.aliases[b.address]; ok && b.ctx.Err() == nil {
				table.routes = append(table.routes, route{address: b.address, binding: b, forward: b.forward, peers: b.peers})
			}
		}
	}
	shared.table.Store(table)
}

func (b *Binding) SetForwarding(peers netip.Prefix, prefixes []netip.Prefix) error {
	shared.Lock()
	defer shared.Unlock()
	if b.closed || b.ctx.Err() != nil {
		return os.ErrClosed
	}
	b.forward = nil
	b.peers = netip.Prefix{}
	defer publishRoutes()
	if len(prefixes) == 0 {
		return nil
	}
	if !peers.IsValid() || !peers.Addr().Is4() || !peers.Contains(b.address) || peers.Bits() == 0 {
		return errors.New("invalid overlay peer prefix")
	}
	routes, err := normalizeHostRoutes(prefixes)
	if err != nil {
		return err
	}
	for _, p := range routes {
		if p.Overlaps(peers) || !privateIPv4Prefix(p) {
			return fmt.Errorf("invalid subnet route %v", p)
		}
	}
	b.forward = routes
	b.peers = peers
	return nil
}

func privateIPv4Prefix(p netip.Prefix) bool {
	for _, block := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"} {
		network := netip.MustParsePrefix(block)
		if network.Contains(p.Addr()) && p.Bits() >= network.Bits() {
			return true
		}
	}
	return false
}

func (r route) forwards(peer, lan netip.Addr) bool {
	if !r.peers.Contains(peer) || peer == r.address {
		return false
	}
	for _, p := range r.forward {
		if p.Contains(lan) {
			return true
		}
	}
	return false
}

func (b *Binding) Inject(packet []byte) error {
	source, destination, ok := packetAddresses(packet)
	if !ok {
		return nil
	}
	if err := b.ctx.Err(); err != nil {
		return err
	}
	table := shared.table.Load()
	if table == nil || table.device == nil {
		return nil
	}
	for _, route := range table.routes {
		if route.binding == b && (route.address == destination || route.forwards(source, destination)) {
			length := int(packet[2])<<8 | int(packet[3])
			return table.device.inject(packet[:length])
		}
	}
	return nil
}

// Close stops the instance's sender and removes only its own address.
func (b *Binding) Close() error {
	b.cancel()
	shared.Lock()
	var err error
	if !b.closed {
		b.closed = true
		delete(shared.bindings, b)
		err = reconcileAddresses()
	}
	shared.Unlock()
	<-b.done
	return err
}

func attach(device packetDevice) error {
	shared.Lock()
	defer shared.Unlock()
	if shared.device != nil {
		return errors.New("default host TUN is already attached")
	}
	shared.device = device
	// An overlay address conflict must not prevent ordinary proxying.
	if err := reconcileAddresses(); err != nil {
		log.Warnln("[TUN] configure overlay aliases: %v", err)
	}
	return nil
}

func detach(device packetDevice) {
	shared.Lock()
	defer shared.Unlock()
	if shared.device != device {
		return
	}
	shared.device = nil
	publishRoutes()
	for prefix, src := range shared.managedRoutes {
		if err := device.removeRoute(prefix, src); err != nil {
			log.Warnln("[TUN] remove overlay route %s via %s: %v", prefix, src, err)
		}
		delete(shared.managedRoutes, prefix)
	}
	for address := range shared.aliases {
		if err := device.removeAddress(address); err != nil {
			log.Warnln("[TUN] remove overlay alias %s: %v", address, err)
		}
		delete(shared.aliases, address)
	}
}

// dispatch consumes replies only on the device to which the alias belongs.
// Bounded, nonblocking queues keep a slow overlay off the proxy packet path.
func dispatch(device packetDevice, packet []byte) bool {
	table := shared.table.Load()
	if table == nil || table.device != device || len(table.routes) == 0 {
		return false
	}
	source, destination, ok := packetAddresses(packet)
	if !ok {
		return false
	}
	for _, route := range table.routes {
		if source != route.address && !route.forwards(destination, source) {
			continue
		}
		b := route.binding
		if b.ctx.Err() == nil {
			length := int(packet[2])<<8 | int(packet[3])
			// Read/BatchRead and gVisor all reuse their packet storage.
			packet = append([]byte(nil), packet[:length]...)
			select {
			case b.packets <- packet:
			case <-b.ctx.Done():
			default:
			}
		}
		return true
	}
	return false
}

func packetAddresses(packet []byte) (netip.Addr, netip.Addr, bool) {
	if len(packet) < 20 || packet[0]>>4 != 4 {
		return netip.Addr{}, netip.Addr{}, false
	}
	headerLength := int(packet[0]&15) * 4
	totalLength := int(packet[2])<<8 | int(packet[3])
	if headerLength < 20 || totalLength < headerLength || totalLength > len(packet) {
		return netip.Addr{}, netip.Addr{}, false
	}
	source := netip.AddrFrom4([4]byte{packet[12], packet[13], packet[14], packet[15]})
	destination := netip.AddrFrom4([4]byte{packet[16], packet[17], packet[18], packet[19]})
	return source, destination, true
}
