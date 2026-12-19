package hosttun

import (
	"context"
	"net/netip"
	"reflect"
	"sync"
	"testing"
	"time"
)

type fakeDevice struct {
	mu      sync.Mutex
	name    string
	mtuVal  int
	ops     []string
	aliases map[netip.Addr]bool
	routes  map[netip.Prefix]netip.Addr
	injected [][]byte
}

func newFakeDevice(name string, mtu int) *fakeDevice {
	return &fakeDevice{
		name:    name,
		mtuVal:  mtu,
		aliases: make(map[netip.Addr]bool),
		routes:  make(map[netip.Prefix]netip.Addr),
	}
}

func (f *fakeDevice) deviceName() string { return f.name }
func (f *fakeDevice) mtu() int           { return f.mtuVal }

func (f *fakeDevice) inject(pkt []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.injected = append(f.injected, append([]byte(nil), pkt...))
	return nil
}

func (f *fakeDevice) addAddress(addr netip.Addr) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.aliases[addr] = true
	f.ops = append(f.ops, "addAddr:"+addr.String())
	return nil
}

func (f *fakeDevice) removeAddress(addr netip.Addr) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.aliases, addr)
	f.ops = append(f.ops, "delAddr:"+addr.String())
	return nil
}

func (f *fakeDevice) addRoute(prefix netip.Prefix, src netip.Addr) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.routes[prefix] = src
	f.ops = append(f.ops, "addRoute:"+prefix.String()+"@"+src.String())
	return nil
}

func (f *fakeDevice) removeRoute(prefix netip.Prefix, src netip.Addr) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.routes, prefix)
	f.ops = append(f.ops, "delRoute:"+prefix.String()+"@"+src.String())
	return nil
}

func resetSharedState(t *testing.T) {
	t.Helper()
	shared.Lock()
	for b := range shared.bindings {
		b.cancel()
		b.closed = true
	}
	shared.bindings = make(map[*Binding]struct{})
	shared.device = nil
	shared.aliases = make(map[netip.Addr]struct{})
	shared.managedRoutes = make(map[netip.Prefix]netip.Addr)
	shared.table.Store(nil)
	shared.Unlock()
}

func makeIPv4Packet(src, dst netip.Addr) []byte {
	pkt := make([]byte, 20)
	pkt[0] = 0x45
	pkt[2] = 0
	pkt[3] = 20
	copy(pkt[12:16], src.AsSlice())
	copy(pkt[16:20], dst.AsSlice())
	return pkt
}

func TestManagedRoutesLifecycleAndOrdering(t *testing.T) {
	resetSharedState(t)
	t.Cleanup(func() { resetSharedState(t) })

	dev := newFakeDevice("utun99", 1200)
	if err := attach(dev); err != nil {
		t.Fatal(err)
	}
	if got := MTU(); got != 1200 {
		t.Fatalf("MTU() = %d, want 1200", got)
	}
	if got := DeviceName(); got != "utun99" {
		t.Fatalf("DeviceName() = %q, want utun99", got)
	}

	b := New(context.Background(), "Tailscale//ts", func(context.Context, []byte) error { return nil })
	defer b.Close()

	cgnat := netip.MustParsePrefix("100.64.0.0/10")
	lan := netip.MustParsePrefix("10.20.0.0/16")
	ip1 := netip.MustParseAddr("100.64.0.10")
	ip2 := netip.MustParseAddr("100.64.0.20")

	// Routes set before address must wait until alias is installed.
	if err := b.SetRoutes([]netip.Prefix{cgnat}); err != nil {
		t.Fatal(err)
	}
	if len(dev.routes) != 0 {
		t.Fatalf("routes installed without alias: %v", dev.routes)
	}

	if err := b.SetAddress(ip1); err != nil {
		t.Fatal(err)
	}
	wantOps := []string{
		"addAddr:100.64.0.10",
		"addRoute:100.64.0.0/10@100.64.0.10",
	}
	if !reflect.DeepEqual(dev.ops, wantOps) {
		t.Fatalf("ops after SetAddress = %v, want %v", dev.ops, wantOps)
	}

	// Changing alias must remove old route before old alias, then add new alias before new route.
	dev.ops = nil
	if err := b.SetAddress(ip2); err != nil {
		t.Fatal(err)
	}
	wantSwap := []string{
		"delRoute:100.64.0.0/10@100.64.0.10",
		"delAddr:100.64.0.10",
		"addAddr:100.64.0.20",
		"addRoute:100.64.0.0/10@100.64.0.20",
	}
	if !reflect.DeepEqual(dev.ops, wantSwap) {
		t.Fatalf("ops after alias change = %v, want %v", dev.ops, wantSwap)
	}

	// Add a second route and then detach: routes must be removed before aliases.
	dev.ops = nil
	if err := b.SetRoutes([]netip.Prefix{cgnat, lan}); err != nil {
		t.Fatal(err)
	}
	if len(dev.routes) != 2 {
		t.Fatalf("routes count = %d, want 2", len(dev.routes))
	}

	dev.ops = nil
	detach(dev)
	if len(dev.routes) != 0 || len(dev.aliases) != 0 {
		t.Fatalf("detach left routes=%v aliases=%v", dev.routes, dev.aliases)
	}
	if len(dev.ops) != 3 || dev.ops[2] != "delAddr:100.64.0.20" {
		t.Fatalf("detach must delete routes before alias, ops=%v", dev.ops)
	}
	if got := MTU(); got != 0 {
		t.Fatalf("MTU() after detach = %d, want 0", got)
	}
}

func TestManagedRoutesValidationAndMultiBindingConflict(t *testing.T) {
	resetSharedState(t)
	t.Cleanup(func() { resetSharedState(t) })

	dev := newFakeDevice("utun99", 1280)
	if err := attach(dev); err != nil {
		t.Fatal(err)
	}
	defer detach(dev)

	et := New(context.Background(), "EasyTier//f50", func(context.Context, []byte) error { return nil })
	defer et.Close()
	ts := New(context.Background(), "Tailscale//ts", func(context.Context, []byte) error { return nil })
	defer ts.Close()

	if err := et.SetAddress(netip.MustParseAddr("172.30.239.3")); err != nil {
		t.Fatal(err)
	}
	if err := ts.SetAddress(netip.MustParseAddr("100.64.0.5")); err != nil {
		t.Fatal(err)
	}

	for _, bad := range []string{"0.0.0.0/0", "127.0.0.0/8", "169.254.0.0/16", "198.18.0.0/16", "224.0.0.0/4", "fd7a:115c:a1e0::/48"} {
		if err := ts.SetRoutes([]netip.Prefix{netip.MustParsePrefix(bad)}); err == nil {
			t.Fatalf("expected prefix %s to be rejected", bad)
		}
	}

	// Route overlapping another binding's overlay alias must be refused while non-conflicting routes succeed.
	err := ts.SetRoutes([]netip.Prefix{
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("172.30.239.0/24"),
	})
	if err == nil {
		t.Fatal("expected overlap with EasyTier alias to report error")
	}
	if _, ok := dev.routes[netip.MustParsePrefix("100.64.0.0/10")]; !ok {
		t.Fatal("non-conflicting 100.64.0.0/10 route was not installed")
	}
	if _, ok := dev.routes[netip.MustParsePrefix("172.30.239.0/24")]; ok {
		t.Fatal("conflicting 172.30.239.0/24 route must not be installed")
	}
}

func TestDispatchAndInjectBidirectional(t *testing.T) {
	resetSharedState(t)
	t.Cleanup(func() { resetSharedState(t) })

	dev := newFakeDevice("utun99", 1200)
	if err := attach(dev); err != nil {
		t.Fatal(err)
	}
	defer detach(dev)

	gotOutbound := make(chan []byte, 1)
	b := New(context.Background(), "Tailscale//ts", func(_ context.Context, pkt []byte) error {
		gotOutbound <- pkt
		return nil
	})
	defer b.Close()

	localIP := netip.MustParseAddr("100.64.0.10")
	peerIP := netip.MustParseAddr("100.64.0.20")
	if err := b.SetAddress(localIP); err != nil {
		t.Fatal(err)
	}

	// Host -> Peer packet with src == localIP must be intercepted by dispatch.
	outPkt := makeIPv4Packet(localIP, peerIP)
	if !dispatch(dev, outPkt) {
		t.Fatal("dispatch did not intercept host packet sourced from overlay alias")
	}
	select {
	case pkt := <-gotOutbound:
		if !reflect.DeepEqual(pkt, outPkt) {
			t.Fatalf("outbound packet mismatch: got %x want %x", pkt, outPkt)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for outbound packet")
	}

	// Unrelated proxy traffic sourced from 198.18.0.1 must pass through untouched.
	if dispatch(dev, makeIPv4Packet(netip.MustParseAddr("198.18.0.1"), peerIP)) {
		t.Fatal("dispatch unexpectedly intercepted non-overlay source IP")
	}

	// Peer -> Host packet with dst == localIP must be injected into shared TUN.
	inPkt := makeIPv4Packet(peerIP, localIP)
	if err := b.Inject(inPkt); err != nil {
		t.Fatal(err)
	}
	if len(dev.injected) != 1 || !reflect.DeepEqual(dev.injected[0], inPkt) {
		t.Fatalf("injected packets = %v, want [%x]", dev.injected, inPkt)
	}
}

func TestForwardingScope(t *testing.T) {
	resetSharedState(t)
	t.Cleanup(func() { resetSharedState(t) })
	d := newFakeDevice("utun99", 1200)
	if err := attach(d); err != nil {
		t.Fatal(err)
	}
	replies := make(chan []byte, 1)
	b := New(context.Background(), "ts", func(_ context.Context, p []byte) error { replies <- p; return nil })
	defer b.Close()
	peer := netip.MustParseAddr("100.70.0.3")
	vm := netip.MustParseAddr("10.77.1.2")
	other := vm.Next()
	peers := netip.MustParsePrefix("100.64.0.0/10")
	if err := b.SetAddress(peer.Next()); err != nil {
		t.Fatal(err)
	}
	inbound := makeIPv4Packet(peer, vm)
	reply := makeIPv4Packet(vm, peer)
	if err := b.Inject(inbound); err != nil || len(d.injected) != 0 {
		t.Fatal("unadvertised traffic delivered")
	}
	if err := b.SetForwarding(peers, []netip.Prefix{netip.PrefixFrom(vm, 32)}); err != nil {
		t.Fatal(err)
	}
	for _, p := range [][]byte{inbound, makeIPv4Packet(peer, other), makeIPv4Packet(other, vm)} {
		if err := b.Inject(p); err != nil {
			t.Fatal(err)
		}
	}
	if len(d.injected) != 1 || !reflect.DeepEqual(d.injected[0], inbound) {
		t.Fatal("wrong injection")
	}
	if dispatch(d, makeIPv4Packet(other, peer)) || dispatch(d, makeIPv4Packet(vm, other)) || !dispatch(d, reply) {
		t.Fatal("wrong reply routing")
	}
	select {
	case p := <-replies:
		if !reflect.DeepEqual(p, reply) {
			t.Fatal("modified reply")
		}
	case <-time.After(time.Second):
		t.Fatal("missing reply")
	}
	if err := b.SetForwarding(peers, nil); err != nil || dispatch(d, reply) {
		t.Fatal("route not removed")
	}
	if b.SetForwarding(peers, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}) == nil {
		t.Fatal("exit route allowed")
	}
}
