//go:build with_gvisor && !no_tailscale

package outbound

import (
	"context"
	"io"
	"net/netip"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/structure"
	"github.com/metacubex/mihomo/component/hosttun"
	wgTun "github.com/metacubex/tailscale-wireguard-go/tun"
	"github.com/metacubex/tailscale/ipn"
	"github.com/metacubex/tailscale/tailcfg"
	"github.com/metacubex/tailscale/types/netmap"
	"github.com/metacubex/tailscale/types/views"
)

func TestTailscaleHostStackOptionValidation(t *testing.T) {
	decoder := structure.NewDecoder(structure.Option{TagName: "proxy", WeaklyTypedInput: true})
	var opt TailscaleOption
	raw := map[string]any{
		"name":       "ts",
		"host-stack": "system",
	}
	if err := decoder.Decode(raw, &opt); err != nil {
		t.Fatal(err)
	}
	if opt.HostStack != "system" {
		t.Fatalf("HostStack = %q, want system", opt.HostStack)
	}

	if got, err := tailscaleHostStack(TailscaleOption{}); err != nil || got != "" {
		t.Fatalf("empty host-stack: got=%q err=%v", got, err)
	}
	if got, err := tailscaleHostStack(TailscaleOption{HostStack: "none"}); err != nil || got != "" {
		t.Fatalf("none host-stack: got=%q err=%v", got, err)
	}
	if _, err := tailscaleHostStack(TailscaleOption{HostStack: "bogus"}); err == nil {
		t.Fatal("expected unsupported host-stack to fail")
	}
	if _, err := tailscaleHostStack(TailscaleOption{
		HostStack:   "system",
		HostForward: TailscaleHostForwardOption{Enabled: true},
	}); err == nil {
		t.Fatal("expected host-stack: system + host-forward.enabled to fail")
	}

	got, err := tailscaleHostStack(TailscaleOption{HostStack: "system"})
	if hosttun.Supported {
		if err != nil || got != tailscaleHostStackSystem {
			t.Fatalf("supported platform host-stack: got=%q err=%v", got, err)
		}
	} else if err == nil {
		t.Fatal("expected unsupported platform host-stack: system to fail")
	}
}

func TestTailscaleHostTUNDeviceContract(t *testing.T) {
	dev := newTailscaleHostTUN(context.Background(), "ts", "Tailscale//ts-contract")
	defer dev.Close()

	name, err := dev.Name()
	if err != nil || name == "" || name == "FakeTUN" {
		t.Fatalf("Name() = %q, %v; want non-fake name", name, err)
	}
	if dev.File() != nil {
		t.Fatal("File() must return nil")
	}
	mtu, err := dev.MTU()
	if err != nil || mtu <= 0 || mtu > 1280 {
		t.Fatalf("MTU() = %d, %v", mtu, err)
	}
	if dev.BatchSize() <= 0 {
		t.Fatalf("BatchSize() = %d, want > 0", dev.BatchSize())
	}

	select {
	case ev := <-dev.Events():
		if ev != wgTun.EventUp {
			t.Fatalf("first event = %v, want EventUp", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("expected initial EventUp")
	}

	pkt1 := []byte{0x45, 0, 0, 20, 1, 2, 3, 4, 5, 6, 7, 8, 100, 64, 0, 1, 100, 64, 0, 2}
	pkt2 := []byte{0x45, 0, 0, 20, 9, 8, 7, 6, 5, 4, 3, 2, 100, 64, 0, 1, 100, 64, 0, 3}
	if err := dev.enqueueOutbound(context.Background(), pkt1); err != nil {
		t.Fatal(err)
	}
	if err := dev.enqueueOutbound(context.Background(), pkt2); err != nil {
		t.Fatal(err)
	}

	const offset = 16
	bufs := [][]byte{make([]byte, 64), make([]byte, 64)}
	sizes := make([]int, 2)
	n, err := dev.Read(bufs, sizes, offset)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("Read() count = %d, want 2", n)
	}
	if !reflect.DeepEqual(bufs[0][offset:offset+sizes[0]], pkt1) {
		t.Fatalf("pkt1 mismatch")
	}
	if !reflect.DeepEqual(bufs[1][offset:offset+sizes[1]], pkt2) {
		t.Fatalf("pkt2 mismatch")
	}

	if err := dev.Close(); err != nil {
		t.Fatal(err)
	}
	// Second close must be idempotent.
	if err := dev.Close(); err != nil {
		t.Fatal(err)
	}

	if _, err := dev.Read(bufs, sizes, offset); err != io.EOF {
		t.Fatalf("Read() after Close = %v, want io.EOF", err)
	}
	if _, err := dev.Write([][]byte{make([]byte, 40)}, offset); err != os.ErrClosed {
		t.Fatalf("Write() after Close = %v, want os.ErrClosed", err)
	}
}

func TestTailscaleHostRoutesExtraction(t *testing.T) {
	accept := true
	deny := false
	nm := &netmap.NetworkMap{
		Peers: []tailcfg.NodeView{
			(&tailcfg.Node{
				PrimaryRoutes: []netip.Prefix{
					netip.MustParsePrefix("0.0.0.0/0"),
					netip.MustParsePrefix("100.64.0.0/10"),
					netip.MustParsePrefix("100.100.100.100/32"),
					netip.MustParsePrefix("127.0.0.0/8"),
					netip.MustParsePrefix("198.18.0.0/16"),
					netip.MustParsePrefix("fd7a:115c:a1e0::/48"),
					netip.MustParsePrefix("192.168.50.0/24"),
					netip.MustParsePrefix("10.20.0.1/16"),
				},
			}).View(),
			(&tailcfg.Node{
				PrimaryRoutes: []netip.Prefix{
					netip.MustParsePrefix("192.168.50.0/24"),
				},
			}).View(),
		},
	}
	_ = views.SliceOf([]netip.Prefix{})

	gotNoAccept := tailscaleHostRoutes(TailscaleOption{AcceptRoutes: &deny}, nm)
	wantNoAccept := []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")}
	if !reflect.DeepEqual(gotNoAccept, wantNoAccept) {
		t.Fatalf("accept-routes=false routes = %v, want %v", gotNoAccept, wantNoAccept)
	}

	gotAccept := tailscaleHostRoutes(TailscaleOption{AcceptRoutes: &accept}, nm)
	wantAccept := []netip.Prefix{
		netip.MustParsePrefix("10.20.0.0/16"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("192.168.50.0/24"),
	}
	if !reflect.DeepEqual(gotAccept, wantAccept) {
		t.Fatalf("accept-routes=true routes = %v, want %v", gotAccept, wantAccept)
	}
}

func TestTailscaleActiveSubnets(t *testing.T) {
	vm := netip.MustParsePrefix("10.77.1.2/32")
	adv := []netip.Prefix{vm, netip.MustParsePrefix("10.77.2.0/24"), netip.MustParsePrefix("0.0.0.0/0")}
	primary := []netip.Prefix{vm, netip.MustParsePrefix("10.77.3.0/24"), adv[2]}
	if got := activeSubnets(adv, primary); len(got) != 1 || got[0] != vm {
		t.Fatal(got)
	}
	if len(activeSubnets(nil, primary))+len(activeSubnets(adv, nil)) != 0 {
		t.Fatal("stale forwarding")
	}
}

func TestTailscaleRouteChanges(t *testing.T) {
	subnet := netip.MustParsePrefix("10.77.1.2/32")
	prefs, err := buildTailscaleMaskedPrefs(TailscaleOption{AdvertiseRoutes: []string{subnet.String()}})
	if err != nil || prefs == nil || !prefs.AdvertiseRoutesSet || !reflect.DeepEqual(prefs.AdvertiseRoutes, []netip.Prefix{subnet}) {
		t.Fatal("missing startup routes", err)
	}
	for _, bad := range []string{"0.0.0.0/0", "172.16.0.0/8", "10.77.1.2/24", "192.168.0.0/10", "127.0.0.1/32", "bad"} {
		if _, err := buildTailscaleMaskedPrefs(TailscaleOption{AdvertiseRoutes: []string{bad}}); err == nil {
			t.Fatal(bad)
		}
	}
	n := &tailcfg.Node{ID: 12, PrimaryRoutes: []netip.Prefix{subnet}}
	m := updateRouteMap(nil, ipn.Notify{PeersChanged: []*tailcfg.Node{n}})
	accept := true
	opt := TailscaleOption{AcceptRoutes: &accept}
	if len(tailscaleHostRoutes(opt, m)) != 2 {
		t.Fatal("missed peer route")
	}
	m = updateRouteMap(m, ipn.Notify{PeersRemoved: []tailcfg.NodeID{n.ID}, SelfChange: n})
	if len(tailscaleHostRoutes(opt, m)) != 1 || m.SelfNode.PrimaryRoutes().Len() != 1 {
		t.Fatal("stale route")
	}
}
