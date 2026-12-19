//go:build with_gvisor && !no_tailscale && darwin

package outbound

import (
	"context"
	"net"
	"syscall"
	"testing"

	"github.com/metacubex/mihomo/component/dialer"
	"golang.org/x/sys/unix"
)

func TestDarwinTailscaleInterfaceFiltering(t *testing.T) {
	if !shouldSkipDarwinTailscaleInterface("utun4", "") {
		t.Fatal("expected utun4 to be skipped")
	}
	if !shouldSkipDarwinTailscaleInterface("tun0", "tun0") {
		t.Fatal("expected sharedTUN to be skipped")
	}
	if shouldSkipDarwinTailscaleInterface("en0", "utun4") {
		t.Fatal("physical interface en0 must not be skipped")
	}

	_, fakeNet, _ := net.ParseCIDR("198.18.0.1/30")
	_, lanNet, _ := net.ParseCIDR("192.168.31.63/24")
	filtered := filterDarwinTailscaleAddrs([]net.Addr{fakeNet, lanNet})
	if len(filtered) != 1 || filtered[0].String() != lanNet.String() {
		t.Fatalf("filtered addrs = %v, want [%s]", filtered, lanNet)
	}
}

func TestDarwinListenTailscalePacketSetsIPBoundIF(t *testing.T) {
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var target net.Interface
	for _, iff := range ifaces {
		if iff.Flags&net.FlagUp != 0 && iff.Flags&net.FlagLoopback == 0 && !shouldSkipDarwinTailscaleInterface(iff.Name, "") {
			addrs, err := iff.Addrs()
			if err == nil && len(addrs) > 0 {
				target = iff
				break
			}
		}
	}
	if target.Name == "" {
		t.Skip("no active non-loopback interface available")
	}

	d := dialer.NewDialer(dialer.WithInterface(target.Name))
	pc, err := listenTailscalePacket(context.Background(), d, target.Name, "udp4", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	udpConn, ok := pc.(*net.UDPConn)
	if !ok {
		t.Fatalf("unexpected PacketConn type %T", pc)
	}
	raw, err := udpConn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var boundIdx int
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		boundIdx, sockErr = unix.GetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF)
	}); err != nil {
		t.Fatal(err)
	}
	if sockErr != nil {
		if sockErr == syscall.ENOPROTOOPT {
			t.Skip("IP_BOUND_IF unsupported")
		}
		t.Fatal(sockErr)
	}
	if boundIdx != target.Index {
		t.Fatalf("IP_BOUND_IF = %d, want %d (%s)", boundIdx, target.Index, target.Name)
	}

	// Verify startup fallback when neither proxy interface-name nor dialer.DefaultInterface is set yet.
	prevDefault := dialer.DefaultInterface.Load()
	dialer.DefaultInterface.Store("")
	t.Cleanup(func() { dialer.DefaultInterface.Store(prevDefault) })

	pc2, err := listenTailscalePacket(context.Background(), dialer.NewDialer(), "", "udp4", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc2.Close()

	udpConn2, ok := pc2.(*net.UDPConn)
	if !ok {
		t.Fatalf("unexpected PacketConn type %T", pc2)
	}
	raw2, err := udpConn2.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var boundIdx2 int
	var sockErr2 error
	if err := raw2.Control(func(fd uintptr) {
		boundIdx2, sockErr2 = unix.GetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF)
	}); err != nil {
		t.Fatal(err)
	}
	if sockErr2 != nil {
		t.Fatal(sockErr2)
	}
	if boundIdx2 == 0 {
		t.Fatal("IP_BOUND_IF = 0 when DefaultInterface is unset; expected default route interface binding")
	}
}
