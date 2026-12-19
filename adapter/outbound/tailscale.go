//go:build with_gvisor && !no_tailscale

package outbound

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/iface/anet"
	"github.com/metacubex/mihomo/component/keepalive"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/dns"
	"github.com/metacubex/mihomo/log"

	ts "github.com/metacubex/tailscale"
	"github.com/metacubex/tailscale/envknob"
	"github.com/metacubex/tailscale/hostinfo"
	"github.com/metacubex/tailscale/ipn"
	"github.com/metacubex/tailscale/net/netmon"
	"github.com/metacubex/tailscale/net/tsaddr"
	"github.com/metacubex/tailscale/tailcfg"
	"github.com/metacubex/tailscale/tsnet"
	"github.com/metacubex/tailscale/types/netmap"
	"github.com/metacubex/tailscale/types/nettype"
	D "github.com/miekg/dns"
	"github.com/samber/lo"
)

type Tailscale struct {
	*Base
	server      *tsnet.Server
	dnsResolver *dns.Resolver
	option      TailscaleOption
	ctx         context.Context
	cancel      context.CancelFunc
	startOnce   sync.Once
	startErr    error
	closeOnce   sync.Once
	closeErr    error

	backendInitOnce sync.Once
	backendInitCh   chan struct{}
	backendInitErr  error

	serverStarted bool

	hostTUN               *tailscaleHostTUN
	localAPI              *tailscaleLocalAPIServer
	hostForward           *tailscaleHostForwarder
	unregisterHostForward []func()
	unregisterDNSResolver func()
}

type TailscaleOption struct {
	BasicOption
	Name           string                     `proxy:"name"`
	Hostname       string                     `proxy:"hostname,omitempty"`
	AuthKey        string                     `proxy:"auth-key,omitempty"`
	ControlURL     string                     `proxy:"control-url,omitempty"`
	StateDir       string                     `proxy:"state-dir,omitempty"`
	Ephemeral      bool                       `proxy:"ephemeral,omitempty"`
	UDP            bool                       `proxy:"udp,omitempty"`
	HostStack      string                     `proxy:"host-stack,omitempty"`
	LocalAPISocket string                     `proxy:"local-api-socket,omitempty"`
	HostForward    TailscaleHostForwardOption `proxy:"host-forward,omitempty"`
	HostForwarding bool                       `proxy:"host-forwarding,omitempty"`

	AdvertiseRoutes        []string `proxy:"advertise-routes,omitempty"`
	AcceptRoutes           *bool    `proxy:"accept-routes,omitempty"`
	ExitNode               string   `proxy:"exit-node,omitempty"`
	ExitNodeAllowLANAccess *bool    `proxy:"exit-node-allow-lan-access,omitempty"`
}

type TailscaleHostForwardOption struct {
	Enabled bool   `proxy:"enabled,omitempty"`
	Mode    string `proxy:"mode,omitempty"`
	Target  string `proxy:"target,omitempty"`
	TCP     *bool  `proxy:"tcp,omitempty"`
	UDP     *bool  `proxy:"udp,omitempty"`
	Device  string `proxy:"device,omitempty"`
	MTU     uint32 `proxy:"mtu,omitempty"`
}

const (
	tailscaleHostForwardModeUserspace = "userspace"
	tailscaleHostForwardModeKernel    = "kernel"

	tailscaleHostForwardUDPIdleTimeout               = 2 * time.Minute
	tailscaleHostForwardNetstackKeepaliveIdleEnv     = "TS_NETSTACK_KEEPALIVE_IDLE"
	tailscaleHostForwardNetstackKeepaliveIdle        = "60s"
	tailscaleHostForwardNetstackKeepaliveIntervalEnv = "TS_NETSTACK_KEEPALIVE_INTERVAL"
	tailscaleHostForwardNetstackKeepaliveInterval    = "15s"
)

var tailscaleHostForwardDefaultTarget = netip.MustParseAddr("127.0.0.1")

func tailscaleHostForwardMode(option TailscaleHostForwardOption) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(option.Mode))
	if mode == "" {
		return tailscaleHostForwardModeUserspace, nil
	}
	switch mode {
	case tailscaleHostForwardModeUserspace:
		return mode, nil
	default:
		return "", fmt.Errorf("unsupported tailscale host-forward mode %q", option.Mode)
	}
}

type tailscaleHostForwarder struct {
	ctx         context.Context
	name        string
	target      netip.Addr
	tcp         bool
	udp         bool
	tailscaleIP func() (netip.Addr, netip.Addr)
	dialContext func(context.Context, string, string) (net.Conn, error)
}

func newTailscaleHostForwarder(
	ctx context.Context,
	name string,
	option TailscaleHostForwardOption,
	tailscaleIP func() (netip.Addr, netip.Addr),
) (*tailscaleHostForwarder, error) {
	if !option.Enabled {
		return nil, nil
	}

	target := option.Target
	if target == "" {
		target = tailscaleHostForwardDefaultTarget.String()
	}
	targetIP, err := netip.ParseAddr(target)
	if err != nil {
		return nil, fmt.Errorf("invalid tailscale host-forward target %q: %w", target, err)
	}
	targetIP = targetIP.Unmap()
	if !targetIP.IsLoopback() {
		return nil, fmt.Errorf("tailscale host-forward target must be a loopback address: %s", targetIP)
	}

	tcpEnabled := option.TCP == nil || *option.TCP
	udpEnabled := option.UDP == nil || *option.UDP
	if !tcpEnabled && !udpEnabled {
		return nil, errors.New("tailscale host-forward requires tcp or udp")
	}

	dialer := &net.Dialer{}
	keepalive.SetNetDialer(dialer)
	return &tailscaleHostForwarder{
		ctx:         ctx,
		name:        name,
		target:      targetIP,
		tcp:         tcpEnabled,
		udp:         udpEnabled,
		tailscaleIP: tailscaleIP,
		dialContext: dialer.DialContext,
	}, nil
}

func (f *tailscaleHostForwarder) accepts(dst netip.AddrPort) bool {
	dstAddr := dst.Addr().Unmap()
	v4, v6 := f.tailscaleIP()
	return (v4.IsValid() && dstAddr == v4.Unmap()) || (v6.IsValid() && dstAddr == v6.Unmap())
}

func (f *tailscaleHostForwarder) targetAddress(dst netip.AddrPort) string {
	return netip.AddrPortFrom(f.target, dst.Port()).String()
}

func (f *tailscaleHostForwarder) handleTCP(src, dst netip.AddrPort) (func(net.Conn), bool) {
	if !f.tcp || !f.accepts(dst) {
		return nil, false
	}
	target := f.targetAddress(dst)
	return func(client net.Conn) {
		keepalive.TCPKeepAlive(client)
		backend, err := f.dialContext(f.ctx, "tcp", target)
		if err != nil {
			log.Debugln("[Tailscale](%s) host-forward TCP %s -> %s failed: %v", f.name, src, target, err)
			_ = client.Close()
			return
		}
		keepalive.TCPKeepAlive(backend)
		log.Debugln("[Tailscale](%s) host-forward TCP %s -> %s", f.name, src, target)
		defer client.Close()
		defer backend.Close()
		_ = N.RelayContext(f.ctx, client, backend)
	}, true
}

func configureTailscaleHostForwardNetstackKeepalive() {
	setTailscaleEnvDefault(tailscaleHostForwardNetstackKeepaliveIdleEnv, tailscaleHostForwardNetstackKeepaliveIdle)
	setTailscaleEnvDefault(tailscaleHostForwardNetstackKeepaliveIntervalEnv, tailscaleHostForwardNetstackKeepaliveInterval)
}

func setTailscaleEnvDefault(name, value string) {
	if os.Getenv(name) != "" {
		return
	}
	envknob.Setenv(name, value)
}

func (f *tailscaleHostForwarder) handleUDP(src, dst netip.AddrPort) (func(nettype.ConnPacketConn), bool) {
	if !f.udp || !f.accepts(dst) {
		return nil, false
	}
	target := f.targetAddress(dst)
	return func(client nettype.ConnPacketConn) {
		backend, err := f.dialContext(f.ctx, "udp", target)
		if err != nil {
			log.Debugln("[Tailscale](%s) host-forward UDP %s -> %s failed: %v", f.name, src, target, err)
			_ = client.Close()
			return
		}
		if udp, ok := backend.(*net.UDPConn); ok {
			_ = udp.SetWriteBuffer(65535)
			_ = udp.SetReadBuffer(65535)
		}
		log.Debugln("[Tailscale](%s) host-forward UDP %s -> %s", f.name, src, target)
		_ = relayTailscaleHostUDP(f.ctx, client, backend, tailscaleHostForwardUDPIdleTimeout)
	}, true
}

func relayTailscaleHostUDP(ctx context.Context, client nettype.ConnPacketConn, backend net.Conn, idleTimeout time.Duration) error {
	refreshDeadline := func() {
		deadline := time.Now().Add(idleTimeout)
		_ = client.SetDeadline(deadline)
		_ = backend.SetDeadline(deadline)
	}
	refreshDeadline()

	copyClientToBackend := func() error {
		buffer := make([]byte, 64*1024)
		for {
			n, _, err := client.ReadFrom(buffer)
			if err != nil {
				return err
			}
			written, err := backend.Write(buffer[:n])
			if err != nil {
				return err
			}
			if written != n {
				return io.ErrShortWrite
			}
			refreshDeadline()
		}
	}
	copyBackendToClient := func() error {
		buffer := make([]byte, 64*1024)
		for {
			n, err := backend.Read(buffer)
			if err != nil {
				return err
			}
			written, err := client.Write(buffer[:n])
			if err != nil {
				return err
			}
			if written != n {
				return io.ErrShortWrite
			}
			refreshDeadline()
		}
	}

	errCh := make(chan error, 2)
	go func() { errCh <- copyClientToBackend() }()
	go func() { errCh <- copyBackendToClient() }()

	completed := 0
	var firstErr error
	select {
	case firstErr = <-errCh:
		completed = 1
	case <-ctx.Done():
		firstErr = ctx.Err()
	}
	_ = client.Close()
	_ = backend.Close()
	for completed < 2 {
		<-errCh
		completed++
	}
	return firstErr
}

func init() {
	hostinfo.RegisterHostinfoNewHook(func(hi *tailcfg.Hostinfo) {
		versionDotTxt := strings.TrimSpace(ts.VersionDotTxt)
		hi.IPNVersion = fmt.Sprintf("%s-%s-%s", versionDotTxt, C.MihomoName, C.Version)
	})
	envknob.SetNoLogsNoSupport()
	if runtime.GOOS == "android" { // Android SDK 30 no longer permits Go's net.Interfaces to work (Issue 2293)
		netmon.RegisterInterfaceGetter(func() (nif []netmon.Interface, err error) {
			log.Debugln("[Tailscale] InterfaceGetter: start, IsForceAnet: %v", anet.IsForceAnet())
			ifaces, err := anet.Interfaces()
			if err != nil {
				log.Warnln("[Tailscale] anet.Interfaces failed: %v", err)
				return nil, err
			}
			for _, iff := range ifaces {
				addrs, err := anet.InterfaceAddrsByInterface(&iff)
				if err != nil {
					log.Warnln("[Tailscale] anet.InterfaceAddrsByInterface(%v) failed: %v", iff.Name, err)
					continue
				}
				nif = append(nif, netmon.Interface{
					Interface: &net.Interface{
						Index:        iff.Index,
						MTU:          iff.MTU,
						Name:         iff.Name,
						HardwareAddr: iff.HardwareAddr,
						Flags:        iff.Flags,
					},
					AltAddrs: addrs,
				})
			}

			log.Debugln("[Tailscale] InterfaceGetter: %v", lo.Map(nif, func(item netmon.Interface, index int) string {
				var addrs any
				addrs, err := item.Addrs()
				if err != nil {
					addrs = err
				}
				return fmt.Sprintf("{Name: %s, Addrs: %v, IsUp: %v, IsLoopback: %v}", item.Name, addrs, item.IsUp(), item.IsLoopback())
			}))
			return
		})
	}
}

func NewTailscale(option TailscaleOption) (*Tailscale, error) {
	if option.HostForwarding {
		option.HostForward.Enabled = true
	}
	if _, err := buildTailscaleMaskedPrefs(option); err != nil {
		return nil, err
	}
	hostStack, err := tailscaleHostStack(option)
	if err != nil {
		return nil, err
	}
	localAPISocket, err := resolveTailscaleLocalAPISocket(option.LocalAPISocket)
	if err != nil {
		return nil, err
	}
	if option.HostForward.Enabled {
		if _, err := tailscaleHostForwardMode(option.HostForward); err != nil {
			return nil, err
		}
	}
	if option.StateDir == "" {
		option.StateDir = "tailscale"
	}
	option.StateDir = C.Path.Resolve(option.StateDir)
	if !C.Path.IsSafePath(option.StateDir) {
		return nil, C.Path.ErrNotSafePath(option.StateDir)
	}

	addr := option.ControlURL
	if addr == "" {
		addr = "tailscale"
	}
	ctx, cancel := context.WithCancel(context.Background())
	outbound := &Tailscale{
		Base: NewBase(BaseOption{
			Name:         option.Name,
			Addr:         addr,
			Type:         C.Tailscale,
			ProviderName: option.ProviderName,
			UDP:          option.UDP,
			Interface:    option.Interface,
			RoutingMark:  option.RoutingMark,
			Prefer:       option.IPVersion,
		}),
		option:        option,
		ctx:           ctx,
		cancel:        cancel,
		backendInitCh: make(chan struct{}),
	}
	outbound.dialer = option.NewDialer(outbound.DialOptions())
	if hostStack == tailscaleHostStackSystem {
		bindingName := fmt.Sprintf("Tailscale/%s/%s", option.ProviderName, option.Name)
		outbound.hostTUN = newTailscaleHostTUN(ctx, option.Name, bindingName)
	}
	outbound.server = &tsnet.Server{
		Dir:        option.StateDir,
		Hostname:   option.Hostname,
		AuthKey:    option.AuthKey,
		ControlURL: option.ControlURL,
		Ephemeral:  option.Ephemeral,
		SystemDialer: func(ctx context.Context, network, address string) (net.Conn, error) {
			log.Debugln("[Tailscale](%s) SystemDialer: start dial %s %s", option.Name, network, address)
			conn, err := outbound.dialer.DialContext(ctx, network, address)
			log.Debugln("[Tailscale](%s) SystemDialer: finish dial %s %s, err: %v", option.Name, network, address, err)
			return conn, err
		},
		SystemPacketListener: func(ctx context.Context, network, address string) (net.PacketConn, error) {
			log.Debugln("[Tailscale](%s) SystemPacketListener: start listen %s %s", option.Name, network, address)
			pc, err := listenTailscalePacket(ctx, outbound.dialer, option.Interface, network, address)
			log.Debugln("[Tailscale](%s) SystemPacketListener: finish listen %s %s, err: %v", option.Name, network, address, err)
			return pc, err
		},
		ExtraRootCAs: ca.GetCertPool(),
		LookupHook: func(ctx context.Context, host string) ([]netip.Addr, error) {
			log.Debugln("[Tailscale](%s) LookupHook: start lookup %s", option.Name, host)
			ips, err := resolver.LookupIPWithResolver(ctx, host, resolver.ProxyServerHostResolver)
			log.Debugln("[Tailscale](%s) LookupHook: finish lookup %s, ips: %v, err: %v", option.Name, host, ips, err)
			return ips, err
		},
		UserLogf: func(format string, args ...any) {
			log.Infoln("[Tailscale](%s) %s", option.Name, fmt.Sprintf(format, args...))
		},
		Logf: func(format string, args ...any) {
			log.Debugln("[Tailscale](%s) %s", option.Name, fmt.Sprintf(format, args...))
		},
	}
	if outbound.hostTUN != nil {
		outbound.server.Tun = outbound.hostTUN
	}
	dnsTransport := tailscaleDNSTransport{tailscale: outbound}
	outbound.dnsResolver = dns.NewResolverFromClient(dnsTransport)
	outbound.unregisterDNSResolver = dns.RegisterTailscaleDnsClient(option.Name, dnsTransport)
	if outbound.hostTUN != nil {
		if err := outbound.start(); err != nil {
			_ = outbound.Close()
			return nil, fmt.Errorf("start tailscale proxy: %w", err)
		}
		log.Infoln("[Tailscale](%s) host-stack enabled: mode=%s accept-routes=%v", option.Name, hostStack, option.AcceptRoutes != nil && *option.AcceptRoutes)
	} else {
		hostForward, err := newTailscaleHostForwarder(ctx, option.Name, option.HostForward, outbound.server.TailscaleIPs)
		if err != nil {
			_ = outbound.Close()
			return nil, err
		}
		outbound.hostForward = hostForward
		if hostForward != nil {
			configureTailscaleHostForwardNetstackKeepalive()
			if hostForward.tcp {
				outbound.unregisterHostForward = append(outbound.unregisterHostForward, outbound.server.RegisterFallbackTCPHandler(hostForward.handleTCP))
			}
			if hostForward.udp {
				outbound.unregisterHostForward = append(outbound.unregisterHostForward, outbound.server.RegisterFallbackUDPHandler(hostForward.handleUDP))
			}
			if err := outbound.start(); err != nil {
				_ = outbound.Close()
				return nil, fmt.Errorf("start tailscale proxy: %w", err)
			}
			log.Infoln("[Tailscale](%s) host-forward enabled: tcp=%v udp=%v target=%s", option.Name, hostForward.tcp, hostForward.udp, hostForward.target)
		}
	}
	if localAPISocket != "" {
		if err := outbound.start(); err != nil {
			_ = outbound.Close()
			return nil, fmt.Errorf("start tailscale proxy: %w", err)
		}
		lc, err := outbound.server.LocalClient()
		if err != nil {
			_ = outbound.Close()
			return nil, fmt.Errorf("get tailscale local client: %w", err)
		}
		localAPI, err := startTailscaleLocalAPI(ctx, option.Name, localAPISocket, lc.Dial)
		if err != nil {
			_ = outbound.Close()
			return nil, fmt.Errorf("start tailscale local-api-socket: %w", err)
		}
		outbound.localAPI = localAPI
		log.Infoln("[Tailscale](%s) local-api-socket listening at %s", option.Name, localAPISocket)
	}
	return outbound, nil
}

func (t *Tailscale) start() error {
	if t.ctx.Err() != nil {
		return net.ErrClosed
	}
	t.startOnce.Do(func() {
		if err := t.server.Start(); err != nil {
			t.startErr = err
			t.setBackendInitialized(err)
			return
		}
		t.serverStarted = true
		ctx, cancel := context.WithTimeout(t.ctx, 30*time.Second)
		defer cancel()
		if err := t.applyPrefs(ctx); err != nil {
			t.startErr = err
			t.setBackendInitialized(err)
			return
		}
		go t.watchBackendState()
	})
	if t.ctx.Err() != nil {
		return net.ErrClosed
	}
	return t.startErr
}

// Status returns the LocalAPI status without waiting for login or a Running backend.
func (t *Tailscale) Status(ctx context.Context) (any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := t.start(); err != nil {
		return nil, err
	}
	lc, err := t.server.LocalClient()
	if err != nil {
		return nil, err
	}
	return lc.Status(ctx)
}

func (t *Tailscale) ensureStarted(ctx context.Context) error {
	if err := t.start(); err != nil {
		return err
	}
	return t.waitBackendInitialized(ctx)
}

func (t *Tailscale) watchBackendState() {
	lc, err := t.server.LocalClient()
	if err != nil {
		t.setBackendInitialized(err)
		return
	}
	mask := ipn.NotifyInitialState
	if t.hostTUN != nil {
		mask |= ipn.NotifyInitialNetMap | ipn.NotifyInitialPrefs | ipn.NotifyPeerChanges
	}
	watcher, err := lc.WatchIPNBus(t.ctx, mask)
	if err != nil {
		t.setBackendInitialized(err)
		return
	}
	defer watcher.Close()

	backendInitialized := false
	exitNodeNeedsStatus := tailscaleExitNodeNeedsStatus(t.option)
	exitNodeApplied := false
	var currentState ipn.State
	var lastNetMap *netmap.NetworkMap
	var advertised []netip.Prefix
	var lastAddrErr, lastRouteErr string

	for {
		n, err := watcher.Next()
		if err != nil {
			t.setBackendInitialized(err)
			return
		}
		changed := false
		if n.State != nil {
			currentState = *n.State
			changed = true
		}
		if n.Prefs != nil {
			advertised = nil
			if n.Prefs.Valid() {
				advertised = n.Prefs.AdvertiseRoutes().AsSlice()
			}
			changed = true
		}
		if n.NetMap != nil || n.SelfChange != nil || len(n.PeersChanged) > 0 || len(n.PeersRemoved) > 0 {
			lastNetMap = updateRouteMap(lastNetMap, n)
			changed = true
		}
		if !changed {
			continue
		}

		if currentState != ipn.NoState && !backendInitialized {
			t.setBackendInitialized(nil)
			backendInitialized = true
			if !exitNodeNeedsStatus && t.hostTUN == nil {
				return
			}
		}
		if exitNodeNeedsStatus && !exitNodeApplied && currentState == ipn.Running {
			if err := t.applyExitNodePrefs(t.ctx); err != nil {
				log.Warnln("[Tailscale](%s) set exit node failed: %v", t.Name(), err)
			}
			exitNodeApplied = true
			if t.hostTUN == nil {
				return
			}
		}
		if t.hostTUN != nil {
			t.syncHostStack(currentState, lastNetMap, &lastAddrErr, &lastRouteErr)
			var forward []netip.Prefix
			if currentState == ipn.Running && lastNetMap != nil && lastNetMap.SelfNode.Valid() {
				forward = activeSubnets(advertised, lastNetMap.SelfNode.PrimaryRoutes().AsSlice())
			}
			if err := t.hostTUN.binding.SetForwarding(tsaddr.CGNATRange(), forward); err != nil && t.ctx.Err() == nil {
				log.Warnln("[Tailscale](%s) subnet forwarding: %v", t.Name(), err)
			}
		}
	}
}

func updateRouteMap(previous *netmap.NetworkMap, n ipn.Notify) *netmap.NetworkMap {
	if n.NetMap != nil {
		previous = n.NetMap
	}
	if previous == nil {
		previous = &netmap.NetworkMap{}
	}
	result := &netmap.NetworkMap{SelfNode: previous.SelfNode}
	peers := make(map[tailcfg.NodeID]tailcfg.NodeView)
	if n.SelfChange != nil {
		result.SelfNode = n.SelfChange.View()
	}
	if n.SelfChange == nil || n.NetMap != nil || n.PeersChanged == nil {
		for _, p := range previous.Peers {
			peers[p.ID()] = p
		}
	}
	for _, p := range n.PeersChanged {
		if p != nil {
			peers[p.ID] = p.View()
		}
	}
	for _, id := range n.PeersRemoved {
		delete(peers, id)
	}
	for _, p := range peers {
		result.Peers = append(result.Peers, p)
	}
	return result
}

func activeSubnets(advertised, primary []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range primary {
		if !p.IsValid() || !p.Addr().Is4() || !p.Addr().IsPrivate() {
			continue
		}
		for _, a := range advertised {
			if p == a {
				out = append(out, p)
				break
			}
		}
	}
	return out
}

func (t *Tailscale) syncHostStack(state ipn.State, nm *netmap.NetworkMap, lastAddrErr, lastRouteErr *string) {
	var address netip.Addr
	var routes []netip.Prefix
	if state == ipn.Running {
		v4, _ := t.server.TailscaleIPs()
		if v4.IsValid() {
			address = v4
			routes = tailscaleHostRoutes(t.option, nm)
		}
	}

	if err := t.hostTUN.binding.SetAddress(address); err != nil {
		if t.ctx.Err() == nil && !errors.Is(err, os.ErrClosed) {
			if msg := err.Error(); msg != *lastAddrErr {
				log.Warnln("[Tailscale](%s) update host-stack address: %v", t.Name(), err)
				*lastAddrErr = msg
			}
		}
	} else {
		*lastAddrErr = ""
	}

	if err := t.hostTUN.binding.SetRoutes(routes); err != nil {
		if t.ctx.Err() == nil && !errors.Is(err, os.ErrClosed) {
			if msg := err.Error(); msg != *lastRouteErr {
				log.Warnln("[Tailscale](%s) update host-stack routes: %v", t.Name(), err)
				*lastRouteErr = msg
			}
		}
	} else {
		*lastRouteErr = ""
	}
}

func (t *Tailscale) setBackendInitialized(err error) {
	t.backendInitOnce.Do(func() {
		t.backendInitErr = err
		close(t.backendInitCh)
	})
}

func (t *Tailscale) waitBackendInitialized(ctx context.Context) error {
	select {
	case <-t.backendInitCh:
		return t.backendInitErr
	case <-ctx.Done():
		return ctx.Err()
	case <-t.ctx.Done():
		return t.ctx.Err()
	}
}

func (t *Tailscale) applyPrefs(ctx context.Context) error {
	mp, err := buildTailscaleMaskedPrefs(t.option)
	if err != nil {
		return err
	}
	if mp == nil {
		return nil
	}
	lc, err := t.server.LocalClient()
	if err != nil {
		return err
	}
	_, err = lc.EditPrefs(ctx, mp)
	return err
}

func (t *Tailscale) applyExitNodePrefs(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	lc, err := t.server.LocalClient()
	if err != nil {
		return err
	}
	status, err := lc.Status(ctx)
	if err != nil {
		return err
	}
	mp := &ipn.MaskedPrefs{
		ExitNodeIPSet: true,
	}
	if t.option.ExitNodeAllowLANAccess != nil {
		mp.ExitNodeAllowLANAccess = *t.option.ExitNodeAllowLANAccess
		mp.ExitNodeAllowLANAccessSet = true
	}
	if err = mp.SetExitNodeIP(t.option.ExitNode, status); err != nil {
		return err
	}
	_, err = lc.EditPrefs(ctx, mp)
	return err
}

func buildTailscaleMaskedPrefs(option TailscaleOption) (*ipn.MaskedPrefs, error) {
	var mp ipn.MaskedPrefs
	changed := false

	if option.AdvertiseRoutes != nil {
		for _, raw := range option.AdvertiseRoutes {
			p, err := netip.ParsePrefix(raw)
			if err != nil || !p.Addr().Is4() || p.Masked() != p || !p.Addr().IsPrivate() || p.Bits() < 8 {
				return nil, fmt.Errorf("invalid private subnet %q", raw)
			}
			if (p.Addr().As4()[0] == 172 && p.Bits() < 12) || (p.Addr().As4()[0] == 192 && p.Bits() < 16) {
				return nil, fmt.Errorf("invalid private subnet %q", raw)
			}
			mp.AdvertiseRoutes = append(mp.AdvertiseRoutes, p)
		}
		mp.AdvertiseRoutesSet = true
		changed = true
	}
	if option.AcceptRoutes != nil {
		mp.RouteAll = *option.AcceptRoutes
		mp.RouteAllSet = true
		changed = true
	}
	if option.ExitNode != "" {
		if autoExitNode, ok := ipn.ParseAutoExitNodeString(option.ExitNode); ok {
			mp.AutoExitNode = autoExitNode
			mp.AutoExitNodeSet = true
			changed = true
		}
	}
	if option.ExitNodeAllowLANAccess != nil && !tailscaleExitNodeNeedsStatus(option) {
		mp.ExitNodeAllowLANAccess = *option.ExitNodeAllowLANAccess
		mp.ExitNodeAllowLANAccessSet = true
		changed = true
	}
	if !changed {
		return nil, nil
	}
	return &mp, nil
}

func tailscaleExitNodeNeedsStatus(option TailscaleOption) bool {
	if option.ExitNode == "" {
		return false
	}
	_, ok := ipn.ParseAutoExitNodeString(option.ExitNode)
	return !ok
}

func (t *Tailscale) DialContext(ctx context.Context, metadata *C.Metadata) (_ C.Conn, err error) {
	if err = t.ensureStarted(ctx); err != nil {
		return nil, err
	}
	netStack, err := t.server.Netstack(ctx)
	if err != nil {
		return nil, err
	}
	v4, v6 := t.server.TailscaleIPs()
	options := t.DialOptions()
	options = append(options, dialer.WithResolver(t.dnsResolver))
	options = append(options, dialer.WithNetDialer(dialer.NetDialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		dst, err := netip.ParseAddrPort(address) // the dialer will resolve the domain to ip
		if err != nil {
			return nil, err
		}
		src := v4
		if dst.Addr().Is6() {
			src = v6
		}
		tcpConn, err := netStack.DialContextTCPWithBind(ctx, src, dst)
		if err != nil {
			return nil, err
		}
		return tcpConn, nil
	})))
	var conn net.Conn
	conn, err = dialer.NewDialer(options...).DialContext(ctx, "tcp", metadata.RemoteAddress())
	if err != nil {
		return nil, err
	}
	if conn == nil {
		return nil, errors.New("conn is nil")
	}
	return NewConn(conn, t), nil
}

func (t *Tailscale) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (_ C.PacketConn, err error) {
	if err = t.ensureStarted(ctx); err != nil {
		return nil, err
	}
	if err = t.ResolveUDP(ctx, metadata); err != nil {
		return nil, err
	}
	v4, v6 := t.server.TailscaleIPs()
	src := v4
	if metadata.DstIP.Is6() {
		src = v6
	}
	pc, err := t.server.ListenPacket("udp", net.JoinHostPort(src.String(), "0"))
	if err != nil {
		return nil, err
	}
	if pc == nil {
		return nil, errors.New("packetConn is nil")
	}
	return NewPacketConn(pc, t), nil
}

func (t *Tailscale) ResolveUDP(ctx context.Context, metadata *C.Metadata) error {
	if metadata.Host != "" {
		ip, err := resolveIPWithResolver(ctx, metadata.Host, t.prefer, t.dnsResolver)
		if err != nil {
			return fmt.Errorf("can't resolve ip: %w", err)
		}
		metadata.DstIP = ip
	}
	return nil
}

type tailscaleDNSTransport struct {
	tailscale *Tailscale
}

func (t tailscaleDNSTransport) Address() string {
	return "tailscale://" + t.tailscale.Name()
}

func (t tailscaleDNSTransport) ResetConnection() {}

func (t tailscaleDNSTransport) ExchangeContext(ctx context.Context, msg *D.Msg) (*D.Msg, error) {
	if len(msg.Question) == 0 {
		return nil, errors.New("should have one question at least")
	}
	if err := t.tailscale.ensureStarted(ctx); err != nil {
		return nil, err
	}
	q := msg.Question[0]
	qtypeName, ok := D.TypeToString[q.Qtype]
	if !ok {
		return nil, fmt.Errorf("unsupported query type: %d", q.Qtype)
	}
	lc, err := t.tailscale.server.LocalClient()
	if err != nil {
		return nil, err
	}
	response, _, err := lc.QueryDNS(ctx, q.Name, qtypeName)
	if err != nil {
		return nil, err
	}
	var responseMsg D.Msg
	if err = responseMsg.Unpack(response); err != nil {
		return nil, err
	}
	responseMsg.Id = msg.Id
	return &responseMsg, nil
}

func (t *Tailscale) ProxyInfo() C.ProxyInfo {
	info := t.Base.ProxyInfo()
	info.DialerProxy = t.option.DialerProxy
	return info
}

func (t *Tailscale) IsL3Protocol(metadata *C.Metadata) bool {
	return true
}

func (t *Tailscale) Close() error {
	t.closeOnce.Do(func() {
		t.cancel()
		for _, unregister := range t.unregisterHostForward {
			unregister()
		}
		t.unregisterHostForward = nil
		if t.unregisterDNSResolver != nil {
			t.unregisterDNSResolver()
		}
		t.startOnce.Do(func() {
			t.startErr = net.ErrClosed
		})
		var errs []error
		if t.localAPI != nil {
			if err := t.localAPI.Close(); err != nil {
				errs = append(errs, err)
			}
		}
		if t.hostTUN != nil {
			if err := t.hostTUN.Close(); err != nil {
				errs = append(errs, err)
			}
		}
		if t.server != nil && t.serverStarted { // tsnet.Server.Close() must not be called before or concurrently with Start.
			if err := t.server.Close(); err != nil {
				errs = append(errs, err)
			}
		}
		t.closeErr = errors.Join(errs...)
	})
	return t.closeErr
}
