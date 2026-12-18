//go:build with_gvisor && !no_tailscale

package outbound

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/metacubex/mihomo/component/hosttun"
	"github.com/metacubex/mihomo/log"

	wgTun "github.com/metacubex/tailscale-wireguard-go/tun"
	"github.com/metacubex/tailscale/net/tsaddr"
	"github.com/metacubex/tailscale/net/tstun"
	"github.com/metacubex/tailscale/types/netmap"
)

const (
	tailscaleHostStackNone   = "none"
	tailscaleHostStackSystem = "system"

	tailscaleHostTUNBatchSize = 16
	tailscaleHostTUNQueueSize = 256
)

var (
	tailscaleHostDisallowedPrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("224.0.0.0/4"),
	}
)

func tailscaleHostStack(option TailscaleOption) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(option.HostStack))
	switch mode {
	case "", tailscaleHostStackNone:
		return "", nil
	case tailscaleHostStackSystem:
		if !hosttun.Supported {
			return "", errors.New("tailscale host-stack: system is only supported on macOS")
		}
		if option.HostForward.Enabled {
			return "", errors.New("tailscale host-stack: system cannot be combined with host-forward.enabled")
		}
		return tailscaleHostStackSystem, nil
	default:
		return "", fmt.Errorf("unsupported tailscale host-stack %q", option.HostStack)
	}
}

// tailscaleHostTUN adapts wireguard-go's tun.Device to mihomo's shared hosttun.Binding.
// When passed to tsnet.Server.Tun, Tailscale disables netstack ProcessLocalIPs /
// ProcessSubnets so inbound host traffic and managed-route outbound traffic flow
// directly through the OS kernel network stack without gVisor or host-forward.
type tailscaleHostTUN struct {
	name       string
	deviceName string
	ctx        context.Context
	cancel     context.CancelFunc
	binding    *hosttun.Binding
	outbound   chan []byte
	events     chan wgTun.Event
	closed     chan struct{}
	closeOnce  sync.Once
	closeErr   error
}

var _ wgTun.Device = (*tailscaleHostTUN)(nil)

func newTailscaleHostTUN(parent context.Context, name, bindingName string) *tailscaleHostTUN {
	ctx, cancel := context.WithCancel(parent)
	t := &tailscaleHostTUN{
		name:       name,
		deviceName: "mihomo-ts-" + name,
		ctx:        ctx,
		cancel:     cancel,
		outbound:   make(chan []byte, tailscaleHostTUNQueueSize),
		events:     make(chan wgTun.Event, 1),
		closed:     make(chan struct{}),
	}
	t.events <- wgTun.EventUp
	t.binding = hosttun.New(ctx, bindingName, t.enqueueOutbound)
	return t
}

func (t *tailscaleHostTUN) enqueueOutbound(ctx context.Context, packet []byte) error {
	select {
	case t.outbound <- packet:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-t.closed:
		return os.ErrClosed
	}
}

func (t *tailscaleHostTUN) File() *os.File {
	return nil
}

func (t *tailscaleHostTUN) Name() (string, error) {
	return t.deviceName, nil
}

func (t *tailscaleHostTUN) MTU() (int, error) {
	defaultMTU := int(tstun.DefaultTUNMTU())
	if sharedMTU := hosttun.MTU(); sharedMTU > 0 && sharedMTU < defaultMTU {
		return sharedMTU, nil
	}
	return defaultMTU, nil
}

func (t *tailscaleHostTUN) Events() <-chan wgTun.Event {
	return t.events
}

func (t *tailscaleHostTUN) BatchSize() int {
	return tailscaleHostTUNBatchSize
}

func (t *tailscaleHostTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	limit := len(bufs)
	if len(sizes) < limit {
		limit = len(sizes)
	}
	if limit == 0 {
		return 0, nil
	}

	for {
		var first []byte
		select {
		case <-t.closed:
			return 0, io.EOF
		case <-t.ctx.Done():
			return 0, io.EOF
		case first = <-t.outbound:
		}

		count := 0
		if n, ok := copyHostTUNPacket(bufs[count], offset, first); ok {
			sizes[count] = n
			count++
		}

		for count < limit {
			select {
			case pkt := <-t.outbound:
				if n, ok := copyHostTUNPacket(bufs[count], offset, pkt); ok {
					sizes[count] = n
					count++
				}
			default:
				if count > 0 {
					return count, nil
				}
				goto nextPacket
			}
		}
		if count > 0 {
			return count, nil
		}
	nextPacket:
	}
}

func copyHostTUNPacket(dst []byte, offset int, pkt []byte) (int, bool) {
	if len(pkt) == 0 || offset < 0 || offset+len(pkt) > len(dst) {
		return 0, false
	}
	return copy(dst[offset:], pkt), true
}

func (t *tailscaleHostTUN) Write(bufs [][]byte, offset int) (int, error) {
	select {
	case <-t.closed:
		return 0, os.ErrClosed
	default:
	}
	for _, b := range bufs {
		if offset < 0 || offset >= len(b) {
			continue
		}
		if err := t.binding.Inject(b[offset:]); err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, os.ErrClosed) {
				return 0, os.ErrClosed
			}
			log.Debugln("[Tailscale](%s) inject host packet failed: %v", t.name, err)
		}
	}
	return len(bufs), nil
}

func (t *tailscaleHostTUN) Close() error {
	t.closeOnce.Do(func() {
		close(t.closed)
		t.cancel()
		close(t.events)
		if t.binding != nil {
			t.closeErr = t.binding.Close()
		}
	})
	return t.closeErr
}

func tailscaleHostRoutes(option TailscaleOption, nm *netmap.NetworkMap) []netip.Prefix {
	cgnat := tsaddr.CGNATRange()
	routes := []netip.Prefix{cgnat}
	if option.AcceptRoutes == nil || !*option.AcceptRoutes || nm == nil {
		return routes
	}
	for _, peer := range nm.Peers {
		primary := peer.PrimaryRoutes()
		for i := 0; i < primary.Len(); i++ {
			raw := primary.At(i)
			if !raw.IsValid() {
				continue
			}
			addr := raw.Addr().Unmap()
			if !addr.Is4() {
				continue
			}
			bits := raw.Bits()
			if raw.Addr().Is4In6() {
				bits -= 96
			}
			if bits <= 0 || bits > 32 {
				continue
			}
			p := netip.PrefixFrom(addr, bits).Masked()
			if tsaddr.IsExitRoute(p) || p.Overlaps(cgnat) || isDisallowedTailscaleHostRoute(p) {
				continue
			}
			routes = append(routes, p)
		}
	}
	slices.SortFunc(routes, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	return slices.Compact(routes)
}

func isDisallowedTailscaleHostRoute(p netip.Prefix) bool {
	for _, disallowed := range tailscaleHostDisallowedPrefixes {
		if p.Overlaps(disallowed) {
			return true
		}
	}
	return false
}
