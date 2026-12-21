package outbound

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/tsubasa"

	"golang.org/x/sync/semaphore"
)

type TsubasaOption struct {
	BasicOption
	Name           string `proxy:"name"`
	Server         string `proxy:"server"`
	Port           int    `proxy:"port"`
	Password       string `proxy:"password"`
	Transport      string `proxy:"transport,omitempty"`
	SNI            string `proxy:"sni,omitempty"`
	SkipCertVerify bool   `proxy:"skip-cert-verify,omitempty"`
	Obfs           bool   `proxy:"obfs,omitempty"`
	ObfsPrefix     string `proxy:"obfs-prefix,omitempty"`
	Keepalive      int    `proxy:"keepalive,omitempty"`
	UDP            bool   `proxy:"udp,omitempty"`
	Calibrate      bool   `proxy:"calibrate,omitempty"`
	Paths          int    `proxy:"paths,omitempty"`
	Look           string `proxy:"look,omitempty"`
	LookName       string `proxy:"look-name,omitempty"`
}

type Tsubasa struct {
	*Base
	dialerProxy string
	connect     func(context.Context) (tsubasaLink, error)
	runCtx      context.Context
	cancel      context.CancelFunc
	lock        *semaphore.Weighted
	session     tsubasaLink
}

type tsubasaLink interface {
	Close() error
	Done() <-chan struct{}
	OpenStream(context.Context, string) (net.Conn, error)
	OpenUDP(context.Context, string) (net.PacketConn, error)
	SupportsStreams() bool
	SupportsDatagrams() bool
}

func NewTsubasa(option TsubasaOption) (*Tsubasa, error) {
	if option.Server == "" || option.Port < 1 || option.Port > 65535 {
		return nil, errors.New("tsubasa requires a server and port in 1-65535")
	}
	if option.Keepalive < 0 || int64(option.Keepalive) > int64((1<<63-1)/time.Second) {
		return nil, errors.New("invalid tsubasa keepalive interval")
	}
	addr := net.JoinHostPort(option.Server, strconv.Itoa(option.Port))
	o := &Tsubasa{
		Base: NewBase(BaseOption{
			Name:         option.Name,
			Addr:         addr,
			Type:         C.Tsubasa,
			ProviderName: option.ProviderName,
			UDP:          option.UDP,
			TFO:          option.TFO,
			MPTCP:        option.MPTCP,
			Interface:    option.Interface,
			RoutingMark:  option.RoutingMark,
			Prefer:       option.IPVersion,
		}),
		dialerProxy: option.DialerProxy,
		lock:        semaphore.NewWeighted(1),
	}
	o.dialer = option.NewDialer(o.DialOptions())
	cfg := tsubasa.Config{
		Server:         addr,
		Password:       option.Password,
		Transport:      option.Transport,
		SNI:            option.SNI,
		SkipCertVerify: option.SkipCertVerify,
		Obfs:           option.Obfs,
		ObfsPrefix:     option.ObfsPrefix,
		Keepalive:      time.Duration(option.Keepalive) * time.Second,
		Calibrate:      option.Calibrate,
		Paths:          option.Paths,
		Look:           option.Look,
		LookName:       option.LookName,
		UDPOverStream:  option.UDP,
		DialContext:    o.dialer.DialContext,
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	client := tsubasa.New(cfg)
	o.connect = func(ctx context.Context) (tsubasaLink, error) {
		return client.Connect(ctx)
	}
	o.runCtx, o.cancel = context.WithCancel(context.Background())
	return o, nil
}

func (o *Tsubasa) ProxyInfo() C.ProxyInfo {
	info := o.Base.ProxyInfo()
	info.DialerProxy = o.dialerProxy
	return info
}

func (o *Tsubasa) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	link, err := o.run(ctx)
	if err != nil {
		return nil, err
	}
	conn, err := link.OpenStream(ctx, metadata.RemoteAddress())
	if err != nil {
		return nil, err
	}
	return NewConn(conn, o), nil
}

func (o *Tsubasa) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	if !o.SupportUDP() {
		return nil, C.ErrNotSupport
	}
	link, err := o.run(ctx)
	if err != nil {
		return nil, err
	}
	if !link.SupportsDatagrams() {
		return nil, errors.New("tsubasa server did not negotiate datagrams")
	}
	if err := o.ResolveUDP(ctx, metadata); err != nil {
		return nil, err
	}
	pc, err := newTsubasaPacketConn(ctx, link, metadata.AddrPort())
	if err != nil {
		return nil, err
	}
	return NewPacketConn(pc, o), nil
}

func (o *Tsubasa) Close() error {
	o.cancel()
	_ = o.lock.Acquire(context.Background(), 1)
	defer o.lock.Release(1)
	if o.session == nil {
		return nil
	}
	err := o.session.Close()
	o.session = nil
	return err
}

func (o *Tsubasa) run(ctx context.Context) (tsubasaLink, error) {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(o.runCtx, cancel)
	defer cancel()
	defer stop()
	if err := o.lock.Acquire(ctx, 1); err != nil {
		return nil, err
	}
	defer o.lock.Release(1)
	if o.runCtx.Err() != nil {
		return nil, net.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if o.session != nil {
		select {
		case <-o.session.Done():
			_ = o.session.Close()
			o.session = nil
		default:
			return o.session, nil
		}
	}
	link, err := o.connect(ctx)
	if err != nil {
		return nil, fmt.Errorf("connect tsubasa: %w", err)
	}
	if err := ctx.Err(); err != nil {
		_ = link.Close()
		return nil, err
	}
	if o.runCtx.Err() != nil {
		_ = link.Close()
		return nil, net.ErrClosed
	}
	if !link.SupportsStreams() {
		_ = link.Close()
		return nil, errors.New("tsubasa server did not negotiate streams")
	}
	o.session = link
	return link, nil
}
