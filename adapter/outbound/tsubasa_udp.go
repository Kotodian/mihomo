package outbound

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/net/deadline"
	"github.com/metacubex/mihomo/common/pool"
)

// A Tsubasa datagram channel has one fixed peer. Mihomo can send to several
// destinations through the same PacketConn, so keep one channel per peer.
type tsubasaPacketConn struct {
	link         tsubasaLink
	local        net.Addr
	done         chan struct{}
	replies      chan tsubasaReply
	readDeadline deadline.PipeDeadline

	mu            sync.Mutex
	peers         map[netip.AddrPort]net.PacketConn
	writeDeadline time.Time
}

type tsubasaReply struct {
	data []byte
	from net.Addr
}

func newTsubasaPacketConn(ctx context.Context, link tsubasaLink, dst netip.AddrPort) (*tsubasaPacketConn, error) {
	pc := &tsubasaPacketConn{
		link:         link,
		done:         make(chan struct{}),
		replies:      make(chan tsubasaReply),
		readDeadline: deadline.MakePipeDeadline(),
		peers:        make(map[netip.AddrPort]net.PacketConn),
	}
	peer, err := pc.peer(ctx, dst)
	if err != nil {
		return nil, err
	}
	pc.local = peer.LocalAddr()
	return pc, nil
}

func (pc *tsubasaPacketConn) peer(ctx context.Context, dst netip.AddrPort) (net.PacketConn, error) {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	if pc.peers == nil {
		return nil, net.ErrClosed
	}
	if peer := pc.peers[dst]; peer != nil {
		return peer, nil
	}
	if !pc.writeDeadline.IsZero() && !time.Now().Before(pc.writeDeadline) {
		return nil, os.ErrDeadlineExceeded
	}
	peer, err := pc.link.OpenUDP(ctx, dst.String())
	if err != nil {
		return nil, err
	}
	if !pc.writeDeadline.IsZero() {
		if err := peer.SetWriteDeadline(pc.writeDeadline); err != nil {
			_ = peer.Close()
			return nil, err
		}
	}
	pc.peers[dst] = peer
	go pc.receive(dst, peer)
	return peer, nil
}

func (pc *tsubasaPacketConn) receive(dst netip.AddrPort, peer net.PacketConn) {
	defer func() {
		pc.mu.Lock()
		defer pc.mu.Unlock()
		if pc.peers != nil {
			delete(pc.peers, dst)
			_ = peer.Close()
		}
	}()
	for {
		buf := pool.Get(pool.UDPBufferSize)
		n, from, err := peer.ReadFrom(buf)
		if err != nil {
			_ = pool.Put(buf)
			return
		}
		select {
		case pc.replies <- tsubasaReply{data: buf[:n], from: from}:
		case <-pc.done:
			_ = pool.Put(buf)
			return
		case <-pc.link.Done():
			_ = pool.Put(buf)
			return
		}
	}
}

func (pc *tsubasaPacketConn) ReadFrom(buf []byte) (int, net.Addr, error) {
	data, put, from, err := pc.WaitReadFrom()
	if err != nil {
		return 0, nil, err
	}
	n := copy(buf, data)
	put()
	return n, from, nil
}

func (pc *tsubasaPacketConn) WaitReadFrom() ([]byte, func(), net.Addr, error) {
	select {
	case reply := <-pc.replies:
		return reply.data, func() { _ = pool.Put(reply.data) }, reply.from, nil
	case <-pc.done:
		return nil, nil, nil, net.ErrClosed
	case <-pc.link.Done():
		return nil, nil, nil, net.ErrClosed
	case <-pc.readDeadline.Wait():
		return nil, nil, nil, os.ErrDeadlineExceeded
	}
}

func (pc *tsubasaPacketConn) WriteTo(buf []byte, addr net.Addr) (int, error) {
	dst, ok := addr.(*net.UDPAddr)
	if !ok || dst == nil || !dst.AddrPort().IsValid() {
		return 0, net.InvalidAddrError("tsubasa requires a UDP address")
	}
	target := netip.AddrPortFrom(dst.AddrPort().Addr().Unmap(), uint16(dst.Port))
	peer, err := pc.peer(context.Background(), target)
	if err != nil {
		return 0, err
	}
	return peer.WriteTo(buf, addr)
}

func (pc *tsubasaPacketConn) LocalAddr() net.Addr { return pc.local }

func (pc *tsubasaPacketConn) SetReadDeadline(t time.Time) error {
	pc.readDeadline.Set(t)
	return nil
}

func (pc *tsubasaPacketConn) SetWriteDeadline(t time.Time) error {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	pc.writeDeadline = t
	var err error
	for _, peer := range pc.peers {
		err = errors.Join(err, peer.SetWriteDeadline(t))
	}
	return err
}

func (pc *tsubasaPacketConn) SetDeadline(t time.Time) error {
	pc.readDeadline.Set(t)
	return pc.SetWriteDeadline(t)
}

func (pc *tsubasaPacketConn) Close() error {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	if pc.peers == nil {
		return nil
	}
	close(pc.done)
	var err error
	for _, peer := range pc.peers {
		err = errors.Join(err, peer.Close())
	}
	pc.peers = nil
	return err
}
