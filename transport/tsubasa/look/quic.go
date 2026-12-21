package look

import (
	"context"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"net"
	"time"

	"github.com/metacubex/quic-go/quicvarint"
)

const datagramSize = 1250

type flight struct {
	*client
	send, receive initialKeys
	id, tailMask  []byte
	next          byte
	initials      []*initialReply
	replies       []longPacket
}

func (c *client) quic(ctx context.Context, hello []byte, deadline time.Time) (net.Conn, *Keys, error) {
	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil {
		return nil, nil, err
	}
	f := flight{client: c, id: id, next: 1, send: initialSecrets(id, "client"), receive: initialSecrets(id, "server"),
		tailMask: expand(c.psk, 64, "tsubasa hello tail|", c.public)}
	buf := make([]byte, 65536)
	for wait := 300 * time.Millisecond; time.Now().Before(deadline); wait *= 2 {
		if err := f.sendHello(hello); err != nil {
			return nil, nil, err
		}
		until := time.Now().Add(wait)
		if deadline.Before(until) {
			until = deadline
		}
		if err := c.SetReadDeadline(until); err != nil {
			return nil, nil, err
		}
		for time.Now().Before(until) {
			if err := ctx.Err(); err != nil {
				return nil, nil, err
			}
			n, err := c.Read(buf)
			if err != nil {
				if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
					break
				}
				return nil, nil, err
			}
			keys, err := f.process(buf[:n])
			if err != nil {
				return nil, nil, err
			}
			if keys != nil {
				return WrapPath(c.Conn, c.psk, keys.ID), keys, nil
			}
		}
	}
	return nil, nil, context.DeadlineExceeded
}

func (f *flight) sendHello(hello []byte) error {
	for off := 0; off < len(hello); {
		n := len(hello) - off
		if n > 1150 {
			n = 1150
		}
		frames := quicvarint.Append([]byte{6}, uint64(off))
		frames = quicvarint.Append(frames, uint64(n))
		frames = append(frames, hello[off:off+n]...)
		if err := writeFull(f, f.send.seal(f.id, f.next, frames, datagramSize)); err != nil {
			return err
		}
		f.next++
		off += n
	}
	return nil
}

func (f *flight) process(data []byte) (*Keys, error) {
	for len(data) > 0 {
		pkt, rest := parseLong(data)
		if pkt.data == nil {
			break
		}
		data = rest
		if pkt.data[0]&0xf0 == 0xc0 {
			in := f.receive.open(pkt)
			if in == nil {
				continue
			}
			if len(f.initials) == 8 {
				f.initials = f.initials[1:]
			}
			f.initials = append(f.initials, in)
			for _, reply := range f.replies {
				if keys, err := f.match(in, reply); keys != nil || err != nil {
					return keys, err
				}
			}
		} else {
			if len(pkt.data)-pkt.offset < 4+56 {
				continue
			}
			pkt.data = append([]byte(nil), pkt.data...)
			pkt.source = nil
			if len(f.replies) == 8 {
				f.replies = f.replies[1:]
			}
			f.replies = append(f.replies, pkt)
			for _, in := range f.initials {
				if keys, err := f.match(in, pkt); keys != nil || err != nil {
					return keys, err
				}
			}
		}
	}
	return nil, nil
}

func (f *flight) match(in *initialReply, reply longPacket) (*Keys, error) {
	// Some servers repeat the final 64 ServerHello bytes, masked, after the reply.
	missing := 4 + int(binary.BigEndian.Uint32(in.hello)&0xffffff) - len(in.hello)
	if missing < 0 || missing > 64 {
		return nil, nil
	}
	hello := append([]byte(nil), in.hello...)
	for i := missing; i > 0; i-- {
		hello = append(hello, reply.data[len(reply.data)-i]^f.tailMask[64-i])
	}
	sh := parseHello(hello, f.sessionID)
	if sh == nil {
		return nil, nil
	}
	hp := block(expand(f.psk, 16, "tsubasa handshake hp|", f.public, sh.public))
	p := append([]byte(nil), reply.data...)
	off := reply.offset
	if applyMask(hp, p, off, true) != 4 || p[0] != 0xe3 || binary.BigEndian.Uint32(p[off:]) != 0 {
		return nil, nil
	}
	body := p[off+4:]
	var keys *Keys
	var err error
	if len(body) >= 64+56 {
		keys, err = f.finish(sh, body[:len(body)-64])
	}
	if keys == nil && err == nil && missing == 0 {
		keys, err = f.finish(sh, body)
	}
	if err != nil || keys == nil {
		return nil, err
	}
	return keys, f.acknowledge(in, hp, sh)
}

func (f *flight) acknowledge(in *initialReply, hp cipher.Block, sh *serverHello) error {
	// Acknowledge the Initial, then send the two protected Handshake packets.
	for pn, size := range []int{32, sh.finishedSize() + 3} {
		h := longHeader(0xe3, in.source)
		h = quicvarint.AppendWithLen(h, uint64(size+4), 2)
		off := len(h)
		p := append(binary.BigEndian.AppendUint32(h, uint32(pn)), make([]byte, size)...)
		if _, err := rand.Read(p[off+4:]); err != nil {
			return err
		}
		applyMask(hp, p, off, false)
		if pn == 0 {
			ack := quicvarint.Append([]byte{2}, uint64(in.number))
			ack = append(ack, 0, 0, 0)
			initial := f.send.seal(in.source, f.next, ack, datagramSize-len(p))
			p = append(initial, p...)
		}
		if err := writeFull(f, p); err != nil {
			return err
		}
	}
	return nil
}
