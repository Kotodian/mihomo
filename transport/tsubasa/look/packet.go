package look

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"sync"
)

type packetConn struct {
	net.Conn
	id      uint32
	hp, cid cipher.Block
	mu      sync.Mutex
	buf     []byte
}

// WrapPath applies the QUIC short header on another connected UDP path.
func WrapPath(raw net.Conn, psk []byte, id uint32) net.Conn {
	return &packetConn{Conn: raw, id: id,
		hp:  block(expand(psk, 16, "tsubasa quic data hp v1")),
		cid: block(expand(psk, 16, "tsubasa quic data cid v1"))}
}

func maskHeader(hp cipher.Block, p []byte) {
	var mask [16]byte
	hp.Encrypt(mask[:], p[12:28])
	for i := range p[:12] {
		p[i] ^= mask[i]
	}
}

func (c *packetConn) Write(p []byte) (int, error) {
	if len(p) < 28 || binary.BigEndian.Uint32(p) != c.id {
		return 0, errors.New("tsubasa: invalid session packet")
	}
	wire := make([]byte, len(p)+9)
	if _, err := rand.Read(wire[:1]); err != nil {
		return 0, err
	}
	wire[0] = 0x40 | wire[0]&63
	var id [16]byte
	copy(id[:4], p)
	id[4] = p[4] & 127
	c.cid.Encrypt(id[:], id[:])
	copy(wire[1:9], id[:])
	copy(wire[9:], p)
	maskHeader(c.hp, wire[9:])
	if err := writeFull(c.Conn, wire); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *packetConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.buf == nil {
		c.buf = make([]byte, 65536)
	}
	for {
		n, err := c.Conn.Read(c.buf)
		if err != nil {
			return 0, err
		}
		if n < 29 || c.buf[0]&0xc0 != 0x40 {
			continue
		}
		frame := c.buf[1:n]
		maskHeader(c.hp, frame)
		if binary.BigEndian.Uint32(frame) == c.id {
			return copyPacket(p, frame)
		}
	}
}
