package look

import (
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"

	"github.com/metacubex/quic-go/quicvarint"
	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/hkdf"
)

// RFC 9001, section 5.2.
type initialKeys struct {
	hp   cipher.Block
	aead cipher.AEAD
	iv   []byte
}

func initialSecrets(dcid []byte, side string) initialKeys {
	salt := []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	label := func(secret []byte, s string, n int) []byte {
		full := "tls13 " + s
		info := append([]byte{0, byte(n), byte(len(full))}, full...)
		return expand(secret, n, string(append(info, 0)))
	}
	secret := label(hkdf.Extract(sha256.New, dcid, salt), side+" in", 32)
	return initialKeys{block(label(secret, "quic hp", 16)), gcm(label(secret, "quic key", 16)), label(secret, "quic iv", 12)}
}

func (k initialKeys) nonce(pn uint32) []byte {
	nonce := append([]byte(nil), k.iv...)
	binary.BigEndian.PutUint32(nonce[8:], binary.BigEndian.Uint32(nonce[8:])^pn)
	return nonce
}

func longHeader(kind byte, id []byte) []byte {
	h := append([]byte{kind, 0, 0, 0, 1, byte(len(id))}, id...)
	return append(h, 0)
}

func applyMask(hp cipher.Block, p []byte, off int, opening bool) int {
	var mask [16]byte
	hp.Encrypt(mask[:], p[off+4:off+20])
	first := p[0]
	p[0] ^= mask[0] & 15
	if opening {
		first = p[0]
	}
	n := int(first&3) + 1
	for i := 0; i < n; i++ {
		p[off+i] ^= mask[i+1]
	}
	return n
}

func (k initialKeys) seal(id []byte, pn byte, frames []byte, size int) []byte {
	h := append(longHeader(0xc0, id), 0)
	h = quicvarint.AppendWithLen(h, uint64(size-len(h)-2), 2)
	off := len(h)
	h = append(h, pn)
	data := make([]byte, size-len(h)-k.aead.Overhead())
	copy(data, frames)
	p := k.aead.Seal(h, k.nonce(uint32(pn)), data, h)
	applyMask(k.hp, p, off, false)
	return p
}

type longPacket struct {
	data, source []byte
	offset       int
}

func readInt(s *cryptobyte.String) (uint64, bool) {
	v, n, err := quicvarint.Parse(*s)
	return v, err == nil && s.Skip(n)
}

func parseLong(p []byte) (longPacket, []byte) {
	s := cryptobyte.String(p)
	var first byte
	var version uint32
	var dst, src cryptobyte.String
	if !s.ReadUint8(&first) || !s.ReadUint32(&version) || version != 1 ||
		!s.ReadUint8LengthPrefixed(&dst) || len(dst) != 0 ||
		!s.ReadUint8LengthPrefixed(&src) || len(src) > 20 {
		return longPacket{}, nil
	}
	switch first & 0xf0 {
	case 0xc0:
		token, ok := readInt(&s)
		if !ok || token != 0 {
			return longPacket{}, nil
		}
	case 0xe0:
	default:
		return longPacket{}, nil
	}
	length, ok := readInt(&s)
	if !ok || length < 20 || length > uint64(len(s)) {
		return longPacket{}, nil
	}
	off := len(p) - len(s)
	end := off + int(length)
	return longPacket{p[:end], src, off}, p[end:]
}

type initialReply struct {
	hello, source []byte
	number        uint32
}

func (k initialKeys) open(pkt longPacket) *initialReply {
	p, off := pkt.data, pkt.offset
	n := applyMask(k.hp, p, off, true)
	if p[0]&12 != 0 {
		return nil
	}
	var pn uint32
	for _, b := range p[off : off+n] {
		pn = pn<<8 | uint32(b)
	}
	hdr := p[:off+n]
	plain, err := k.aead.Open(nil, k.nonce(pn), p[off+n:], hdr)
	if err != nil {
		return nil
	}
	hello := cryptoFrames(plain)
	if len(hello) < 4 || hello[0] != 2 {
		return nil
	}
	return &initialReply{hello, append([]byte(nil), pkt.source...), pn}
}

// Collect the contiguous prefix of the TLS handshake carried by this Initial.
func cryptoFrames(s cryptobyte.String) []byte {
	var buf [2048]byte
	var present [2048]bool
	for !s.Empty() {
		kind, ok := readInt(&s)
		if !ok {
			return nil
		}
		switch kind {
		case 0, 1:
		case 2, 3:
			if _, ok = readInt(&s); !ok {
				return nil
			}
			if _, ok = readInt(&s); !ok {
				return nil
			}
			ranges, ok := readInt(&s)
			if !ok || ranges > uint64(len(s)) {
				return nil
			}
			count := 1 + 2*int(ranges)
			if kind == 3 {
				count += 3
			}
			for i := 0; i < count; i++ {
				if _, ok = readInt(&s); !ok {
					return nil
				}
			}
		case 6:
			off, ok := readInt(&s)
			if !ok || off > uint64(len(buf)) {
				return nil
			}
			size, ok := readInt(&s)
			if !ok || size > uint64(len(buf))-off || size > uint64(len(s)) {
				return nil
			}
			for i, b := range s[:size] {
				buf[int(off)+i] = b
				present[int(off)+i] = true
			}
			s = s[size:]
		default:
			return nil
		}
	}
	n := 0
	for n < len(buf) && present[n] {
		n++
	}
	return buf[:n]
}
