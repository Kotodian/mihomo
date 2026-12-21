package tsubasa

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/metacubex/randv2"
	"github.com/metacubex/wireguard-go/replay"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/hkdf"
)

const (
	handshakeLabel        = "tsubasa-handshake-v1|"
	phaseBit       uint64 = 1 << 63
	numberLimit    uint64 = 1 << 56
	kemFrame              = 0x0e
)

func derivePSK(password string) []byte {
	return argon2.IDKey([]byte(password), []byte("tsubasa-psk-v1\x00\x00"), 3, 64*1024, 4, 32)
}

func expandKey(prk []byte, label string, transcript []byte) []byte {
	key := make([]byte, 32)
	// A single SHA-256 block never exhausts HKDF's output limit.
	_, _ = io.ReadFull(hkdf.Expand(sha256.New, prk, append([]byte(label), transcript...)), key)
	return key
}

func packetAEAD(prk []byte, label string, transcript []byte) cipher.AEAD {
	return trafficAEAD(expandKey(prk, label, transcript))
}

func trafficAEAD(key []byte) cipher.AEAD {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return aead
}

func handshakeSize() int { return 128 + randv2.IntN(153) }

type hello struct {
	psk     []byte
	caps    uint64
	private *ecdh.PrivateKey
}

func newHello(psk []byte, caps uint64) (*hello, []byte, error) {
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	public := private.PublicKey().Bytes()
	packet := make([]byte, handshakeSize())
	copy(packet[4:36], public)
	nonce := packet[36:48]
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	plain := packet[48 : len(packet)-16]
	binary.BigEndian.PutUint64(plain, uint64(time.Now().Unix()))
	// Version range [1,1] and an eight-byte capability bitset.
	copy(plain[8:], []byte{1, 2, 1, 1, 2, 8})
	binary.LittleEndian.PutUint64(plain[14:], caps)
	aead := packetAEAD(psk, handshakeLabel, public)
	packet = aead.Seal(packet[:48], nonce, plain, public)
	return &hello{psk: psk, private: private, caps: caps}, packet, nil
}

func responseCaps(fields []byte) (uint64, error) {
	var version bool
	var caps [8]byte
	for len(fields) > 0 && fields[0] != 0 {
		if len(fields) < 2 || int(fields[1]) > len(fields)-2 {
			return 0, errors.New("tsubasa: truncated response field")
		}
		value := fields[2 : 2+int(fields[1])]
		switch fields[0] {
		case 1:
			if len(value) != 1 || value[0] != 1 {
				return 0, errors.New("tsubasa: unsupported version")
			}
			version = true
		case 2:
			copy(caps[:], value)
		}
		fields = fields[2+len(value):]
	}
	if !version {
		return 0, errors.New("tsubasa: missing protocol version")
	}
	return binary.LittleEndian.Uint64(caps[:]), nil
}

var errVersion = errors.New("tsubasa: no common protocol version")

func (h *hello) finish(reply []byte) (*session, error) {
	if len(reply) < 128 {
		return nil, errors.New("tsubasa: short handshake response")
	}
	server := reply[:32]
	transcript := append(h.private.PublicKey().Bytes(), server...)
	aead := packetAEAD(h.psk, handshakeLabel, transcript)
	plain, err := aead.Open(nil, reply[32:44], reply[44:], server)
	if err != nil {
		return nil, err
	}
	id := binary.BigEndian.Uint32(plain[8:12])
	if id == 0 {
		return nil, errVersion
	}
	caps, err := responseCaps(plain[12:])
	if err != nil {
		return nil, err
	}
	peer, err := ecdh.X25519().NewPublicKey(server)
	if err != nil {
		return nil, err
	}
	dh, err := h.private.ECDH(peer)
	if err != nil {
		return nil, err
	}
	prk := hkdf.Extract(sha256.New, dh, h.psk)
	transcript = append(transcript, 1)
	caps &= h.caps
	s := &session{id: id, caps: caps,
		tx: packetAEAD(prk, "tsubasa key c2s v0|", transcript),
		rx: packetAEAD(prk, "tsubasa key s2c v0|", transcript),
	}
	if caps&1 != 0 {
		transcript = binary.LittleEndian.AppendUint64(transcript, caps)
		s.chain = expandKey(prk, "tsubasa chain v1|", transcript)
	}
	return s, nil
}

// The initiator completes the key exchange before sharing the session.
// A non-nil chain restricts both directions to KEM frames.
type session struct {
	id     uint32
	caps   uint64
	tx, rx cipher.AEAD
	phase  uint64
	chain  []byte
	mu     sync.Mutex
	next   [16]uint64
	seen   [16]*replay.Filter
}

func (s *session) allows(frame []byte) bool {
	return len(frame) > 0 && (frame[0] == kemFrame) == (s.chain != nil)
}

func (s *session) seal(path byte, frame []byte) []byte {
	if int(path) >= len(s.next) || !s.allows(frame) {
		return nil
	}
	s.mu.Lock()
	number := s.next[path]
	if number >= numberLimit {
		s.mu.Unlock()
		return nil
	}
	s.next[path]++
	s.mu.Unlock()
	counter := s.phase | uint64(path)<<56 | number
	header := make([]byte, 12, 28+len(frame))
	binary.BigEndian.PutUint32(header, s.id)
	binary.BigEndian.PutUint64(header[4:], counter)
	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:], counter)
	return s.tx.Seal(header, nonce[:], frame, header)
}

var errPacket = errors.New("tsubasa: invalid packet")

func (s *session) open(pkt []byte) (byte, uint64, []byte, error) {
	if len(pkt) < 29 || binary.BigEndian.Uint32(pkt) != s.id {
		return 0, 0, nil, errPacket
	}
	counter := binary.BigEndian.Uint64(pkt[4:])
	path := byte(counter>>56) & 0x7f
	if int(path) >= len(s.seen) || counter&phaseBit != s.phase {
		return 0, 0, nil, errPacket
	}
	var nonce [12]byte
	copy(nonce[4:], pkt[4:12])
	frame, err := s.rx.Open(nil, nonce[:], pkt[12:], pkt[:12])
	if err != nil || !s.allows(frame) {
		return 0, 0, nil, errPacket
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seen[path] == nil {
		s.seen[path] = new(replay.Filter)
	}
	if !s.seen[path].ValidateCounter(counter&(numberLimit-1), numberLimit) {
		return 0, 0, nil, errors.New("tsubasa: replayed packet")
	}
	return path, counter, frame, nil
}

func sessionFromLook(id uint32, send, receive []byte, caps uint64, phase byte) (*session, error) {
	if id == 0 || len(send) != 32 || len(receive) != 32 || phase > 1 {
		return nil, errors.New("tsubasa: invalid Look session parameters")
	}
	return &session{id: id, caps: caps, phase: uint64(phase) << 63, tx: trafficAEAD(send), rx: trafficAEAD(receive)}, nil
}
