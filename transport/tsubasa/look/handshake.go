package look

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"

	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/hkdf"
)

type Keys struct {
	ID            uint32
	Send, Receive []byte
	Caps          uint64
	Phase         byte
}

type client struct {
	net.Conn
	psk, public, ek, sessionID []byte
	caps                       uint64
	private                    *ecdh.PrivateKey
	kem                        *mlkem.DecapsulationKey768
}

// Handshake opens a QUIC look on connected UDP or a TLS look on TCP.
// Each subsequent Read or Write transfers one complete sealed session packet.
func Handshake(ctx context.Context, raw net.Conn, mode, name string, psk []byte, caps uint64) (net.Conn, *Keys, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if (mode != "quic" && mode != "tls") || len(psk) != 32 || len(name) == 0 || len(name) > 253 || net.ParseIP(name) != nil {
		return nil, nil, errors.New("tsubasa: invalid look parameters")
	}
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	kem, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, err
	}
	c := &client{
		Conn: raw, psk: psk, caps: caps,
		private: private, public: private.PublicKey().Bytes(),
		kem: kem, ek: kem.EncapsulationKey().Bytes(),
	}
	hello, err := c.hello(name, mode == "quic")
	if err != nil {
		return nil, nil, err
	}

	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if err = raw.SetDeadline(deadline); err != nil {
		return nil, nil, err
	}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-ctx.Done():
			raw.SetDeadline(time.Now())
		case <-stop:
		}
	}()
	var conn net.Conn
	var keys *Keys
	if mode == "quic" {
		conn, keys, err = c.quic(ctx, hello, deadline)
	} else {
		conn, keys, err = c.tls(hello)
	}
	close(stop)
	<-done
	resetErr := raw.SetDeadline(time.Time{})
	if ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	if err != nil {
		return nil, nil, err
	}
	if resetErr != nil {
		return nil, nil, resetErr
	}
	return conn, keys, nil
}

// Output sizes are fixed by the protocol and bounded by 64 bytes.
func expand(secret []byte, n int, label string, parts ...[]byte) []byte {
	info := []byte(label)
	for _, p := range parts {
		info = append(info, p...)
	}
	out := make([]byte, n)
	_, _ = io.ReadFull(hkdf.Expand(sha256.New, secret, info), out)
	return out
}

func block(key []byte) cipher.Block {
	b, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	return b
}

func gcm(key []byte) cipher.AEAD {
	a, err := cipher.NewGCM(block(key))
	if err != nil {
		panic(err)
	}
	return a
}

const hybrid = "tsubasa-hybrid-v1|"
const handshake = "tsubasa-handshake-v1|" + hybrid

func (c *client) ech() ([]byte, error) {
	random := make([]byte, 46)
	if _, err := rand.Read(random); err != nil {
		return nil, err
	}
	size := 144 + 32*int(random[45]&3)
	nonce := random[33:45]
	plain := make([]byte, size-12-16)
	binary.BigEndian.PutUint64(plain, uint64(time.Now().Unix()))
	copy(plain[8:], []byte{1, 2, 1, 1, 2, 8})
	binary.LittleEndian.PutUint64(plain[14:], c.caps)
	aead := gcm(expand(c.psk, 32, handshake+"init|", c.public))
	outer := []byte{0, 0, 1, 0, 1, random[0], 0, 32}
	outer = append(outer, random[1:33]...)
	outer = binary.BigEndian.AppendUint16(outer, uint16(size))
	return aead.Seal(append(outer, nonce...), nonce, plain, bytes.Join([][]byte{c.public, c.ek}, nil)), nil
}

var errReply = errors.New("tsubasa: invalid hybrid reply")

func responseFields(plain []byte) (uint32, uint64, error) {
	now := uint64(time.Now().Unix())
	ts := binary.BigEndian.Uint64(plain)
	if ts < now-120 || ts > now+120 {
		return 0, 0, errors.New("tsubasa: stale hybrid reply")
	}
	id := binary.BigEndian.Uint32(plain[8:])
	if id == 0 {
		return 0, 0, errors.New("tsubasa: no common protocol version")
	}
	fields := cryptobyte.String(plain[12:])
	var version, capabilities bool
	var caps [8]byte
	for !fields.Empty() && fields[0] != 0 {
		var kind byte
		var value cryptobyte.String
		if !fields.ReadUint8(&kind) || !fields.ReadUint8LengthPrefixed(&value) {
			return 0, 0, errReply
		}
		switch kind {
		case 1:
			if version || len(value) != 1 || value[0] != 1 {
				return 0, 0, errReply
			}
			version = true
		case 2:
			if capabilities {
				return 0, 0, errReply
			}
			capabilities = true
			copy(caps[:], value)
		}
	}
	if !version {
		return 0, 0, errReply
	}
	return id, binary.LittleEndian.Uint64(caps[:]), nil
}

// An unauthenticated candidate is ignored until the genuine reply arrives.
func (c *client) finish(sh *serverHello, body []byte) (*Keys, error) {
	if len(body) < 12+28+16 {
		return nil, nil
	}
	transcript := bytes.Join([][]byte{c.public, sh.public}, nil)
	aead := gcm(expand(c.psk, 32, handshake+"reply|", transcript))
	plain, err := aead.Open(nil, body[:12], body[12:], bytes.Join([][]byte{sh.public, sh.ct}, nil))
	if err != nil {
		return nil, nil
	}
	id, peerCaps, err := responseFields(plain)
	if err != nil {
		return nil, err
	}
	peer, err := ecdh.X25519().NewPublicKey(sh.public)
	if err != nil {
		return nil, err
	}
	dh, err := c.private.ECDH(peer)
	if err != nil {
		return nil, err
	}
	shared, err := c.kem.Decapsulate(sh.ct)
	if err != nil {
		return nil, err
	}
	caps := c.caps&peerCaps | 1
	transcript = binary.LittleEndian.AppendUint64(append(transcript, 1), caps)
	chain := expand(hkdf.Extract(sha256.New, dh, c.psk), 32, "tsubasa chain v1|", transcript)
	prk := hkdf.Extract(sha256.New, shared, chain)
	h := sha256.Sum256(bytes.Join([][]byte{[]byte(hybrid), c.ek, sh.ct}, nil))
	return &Keys{ID: id, Caps: caps, Phase: 1,
		Send:    expand(prk, 32, "tsubasa key c2s pq v1|", h[:]),
		Receive: expand(prk, 32, "tsubasa key s2c pq v1|", h[:])}, nil
}
