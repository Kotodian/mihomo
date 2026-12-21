package tsubasa

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"encoding/binary"
	"encoding/hex"
	"sync"
	"testing"
)

func wireHex(t *testing.T, encoded string) []byte {
	t.Helper()
	data, err := hex.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// Generated independently using Python cryptography, with the server's
// private key equal to the reversed bytes of the client's private key.
func TestHandshakeVector(t *testing.T) {
	psk := wireHex(t, "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	key, err := ecdh.X25519().NewPrivateKey(psk)
	if err != nil {
		t.Fatal(err)
	}
	h := hello{private: key, psk: psk, caps: 9}
	reply := wireHex(t, "87968c1c1642bd0600f6ad869b88f92c9623d0dfc44f01deffe21c9add3dca5f000102030405060708090a0b3ad3d08eee4d95d730ef39066756ca949dc3652bfd140cce0db92ff23fc36af940a21a6b1327286cfc252426e61e91ca2f1fb7675d68cf962f50ef6444799c10db69b5b9cb6314fe816729888e5138f67297b544")
	s, err := h.finish(reply)
	if err != nil {
		t.Fatal(err)
	}
	if s.id != 1234 || s.caps != 9 || !bytes.Equal(s.chain, wireHex(t, "96d70c13754f8a7863fd97339ed30803ba23513d514e39a33536e086dbbef911")) {
		t.Fatal("incorrect session transcript")
	}
	reply[50] ^= 1
	if _, err := h.finish(reply); err == nil {
		t.Fatal("accepted corrupt reply")
	}
	if s.seal(0, []byte{3}) != nil {
		t.Fatal("sent data before KEM")
	}
	if got := s.seal(0, []byte{14, 1}); !bytes.Equal(got, wireHex(t, "000004d200000000000000009c1e02a6720629b65b68177d15b8c7ef738d")) {
		t.Fatalf("client packet %x", got)
	}
	_, _, frame, err := s.open(wireHex(t, "000004d200000000000000003716fa277d0eac4873038021bd3297f9ca67"))
	if err != nil || !bytes.Equal(frame, []byte{14, 1}) {
		t.Fatal("server packet", err)
	}
}

func TestHelloAndObfs(t *testing.T) {
	psk := wireHex(t, "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	_, pkt, err := newHello(psk, 1)
	if err != nil || len(pkt) < 128 || len(pkt) > 280 || binary.BigEndian.Uint32(pkt) != 0 {
		t.Fatal("invalid hello", err)
	}
	public := pkt[4:36]
	plain, err := packetAEAD(psk, handshakeLabel, public).Open(nil, pkt[36:48], pkt[48:], public)
	if err != nil || !bytes.Equal(plain[8:22], []byte{1, 2, 1, 1, 2, 8, 1, 0, 0, 0, 0, 0, 0, 0}) {
		t.Fatal("invalid hello fields", err)
	}
	raw := wireHex(t, "170303002c000102030405060708090a0b79837a0631d60550bb14cc641b62a88111faab5b389c346d87d5c06e46a6fc98")
	if got, err := unwrapObfs(psk, raw); err != nil || !bytes.Equal(got, psk) {
		t.Fatal("obfs vector", err)
	}
	for _, tls := range []bool{true, false} {
		wrapped := wrapObfs(psk, pkt, tls)
		if tls && (!bytes.Equal(wrapped[:3], raw[:3]) || int(binary.BigEndian.Uint16(wrapped[3:])) != len(pkt)+12) {
			t.Fatal("bad record prefix")
		}
		got, err := unwrapObfs(psk, wrapped)
		if err != nil || !bytes.Equal(got, pkt) {
			t.Fatal("obfs round trip", err)
		}
	}
}

func TestSessionReplay(t *testing.T) {
	key := make([]byte, 32)
	s, err := sessionFromLook(1, key, key, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	first := s.seal(0, []byte{3})
	second := s.seal(0, []byte{3})
	forged := bytes.Clone(first)
	forged[11] = 255
	forged[9] = 1
	if _, _, _, err := s.open(forged); err == nil {
		t.Fatal("accepted forgery")
	}
	for _, packet := range [][]byte{second, first, s.seal(1, []byte{3})} {
		if _, _, _, err := s.open(packet); err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := s.open(packet); err == nil {
			t.Fatal("accepted replay")
		}
	}
	old := s.seal(0, []byte{3})
	s.next[0] += 8128
	if _, _, _, err := s.open(s.seal(0, []byte{3})); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := s.open(old); err == nil {
		t.Fatal("accepted stale counter")
	}
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			path, counter, _, err := s.open(s.seal(15, []byte{3}))
			if err != nil || path != 15 || counter>>56 != 0x8f {
				t.Error("concurrent packet", err)
			}
		}()
	}
	wg.Wait()
}

func TestNoKEM(t *testing.T) {
	key := make([]byte, 32)
	s, err := sessionFromLook(1, key, key, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	sent := false
	err = runKEM(context.Background(), s, false, func(pkt []byte) error {
		_, counter, frame, err := s.open(pkt)
		sent = counter == 0 && bytes.Equal(frame, []byte{3})
		return err
	}, nil)
	if err != nil || !sent {
		t.Fatal("missing keepalive", err)
	}
}
