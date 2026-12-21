package tsubasa

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/binary"
	"os"
	"testing"
	"time"

	"golang.org/x/crypto/hkdf"
)

func TestKEM(t *testing.T) {
	t.Run("reliable", func(t *testing.T) { testKEMExchange(t, true) })
	t.Run("loss", func(t *testing.T) { testKEMExchange(t, false) })
}

func testKEMExchange(t *testing.T, reliable bool) {
	chain := bytes.Repeat([]byte{42}, 32)
	client := &session{id: 7, chain: chain, tx: trafficAEAD(make([]byte, 32)), rx: trafficAEAD(chain)}
	server := &session{id: 7, chain: chain, tx: client.rx, rx: client.tx}
	keys := newDecoder(keyPieces)
	var requests, sources int
	var queue, parts [][]byte
	var upgraded *session
	var confirmed bool
	send := func(packet []byte) error {
		if binary.BigEndian.Uint64(packet[4:])&phaseBit != 0 {
			if upgraded == nil {
				t.Fatal("premature upgrade")
			}
			_, counter, frame, err := upgraded.open(packet)
			confirmed = counter == phaseBit && bytes.Equal(frame, []byte{3})
			return err
		}
		_, _, frame, err := server.open(packet)
		if err != nil {
			return err
		}
		if len(packet) < 128 || len(packet) > 280 {
			t.Fatal("bad KEM packet length")
		}
		// Lose the whole first flight, then all but two ciphertext sources.
		if !reliable && requests == 0 && frame[1] != 5 {
			return nil
		}
		switch frame[1] {
		case 1:
			sources++
			keys.addSource(int(frame[3]), frame[9:9+kemPiece])
		case 2:
			if reliable {
				t.Fatal("unexpected reliable repair")
			}
			keys.addRepair(binary.BigEndian.Uint32(frame[4:]), frame[9:9+kemPiece+2])
		case 5:
			requests++
			if reliable || int(frame[3]) != requests {
				t.Fatal("invalid request sequence")
			}
			if requests <= 3 && frame[2] == 0 {
				return nil
			}
			if requests > 4 || frame[2] != 2 {
				t.Fatalf("unexpected request %x", frame[:9])
			}
			for i := uint32(1); i <= 20; i++ {
				seed := i * 0x9e3779b9
				repair := encodeRepair(parts, seed)
				queue = append(queue, server.seal(0, kemSymbol(4, ciphertextPieces, 0, seed, repair)))
			}
			return nil
		default:
			t.Fatal("unexpected KEM kind")
		}
		if upgraded != nil || keys.rank != keyPieces {
			return nil
		}
		public := bytes.Join(keys.decode(), nil)[:mlkem.EncapsulationKeySize768]
		ek, err := mlkem.NewEncapsulationKey768(public)
		if err != nil {
			return err
		}
		shared, ciphertext := ek.Encapsulate()
		digest := sha256.Sum256(append(public, ciphertext...))
		prk := hkdf.Extract(sha256.New, shared, chain)
		upgraded = &session{id: 7, phase: phaseBit,
			rx: packetAEAD(prk, "tsubasa key c2s pq v1|", digest[:]),
			tx: packetAEAD(prk, "tsubasa key s2c pq v1|", digest[:]),
		}
		padded := make([]byte, ciphertextPieces*kemPiece)
		copy(padded, ciphertext)
		for i := 0; i < ciphertextPieces; i++ {
			piece := padded[i*kemPiece : (i+1)*kemPiece]
			parts = append(parts, piece)
			if reliable || i < 2 {
				queue = append(queue, server.seal(0, kemSymbol(3, ciphertextPieces, byte(i), 0, piece)))
			}
		}
		return nil
	}
	recv := func(time.Time) ([]byte, error) {
		if len(queue) == 0 {
			return nil, os.ErrDeadlineExceeded
		}
		packet := queue[0]
		queue = queue[1:]
		return packet, nil
	}
	if err := runKEM(context.Background(), client, reliable, send, recv); err != nil {
		t.Fatal(err)
	}
	if !confirmed || (reliable && sources != keyPieces) {
		t.Fatal("incomplete KEM exchange")
	}
	if _, _, _, err := client.open(upgraded.seal(0, []byte{3})); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := client.open(server.seal(0, []byte{kemFrame})); err == nil {
		t.Fatal("accepted obsolete keys")
	}
	if client.seal(0, []byte{kemFrame}) != nil {
		t.Fatal("sent KEM under new keys")
	}
}
