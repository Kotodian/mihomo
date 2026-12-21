package tsubasa

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net"
	"time"

	"github.com/metacubex/randv2"
	"golang.org/x/crypto/hkdf"
)

const (
	kemPiece         = 89
	keyPieces        = (mlkem.EncapsulationKeySize768 + kemPiece - 1) / kemPiece
	ciphertextPieces = (mlkem.CiphertextSize768 + kemPiece - 1) / kemPiece
)

func kemSymbol(kind, n, index byte, seed uint32, data []byte) []byte {
	frame := make([]byte, handshakeSize()-28)
	frame[0], frame[1], frame[2], frame[3] = kemFrame, kind, n, index
	binary.BigEndian.PutUint32(frame[4:], seed)
	frame[8] = byte(len(data))
	copy(frame[9:], data)
	return frame
}

func addCiphertext(d *decoder, frame []byte) {
	if len(frame) < 9 || frame[0] != kemFrame || frame[2] != ciphertextPieces || int(frame[8]) > len(frame)-9 {
		return
	}
	data := frame[9 : 9+int(frame[8])]
	switch frame[1] {
	case 3:
		if len(data) == kemPiece && frame[3] < ciphertextPieces {
			d.addSource(int(frame[3]), data)
		}
	case 4:
		if len(data) == kemPiece+2 {
			d.addRepair(binary.BigEndian.Uint32(frame[4:]), data)
		}
	}
}

func (s *session) upgrade(private *mlkem.DecapsulationKey768, public []byte, pieces [][]byte) error {
	for _, piece := range pieces {
		if len(piece) != kemPiece {
			return errors.New("tsubasa: invalid KEM symbol")
		}
	}
	ciphertext := bytes.Join(pieces, nil)[:mlkem.CiphertextSize768]
	secret, err := private.Decapsulate(ciphertext)
	if err != nil {
		return err
	}
	prk := hkdf.Extract(sha256.New, secret, s.chain)
	digest := sha256.Sum256(append(public, ciphertext...))
	// Discard the handshake keys and all per-path state before the first phase-one packet.
	*s = session{id: s.id, caps: s.caps, phase: phaseBit,
		tx: packetAEAD(prk, "tsubasa key c2s pq v1|", digest[:]),
		rx: packetAEAD(prk, "tsubasa key s2c pq v1|", digest[:]),
	}
	return nil
}

func runKEM(ctx context.Context, s *session, reliable bool, send func([]byte) error, recv func(time.Time) ([]byte, error)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.chain == nil {
		return send(s.seal(0, []byte{3}))
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	private, err := mlkem.GenerateKey768()
	if err != nil {
		return err
	}
	public := private.EncapsulationKey().Bytes()
	padded := make([]byte, keyPieces*kemPiece)
	copy(padded, public)
	sources := make([][]byte, keyPieces)
	transmit := func(frame []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return send(s.seal(0, frame))
	}
	for i := range sources {
		sources[i] = padded[i*kemPiece : (i+1)*kemPiece]
		if err := transmit(kemSymbol(1, keyPieces, byte(i), 0, sources[i])); err != nil {
			return err
		}
	}
	repairs := func() error {
		count := keyPieces + randv2.IntN(5)
		for i := 0; i < count; i++ {
			// Consecutive seeds yield dependent rows with the wire xorshift.
			seed := randv2.Uint32()
			if err := transmit(kemSymbol(2, keyPieces, 0, seed, encodeRepair(sources, seed))); err != nil {
				return err
			}
		}
		return nil
	}
	if !reliable {
		if err := repairs(); err != nil {
			return err
		}
	}
	d := newDecoder(ciphertextPieces)
	var request byte
	retry := time.Now().Add(250 * time.Millisecond)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !time.Now().Before(deadline) {
			return context.DeadlineExceeded
		}
		until := deadline
		if !reliable && retry.Before(until) {
			until = retry
		}
		packet, err := recv(until)
		if err == nil {
			_, _, frame, openErr := s.open(packet)
			if openErr == nil {
				addCiphertext(d, frame)
				if pieces := d.decode(); pieces != nil {
					if err := s.upgrade(private, public, pieces); err != nil {
						return err
					}
					return transmit([]byte{3})
				}
			}
			if reliable || time.Now().Before(retry) {
				continue
			}
		} else {
			var timeout net.Error
			if reliable || !errors.As(err, &timeout) || !timeout.Timeout() {
				return err
			}
		}
		request++
		if err := transmit(kemSymbol(5, byte(d.rank), request, 0, nil)); err != nil {
			return err
		}
		if d.rank == 0 {
			if err := repairs(); err != nil {
				return err
			}
		}
		retry = time.Now().Add(250 * time.Millisecond)
	}
}
