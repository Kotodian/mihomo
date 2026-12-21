package tsubasa

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

func obfsXOR(psk, nonce, dst, src []byte) {
	key := sha256.Sum256(append([]byte("tsubasa-obfs-v1\x00"), psk...))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		panic(err)
	}
	var iv [aes.BlockSize]byte
	copy(iv[:], nonce)
	cipher.NewCTR(block, iv[:]).XORKeyStream(dst, src)
}

func wrapObfs(psk, packet []byte, tlsPrefix bool) []byte {
	out := make([]byte, 17+len(packet))
	if _, err := rand.Read(out[:17]); err != nil {
		panic(err)
	}
	if tlsPrefix {
		copy(out, []byte{0x17, 3, 3})
		binary.BigEndian.PutUint16(out[3:], uint16(len(out)-5))
	}
	obfsXOR(psk, out[5:17], out[17:], packet)
	return out
}

func unwrapObfs(psk, packet []byte) ([]byte, error) {
	if len(packet) < 17 {
		return nil, errors.New("tsubasa: short obfuscated packet")
	}
	out := make([]byte, len(packet)-17)
	obfsXOR(psk, packet[5:17], out, packet[17:])
	return out, nil
}
