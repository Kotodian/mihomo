package look

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/crypto/argon2"
)

// Lose the first flight so the server only sees the retried ClientHello.
type dropFlight struct {
	net.Conn
	left int
}

func (c *dropFlight) Write(p []byte) (int, error) {
	if c.left > 0 {
		c.left--
		return len(p), nil
	}
	return c.Conn.Write(p)
}

// The reference relay must forward DATA to a UDP echo server.
func TestReferenceEcho(t *testing.T) {
	addr := os.Getenv("TSUBASA_LOOK_ECHO")
	if addr == "" {
		t.Skip("set TSUBASA_LOOK_ECHO and TSUBASA_LOOK_PASSWORD to test a reference relay")
	}
	psk := argon2.IDKey([]byte(os.Getenv("TSUBASA_LOOK_PASSWORD")), append([]byte("tsubasa-psk-v1"), 0, 0), 3, 65536, 4, 32)
	for mode, network := range map[string]string{"tls": "tcp", "quic": "udp"} {
		t.Run(mode, func(t *testing.T) {
			raw, err := net.DialTimeout(network, addr, 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			if mode == "quic" {
				raw = &dropFlight{Conn: raw, left: 2}
			}
			c, k, err := Handshake(context.Background(), raw, mode, "example.com", psk, 25)
			if err != nil {
				t.Fatal(err)
			}
			if k.ID == 0 || k.Caps&1 == 0 || k.Phase != 1 || len(k.Send) != 32 || len(k.Receive) != 32 {
				t.Fatal("invalid negotiated session")
			}
			c.SetDeadline(time.Now().Add(2 * time.Second))
			p := binary.BigEndian.AppendUint32(nil, k.ID)
			p = binary.BigEndian.AppendUint64(p, 1<<63)
			nonce := append(make([]byte, 4), p[4:]...)
			body := gcm(k.Send).Seal(p, nonce, []byte{1, 0, 4, 0, 0, 0, 0, 1, 2, 3, 4}, p)
			if _, err = c.Write(body); err != nil {
				t.Fatal(err)
			}
			b := make([]byte, 65535)
			n, err := c.Read(b)
			if err != nil {
				t.Fatal(err)
			}
			copy(nonce[4:], b[4:12])
			frame, err := gcm(k.Receive).Open(nil, nonce, b[12:n], b[:12])
			if err != nil {
				t.Fatal(err)
			}
			if len(frame) < 11 || frame[0] != 1 || !bytes.Equal(frame[7:11], []byte{1, 2, 3, 4}) {
				t.Fatalf("unexpected echo %x", frame)
			}
		})
	}
}
