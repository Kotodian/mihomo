package look

import (
	"bufio"
	"bytes"
	"context"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestCancelHandshake(t *testing.T) {
	for _, mode := range []string{"tls", "quic"} {
		t.Run(mode, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				_, _, err := Handshake(ctx, a, mode, "example.com", make([]byte, 32), 1)
				done <- err
			}()
			b.SetReadDeadline(time.Now().Add(time.Second))
			if _, err := b.Read(make([]byte, 4096)); err != nil {
				t.Fatal(err)
			}
			cancel()
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("got %v", err)
				}
			case <-time.After(time.Second):
				t.Fatal("cancellation failed to unblock handshake")
			}
		})
	}
}

type capture struct {
	net.Conn
	packets [][]byte
}

func (c *capture) Write(b []byte) (int, error) {
	c.packets = append(c.packets, bytes.Clone(b))
	return len(b), nil
}

func TestInitialRetry(t *testing.T) {
	capture := new(capture)
	id := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	f := flight{client: &client{Conn: capture}, send: initialSecrets(id, "client"), id: id, next: 1}
	hello := bytes.Repeat([]byte{7}, 1800)
	for i := 0; i < 2; i++ {
		if err := f.sendHello(hello); err != nil {
			t.Fatal(err)
		}
	}
	if len(capture.packets) != 4 {
		t.Fatal("expected two two-packet flights")
	}
	for i, p := range capture.packets {
		if len(p) != 1250 || !bytes.Equal(id, p[6:14]) {
			t.Fatal("bad Initial header")
		}
		const offset = 18
		if applyMask(f.send.hp, p, offset, true) != 1 || p[offset] != byte(i+1) {
			t.Fatal("wrong packet number")
		}
		plain, err := f.send.aead.Open(nil, f.send.nonce(uint32(i+1)), p[offset+1:], p[:offset+1])
		if err != nil {
			t.Fatal(err)
		}
		if i%2 == 0 && !bytes.Equal(cryptoFrames(plain), hello[:1150]) {
			t.Fatal("retry changed ClientHello")
		}
	}
}

func TestShortHeaderPath(t *testing.T) {
	raw := new(capture)
	c := WrapPath(raw, make([]byte, 32), 7)
	packet := make([]byte, 42)
	binary.BigEndian.PutUint32(packet, 7)
	for _, path := range []byte{0x81, 1, 2} {
		packet[4] = path
		if n, err := c.Write(packet); n != len(packet) || err != nil {
			t.Fatal(n, err)
		}
	}
	first, second, third := raw.packets[0], raw.packets[1], raw.packets[2]
	if len(first) != len(packet)+9 || first[0]&0xc0 != 0x40 || !bytes.Equal(first[1:9], second[1:9]) || bytes.Equal(second[1:9], third[1:9]) {
		t.Fatal("connection ID must depend on path and ignore phase")
	}
}

func TestTLSRecordBoundaries(t *testing.T) {
	stream := func() cipher.Stream { return cipher.NewCTR(block(make([]byte, 32)), make([]byte, 16)) }
	packet := bytes.Repeat([]byte{0x55}, 65535)
	id := binary.BigEndian.Uint32(packet)
	raw := new(capture)
	writer := tlsConn{Conn: raw, send: stream(), id: id}
	if n, err := writer.Write(packet); n != len(packet) || err != nil {
		t.Fatal(n, err)
	}
	if len(raw.packets) != 5 {
		t.Fatal("expected five application records")
	}
	var wire bytes.Buffer
	for _, p := range raw.packets {
		wire.Write(p)
	}
	// Split a length prefix across two records and coalesce multiple messages.
	small := packet[:64]
	framed := append([]byte{0, 0, 0, 64}, small...)
	framed = append(framed, append([]byte{0, 64}, small...)...)
	writer.send.XORKeyStream(framed, framed)
	wire.Write(record(23, 3, framed[:3]))
	wire.Write(record(23, 3, framed[3:]))
	reader := tlsConn{r: bufio.NewReaderSize(&wire, 5+maxRecord), receive: stream(), id: id}
	dst := make([]byte, 65535)
	if n, err := reader.Read(dst); err != nil || !bytes.Equal(dst[:n], packet) {
		t.Fatal(n, err)
	}
	if _, err := reader.Read(dst[:1]); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatal(err)
	}
	if n, err := reader.Read(dst); err != nil || !bytes.Equal(dst[:n], small) {
		t.Fatal(n, err)
	}
}

func TestReplyFields(t *testing.T) {
	plain := binary.BigEndian.AppendUint64(nil, uint64(time.Now().Unix()))
	plain = binary.BigEndian.AppendUint32(plain, 5)
	plain = append(plain, 99, 1, 0, 1, 1, 1, 2, 2, 9, 1, 0)
	id, caps, err := responseFields(plain)
	if err != nil || id != 5 || caps != 265 {
		t.Fatal(id, caps, err)
	}
	for _, invalid := range [][]byte{plain[:15], plain[:21], make([]byte, 32)} {
		if _, _, err := responseFields(invalid); err == nil {
			t.Fatal("accepted invalid reply")
		}
	}
}
