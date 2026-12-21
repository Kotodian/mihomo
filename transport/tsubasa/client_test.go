package tsubasa

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

type shortWriter struct{ net.Conn }

func (w shortWriter) Write(b []byte) (int, error) {
	if len(b) > 3 {
		b = b[:3]
	}
	return w.Conn.Write(b)
}

func TestStreamRecords(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	a.SetDeadline(time.Now().Add(time.Second))
	b.SetDeadline(time.Now().Add(time.Second))
	sender := wire{Conn: shortWriter{a}, framed: true}
	reader := wire{Conn: b, framed: true}
	result := make(chan error, 1)
	go func() { result <- sender.send([]byte("fragmented record")) }()
	record, err := reader.read(make([]byte, 64))
	if err != nil || string(record) != "fragmented record" {
		t.Fatalf("record %q, %v", record, err)
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	go func() { a.Write([]byte{0, 4, 1}); a.Close() }()
	if _, err = reader.read(make([]byte, 64)); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated record: %v", err)
	}
}

func TestCancelHandshakeRead(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	c := New(Config{Server: "test:1", Password: "test", DialContext: func(context.Context, string, string) (net.Conn, error) { return a, nil }})
	c.psk = make([]byte, 32)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() { _, err := c.Connect(ctx); result <- err }()
	b.SetDeadline(time.Now().Add(time.Second))
	if _, err := b.Read(make([]byte, 512)); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("handshake did not stop")
	}
}

// Run with a stream-enabled reference relay and a TCP/UDP echo destination.
func TestNativeReference(t *testing.T) {
	server := os.Getenv("TSUBASA_SERVER")
	target := os.Getenv("TSUBASA_ECHO")
	if server == "" || target == "" {
		t.Skip("set TSUBASA_SERVER, TSUBASA_PASSWORD and TSUBASA_ECHO")
	}
	client := New(Config{Server: server, Password: os.Getenv("TSUBASA_PASSWORD"), UDPOverStream: true, Paths: 3, Calibrate: true})
	for i := 0; i < 2; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		link, err := client.Connect(ctx)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		exerciseEcho(t, link, target)
		link.Close()
	}
}

func exerciseEcho(t *testing.T, link *Conn, target string) {
	t.Helper()
	defer link.Close()
	tcp, err := link.OpenStream(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	tcp.SetDeadline(time.Now().Add(5 * time.Second))
	payload := bytes.Repeat([]byte("stream-echo"), 8192)
	if _, err = tcp.Write(payload); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(payload))
	if _, err = io.ReadFull(tcp, buf); err != nil || !bytes.Equal(buf, payload) {
		t.Fatalf("TCP echo: %v", err)
	}
	udp, err := link.OpenUDP(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	udp.SetDeadline(time.Now().Add(3 * time.Second))
	addr, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = udp.WriteTo(payload[:1200], addr); err != nil {
		t.Fatal(err)
	}
	n, _, err := udp.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], payload[:1200]) {
		t.Fatalf("UDP echo %d: %v", n, err)
	}
}
