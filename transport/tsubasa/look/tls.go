package look

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
)

const maxRecord = 1<<14 + 256

func record(kind, minor byte, p []byte) []byte {
	return append([]byte{kind, 3, minor, byte(len(p) >> 8), byte(len(p))}, p...)
}

func writeFull(w io.Writer, p []byte) error {
	n, err := w.Write(p)
	if err == nil && n != len(p) {
		return io.ErrShortWrite
	}
	return err
}

func readRecord(r *bufio.Reader) (byte, []byte, error) {
	hdr, err := r.Peek(5)
	if err != nil {
		return 0, nil, err
	}
	size := int(binary.BigEndian.Uint16(hdr[3:]))
	if size == 0 || size > maxRecord || hdr[1] != 3 || hdr[2] != 3 {
		return 0, nil, errReply
	}
	data, err := r.Peek(5 + size)
	if err != nil {
		return 0, nil, err
	}
	kind, body := data[0], bytes.Clone(data[5:])
	r.Discard(len(data))
	return kind, body, nil
}

func (c *client) tls(hello []byte) (net.Conn, *Keys, error) {
	if err := writeFull(c, record(22, 1, hello)); err != nil {
		return nil, nil, err
	}
	r := bufio.NewReaderSize(c.Conn, 5+maxRecord)
	kind, data, err := readRecord(r)
	if err != nil {
		return nil, nil, err
	}
	sh := parseHello(data, c.sessionID)
	if kind != 22 || sh == nil {
		return nil, nil, errReply
	}
	var keys *Keys
	for i := 0; i < 8 && keys == nil; {
		kind, data, err = readRecord(r)
		if err != nil {
			return nil, nil, err
		}
		if kind == 20 && len(data) == 1 && data[0] == 1 {
			continue
		}
		if kind != 23 {
			return nil, nil, errReply
		}
		i++
		keys, err = c.finish(sh, data)
		if err != nil {
			return nil, nil, err
		}
	}
	if keys == nil {
		return nil, nil, errReply
	}
	fin := make([]byte, sh.finishedSize())
	if _, err = rand.Read(fin); err != nil {
		return nil, nil, err
	}
	if err = writeFull(c, append(record(20, 3, []byte{1}), record(23, 3, fin)...)); err != nil {
		return nil, nil, err
	}
	stream := func(dir string) cipher.Stream {
		key := expand(c.psk, 32, "tsubasa tls stream "+dir+"|", c.public, sh.public)
		return cipher.NewCTR(block(key), make([]byte, aes.BlockSize))
	}
	return &tlsConn{Conn: c.Conn, id: keys.ID, r: r, send: stream("c2s"), receive: stream("s2c")}, keys, nil
}

type tlsConn struct {
	net.Conn
	id              uint32
	r               *bufio.Reader
	send, receive   cipher.Stream
	readMu, writeMu sync.Mutex
	pending         []byte
	writeErr        error
}

func (c *tlsConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	for {
		if len(c.pending) >= 2 {
			size := int(binary.BigEndian.Uint16(c.pending))
			if len(c.pending) >= 2+size {
				frame := c.pending[2 : 2+size]
				c.pending = c.pending[2+size:]
				// The server's remaining flight may contain framed padding.
				if size < 28 || binary.BigEndian.Uint32(frame) != c.id {
					continue
				}
				return copyPacket(p, frame)
			}
		}
		kind, data, err := readRecord(c.r)
		if err != nil {
			return 0, err
		}
		if kind == 20 && len(data) == 1 && data[0] == 1 {
			continue
		}
		if kind != 23 {
			return 0, errors.New("tsubasa: unexpected TLS record")
		}
		c.receive.XORKeyStream(data, data)
		c.pending = append(c.pending, data...)
	}
}

func copyPacket(dst, src []byte) (int, error) {
	if len(dst) < len(src) {
		return 0, io.ErrShortBuffer
	}
	return copy(dst, src), nil
}

func (c *tlsConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	if len(p) > 65535 {
		return 0, io.ErrShortBuffer
	}
	data := append(binary.BigEndian.AppendUint16(nil, uint16(len(p))), p...)
	c.send.XORKeyStream(data, data)
	for len(data) > 0 {
		n := len(data)
		if n > 1<<14 {
			n = 1 << 14
		}
		if err := writeFull(c.Conn, record(23, 3, data[:n])); err != nil {
			// The peer may have received only a prefix of this encrypted stream.
			c.writeErr = err
			return 0, err
		}
		data = data[n:]
	}
	return len(p), nil
}
