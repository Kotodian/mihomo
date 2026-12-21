package tsubasa

import (
	"encoding/binary"
	"time"
)

type sizing struct {
	low, high, largest int
	until              time.Time
	received           map[int]bool
}

func (c *Conn) overhead() int {
	switch {
	case c.client.cfg.Obfs:
		return 28 + 17
	case c.client.cfg.Look == "quic":
		return 28 + 9
	default:
		return 28
	}
}

func (s *sizing) pad(n int) int {
	if s.low != 0 && n >= s.low && n <= s.high && (s.largest == 0 || s.high < s.largest) {
		return s.high + 1
	}
	return n
}

var probeSizes = []int{128, 256, 320, 384, 448, 512, 576, 640, 768, 896, 1024, 1152, 1232, 1300, 1380, 1452}

func (c *Conn) calibrate() {
	req := []byte{4, 0, 0, 0, 1, byte(len(probeSizes))}
	for _, n := range probeSizes {
		req = binary.BigEndian.AppendUint16(req, uint16(n))
		req = append(req, 3)
	}
	c.mu.Lock()
	c.sizing.until = time.Now().Add(time.Second)
	c.sizing.received = make(map[int]bool)
	c.mu.Unlock()
	c.send(0, req, 0)
}

func (c *Conn) shape(id byte, f []byte) {
	if len(f) < 7 {
		return
	}
	switch f[0] {
	case 4:
		if f[5] > 32 || len(f) < 6+3*int(f[5]) {
			return
		}
		for i := 0; i < int(f[5]); i++ {
			off := 6 + 3*i
			n := int(binary.BigEndian.Uint16(f[off:]))
			if n < c.overhead()+7 || n > 1452 || f[off+2] > 8 {
				continue
			}
			probe := append([]byte{5}, f[1:5]...)
			probe = append(probe, f[off:off+2]...)
			for j := byte(0); j < f[off+2]; j++ {
				c.send(id, probe, n)
			}
		}
	case 5:
		n := int(binary.BigEndian.Uint16(f[5:]))
		c.mu.Lock()
		if c.sizing.received != nil && binary.BigEndian.Uint32(f[1:]) == 1 {
			c.sizing.received[n] = true
		}
		c.mu.Unlock()
	case 6:
		low, high, largest := int(binary.BigEndian.Uint16(f[1:])), int(binary.BigEndian.Uint16(f[3:])), int(binary.BigEndian.Uint16(f[5:]))
		if low > high || (largest != 0 && largest < 128) {
			return
		}
		if largest == 0 || largest > 1452 {
			largest = 1452
		}
		if high >= largest && low > 0 {
			largest = low - 1
		}
		if largest < 64+c.overhead() {
			return
		}
		c.mu.Lock()
		c.sizing.low, c.sizing.high, c.sizing.largest = low, high, largest
		c.mux.SetMaxPayload(largest - c.overhead())
		c.mu.Unlock()
	}
}

func (c *Conn) finishCalibration(now time.Time) {
	c.mu.Lock()
	got := c.sizing.received
	if got == nil || now.Before(c.sizing.until) {
		c.mu.Unlock()
		return
	}
	c.sizing.received = nil
	c.mu.Unlock()
	// Describe the longest gap bounded by two sizes that arrived.
	var low, high, largest int
	gap := false
	for _, n := range probeSizes {
		if !got[n] {
			gap = true
			continue
		}
		if gap && largest != 0 && n-largest-2 > high-low {
			low, high = largest+1, n-1
		}
		gap = false
		largest = n
	}
	if largest == 0 {
		return
	}
	frame := []byte{6}
	for _, n := range []int{low, high, largest} {
		frame = binary.BigEndian.AppendUint16(frame, uint16(n))
	}
	c.send(0, frame, 0)
}
