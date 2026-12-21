package tsubasa

import (
	"context"
	"encoding/binary"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/metacubex/mihomo/transport/tsubasa/look"
)

type path struct {
	*wire
	writer                         sync.Mutex
	sent, received, bytes, highest uint64
	arrived, lastReport            time.Time
	pending                        bool
	reportCount, reportNumber      uint64
	loss                           float64
}

func (p *path) record(counter uint64, n int, kind byte, now time.Time) {
	p.received++
	p.bytes += uint64(n)
	if counter >= p.highest {
		p.highest = counter
		p.arrived = now
	}
	if kind != 10 {
		p.pending = true
	}
}

func (p *path) report(id byte, now time.Time) []byte {
	p.pending = false
	b := []byte{10, id}
	for _, v := range []uint64{p.highest, p.received, p.bytes, uint64(p.arrived.UnixMicro())} {
		b = binary.BigEndian.AppendUint64(b, v)
	}
	return binary.BigEndian.AppendUint32(b, uint32(now.Sub(p.arrived).Microseconds()))
}

func (c *Conn) ack(id byte, p *path, b []byte, now time.Time) {
	if len(b) < 38 || b[1] != id {
		return
	}
	count := binary.BigEndian.Uint64(b[10:])
	number := binary.BigEndian.Uint64(b[2:]) & (numberLimit - 1)
	c.mu.Lock()
	defer c.mu.Unlock()
	if count <= p.reportCount || number < p.reportNumber {
		return
	}
	if p.reportCount > 0 && number > p.reportNumber {
		ratio := float64(count-p.reportCount) / float64(number-p.reportNumber)
		if ratio > 1 {
			ratio = 1
		}
		p.loss = 0.8*p.loss + 0.2*(1-ratio)
	}
	p.reportCount = count
	p.reportNumber = number
	p.lastReport = now
}

// Prefer paths delivering recent reports, sharing traffic across similar paths.
func (c *Conn) choosePath() int {
	best := -1
	var score float64
	for i, p := range c.paths {
		if p == nil {
			continue
		}
		cost := p.loss
		if time.Since(p.lastReport) > 3*time.Second {
			cost++
		}
		if best < 0 || cost < score-0.02 || cost <= score+0.02 && p.sent < c.paths[best].sent {
			best, score = i, cost
		}
	}
	return best
}

func (c *Conn) discover(b []byte) {
	if len(b) < 2 || b[1] == 0 || b[1] > 64 || len(b) < 2+2*int(b[1]) || c.client.cfg.Paths < 2 {
		return
	}
	host, _, _ := net.SplitHostPort(c.client.cfg.Server)
	var servers []string
	for i := 0; i < int(b[1]); i++ {
		port := binary.BigEndian.Uint16(b[2+2*i:])
		if port != 0 {
			servers = append(servers, net.JoinHostPort(host, strconv.Itoa(int(port))))
		}
	}
	if len(servers) > 0 {
		c.openPaths(servers)
	}
}

func (c *Conn) openPaths(servers []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := 1; i < c.client.cfg.Paths; i++ {
		if c.paths[i] != nil || c.dialing[i] {
			continue
		}
		c.dialing[i] = true
		go c.dialPath(byte(i), servers[i%len(servers)])
	}
}

func (c *Conn) dialPath(id byte, addr string) {
	ctx, cancel := context.WithTimeout(c.ctx, 5*time.Second)
	defer cancel()
	raw, err := c.client.cfg.DialContext(ctx, "udp", addr)
	c.mu.Lock()
	c.dialing[id] = false
	if err != nil {
		c.mu.Unlock()
		return
	}
	if ctx.Err() != nil {
		c.mu.Unlock()
		raw.Close()
		return
	}
	if c.client.cfg.Look == "quic" {
		raw = look.WrapPath(raw, c.client.psk, c.session.id)
	}
	p := &path{wire: c.client.wire(raw)}
	c.paths[id] = p
	c.mu.Unlock()
	go c.readLoop(id, p)
	c.send(id, []byte{3}, 0)
}

func (c *Conn) maintain() {
	cfg := c.client.cfg
	if cfg.Paths > 1 {
		c.send(0, []byte{16, 0, byte(cfg.Paths)}, 0)
	}
	if cfg.Calibrate {
		c.calibrate()
	}
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	lastPing := time.Now()
	lastOpen := lastPing
	for {
		select {
		case <-c.mux.Done():
			c.Close()
			return
		case <-c.ctx.Done():
			return
		case now := <-tick.C:
			c.mu.Lock()
			idle := now.Sub(c.lastRead)
			paths := c.paths
			c.mu.Unlock()
			if idle > 3*cfg.Keepalive+5*time.Second {
				c.Close()
				return
			}
			if cfg.Paths > 1 && now.Sub(lastOpen) >= time.Second {
				c.openPaths([]string{cfg.Server})
				lastOpen = now
			}
			ping := now.Sub(lastPing) >= cfg.Keepalive || cfg.Paths > 1 && now.Sub(lastPing) >= time.Second
			for i, p := range paths {
				if p == nil {
					continue
				}
				id := byte(i)
				var report []byte
				c.mu.Lock()
				if p.pending && !cfg.reliable() {
					report = p.report(id, time.Now())
				}
				c.mu.Unlock()
				if report != nil {
					c.send(id, report, 0)
				}
				if ping {
					c.send(id, []byte{3}, 0)
				}
			}
			if ping {
				lastPing = now
			}
			if cfg.Calibrate {
				c.finishCalibration(now)
			}
		}
	}
}
