package stream

import (
	"bytes"
	"encoding/binary"
	"errors"
	"sort"
	"time"
)

type receiver struct {
	rateStart, fastUntil    time.Time
	rateBytes               uint64
	ackID                   uint64
	ackEvery, unreported    int
	ackDelay                time.Duration
	ackAt                   time.Time
	base, next, high, total uint64
	settled, missing, ahead uint64
	pending                 map[uint64]int
	rebuilt                 map[uint64]bool
	reorder                 time.Duration
	settleAt, repeatAt      time.Time
	repeats                 int
	at                      time.Time
	dirty                   bool
	received                map[uint64]bool
	groups                  map[uint64]*group
	held                    int
}

func (m *Mux) Receive(frame []byte) {
	if len(frame) < header || frame[0] != 15 || !bytes.Equal(frame[3:header], m.token[:]) {
		return
	}
	n := int(binary.BigEndian.Uint16(frame[1:]))
	if n == 0 || n > len(frame)-header {
		return
	}
	p, ok := decode(frame[header : header+n])
	if !ok {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return
	}
	if p.expired {
		m.stop(errors.New("tsubasa: stream session expired"))
		return
	}
	now := time.Now()
	if p.observed > 0 {
		m.loss.hint(p.lost, p.observed)
	}
	if p.ack != nil {
		m.acknowledge(p.ack, now)
	}
	if m.err != nil || p.number-p.base >= 65536 {
		return
	}
	select {
	case <-m.ready:
	default:
		close(m.ready)
	}
	m.lastActivity = now
	if p.number == 0 {
		return
	}
	r := &m.rx
	r.advance(p.base)
	r.unreported++
	if r.unreported >= r.ackEvery || p.number < r.settled || p.number == 1 {
		r.dirty = true
	} else if r.ackAt.IsZero() {
		r.ackAt = now.Add(r.ackDelay)
	}
	m.signal()
	if r.rebuilt[p.number] {
		delete(r.rebuilt, p.number)
		r.arrive(p.number, n, now)
		return
	}
	if p.number < r.base || r.received[p.number] {
		return
	}
	if r.held >= 64<<20 {
		m.stop(errors.New("tsubasa: repair buffer exhausted"))
		return
	}
	r.arrive(p.number, n, now)
	r.received[p.number] = true
	for _, f := range p.items {
		switch f.kind {
		case member, repair:
			first := f.id
			if f.kind == member {
				first = p.number - f.offset
			}
			if first < r.base {
				continue
			}
			g := r.groups[first]
			if g == nil {
				g = &group{first: first, sources: make(map[uint64][]byte)}
				r.groups[first] = g
			}
			before := g.size
			recovered := g.add(f, p.raw)
			r.held += g.size - before
			for _, q := range recovered {
				if !r.received[q.number] {
					r.received[q.number] = true
					if r.rebuilt == nil {
						r.rebuilt = make(map[uint64]bool)
					}
					r.rebuilt[q.number] = true
					r.repeats = 2
					r.dirty = true
					for _, part := range q.items {
						m.apply(part)
					}
				}
			}
		default:
			m.apply(f)
		}
	}
	for r.received[r.next] {
		r.next++
	}
	m.changed.Broadcast()
}

func (m *Mux) apply(f item) {
	s := m.channels[f.id]
	switch f.kind {
	case frequency:
		if f.id > m.rx.ackID {
			m.rx.ackID = f.id
			m.rx.ackEvery = int(min(8, max(1, f.count)))
			m.rx.ackDelay = time.Duration(min(f.offset, 5000)) * time.Microsecond
		}
	case windows:
		m.initial = f.id
		if !m.limit.explicit {
			m.limit.max = f.offset
		}
		for _, ch := range m.channels {
			if !ch.limit.explicit {
				ch.limit.max = f.id
			}
		}
	case credit:
		if f.id == 0 {
			m.limit.update(f.offset)
		} else if s != nil {
			s.limit.update(f.offset)
		}
	case reset:
		if s != nil {
			s.abort(ErrReset)
		}
	case data:
		if s != nil {
			s.ingest(f)
			// A gap may block Read until repairs arrive. Give the sender room
			// as soon as the wire rate shows the initial window is too small.
			if s.err == nil && !s.fin && s.readWindow == initialReadWindow && m.lastActivity.Before(m.rx.fastUntil) {
				s.updateCredit(m.lastActivity)
			}
		} else if f.id%2 == 1 && f.id < m.lastID {
			m.release(uint64(len(f.body)))
		}
	case datagram:
		if s != nil && s.udp {
			if len(s.messages) == 64 {
				s.messages[0] = nil
				s.messages = s.messages[1:]
			}
			s.messages = append(s.messages, bytes.Clone(f.body))
		}
	}
}

func (r *receiver) advance(base uint64) {
	if base <= r.base {
		return
	}
	if base-r.base >= 65536 {
		r.received = make(map[uint64]bool)
		clear(r.rebuilt)
	} else {
		for i := r.base; i < base; i++ {
			delete(r.received, i)
			delete(r.rebuilt, i)
		}
	}
	for first, g := range r.groups {
		if first < base {
			r.held -= g.size
			delete(r.groups, first)
		}
	}
	r.base = base
	if r.next < base {
		r.next = base
	}
}

// Keep physical arrivals separate from reconstructed members. In particular,
// a member rebuilt before its original arrives only contributes bytes once.
func (r *receiver) arrive(pn uint64, size int, now time.Time) {
	if r.settled == 0 {
		r.settled = 1
		r.pending = make(map[uint64]int)
	}
	r.total += uint64(size)
	if elapsed := now.Sub(r.rateStart); elapsed >= 50*time.Millisecond {
		// Measure wire delivery before reassembly. A missing member can hold
		// up the reader for several RTTs even on a high-capacity path.
		if float64(r.total-r.rateBytes) >= elapsed.Seconds()*(4*initialReadWindow) {
			r.fastUntil = now.Add(5 * time.Second)
		}
		r.rateStart, r.rateBytes = now, r.total
	}
	if pn > r.high {
		r.high, r.at = pn, now
		if pn%512 == 0 {
			r.reorder /= 2
		}
	} else {
		r.reorder = min(100*time.Millisecond, max(r.reorder, now.Sub(r.at)))
	}
	if pn < r.settled {
		if r.missing > 0 {
			r.missing--
		}
		return
	}
	r.pending[pn] = size
	r.ahead += uint64(size)
	for r.pending[r.settled] != 0 {
		r.ahead -= uint64(r.pending[r.settled])
		delete(r.pending, r.settled)
		r.settled++
	}
	if r.settled > r.high {
		r.settleAt = time.Time{}
	} else if r.settleAt.IsZero() {
		r.settleAt = now.Add(r.reorder)
	}
	if r.high+1-r.settled > 4096 {
		r.settleAt = now
	}
	r.tick(now)
}

func (r *receiver) tick(now time.Time) {
	if !r.settleAt.IsZero() && !now.Before(r.settleAt) {
		r.missing += r.high + 1 - r.settled - uint64(len(r.pending))
		clear(r.pending)
		r.ahead, r.settled = 0, r.high+1
		r.settleAt = time.Time{}
		r.dirty = true
	}
	if !r.ackAt.IsZero() && !now.Before(r.ackAt) || !r.repeatAt.IsZero() && !now.Before(r.repeatAt) {
		r.dirty = true
	}
}

func (r *receiver) report(now time.Time, budget int) []byte {
	r.dirty = false
	r.ackAt = time.Time{}
	r.unreported = 0
	r.repeatAt = time.Time{}
	if r.repeats > 0 {
		r.repeats--
		r.repeatAt = now.Add(2 * time.Millisecond)
	}
	b := numbers([]byte{tally}, r.high, uint64(now.Sub(r.at).Microseconds()), r.high+1-r.settled, r.high+1-r.next, r.missing, r.total, r.ahead)
	keys := make([]uint64, 0, len(r.groups))
	for first := range r.groups {
		keys = append(keys, first)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	for len(keys) > 1 && keys[1] <= r.next {
		keys = keys[1:]
	}
	pos := len(b)
	b = append(b, 0)
	var prev uint64
	for i, first := range keys {
		g := r.groups[first]
		delta := first - prev
		if i == 0 {
			delta = r.high - first
		}
		start := len(b)
		b = numbers(b, delta)
		if g.done {
			b = append(b, 0)
		} else {
			b = numbers(b, uint64(len(g.sources))+1, uint64(len(g.rows)))
		}
		if i >= maxReportGroups || len(b)+3 > budget {
			b = b[:start]
			b[pos] |= 1
			break
		}
		b[pos] += 2
		prev = first
	}
	return append(numbers([]byte{0}, uint64(len(b))), b...)
}
