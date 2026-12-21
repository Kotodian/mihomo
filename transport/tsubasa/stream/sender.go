package stream

import (
	"errors"
	"sort"
	"time"
)

// The send window accounts for wire bytes until settlement. The coding
// window independently retains sources until their stripe is complete.
type sender struct {
	frequencyID, ackEvery, ackMicros uint64
	cc                               bbr
	loss                             lossEstimator
	last, front                      uint64
	flight                           map[uint64]sentPacket
	listed                           int
	peer                             receipt
	firstSend, deliveredAt           time.Time
	stripes                          []*stripe
	current                          *stripe
	quiet, probe, wakeup, paceAt     time.Time
	backoff                          int
	probePing                        bool
}

func earlier(a, b time.Time) time.Time {
	if a.IsZero() || !b.IsZero() && b.Before(a) {
		return b
	}
	return a
}

func (s *sender) inFlight() int {
	return s.listed - int(min(uint64(s.listed), s.peer.ahead))
}

func (s *sender) base() uint64 {
	if len(s.stripes) > 0 {
		return s.stripes[0].first
	}
	return s.last + 1
}

func (s *sender) prune() {
	kept := s.stripes[:0]
	for _, g := range s.stripes {
		if g.done {
			g.sources, g.numbers = nil, nil
			continue
		}
		kept = append(kept, g)
	}
	clear(s.stripes[len(kept):])
	s.stripes = kept
}

func (s *sender) closeStripe(tail bool) {
	g := s.current
	if g == nil {
		return
	}
	s.current = nil
	g.closed, g.tail = true, tail
	if g.received >= len(g.sources) {
		g.done = true
		return
	}
	loss := s.loss.estimate(tail || g.size <= 512)
	if !tail && s.cc.baselineKnown {
		loss = min(loss, s.cc.baseline)
	}
	g.plan(loss, true)
}

func (s *sender) quietTimer(idle bool) {
	s.quiet = time.Time{}
	s.closeStripe(idle)
	if idle {
		for _, g := range s.stripes {
			if !g.done && !g.tail {
				g.tail = true
				g.plan(s.loss.estimate(true), true)
			}
		}
	}
	s.prune()
}

func (m *Mux) probeTimeout(now time.Time) {
	m.closeStripe(false)
	m.prune()
	m.backoff = min(5, m.backoff+1)
	m.probe = now.Add(m.cc.timeout() << m.backoff)
	for _, g := range m.stripes {
		if g.reliable {
			g.probes = max(4, repairTarget(m.loss.estimate(true), 2, 0, 16, g.confidence()))
			m.prune()
			return
		}
		// A datagram can expire without ever being delivered.
		g.done = true
	}
	m.prune()
	if m.pinging {
		m.probePing = true
		return
	}
	// No remaining reliable data needs a probe. Release stale accounting.
	clear(m.flight)
	m.front, m.listed = m.last+1, 0
	m.probe = time.Time{}
}

func (s *sender) repairDue() *stripe {
	for _, g := range s.stripes {
		if g.probes > 0 || g.inRepair < g.target {
			return g
		}
	}
	return nil
}

func (m *Mux) outgoing(now time.Time) []byte {
	m.wakeup = time.Time{}
	m.rx.tick(now)
	if m.rx.dirty && !m.reportSent {
		m.reportSent = true
		return m.rx.report(now, m.mtu-header)
	}
	m.reportSent = false
	if !m.quiet.IsZero() && !now.Before(m.quiet) {
		m.quietTimer(len(m.queue) == 0)
	}
	if !m.probe.IsZero() && !now.Before(m.probe) {
		m.probeTimeout(now)
	}
	// Keep unreliable datagrams out of reliable recovery groups.
	switchClass := len(m.queue) > 0 && m.current != nil && (m.queue[0][0] == datagram) == m.current.reliable
	if m.current != nil && (m.last+1-m.current.first >= 1024 || switchClass) {
		m.closeStripe(false)
		m.prune()
	}
	g := m.repairDue()
	m.wakeup = earlier(earlier(m.quiet, m.probe), earlier(m.rx.ackAt, earlier(m.rx.settleAt, m.rx.repeatAt)))
	if g != nil || m.probePing || len(m.queue) > 0 {
		// Allow one millisecond of pacing credit for timer granularity.
		due := m.paceAt.Add(-time.Millisecond)
		bypass := m.probePing || g != nil && (g.probes > 0 || g.tail)
		available := m.inFlight()+m.cc.mss <= m.cc.window() && m.last+1-m.base() < 65536
		if bypass || available {
			if !now.Before(due) {
				return m.transmit(now, g)
			}
			m.wakeup = earlier(m.wakeup, due)
		} else if m.current != nil && m.quiet.IsZero() {
			m.quiet = now.Add(stripeQuiet)
			m.wakeup = earlier(m.wakeup, m.quiet)
		}
	}
	if m.rx.dirty {
		m.reportSent = true
		return m.rx.report(now, m.mtu-header)
	}
	return nil
}

// Request at least four reports per congestion window. Piggyback
// changes on reliable members so they are protected by the same code.
func (m *Mux) appendFrequency(buf []byte) []byte {
	if m.cc.srtt == 0 {
		return buf
	}
	every := uint64(max(1, min(8, m.cc.window()/(4*m.cc.mss))))
	delay := uint64(min(5000, max(1000, m.cc.srtt.Microseconds()/4)))
	if every == m.ackEvery && delay >= m.ackMicros*3/4 && delay <= m.ackMicros*5/4 {
		return buf
	}
	next := numbers(append(buf, frequency), m.frequencyID+1, every, delay)
	if len(next)+5 > m.mtu-header {
		return buf
	}
	m.frequencyID++
	m.ackEvery, m.ackMicros = every, delay
	return next
}

func (m *Mux) transmit(now time.Time, g *stripe) []byte {
	pn := m.last + 1
	buf := numbers(nil, pn, pn-m.base())
	coded := g != nil
	limited := m.cc.mode == probeRTT
	switch {
	case coded:
		buf = g.encode(buf)
		g.inRepair++
		g.probes = max(0, g.probes-1)
		limited = limited || g.tail
	case m.probePing:
		m.probePing = false
		buf = append(buf, ping)
		limited = true
	default:
		frame := m.queue[0]
		m.queue[0] = nil
		m.queue = m.queue[1:]
		m.changed.Broadcast()
		limited = limited || len(m.queue) == 0 || frame[0] != data && frame[0] != datagram
		buf = append(buf, frame...)
		if frame[0] != ping {
			if m.current == nil {
				m.current = &stripe{first: pn}
				m.stripes = append(m.stripes, m.current)
			}
			g = m.current
			if frame[0] == data {
				buf = m.appendFrequency(buf)
			}
			buf = numbers(append(buf, member), uint64(len(g.sources)), pn-g.first)
			g.add(pn, buf, frame[0] != datagram)
			limit := min(256, max(64, int(m.cc.bdp()/float64(m.cc.mss))))
			if len(g.sources) >= limit {
				m.closeStripe(false)
			}
			m.quiet = time.Time{}
			if len(m.queue) == 0 {
				m.quiet = now.Add(stripeQuiet)
			}
		}
	}
	if m.inFlight() == 0 {
		m.firstSend, m.deliveredAt = now, now
	}
	m.last = pn
	m.flight[pn] = sentPacket{at: now, firstSend: m.firstSend, deliveredAt: m.deliveredAt, prior: m.peer.total,
		size: len(buf), limited: limited, phase: m.cc.phase(limited), stripe: g, coded: coded}
	m.listed += len(buf)
	if m.probe.IsZero() {
		m.probe = now.Add(m.cc.timeout())
	}
	if m.paceAt.Before(now) {
		m.paceAt = now
	}
	m.paceAt = m.paceAt.Add(time.Duration(float64(len(buf)) * float64(time.Second) / m.cc.pace()))
	return buf
}

func (m *Mux) acknowledge(r *receipt, now time.Time) {
	if r.high > m.last {
		m.stop(errors.New("tsubasa: peer lost stream state"))
		return
	}
	prev := m.peer
	if r.high < prev.high || r.next < prev.next || r.settled < prev.settled || r.total < prev.total {
		return
	}
	sample, found := m.flight[r.high]
	m.settle(r)
	m.peer = *r
	if r.total > prev.total {
		m.deliveredAt = now
		m.backoff = 0
	}
	if found && r.high > prev.high {
		m.firstSend = sample.at
		m.cc.sample(now, sample, r, m.inFlight())
	}
	m.review(r)
	if len(m.flight) == 0 && len(m.stripes) == 0 {
		m.probe = time.Time{}
	} else if r.total > prev.total || r.settled > prev.settled || r.next > prev.next {
		m.probe = now.Add(m.cc.timeout())
	}
	m.signal()
}

func (m *Mux) settle(r *receipt) {
	if r.settled <= m.front {
		return
	}
	bytes := 0
	for pn := m.front; pn < r.settled; pn++ {
		bytes += m.flight[pn].size
	}
	arrived := float64(r.total-r.ahead) - float64(m.peer.total-m.peer.ahead)
	share := min(1.0, max(0.0, arrived/float64(max(1, bytes))))
	for pn := m.front; pn < r.settled; pn++ {
		p := m.flight[pn]
		m.cc.account(p, share)
		if p.stripe == nil {
			m.pinging = false
		} else if p.coded {
			p.stripe.inRepair--
			p.stripe.target = max(0, p.stripe.target-1)
		} else {
			p.stripe.pending--
		}
		delete(m.flight, pn)
	}
	lost := r.missing - min(m.peer.missing, r.missing)
	m.loss.update(int(r.settled-m.front), int(min(lost, r.settled-m.front)))
	m.front = r.settled
	m.listed -= bytes
}

func (m *Mux) review(r *receipt) {
	reports := r.groups
	for _, g := range m.stripes {
		for len(reports) > 0 && reports[0].first < g.first {
			reports = reports[1:]
		}
		if len(reports) > 0 && reports[0].first == g.first {
			held := reports[0]
			if held.whole && g.closed {
				g.done = true
				continue
			}
			g.received = max(g.received, min(held.sources, len(g.sources)))
			g.equations = max(g.equations, held.repairs)
		} else if r.more && len(reports) == 0 && r.next <= g.last {
			continue
		}
		n := sort.Search(len(g.numbers), func(i int) bool { return g.numbers[i] >= r.next })
		g.received = max(g.received, n)
		if g.closed && g.received == len(g.sources) {
			g.done = true
			continue
		}
		if g.pending+g.received < len(g.sources) {
			if !g.closed {
				m.closeStripe(false)
			}
			if !g.reliable && g.pending == 0 && g.inRepair == 0 {
				g.done = true
			} else {
				g.plan(m.loss.estimate(g.tail || g.size <= 512), false)
			}
		}
	}
	m.prune()
	if r.more && len(r.groups) > 0 && r.groups[0].first < m.base() && !m.pinging {
		m.pinging = true
		m.enqueue([]byte{ping})
	}
}
