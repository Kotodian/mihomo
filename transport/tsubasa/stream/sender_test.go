package stream

import (
	"bytes"
	"math"
	"sync"
	"testing"
	"time"
)

func TestBBRModel(t *testing.T) {
	now := time.Unix(100, 0)
	b := bbr{mss: 1200, gain: startupGain}
	var delivered uint64
	round := func(rtt time.Duration, n uint64, limited bool, flight int) {
		now = now.Add(rtt)
		sent := now.Add(-rtt)
		p := sentPacket{at: sent, firstSend: sent, deliveredAt: sent, prior: delivered, limited: limited}
		delivered += n
		b.sample(now, p, &receipt{total: delivered}, flight)
	}
	for range 5 {
		round(50*time.Millisecond, 50000, false, 140000)
	}
	if b.mode != drain || b.gain >= 1 || b.bandwidth != 1000000 {
		t.Fatalf("startup exit: %+v", b)
	}
	round(50*time.Millisecond, 50000, false, 40000)
	if b.mode != probeBW || b.window() != 103600 {
		t.Fatalf("drain exit: %+v", b)
	}
	var up, down bool
	for range 10 {
		round(50*time.Millisecond, 50000, false, 80000)
		up = up || b.gain > 1
		down = down || b.gain < 1
	}
	if !up || !down {
		t.Fatal("incomplete gain cycle")
	}
	round(50*time.Millisecond, 100, true, 0)
	if b.bandwidth != 1000000 {
		t.Fatal("app-limited sample lowered bandwidth")
	}
	now = now.Add(11 * time.Second)
	round(80*time.Millisecond, 50000, false, 120000)
	if b.mode != probeRTT || b.window() != 25000 {
		t.Fatalf("probe entry: %+v", b)
	}
	round(60*time.Millisecond, 40000, true, 20000)
	for range 4 {
		round(60*time.Millisecond, 40000, true, 20000)
	}
	if b.mode != probeBW || b.minRTT != 60*time.Millisecond {
		t.Fatalf("probe exit: %+v", b)
	}
}

func TestBBRDeliveryAndCongestion(t *testing.T) {
	now := time.Unix(100, 0)
	b := bbr{mss: 1000, gain: startupGain}
	b.sample(now, sentPacket{at: now.Add(-20 * time.Millisecond), firstSend: now.Add(-120 * time.Millisecond), deliveredAt: now.Add(-20 * time.Millisecond)}, &receipt{total: 10000, delay: 5000}, 0)
	if b.bandwidth != 100000 || b.minRTT != 15*time.Millisecond {
		t.Fatalf("compressed ACK: %+v", b)
	}
	b.account(sentPacket{size: 100000, phase: 0}, .8)
	b.account(sentPacket{size: 100000, phase: 1}, .8)
	b.account(sentPacket{size: 100000, phase: 2}, .8)
	b.assessCycle()
	if math.Abs(b.compensation()-1.25) > 1e-6 {
		t.Fatal("random loss was not compensated")
	}
	for range 10 {
		b.account(sentPacket{size: 100000, phase: 0}, .8)
		b.account(sentPacket{size: 100000, phase: 1}, .5)
		b.account(sentPacket{size: 100000, phase: 2}, .4)
		b.assessCycle()
	}
	if b.compensation() != 1 || b.ceiling <= 0 {
		t.Fatalf("policer not detected: %+v", b)
	}
}

func TestRepairBudget(t *testing.T) {
	// One source with two repairs survives if it arrives, or both repairs do.
	if got := successChance(.2, 0, 1, 2); math.Abs(got-(.8+.2*.8*.8)) > 1e-10 {
		t.Fatal(got)
	}
	for _, loss := range []float64{0, .01, .1, .3, .5, .8} {
		target := repairTarget(loss, 2, 64, 1032, .97)
		if successChance(loss, 2, 64, target) < .97 || successChance(loss, 2, 64, target-1) >= .97 {
			t.Fatalf("loss %f target %d", loss, target)
		}
	}
}

// Drive the actual scheduler with a virtual clock and no ACKs. Two of the
// original packets never reach the decoder. Only proactive repairs can help.
func TestProactiveStripe(t *testing.T) {
	now := time.Unix(1, 0)
	m := &Mux{mtu: 1400, sender: sender{front: 1, cc: bbr{mss: 1393, gain: startupGain}, flight: make(map[uint64]sentPacket)}}
	m.changed = sync.NewCond(&m.mu)
	m.loss.hint(12, 64)
	for i := range 12 {
		body := bytes.Repeat([]byte{byte(i)}, 100+i)
		m.enqueue(append(numbers([]byte{data, 0}, 1, uint64(i*200), uint64(len(body))), body...))
	}
	rx := group{first: 1, sources: make(map[uint64][]byte)}
	lost := make(map[uint64][]byte)
	for i := range 12 {
		packet := m.outgoing(now)
		p, ok := decode(packet)
		if !ok || len(p.items) != 2 || p.items[1].id != uint64(i) || p.items[1].offset != uint64(i) {
			t.Fatalf("member %d: %x", i, packet)
		}
		if i == 1 || i == 6 {
			lost[p.number] = packet
		} else {
			rx.add(p.items[1], p.raw)
		}
		now = now.Add(100 * time.Microsecond)
	}
	now = now.Add(stripeQuiet)
	for i := 0; i < 25 && len(lost) > 0; i++ {
		raw := m.outgoing(now)
		p, ok := decode(raw)
		if !ok || len(p.items) != 1 || p.items[0].kind != repair || len(raw)+header > m.mtu {
			t.Fatalf("repair %d: %x", i, raw)
		}
		for _, rebuilt := range rx.add(p.items[0], nil) {
			if !bytes.Equal(lost[rebuilt.number], rebuilt.raw) {
				t.Fatalf("incorrect reconstruction %d", rebuilt.number)
			}
			delete(lost, rebuilt.number)
		}
		now = now.Add(time.Millisecond)
	}
	if len(lost) != 0 || m.backoff != 0 {
		t.Fatal("proactive recovery failed")
	}
	m.acknowledge(&receipt{high: m.last, settled: m.last + 1, next: 2, total: uint64(m.listed), groups: []stripeReport{{first: 1, whole: true}}}, now)
	if len(m.flight) != 0 || len(m.stripes) != 0 || m.inFlight() != 0 || m.outgoing(now) != nil {
		t.Fatal("whole stripe retained")
	}
}

func TestPartialFeedback(t *testing.T) {
	p, ok := decode([]byte{0, 14, tally, 8, 1, 2, 6, 1, 90, 10, 5, 7, 0, 3, 2, 1})
	if !ok || p.ack.settled != 7 || p.ack.next != 3 || !p.ack.more || len(p.ack.groups) != 2 || !p.ack.groups[0].whole || p.ack.groups[1] != (stripeReport{first: 4, sources: 1, repairs: 1}) {
		t.Fatalf("report %+v", p.ack)
	}
	m := &Mux{sender: sender{last: 8, front: 1, flight: make(map[uint64]sentPacket), cc: bbr{mss: 1200, gain: startupGain}}}
	for _, start := range []uint64{1, 4, 6} {
		g := &stripe{first: start, reliable: true, closed: true}
		for i := range uint64(2) {
			g.add(start+i, []byte{ping}, true)
			m.flight[start+i] = sentPacket{size: 20, stripe: g}
			m.listed += 20
		}
		m.stripes = append(m.stripes, g)
	}
	m.acknowledge(p.ack, time.Now())
	if len(m.stripes) != 2 || m.stripes[0].target < 1 || m.stripes[1].target != 0 || m.inFlight() != 10 {
		t.Fatalf("partial report: %+v", m.sender)
	}
	m.acknowledge(&receipt{high: 7, total: 20, settled: 4, next: 1}, time.Now())
	if m.peer.high != 8 || m.inFlight() != 10 {
		t.Fatal("old report changed state")
	}
}

func TestReorderingFeedback(t *testing.T) {
	now := time.Unix(10, 0)
	r := receiver{next: 1}
	r.arrive(2, 100, now)
	r.arrive(1, 120, now.Add(5*time.Millisecond))
	r.arrive(4, 90, now.Add(6*time.Millisecond))
	check := func(wantSettled, wantMissing, wantAhead uint64) {
		t.Helper()
		p, ok := decode(r.report(now.Add(10*time.Millisecond), 256))
		if !ok || p.ack.settled != wantSettled || p.ack.missing != wantMissing || p.ack.ahead != wantAhead {
			t.Fatalf("bad feedback: %+v", p.ack)
		}
	}
	check(3, 0, 90)
	r.tick(now.Add(12 * time.Millisecond))
	check(5, 1, 0)
	r.arrive(3, 80, now.Add(14*time.Millisecond))
	check(5, 0, 0)
	if r.total != 390 {
		t.Fatal(r.total)
	}
}

func TestSmallFlightsAccumulateLoss(t *testing.T) {
	b := bbr{mss: 1200}
	for range 8 {
		b.account(sentPacket{size: 8192, phase: 0}, .7)
		b.assessCycle()
	}
	if !b.baselineKnown || math.Abs(b.compensation()-1/.7) > 1e-6 {
		t.Fatalf("lost short-cycle samples: %v", b.baseline)
	}
}

func TestFrequencyBudgetAndSequence(t *testing.T) {
	m := &Mux{mtu: 1200, sender: sender{cc: bbr{mss: 1193, srtt: 12 * time.Millisecond, gain: startupGain}}}
	full := make([]byte, 1190)
	if len(m.appendFrequency(full)) != len(full) || m.frequencyID != 0 {
		t.Fatal("frequency exceeded MTU")
	}
	raw := m.appendFrequency([]byte{1, 0, ping})
	p, ok := decode(raw)
	if !ok || len(p.items) != 2 || p.items[1].kind != frequency {
		t.Fatalf("frequency frame: %x", raw)
	}
	m.apply(p.items[1])
	if m.rx.ackEvery != 8 || m.rx.ackDelay != 3*time.Millisecond {
		t.Fatal("initial ACK frequency")
	}
	if len(m.appendFrequency(nil)) != 0 {
		t.Fatal("repeated unchanged request")
	}
	m.cc.srtt = 4 * time.Millisecond
	m.cc.sampled = true
	m.cc.bandwidth = 100000
	m.cc.minRTT = m.cc.srtt
	p2, ok := decode(m.appendFrequency([]byte{2, 1, ping}))
	if !ok || len(p2.items) != 2 {
		t.Fatal("missing updated request")
	}
	m.apply(p2.items[1])
	m.apply(p.items[1])
	if m.rx.ackEvery != 1 || m.rx.ackDelay != time.Millisecond {
		t.Fatal("stale ACK frequency applied")
	}
}
