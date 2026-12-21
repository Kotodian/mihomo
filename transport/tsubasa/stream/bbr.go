package stream

import (
	"math"
	"math/rand/v2"
	"time"
)

type bbrMode uint8

const (
	startup bbrMode = iota
	drain
	probeBW
	probeRTT
	startupGain = 2.885
)

type delivery struct {
	sent, received float64
}

func (d delivery) loss() float64 {
	if d.sent == 0 {
		return 0
	}
	return 1 - d.received/d.sent
}

type sentPacket struct {
	at, firstSend, deliveredAt time.Time
	prior                      uint64
	size                       int
	limited                    bool
	phase                      int
	stripe                     *stripe
	coded                      bool
}

// bbr measures delivery in bytes per second. Only bytes actually received
// on the path contribute to bandwidth, including repair packets.
type bbr struct {
	mode                            bbrMode
	mss                             int
	gain                            float64
	round, boundary                 uint64
	rates                           [10]float64
	bandwidth, plateau              float64
	stalled, queued                 int
	sampled, full                   bool
	minRTT, roundMin, probeMin      time.Duration
	minAt, cycleAt, probeEnd        time.Time
	probeRound                      uint64
	step                            int
	srtt, deviation                 time.Duration
	roundStart                      time.Time
	roundBytes                      delivery
	priorOverload                   float64
	phases                          [3]delivery
	history                         [3]delivery
	lossSamples                     [2]delivery
	baseline, cruising              float64
	baselineKnown, cruiseKnown      bool
	ceiling                         float64
	probeSkips, cycles, cleanCycles int
	probeStep                       float64
}

func (b *bbr) bdp() float64 {
	if b.bandwidth == 0 || b.minRTT == 0 {
		return float64(32 * b.mss)
	}
	return b.bandwidth * b.minRTT.Seconds()
}

func (b *bbr) compensation() float64 {
	if !b.baselineKnown || b.cruiseKnown && b.cruising > b.baseline+max(.02, b.baseline*.5) {
		return 1
	}
	return 1 / (1 - min(.8, b.baseline))
}

func (b *bbr) window() int {
	if b.mode == probeRTT {
		return max(4*b.mss, int(.5*b.bdp()))
	}
	if b.bandwidth == 0 {
		return 32 * b.mss
	}
	gain := 2.0
	if !b.full || b.mode == drain {
		gain = startupGain
	}
	floor := 4 * b.mss
	if !b.sampled {
		floor = 32 * b.mss
	}
	return max(floor, int(min(float64(connWindow), gain*b.bdp()*b.compensation()))+3*b.mss)
}

func (b *bbr) pace() float64 {
	rtt := b.srtt
	if rtt == 0 {
		rtt = 100 * time.Millisecond
	}
	unit := float64(b.mss) / rtt.Seconds()
	rate := b.gain * b.bandwidth * b.compensation()
	if !b.full {
		rate = max(rate, 32*b.gain*unit)
	}
	return max(rate, 4*unit)
}

func (b *bbr) timeout() time.Duration {
	if b.srtt == 0 {
		return 350 * time.Millisecond
	}
	return b.srtt + max(4*b.deviation, 10*time.Millisecond) + 15*time.Millisecond
}

func (b *bbr) phase(limited bool) int {
	switch {
	case limited || b.mode == drain || b.gain < 1:
		return 0
	case b.mode != probeBW:
		return -1
	case b.gain > 1:
		return 2
	default:
		return 1
	}
}

func (b *bbr) account(p sentPacket, fraction float64) {
	size := float64(p.size)
	b.roundBytes.sent += size
	b.roundBytes.received += size * fraction
	if p.phase < 0 {
		return
	}
	d := &b.phases[p.phase]
	d.sent += size
	d.received += size * fraction
	// Accumulate across cycles on short paths where one drain phase
	// carries too few bytes for a stable background loss estimate.
	if p.phase >= 2 {
		return
	}
	bucket := &b.lossSamples[p.phase]
	bucket.sent += size
	bucket.received += size * fraction
	if bucket.sent < 64<<10 {
		return
	}
	value, known := &b.baseline, &b.baselineKnown
	if p.phase == 1 {
		value, known = &b.cruising, &b.cruiseKnown
	}
	if *known {
		*value += (bucket.loss() - *value) / 4
	} else {
		*value = bucket.loss()
		*known = true
	}
	*bucket = delivery{}
}

// Compare the delivery fractions at three pacing gains to detect a policer.
func (b *bbr) assessCycle() {
	// Retain evidence across probe cycles. Small bandwidth-delay products
	// can take several cycles to distinguish a rate limit from random loss.
	for i, d := range b.phases {
		b.history[i].sent = .75*b.history[i].sent + d.sent
		b.history[i].received = .75*b.history[i].received + d.received
	}
	b.phases = [3]delivery{}
	low, steady, high := b.history[0], b.history[1], b.history[2]
	if min(low.sent, steady.sent, high.sent) < float64(30*b.mss) {
		return
	}
	stderr := func(d delivery) float64 {
		return math.Sqrt(d.loss() * (1 - d.loss()) * float64(b.mss) / d.sent)
	}
	excess := steady.loss()-low.loss() > max(.02, 2*math.Hypot(stderr(steady), stderr(low)))
	marginal := 1 - 5*high.loss() + 4*steady.loss()
	tolerance := 2 * math.Hypot(5*stderr(high), 4*stderr(steady))
	threshold := .5 * (1 - low.loss())
	switch {
	case excess && marginal+tolerance < threshold:
		b.ceiling = b.bandwidth * (1 - steady.loss()) / max(.2, 1-low.loss())
		b.history = [3]delivery{}
		b.resetRate(b.ceiling)
		b.probeStep = 1.0 / 32
		b.cleanCycles = 0
	case marginal-tolerance > threshold && !excess:
		b.probeSkips = 0
		if b.ceiling > 0 {
			b.cleanCycles++
			b.ceiling *= 1 + b.probeStep
			b.history = [3]delivery{}
			b.probeStep *= 2
			if b.cleanCycles >= 4 {
				b.ceiling = 0
			}
		}
	case marginal+tolerance < threshold:
		b.probeSkips = min(3, b.probeSkips+1)
	}
}

func (b *bbr) resetRate(rate float64) {
	b.rates = [10]float64{}
	b.rates[b.round%10] = rate
	b.bandwidth = rate
}

func (b *bbr) finishRound(now time.Time, limited bool) {
	if b.mode == startup && !limited {
		if b.bandwidth >= 1.25*b.plateau {
			b.plateau, b.stalled = b.bandwidth, 0
		} else {
			b.stalled++
		}
		if b.minRTT > 0 && b.roundMin > b.minRTT*5/4+2*time.Millisecond {
			b.queued++
			b.gain = 1 + (startupGain-1)/4
		} else {
			b.queued, b.gain = 0, startupGain
		}
		b.full = b.stalled >= 3 || b.queued >= 3
		var overload float64
		if elapsed := now.Sub(b.roundStart); !b.roundStart.IsZero() && elapsed > 0 && b.roundBytes.sent >= float64(32*b.mss) && b.roundBytes.loss() > .5 {
			overload = b.roundBytes.received / elapsed.Seconds()
			if top := max(overload, b.priorOverload); top > 0 && min(overload, b.priorOverload) >= .6*top {
				b.full = true
				b.resetRate(min(b.bandwidth, top))
			}
		}
		b.priorOverload = overload
	}
	b.roundStart, b.roundMin, b.roundBytes = now, 0, delivery{}
}

func (b *bbr) enterCruise(now time.Time) {
	b.mode, b.gain, b.cycleAt = probeBW, 1, now
	b.step = 2 + rand.IntN(6)
}

func (b *bbr) advance(now time.Time, inFlight int) {
	switch b.mode {
	case startup:
		if b.full {
			b.mode, b.gain = drain, 1/startupGain
		}
	case drain:
		if float64(inFlight) <= b.bdp()*b.compensation() {
			b.enterCruise(now)
		}
	case probeBW:
		elapsed := now.Sub(b.cycleAt) >= b.minRTT
		if !elapsed && !(b.gain < 1 && float64(inFlight) <= b.bdp()) {
			return
		}
		if b.gain > 1 && float64(inFlight) < 1.25*b.bdp() && now.Sub(b.cycleAt) < 2*b.minRTT {
			return
		}
		b.step = (b.step + 1) % 8
		b.cycleAt, b.gain = now, 1
		if b.step == 0 {
			b.assessCycle()
			b.cycles++
		}
		if b.cycles%(1<<b.probeSkips) == 0 && b.step < 2 {
			b.gain = [2]float64{1.25, .75}[b.step]
		}
	case probeRTT:
		if b.probeEnd.IsZero() {
			if inFlight <= b.window() {
				b.probeEnd, b.probeRound = now.Add(200*time.Millisecond), b.round
			}
		} else if !now.Before(b.probeEnd) && b.round > b.probeRound {
			if b.probeMin > 0 {
				b.minRTT = b.probeMin
			}
			b.minAt = now
			if b.full {
				b.enterCruise(now)
			} else {
				b.mode, b.gain = startup, startupGain
			}
		}
	}
}

func (b *bbr) sample(now time.Time, p sentPacket, r *receipt, inFlight int) {
	rtt := max(time.Microsecond, now.Sub(p.at))
	if r.delay < uint64(rtt/time.Microsecond) {
		rtt -= time.Duration(r.delay) * time.Microsecond
	}
	if b.srtt == 0 {
		b.srtt, b.deviation = rtt, rtt/2
	} else {
		diff := max(rtt-b.srtt, b.srtt-rtt)
		b.deviation = (3*b.deviation + diff) / 4
		b.srtt = (7*b.srtt + rtt) / 8
	}
	if b.roundMin == 0 || rtt < b.roundMin {
		b.roundMin = rtt
	}
	if p.prior >= b.boundary && r.total > p.prior {
		b.round++
		b.boundary = r.total
		b.finishRound(now, p.limited)
		b.rates[b.round%10] = 0
	}
	interval := max(now.Sub(p.deliveredAt), p.at.Sub(p.firstSend))
	if interval > 0 && interval >= b.minRTT/2 && r.total > p.prior {
		rate := float64(r.total-p.prior) / interval.Seconds()
		if !p.limited || rate > b.bandwidth {
			if b.ceiling > 0 {
				rate = min(rate, b.ceiling)
			}
			b.sampled = b.sampled || !p.limited
			idx := b.round % 10
			b.rates[idx] = max(b.rates[idx], rate)
			b.bandwidth = 0
			for _, v := range b.rates {
				b.bandwidth = max(b.bandwidth, v)
			}
		}
	}
	stale := now.Sub(b.minAt) > 10*time.Second
	if b.minRTT == 0 || rtt <= b.minRTT || stale && p.limited && b.mode != probeRTT {
		b.minRTT, b.minAt = rtt, now
	}
	if b.mode == probeRTT && !b.probeEnd.IsZero() && (b.probeMin == 0 || rtt < b.probeMin) {
		b.probeMin = rtt
	}
	b.advance(now, inFlight)
	if b.mode != probeRTT && now.Sub(b.minAt) > 10*time.Second {
		b.mode, b.gain = probeRTT, 1
		b.probeEnd, b.probeMin = time.Time{}, 0
	}
}
