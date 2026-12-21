package stream

import (
	"encoding/binary"
	"math"
	"math/bits"
	"time"

	"github.com/metacubex/mihomo/transport/tsubasa/internal/gf256"
)

const stripeQuiet = 2 * time.Millisecond

// Track short changes separately from the longer estimate. A peer's SEEN
// report can seed the estimate before this mux has a full flight of samples.
type lossEstimator struct {
	probability, remote   float64
	samples, observations int
	recent                uint64
}

func (l *lossEstimator) hint(lost, total uint64) {
	l.observations = int(min(total, 512))
	l.remote = float64(lost) / float64(total)
}

func (l *lossEstimator) update(n, lost int) {
	if n == 0 {
		return
	}
	lost = min(n, max(0, lost))
	weight := min(max(0, 512-n), l.samples)
	l.probability = (float64(weight)*l.probability + float64(lost)) / float64(weight+n)
	l.samples = min(512, l.samples+n)
	// Spread a cumulative loss count evenly across its reporting interval.
	for i := max(0, n-64); i < n; i++ {
		l.recent = l.recent<<1 | uint64((i+1)*lost/n-i*lost/n)
	}
	if l.samples > 64 {
		recent := float64(bits.OnesCount64(l.recent)) / 64
		p := min(63.0/64, max(1.0/64, l.probability))
		if math.Abs(recent-l.probability) > 3*math.Sqrt(p*(1-p)/64) {
			l.probability, l.samples = recent, 64
		}
	}
}

func (l lossEstimator) estimate(margin bool) float64 {
	p, n := l.probability, l.samples
	if l.observations > n {
		p, n = l.remote, l.observations
	}
	if margin && n > 0 {
		p += math.Sqrt(p * (1 - p) / float64(n))
	}
	return min(.8, p)
}

// Compute binomial mass relative to the mode to avoid underflow when
// hundreds of repair symbols are needed.
func binomial(n int, p float64) []float64 {
	mass := make([]float64, n+1)
	peak := min(n, int(float64(n+1)*p))
	mass[peak] = 1
	sum := 1.0
	for i := peak; i > 0; i-- {
		mass[i-1] = mass[i] * float64(i) * (1 - p) / (float64(n-i+1) * p)
		sum += mass[i-1]
	}
	for i := peak; i < n; i++ {
		mass[i+1] = mass[i] * float64(n-i) * p / (float64(i+1) * (1 - p))
		sum += mass[i+1]
	}
	for i := range mass {
		mass[i] /= sum
	}
	return mass
}

// A lost source costs two symbols. A lost repair costs one. Sum over
// possible source losses using the repair loss CDF for each outcome.
func successChance(loss float64, deficit, pending, repairs int) float64 {
	if repairs < deficit {
		return 0
	}
	if loss == 0 || deficit+2*pending <= 0 {
		return 1
	}
	misses := binomial(repairs, loss)
	for i := 1; i < len(misses); i++ {
		misses[i] += misses[i-1]
	}
	chance := 0.0
	for dropped, prob := range binomial(pending, loss) {
		budget := repairs - deficit - 2*dropped
		if budget < 0 {
			break
		}
		chance += prob * misses[min(budget, repairs)]
	}
	return chance
}

func repairTarget(loss float64, deficit, pending, limit int, confidence float64) int {
	low, high := max(0, deficit), limit
	for low < high {
		mid := (low + high) / 2
		if successChance(loss, deficit, pending, mid) >= confidence {
			high = mid
		} else {
			low = mid + 1
		}
	}
	return min(low, limit)
}

type stripe struct {
	first, last                  uint64
	sources                      [][]byte
	numbers                      []uint64
	size, width                  int
	reliable, closed, done, tail bool
	received, equations          int
	pending, inRepair            int
	target, probes               int
	sequence                     uint32
}

func (s *stripe) add(number uint64, raw []byte, required bool) {
	s.last = number
	s.sources = append(s.sources, raw)
	s.numbers = append(s.numbers, number)
	s.size += len(raw)
	s.width = max(s.width, 2+(len(raw)+1)/2)
	s.pending++
	s.reliable = s.reliable || required
}

func (s *stripe) confidence() float64 {
	if s.size <= 512 {
		return .999
	}
	return .97
}

func (s *stripe) plan(loss float64, ahead bool) {
	deficit := 2*(len(s.sources)-s.received-s.pending) - s.equations
	pending := 0
	confidence := s.confidence()
	if ahead {
		pending = s.pending
		if !s.tail {
			confidence = .5
		}
	} else if !s.reliable || s.received+s.pending >= len(s.sources) {
		return
	} else if deficit <= 0 {
		// Enough equations arrived but the peer has not confirmed full rank.
		if s.inRepair == 0 && s.pending == 0 {
			s.target = 1
		}
		return
	} else if successChance(loss, deficit, 0, s.inRepair) >= 1-confidence && s.target <= s.inRepair {
		return
	}
	if loss == 0 && deficit <= 0 {
		s.target = 0
		return
	}
	s.target = repairTarget(loss, deficit, pending, 4*len(s.sources)+8, confidence)
}

func (s *stripe) encode(dst []byte) []byte {
	// Each ordinal generates a fresh coefficient vector, even on a probe.
	seed := s.sequence
	s.sequence++
	dst = numbers(append(dst, repair), s.first, s.last-s.first, uint64(len(s.sources)))
	dst = binary.BigEndian.AppendUint32(dst, seed)
	dst = numbers(dst, uint64(s.width))
	start := len(dst)
	dst = append(dst, make([]byte, s.width)...)
	row := dst[start:]
	coefficients := factors(seed, 2*len(s.sources))
	for i, raw := range s.sources {
		split := (len(raw) + 1) / 2
		for half, part := range [2][]byte{raw[:split], raw[split:]} {
			scale := coefficients[2*i+half]
			row[0] ^= gf256.Product[scale][byte(len(part)>>8)]
			row[1] ^= gf256.Product[scale][byte(len(part))]
			gf256.AddScaled(row[2:], part, scale)
		}
	}
	return dst
}
