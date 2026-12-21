package stream

import "encoding/binary"

const maxReportGroups = 32

const (
	header    = 7
	data      = 1
	credit    = 3
	reset     = 4
	open      = 5
	ping      = 6
	repair    = 7
	frequency = 9
	datagram  = 10
	member    = 11
	seen      = 12
	tally     = 13
	windows   = 14
	gone      = 15
)

func numbers(dst []byte, values ...uint64) []byte {
	for _, v := range values {
		dst = binary.AppendUvarint(dst, v)
	}
	return dst
}

type cursor struct {
	buf []byte
	bad bool
}

func (c *cursor) number() uint64 {
	v, n := binary.Uvarint(c.buf)
	if n <= 0 {
		c.bad = true
		return 0
	}
	c.buf = c.buf[n:]
	return v
}

func (c *cursor) take(n uint64) []byte {
	if n > uint64(len(c.buf)) {
		c.bad = true
		return nil
	}
	b := c.buf[:n]
	c.buf = c.buf[n:]
	return b
}

func (c *cursor) octet() byte {
	if b := c.take(1); b != nil {
		return b[0]
	}
	return 0
}

type stripeReport struct {
	first            uint64
	whole            bool
	sources, repairs int
}

type receipt struct {
	high, next, delay, settled uint64
	missing, total, ahead      uint64
	more                       bool
	groups                     []stripeReport
}

func (c *cursor) receipt() *receipt {
	r := &receipt{high: c.number(), delay: c.number()}
	settled, gap := c.number(), c.number()
	if r.high == ^uint64(0) || settled > r.high || gap > r.high {
		c.bad = true
		return nil
	}
	r.next = r.high + 1 - gap
	r.settled = r.high + 1 - settled
	r.missing, r.total, r.ahead = c.number(), c.number(), c.number()
	flags := c.number()
	count := flags >> 1
	r.more = flags&1 != 0
	if r.ahead > r.total || r.missing >= r.settled || count > maxReportGroups {
		c.bad = true
		return nil
	}
	var first uint64
	for i := uint64(0); i < count; i++ {
		delta := c.number()
		if i == 0 {
			if delta >= r.high {
				c.bad = true
				return nil
			}
			first = r.high - delta
		} else {
			if delta == 0 || delta > r.high-first {
				c.bad = true
				return nil
			}
			first += delta
		}
		state := c.number()
		report := stripeReport{first: first, whole: state == 0}
		if !report.whole {
			rows := c.number()
			if state > 257 || rows > 1024 {
				c.bad = true
				return nil
			}
			report.sources, report.repairs = int(state-1), int(rows)
		}
		r.groups = append(r.groups, report)
	}
	return r
}

type item struct {
	kind, flag        byte
	id, offset, count uint64
	seed              uint32
	body              []byte
}

type packet struct {
	ack            *receipt
	lost, observed uint64
	expired        bool
	raw            []byte
	number, base   uint64
	items          []item
}

func decode(b []byte) (packet, bool) {
	var p packet
	c := cursor{buf: b}
	if len(b) > 0 && b[0] == 0 {
		c.octet()
		reports := cursor{buf: c.take(c.number())}
		if len(reports.buf) == 0 {
			return p, false
		}
		for len(reports.buf) > 0 && !reports.bad {
			switch reports.octet() {
			case tally:
				p.ack = reports.receipt()
			case gone:
				p.expired = true
			case seen:
				p.lost, p.observed = reports.number(), reports.number()
				if p.lost > p.observed {
					return p, false
				}
			default:
				return p, false
			}
		}
		if reports.bad || c.bad || len(c.buf) == 0 {
			return p, !reports.bad && !c.bad
		}
	}
	p.raw = c.buf
	p.number = c.number()
	distance := c.number()
	if p.number == 0 || p.number == ^uint64(0) || distance >= p.number {
		return p, false
	}
	p.base = p.number - distance
	for len(c.buf) > 0 && !c.bad {
		f := item{kind: c.octet()}
		switch f.kind {
		case data:
			f.flag = c.octet()
			f.id, f.offset = c.number(), c.number()
			f.body = c.take(c.number())
			if f.offset+uint64(len(f.body)) < f.offset {
				return p, false
			}
		case credit, windows:
			f.id, f.offset = c.number(), c.number()
		case reset:
			f.id, f.flag = c.number(), c.octet()
		case open:
			f.id = c.number()
			c.take(uint64(c.octet()))
		case ping:
		case frequency:
			f.id, f.count, f.offset = c.number(), c.number(), c.number()
		case datagram:
			f.id = c.number()
			f.body = c.take(c.number())
		case member:
			f.id, f.offset = c.number(), c.number()
			if len(c.buf) != 0 || f.id >= 256 || f.offset > distance || f.offset >= 1024 {
				return p, false
			}
		case repair:
			f.id, f.offset, f.count = c.number(), c.number(), c.number()
			if f.id < p.base || f.id >= p.number || f.offset >= p.number-f.id || f.offset >= 1024 || f.count == 0 || f.count > 256 || f.count > f.offset+1 {
				return p, false
			}
			if seed := c.take(4); seed != nil {
				f.seed = binary.BigEndian.Uint32(seed)
			}
			f.body = c.take(c.number())
			if len(f.body) < 2 {
				return p, false
			}
		default:
			return p, false
		}
		p.items = append(p.items, f)
	}
	return p, !c.bad && len(p.items) > 0
}
