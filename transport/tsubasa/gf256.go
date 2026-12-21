package tsubasa

import (
	"encoding/binary"

	"github.com/metacubex/mihomo/transport/tsubasa/internal/gf256"
)

func coefficients(k int, seed uint32) []byte {
	state := uint64(seed)<<1 | 1
	c := make([]byte, k)
	for i := range c {
		state ^= state << 13
		state ^= state >> 7
		state ^= state << 17
		c[i] = byte(state)
		if c[i] == 0 {
			c[i] = 1
		}
	}
	return c
}

func encodeRepair(sources [][]byte, seed uint32) []byte {
	width := 2
	for _, src := range sources {
		if len(src) > 65533 {
			return nil
		}
		if len(src)+2 > width {
			width = len(src) + 2
		}
	}
	out := make([]byte, width)
	for i, c := range coefficients(len(sources), seed) {
		src := sources[i]
		out[0] ^= gf256.Product[c][byte(len(src)>>8)]
		out[1] ^= gf256.Product[c][byte(len(src))]
		gf256.AddScaled(out[2:], src, c)
	}
	return out
}

type equation struct{ factors, symbol []byte }

type decoder struct {
	rows        []equation
	rank, width int
}

func newDecoder(k int) *decoder {
	if k < 1 || k > 128 {
		k = 0
	}
	return &decoder{rows: make([]equation, k)}
}

func (d *decoder) addSource(index int, data []byte) {
	if index < 0 || index >= len(d.rows) || len(data) > 65533 || d.rank == len(d.rows) {
		return
	}
	symbol := make([]byte, len(data)+2)
	binary.BigEndian.PutUint16(symbol, uint16(len(data)))
	copy(symbol[2:], data)
	factors := make([]byte, len(d.rows))
	factors[index] = 1
	d.insert(factors, symbol)
}

func (d *decoder) addRepair(seed uint32, data []byte) {
	if d.rank == len(d.rows) || len(data) < 2 || len(data) > 65535 {
		return
	}
	d.insert(coefficients(len(d.rows), seed), append([]byte(nil), data...))
}

// Maintain row echelon form as symbols arrive. Short source symbols have
// implicit trailing zeroes until elimination requires a wider row.
func (d *decoder) insert(c, s []byte) {
	for i, v := range c {
		if v == 0 {
			continue
		}
		pivot := d.rows[i]
		if pivot.factors == nil {
			if v != 1 {
				scale := &gf256.Product[gf256.Inverse[v]]
				for j, b := range c {
					c[j] = scale[b]
				}
				for j, b := range s {
					s[j] = scale[b]
				}
			}
			d.rows[i] = equation{c, s}
			d.rank++
			if len(s) > d.width {
				d.width = len(s)
			}
			return
		}
		gf256.AddScaled(c[i:], pivot.factors[i:], v)
		if len(s) < len(pivot.symbol) {
			s = append(s, make([]byte, len(pivot.symbol)-len(s))...)
		}
		gf256.AddScaled(s, pivot.symbol, v)
	}
}

func (d *decoder) decode() [][]byte {
	if d.rank == 0 || d.rank != len(d.rows) {
		return nil
	}
	result := make([][]byte, d.rank)
	for i := d.rank - 1; i >= 0; i-- {
		row := d.rows[i]
		symbol := make([]byte, d.width)
		copy(symbol, row.symbol)
		for j := i + 1; j < d.rank; j++ {
			if c := row.factors[j]; c != 0 {
				gf256.AddScaled(symbol, result[j], c)
			}
		}
		n := int(binary.BigEndian.Uint16(symbol))
		if n > len(symbol)-2 {
			return nil
		}
		result[i] = symbol[:2+n]
	}
	for i, s := range result {
		result[i] = s[2:]
	}
	return result
}
