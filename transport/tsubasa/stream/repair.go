package stream

import (
	"bytes"
	"encoding/binary"

	"github.com/metacubex/mihomo/transport/tsubasa/internal/gf256"
)

// SplitMix64 produces eight coefficients per word, least significant first.
func factors(seed uint32, n int) []byte {
	out := make([]byte, n)
	var word uint64
	for i := range out {
		if i%8 == 0 {
			word = (uint64(seed) + uint64(i/8) + 1) * 0x9e3779b97f4a7c15
			word = (word ^ (word >> 30)) * 0xbf58476d1ce4e5b9
			word = (word ^ (word >> 27)) * 0x94d049bb133111eb
			word ^= word >> 31
		}
		out[i] = byte(word)
		if out[i] == 0 {
			out[i] = 1
		}
		word >>= 8
	}
	return out
}

type group struct {
	first, span, count uint64
	sources            map[uint64][]byte
	rows               []item
	size               int
	done               bool
}

func (g *group) add(f item, raw []byte) []packet {
	if g.done {
		return nil
	}
	if f.kind == member {
		if g.sources[f.id] != nil {
			return nil
		}
		g.sources[f.id] = bytes.Clone(raw)
		g.size += len(raw)
	} else {
		if g.count == 0 {
			g.count = f.count
			g.span = f.offset
		}
		if f.count != g.count || f.offset != g.span || len(g.rows) >= int(2*g.count)+8 ||
			len(g.rows) > 0 && len(g.rows[0].body) != len(f.body) {
			return nil
		}
		f.body = bytes.Clone(f.body)
		g.rows = append(g.rows, f)
		g.size += len(f.body)
	}
	if g.count == 0 || len(g.rows) < 2*(int(g.count)-len(g.sources)) {
		return nil
	}
	var missing []uint64
	for i := uint64(0); i < g.count; i++ {
		if g.sources[i] == nil {
			missing = append(missing, i)
		}
	}
	var result []packet
	if len(missing) > 0 {
		parts := g.solve(missing)
		if parts == nil {
			return nil
		}
		for i, index := range missing {
			p, ok := decode(append(parts[2*i], parts[2*i+1]...))
			if !ok || p.number < g.first || p.number-g.first > g.span || p.raw[0] == 0 || p.expired || p.ack != nil {
				return nil
			}
			last := p.items[len(p.items)-1]
			if last.kind != member || last.id != index || p.number-last.offset != g.first {
				return nil
			}
			result = append(result, p)
		}
	}
	g.done = true
	g.size = 0
	g.sources = nil
	g.rows = nil
	return result
}

// Each missing packet contributes two unknowns. Remove known halves
// before reducing the augmented matrix so work scales with the loss.
func (g *group) solve(missing []uint64) [][]byte {
	n := 2 * len(missing)
	pivots := make([][]byte, n)
	rank := 0
	for _, symbol := range g.rows {
		coeff := factors(symbol.seed, 2*int(g.count))
		row := make([]byte, n+len(symbol.body))
		copy(row[n:], symbol.body)
		for i, index := range missing {
			copy(row[2*i:2*i+2], coeff[2*index:])
		}
		for index, raw := range g.sources {
			split := (len(raw) + 1) / 2
			if index >= g.count || split+2 > len(symbol.body) {
				return nil
			}
			for j, part := range [][]byte{raw[:split], raw[split:]} {
				c := coeff[int(2*index)+j]
				row[n] ^= gf256.Product[c][byte(len(part)>>8)]
				row[n+1] ^= gf256.Product[c][byte(len(part))]
				gf256.AddScaled(row[n+2:], part, c)
			}
		}
		for i := 0; i < n; i++ {
			if row[i] == 0 {
				continue
			}
			if pivots[i] != nil {
				gf256.AddScaled(row[i:], pivots[i][i:], row[i])
				continue
			}
			scale := &gf256.Product[gf256.Inverse[row[i]]]
			for j := i; j < len(row); j++ {
				row[j] = scale[row[j]]
			}
			pivots[i] = row
			rank++
			break
		}
		if rank == n {
			break
		}
	}
	if rank < n {
		return nil
	}
	out := make([][]byte, n)
	for i := n - 1; i >= 0; i-- {
		row := pivots[i]
		for j := i + 1; j < n; j++ {
			if row[j] != 0 {
				gf256.AddScaled(row[n:], pivots[j][n:], row[j])
			}
		}
		length := int(binary.BigEndian.Uint16(row[n:]))
		if length > len(row)-n-2 {
			return nil
		}
		out[i] = row[n+2 : n+2+length]
	}
	return out
}
