package gf256

// The KEM and stream repair codes operate on GF(256) with reduction polynomial 0x11d.
var Product [256][256]byte
var Inverse [256]byte

func init() {
	for a := 1; a < 256; a++ {
		for b := 1; b < 256; b++ {
			v := Product[a][b>>1]
			z := v << 1
			if v&128 != 0 {
				z ^= 0x1d
			}
			if b&1 != 0 {
				z ^= byte(a)
			}
			Product[a][b] = z
			if z == 1 {
				Inverse[a] = byte(b)
			}
		}
	}
}

func AddScaled(dst, src []byte, scale byte) {
	table := &Product[scale]
	for i, x := range src {
		dst[i] ^= table[x]
	}
}
