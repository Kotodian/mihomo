package tsubasa

import (
	"bytes"
	"reflect"
	"testing"
)

func TestRepairVector(t *testing.T) {
	sources := [][]byte{[]byte("abcd"), []byte("z"), []byte("xy")}
	got := encodeRepair(sources, 0xfabc1234)
	if !bytes.Equal(got, []byte{0, 224, 115, 194, 122, 64}) {
		t.Fatalf("coded %x", got)
	}
	d := newDecoder(3)
	d.addRepair(0xfabc1234, got)
	d.addRepair(0xfabc1234, got)
	d.addSource(0, sources[0])
	if d.decode() != nil {
		t.Fatal("dependent repair increased rank")
	}
	d.addSource(2, sources[2])
	if !reflect.DeepEqual(d.decode(), sources) {
		t.Fatalf("decoded %x", d.decode())
	}
}

func TestRepairOnly(t *testing.T) {
	for _, k := range []int{13, 14} {
		sources := make([][]byte, k)
		for i := range sources {
			sources[i] = bytes.Repeat([]byte{byte(i + 1)}, 89)
		}
		d := newDecoder(k)
		// The first 14 seeds here give only 13 independent rows for k=14.
		for i := 1; i <= k+2 && d.decode() == nil; i++ {
			seed := uint32(i) * 0x9e3779b9
			repair := encodeRepair(sources, seed)
			if len(repair) != 91 {
				t.Fatalf("repair length %d", len(repair))
			}
			d.addRepair(seed, repair)
		}
		if !reflect.DeepEqual(d.decode(), sources) {
			t.Fatalf("failed at k=%d, rank=%d", k, d.rank)
		}
	}
}
