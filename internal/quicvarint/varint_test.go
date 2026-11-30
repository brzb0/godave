package quicvarint

import "testing"

func TestBoundaries(t *testing.T) {
	for _, v := range []uint64{0, 63, 64, 16383, 16384, 1073741823, 1073741824, Max} {
		b, err := Append(nil, v)
		if err != nil {
			t.Fatalf("%d: %v", v, err)
		}
		if len(b) != Len(v) {
			t.Fatalf("%d: len %d", v, len(b))
		}
		got, n, err := Consume(b)
		if err != nil || got != v || n != len(b) {
			t.Fatalf("%d: %d %d %v", v, got, n, err)
		}
	}
	if _, err := Append(nil, Max+1); err == nil {
		t.Fatal("must reject > 2^62-1")
	}
	for _, bad := range [][]byte{{0x40, 0x00}, {0x80, 0x00, 0x00, 0x00}, {0xC0, 0, 0, 0, 0, 0, 0, 0}} {
		if _, _, err := Consume(bad); err == nil {
			t.Fatalf("non-minimal %x must be rejected", bad)
		}
	}
	if _, _, err := Consume(nil); err == nil {
		t.Fatal("empty must fail")
	}
}
