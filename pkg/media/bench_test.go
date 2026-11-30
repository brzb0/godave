package media

import (
	"testing"

	"github.com/brzb0/godave/pkg/codec"
)

func BenchmarkRoundtrip(b *testing.B) {
	var exp [32]byte
	rp := testRatchets(exp)
	plain := make([]byte, 120)
	wire, _, err := Protect(0, 1, plain, 1, codec.Opus, rp)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := Unprotect(wire, 1, 0, rp); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVideoVP8(b *testing.B) {
	var exp [32]byte
	rp := testRatchets(exp)
	plain := append([]byte{0x10}, make([]byte, 1200)...)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := Protect(0, 1, plain, uint32(i+1), codec.VP8, rp); err != nil {
			b.Fatal(err)
		}
	}
}
