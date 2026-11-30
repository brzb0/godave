package sframe

import (
	"testing"

	"github.com/brzb0/godave/pkg/codec"
)

func BenchmarkParse(b *testing.B) {
	var k [16]byte
	k[0], k[15] = 1, 2
	wire, _, err := Encrypt(k, 1, make([]byte, 120), codec.Opus)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Parse(wire); err != nil {
			b.Fatal(err)
		}
	}
}
