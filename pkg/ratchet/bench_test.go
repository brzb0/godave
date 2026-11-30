package ratchet

import "testing"

func BenchmarkGetHit(b *testing.B) {
	var base [16]byte
	r := New(base)
	if _, err := r.Get(0); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := r.Get(0); err != nil {
			b.Fatal(err)
		}
	}
}
