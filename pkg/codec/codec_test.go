package codec

import "testing"

func TestVP8(t *testing.T) {
	if got := UnencryptedRanges(VP8, nil); len(got) != 0 {
		t.Fatal("empty")
	}
	key := append([]byte{0x10}, make([]byte, 20)...)
	key[0] &= 0xFE
	if got := UnencryptedRanges(VP8, key); len(got) != 1 || got[0].Length != 10 {
		t.Fatalf("%+v", got)
	}
	if got := UnencryptedRanges(VP8, []byte{0x01, 0x02}); len(got) != 1 || got[0].Length != 1 {
		t.Fatalf("%+v", got)
	}
}

func TestH264AnnexB(t *testing.T) {
	frame := []byte{0, 0, 0, 1, 0x67, 0x42, 0x00, 0, 0, 0, 1, 0x65, 0x88, 0x84, 0x21}
	r := UnencryptedRanges(H264, frame)
	if len(r) != 2 {
		t.Fatalf("%+v", r)
	}
	if r[0].Offset != 0 || r[0].Length != 7 {
		t.Fatalf("sps must be clear: %+v", r[0])
	}
	if r[1].Offset != 11 || r[1].Length != 1 {
		t.Fatalf("vcl header clear: %+v", r[1])
	}
	if got := UnencryptedRanges(H264, []byte{1, 2, 3, 4}); len(got) != 0 {
		t.Fatal("no annex-b must fully encrypt")
	}
}

func TestH265AnnexB(t *testing.T) {
	frame := []byte{0, 0, 1, 0x42, 0x01, 0xAA, 0xBB, 0, 0, 1, 0x26, 0x01, 0xCC}
	r := UnencryptedRanges(H265, frame)
	if len(r) != 2 {
		t.Fatalf("%+v", r)
	}
	if r[0].Length != 7 || r[1].Offset != 10 || r[1].Length != 2 {
		t.Fatalf("%+v", r)
	}
}

func TestAV1OBU(t *testing.T) {
	frame := []byte{0x0A, 0x03, 0xAA, 0xBB, 0xCC}
	r := UnencryptedRanges(AV1, frame)
	if len(r) != 1 || r[0].Offset != 0 || r[0].Length != 2 {
		t.Fatalf("%+v", r)
	}
	dropped := []byte{0x12, 0x01, 0xFF, 0x0A, 0x01, 0xEE}
	r2 := UnencryptedRanges(AV1, dropped)
	if len(r2) != 1 || r2[0].Offset != 3 {
		t.Fatalf("temporal delimiter must be skipped: %+v", r2)
	}
}


func TestShortVP8FullyEncrypts(t *testing.T) {
	if got := UnencryptedRanges(VP8, []byte{0x10, 0x01}); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
	if got := UnencryptedRanges(VP8, nil); len(got) != 0 {
		t.Fatal("nil")
	}
}

func TestAV1ForbiddenAndTruncated(t *testing.T) {
	if got := UnencryptedRanges(AV1, []byte{0x80, 0x01}); got != nil {
		t.Fatalf("%+v", got)
	}
	if got := UnencryptedRanges(AV1, []byte{0x0E}); got != nil {
		t.Fatalf("truncated ext must fail closed: %+v", got)
	}
}

func TestH264EmptyNALAndCap(t *testing.T) {
	frame := []byte{0, 0, 1, 1, 0, 0, 1, 0x65, 0x11}
	r := UnencryptedRanges(H264, frame)
	for _, x := range r {
		if x.Length <= 0 {
			t.Fatalf("%+v", r)
		}
	}
	big := []byte{}
	for i := 0; i < 20; i++ {
		big = append(big, 0, 0, 1, 0x65, 0xAA)
	}
	if got := UnencryptedRanges(H264, big); len(got) > MaxRanges {
		t.Fatalf("%d ranges", len(got))
	}
}

func TestIntoNoAllocOpus(t *testing.T) {
	var buf [8]Range
	n := testing.AllocsPerRun(20, func() {
		_ = UnencryptedRangesInto(Opus, []byte{1, 2, 3}, buf[:0])
	})
	if n != 0 {
		t.Fatalf("%v allocs", n)
	}
}
