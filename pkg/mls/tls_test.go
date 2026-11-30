package mls

import (
	"bytes"
	"errors"
	"sync"
	"testing"
)

func TestUintRoundtrips(t *testing.T) {
	if got := EncodeU8(0xab); !bytes.Equal(got, []byte{0xab}) {
		t.Fatalf("EncodeU8: %x", got)
	}
	u16cases := []uint16{0, 1, 0xff, 0x100, 0x1234, 0xffff}
	for _, v := range u16cases {
		enc := EncodeU16(v)
		got, n, err := DecodeU16(enc)
		if err != nil || n != 2 || got != v {
			t.Fatalf("u16 %d: got %d,%d,%v", v, got, n, err)
		}
		if enc[0] != byte(v>>8) || enc[1] != byte(v) {
			t.Fatalf("u16 %d not big-endian: %x", v, enc)
		}
	}
	u24cases := []uint32{0, 1, 0xff, 0x100, 0xffff, 0x123456, (1 << 24) - 1}
	for _, v := range u24cases {
		enc, err := EncodeU24(v)
		if err != nil {
			t.Fatalf("EncodeU24(%d): %v", v, err)
		}
		if len(enc) != 3 || enc[0] != byte(v>>16) || enc[1] != byte(v>>8) || enc[2] != byte(v) {
			t.Fatalf("u24 %d bad bytes: %x", v, enc)
		}
		got, n, err := DecodeU24(enc)
		if err != nil || n != 3 || got != v {
			t.Fatalf("u24 %d: got %d,%d,%v", v, got, n, err)
		}
	}
	u32cases := []uint32{0, 1, 0xffffff, 0x1000000, 0xdeadbeef, 0xffffffff}
	for _, v := range u32cases {
		got, n, err := DecodeU32(EncodeU32(v))
		if err != nil || n != 4 || got != v {
			t.Fatalf("u32 %d: got %d,%d,%v", v, got, n, err)
		}
	}
	u64cases := []uint64{0, 1, 0xffffffff, 0x100000000, 0xdeadbeefcafe1234, 0xffffffffffffffff}
	for _, v := range u64cases {
		got, n, err := DecodeU64(EncodeU64(v))
		if err != nil || n != 8 || got != v {
			t.Fatalf("u64 %d: got %d,%d,%v", v, got, n, err)
		}
	}
}

func TestUintTruncation(t *testing.T) {
	if _, _, err := DecodeU8(nil); err != ErrTruncated {
		t.Fatalf("u8 empty: %v", err)
	}
	if _, _, err := DecodeU16([]byte{0x01}); err != ErrTruncated {
		t.Fatalf("u16 short: %v", err)
	}
	if _, _, err := DecodeU24(EncodeU16(1)); err != ErrTruncated {
		t.Fatalf("u24 short: %v", err)
	}
	if _, _, err := DecodeU32([]byte{1, 2, 3}); err != ErrTruncated {
		t.Fatalf("u32 short: %v", err)
	}
	if _, _, err := DecodeU64([]byte{1, 2, 3, 4, 5, 6, 7}); err != ErrTruncated {
		t.Fatalf("u64 short: %v", err)
	}
}

func TestUintTrailingBytes(t *testing.T) {
	v, n, err := DecodeU16([]byte{0x12, 0x34, 0x99})
	if err != nil || v != 0x1234 || n != 2 {
		t.Fatalf("got %x,%d,%v", v, n, err)
	}
	v8, n, err := DecodeU8([]byte{0x07, 0x08})
	if err != nil || v8 != 7 || n != 1 {
		t.Fatalf("got %d,%d,%v", v8, n, err)
	}
}

func TestU24Overflow(t *testing.T) {
	for _, v := range []uint32{1 << 24, 1<<24 + 1, 0xffffffff} {
		if _, err := EncodeU24(v); !errors.Is(err, ErrMalformed) {
			t.Fatalf("EncodeU24(%d) err=%v, want ErrMalformed", v, err)
		}
	}
}

func TestOpaqueRoundtrip(t *testing.T) {
	payloads := [][]byte{{}, {0x00}, bytes.Repeat([]byte{0xab}, 255), bytes.Repeat([]byte{0xcd}, 1000)}
	for _, prefix := range []int{Opaque8, Opaque16, Opaque32} {
		for _, p := range payloads {
			if prefix == Opaque8 && len(p) > 255 {
				continue
			}
			enc, err := EncodeOpaque(p, prefix)
			if err != nil {
				t.Fatalf("EncodeOpaque prefix=%d len=%d: %v", prefix, len(p), err)
			}
			if len(enc) != prefix+len(p) {
				t.Fatalf("bad encoded len %d", len(enc))
			}
			got, n, err := DecodeOpaque(enc, prefix)
			if err != nil || n != len(enc) || !bytes.Equal(got, p) {
				t.Fatalf("prefix=%d len=%d: n=%d err=%v", prefix, len(p), n, err)
			}
		}
	}
}

func TestOpaqueErrors(t *testing.T) {
	for _, bad := range []int{-1, 0, 3, 5, 8} {
		if _, err := EncodeOpaque([]byte{1}, bad); !errors.Is(err, ErrMalformed) {
			t.Fatalf("EncodeOpaque prefix=%d err=%v", bad, err)
		}
		if _, _, err := DecodeOpaque([]byte{1}, bad); !errors.Is(err, ErrMalformed) {
			t.Fatalf("DecodeOpaque prefix=%d err=%v", bad, err)
		}
	}
	if _, err := EncodeOpaque(bytes.Repeat([]byte{1}, 256), Opaque8); !errors.Is(err, ErrMalformed) {
		t.Fatalf("opaque8 overflow err=%v", err)
	}
	if _, err := EncodeOpaque(bytes.Repeat([]byte{1}, 65536), Opaque16); !errors.Is(err, ErrMalformed) {
		t.Fatalf("opaque16 overflow err=%v", err)
	}
	// Truncated header.
	if _, _, err := DecodeOpaque([]byte{}, Opaque8); err != ErrTruncated {
		t.Fatalf("empty header: %v", err)
	}
	if _, _, err := DecodeOpaque([]byte{0x01}, Opaque16); err != ErrTruncated {
		t.Fatalf("short header: %v", err)
	}
	// Declared length beyond buffer.
	if _, _, err := DecodeOpaque([]byte{0x05, 0x01, 0x02}, Opaque8); err != ErrTruncated {
		t.Fatalf("short payload: %v", err)
	}
	// Declared 4GB length with tiny buffer must be truncated, not OOM.
	huge := append(EncodeU32(0xffffffff), 0x00)
	if _, _, err := DecodeOpaque(huge, Opaque32); err != ErrTruncated {
		t.Fatalf("huge declared: %v", err)
	}
	// Trailing bytes are left for the caller: consumed count is exact.
	enc, _ := EncodeOpaque([]byte{0xaa, 0xbb}, Opaque16)
	enc = append(enc, 0xff)
	got, n, err := DecodeOpaque(enc, Opaque16)
	if err != nil || n != len(enc)-1 || !bytes.Equal(got, []byte{0xaa, 0xbb}) {
		t.Fatalf("trailing: %x %d %v", got, n, err)
	}
}

func TestPrefixSizes(t *testing.T) {
	cases := []struct {
		n    int
		want int
	}{
		{0, 1}, {1, 1}, {255, 1}, {256, 2}, {257, 2},
		{65535, 2}, {65536, 4}, {1 << 24, 4},
	}
	for _, c := range cases {
		if got := PrefixSizeForLen(c.n); got != c.want {
			t.Fatalf("PrefixSizeForLen(%d)=%d want %d", c.n, got, c.want)
		}
	}
	if MaxLenForPrefix(1) != 255 || MaxLenForPrefix(2) != 65535 || MaxLenForPrefix(4) != 1<<32-1 {
		t.Fatal("bad MaxLenForPrefix")
	}
	if MaxLenForPrefix(3) != -1 || MaxLenForPrefix(0) != -1 {
		t.Fatal("MaxLenForPrefix(3) must be -1")
	}
}

func TestVarLenVec(t *testing.T) {
	sizes := []int{0, 1, 255, 256, 257, 1000, 65535, 65536, 70000}
	for _, s := range sizes {
		p := bytes.Repeat([]byte{0x5a}, s)
		enc, err := EncodeVarLenVec(p)
		if err != nil {
			t.Fatalf("EncodeVarLenVec(%d): %v", s, err)
		}
		prefix := PrefixSizeForLen(s)
		if len(enc) != prefix+s {
			t.Fatalf("size %d: encoded len %d want %d", s, len(enc), prefix+s)
		}
		got, n, err := DecodeVarLenVec(enc, prefix)
		if err != nil || n != len(enc) || !bytes.Equal(got, p) {
			t.Fatalf("size %d: n=%d err=%v", s, n, err)
		}
		// A wrong header width is caller error: it must either fail
		// or, at minimum, not reproduce the original payload.
		if s > 0 {
			wrong := 4
			if prefix == 4 {
				wrong = 1
			}
			if got, _, err := DecodeVarLenVec(enc, wrong); err == nil && bytes.Equal(got, p) {
				t.Fatalf("size %d: wrong-width decode reproduced payload", s)
			}
		}
		// Truncation at every split point of a small vector.
		if s == 257 {
			for i := 0; i < len(enc); i++ {
				if _, _, err := DecodeVarLenVec(enc[:i], prefix); err != ErrTruncated {
					t.Fatalf("trunc %d/%d: %v", i, len(enc), err)
				}
			}
		}
	}
	if _, _, err := DecodeVarLenVec([]byte{0x01}, 3); !errors.Is(err, ErrMalformed) {
		t.Fatalf("bad prefix err=%v", err)
	}
}

func TestOptional(t *testing.T) {
	absent := EncodeOptional(false, []byte{0x99})
	if !bytes.Equal(absent, []byte{0x00}) {
		t.Fatalf("absent: %x", absent)
	}
	present, rest, err := DecodeOptional(absent)
	if err != nil || present || len(rest) != 0 {
		t.Fatalf("decode absent: %v %v %x", present, err, rest)
	}
	enc := EncodeOptional(true, []byte{0xde, 0xad})
	if !bytes.Equal(enc, []byte{0x01, 0xde, 0xad}) {
		t.Fatalf("present: %x", enc)
	}
	present, rest, err = DecodeOptional(enc)
	if err != nil || !present || !bytes.Equal(rest, []byte{0xde, 0xad}) {
		t.Fatalf("decode present: %v %v %x", present, err, rest)
	}
	if _, _, err := DecodeOptional(nil); err != ErrTruncated {
		t.Fatalf("empty optional: %v", err)
	}
	if _, _, err := DecodeOptional([]byte{0x02}); !errors.Is(err, ErrMalformed) {
		t.Fatalf("presence=2: %v", err)
	}
	for _, b := range []byte{0x03, 0x10, 0xff} {
		if _, _, err := DecodeOptional([]byte{b}); !errors.Is(err, ErrMalformed) {
			t.Fatalf("presence=%#02x: %v", b, err)
		}
	}
}

func TestFixed(t *testing.T) {
	p := []byte{1, 2, 3, 4}
	if got := EncodeFixed(p); !bytes.Equal(got, p) {
		t.Fatalf("EncodeFixed: %x", got)
	}
	p[0] = 9
	if got := EncodeFixed([]byte{1, 2, 3, 4}); got[0] != 1 {
		t.Fatalf("EncodeFixed must copy: %x", got)
	}
	got, n, err := DecodeFixed([]byte{0xa, 0xb, 0xc, 0xff}, 3)
	if err != nil || n != 3 || !bytes.Equal(got, []byte{0xa, 0xb, 0xc}) {
		t.Fatalf("DecodeFixed: %x %d %v", got, n, err)
	}
	if _, _, err := DecodeFixed([]byte{1, 2}, 3); err != ErrTruncated {
		t.Fatalf("short fixed: %v", err)
	}
	if _, _, err := DecodeFixed([]byte{1}, -1); !errors.Is(err, ErrMalformed) {
		t.Fatalf("negative fixed: %v", err)
	}
	if got, n, err := DecodeFixed([]byte{1, 2}, 0); err != nil || n != 0 || len(got) != 0 {
		t.Fatalf("zero fixed: %x %d %v", got, n, err)
	}
}

func TestWriterReaderRoundtrip(t *testing.T) {
	w := NewWriter(64)
	w.WriteU8(0x42)
	w.WriteU16(0x1234)
	if err := w.WriteU24(0xabcdef); err != nil {
		t.Fatal(err)
	}
	w.WriteU32(0xdeadbeef)
	w.WriteU64(0x0102030405060708)
	w.WriteBytes([]byte{0xaa, 0xbb})
	if err := w.WriteOpaque([]byte("hello"), Opaque16); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteVarLenVec(bytes.Repeat([]byte{0x77}, 300)); err != nil {
		t.Fatal(err)
	}
	w.WriteOptional(false, nil)
	w.WriteOptional(true, []byte{0x99})
	if err := w.Err(); err != nil {
		t.Fatal(err)
	}
	if w.Bytes() == nil {
		t.Fatal("Bytes() nil without error")
	}

	r := NewReader(w.Bytes())
	if v, err := r.ReadU8(); err != nil || v != 0x42 {
		t.Fatalf("u8: %v %x", err, v)
	}
	if v, err := r.ReadU16(); err != nil || v != 0x1234 {
		t.Fatalf("u16: %v %x", err, v)
	}
	if v, err := r.ReadU24(); err != nil || v != 0xabcdef {
		t.Fatalf("u24: %v %x", err, v)
	}
	if v, err := r.ReadU32(); err != nil || v != 0xdeadbeef {
		t.Fatalf("u32: %v %x", err, v)
	}
	if v, err := r.ReadU64(); err != nil || v != 0x0102030405060708 {
		t.Fatalf("u64: %v %x", err, v)
	}
	if v, err := r.ReadBytes(2); err != nil || !bytes.Equal(v, []byte{0xaa, 0xbb}) {
		t.Fatalf("fixed: %v %x", err, v)
	}
	if v, err := r.ReadOpaque(Opaque16); err != nil || string(v) != "hello" {
		t.Fatalf("opaque: %v %q", err, v)
	}
	if v, err := r.ReadVarLenVec(PrefixSizeForLen(300)); err != nil || len(v) != 300 {
		t.Fatalf("varlen: %v len=%d", err, len(v))
	}
	if present, err := r.ReadOptional(); err != nil || present {
		t.Fatalf("opt-absent: %v %v", present, err)
	}
	if present, err := r.ReadOptional(); err != nil || !present {
		t.Fatalf("opt-present: %v %v", present, err)
	}
	if v, err := r.ReadU8(); err != nil || v != 0x99 {
		t.Fatalf("opt payload: %v %x", err, v)
	}
	if err := r.ExpectEnd(); err != nil {
		t.Fatalf("ExpectEnd: %v", err)
	}
	if r.Consumed() != w.Len() || r.Remaining() != 0 {
		t.Fatalf("consumed=%d len=%d", r.Consumed(), w.Len())
	}
}

func TestReaderErrors(t *testing.T) {
	r := NewReader([]byte{0x01})
	if _, err := r.ReadU16(); err != ErrTruncated {
		t.Fatalf("want truncated, got %v", err)
	}
	r = NewReader([]byte{0x05})
	if _, err := r.ReadOpaque(Opaque8); err != ErrTruncated {
		t.Fatalf("want truncated, got %v", err)
	}
	r = NewReader([]byte{0x02})
	if _, err := r.ReadOptional(); !errors.Is(err, ErrMalformed) {
		t.Fatalf("want malformed, got %v", err)
	}
	r = NewReader([]byte{0x01, 0x02})
	if err := r.ExpectEnd(); !errors.Is(err, ErrMalformed) {
		t.Fatalf("want malformed trailing, got %v", err)
	}
	if err := NewReader(nil).ExpectEnd(); err != nil {
		t.Fatalf("empty ExpectEnd: %v", err)
	}
}

func TestWriterStickyError(t *testing.T) {
	var w Writer
	if err := w.WriteU24(1 << 24); !errors.Is(err, ErrMalformed) {
		t.Fatalf("want malformed, got %v", err)
	}
	w.WriteU8(0xff) // must be dropped
	if err := w.WriteOpaque([]byte{1}, 3); !errors.Is(err, ErrMalformed) {
		t.Fatalf("second error should report first: %v", err)
	}
	if w.Err() == nil {
		t.Fatal("sticky error missing")
	}
	if w.Bytes() != nil {
		t.Fatal("Bytes() must be nil after error")
	}
	w.Reset()
	if w.Err() != nil || w.Len() != 0 {
		t.Fatal("Reset must clear error and buffer")
	}
	w.WriteU8(0x01)
	if !bytes.Equal(w.Bytes(), []byte{0x01}) {
		t.Fatalf("after reset: %x", w.Bytes())
	}
	neg := NewWriter(-5)
	neg.WriteU8(1)
	if neg.Len() != 1 {
		t.Fatal("negative capacity mishandled")
	}
}

func TestConcurrentStatelessUse(t *testing.T) {
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				p := bytes.Repeat([]byte{byte(g + i)}, i)
				enc, err := EncodeVarLenVec(p)
				if err != nil {
					t.Error(err)
					return
				}
				got, _, err := DecodeVarLenVec(enc, PrefixSizeForLen(i))
				if err != nil || !bytes.Equal(got, p) {
					t.Errorf("g=%d i=%d: %v", g, i, err)
					return
				}
				if _, _, err := DecodeU64(EncodeU64(uint64(g<<32 | i))); err != nil {
					t.Error(err)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestDecodeOpaqueAliasing(t *testing.T) {
	enc, _ := EncodeOpaque([]byte{0xaa}, Opaque8)
	got, _, err := DecodeOpaque(enc, Opaque8)
	if err != nil {
		t.Fatal(err)
	}
	got[0] = 0xbb
	if enc[1] != 0xbb {
		t.Fatal("DecodeOpaque should return a sub-slice aliasing the input")
	}
}
