package media

import (
	"bytes"
	"testing"

	"github.com/brzb0/godave/pkg/codec"
	gdcrypto "github.com/brzb0/godave/pkg/crypto"
	"github.com/brzb0/godave/pkg/ratchet"
)

func testRatchets(exp [32]byte) RatchetProvider {
	cache := map[uint64]*ratchet.Ratchet{}
	return func(sender uint64, epoch uint64) (*ratchet.Ratchet, error) {
		if r, ok := cache[sender]; ok {
			return r, nil
		}
		base, err := gdcrypto.SenderBaseSecret(exp[:], sender)
		if err != nil {
			return nil, err
		}
		r := ratchet.New(base)
		cache[sender] = r
		return r, nil
	}
}

func TestProtectRoundtrip(t *testing.T) {
	var exp [32]byte
	for i := range exp {
		exp[i] = 1
	}
	rp := testRatchets(exp)
	for _, tc := range []struct {
		m byte
		c codec.Codec
	}{
		{MediaVoice, codec.Opus}, {MediaVideo, codec.VP9}, {MediaVideo, codec.VP8},
	} {
		plain := []byte("payload-12345")
		if tc.c == codec.VP8 {
			plain = append([]byte{0x01}, bytes.Repeat([]byte{0xAA}, 32)...)
		}
		wire, used, err := Protect(2, 12345, plain, 0x00000001, tc.c, rp)
		if err != nil {
			t.Fatal(err)
		}
		if used != 0x00000001 {
			t.Fatalf("nonce must propagate, got %x", used)
		}
		if wire[len(wire)-2] != 0xFA || wire[len(wire)-1] != 0xFA {
			t.Fatal("missing magic")
		}
		pt, nonce, err := Unprotect(wire, 12345, 2, rp)
		if err != nil {
			t.Fatal(err)
		}
		if nonce != 0x00000001 {
			t.Fatal("inner nonce must match")
		}
		if !bytes.Equal(pt, plain) {
			t.Fatal("mismatch")
		}
	}
}

func TestOversizeDecryptRejected(t *testing.T) {
	var exp [32]byte
	rp := testRatchets(exp)
	big := make([]byte, MaxPlainBytes+OverheadBytes+2)
	for i := range big {
		big[i] = 0x41
	}
	big[len(big)-2], big[len(big)-1] = 0xFA, 0xFA
	if _, _, err := Unprotect(big, 1, 0, rp); err == nil {
		t.Fatal("expected rejection of oversize wire")
	}
}

func BenchmarkProtectVoice(b *testing.B) {
	var exp [32]byte
	rp := testRatchets(exp)
	plain := make([]byte, 120)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := Protect(0, 1, plain, uint32(i+1), codec.Opus, rp); err != nil {
			b.Fatal(err)
		}
	}
}
