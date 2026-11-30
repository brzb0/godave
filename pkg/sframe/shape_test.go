package sframe

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/brzb0/godave/pkg/codec"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Pinned locally-generated wire bytes (key 00..0f, nonce 0x2A, OPUS).
// Stability pin, not an official Discord vector: no official DAVE
// media vectors are published. Layout verified against the spec diagram.
func TestFrameByteShapeKAT(t *testing.T) {
	var k [16]byte
	copy(k[:], mustHex(t, "000102030405060708090a0b0c0d0e0f"))
	plain := []byte("opus-payload-20ms!")
	wire, used, err := Encrypt(k, 0x0000002A, plain, codec.Opus)
	if err != nil {
		t.Fatal(err)
	}
	if used != 0x2A {
		t.Fatalf("nonce must round-trip, got %x", used)
	}
	if len(wire) != len(plain)+8+1+1+2 {
		t.Fatalf("wire len %d, want %d", len(wire), len(plain)+12)
	}
	if wire[len(wire)-2] != 0xFA || wire[len(wire)-1] != 0xFA {
		t.Fatal("missing magic marker")
	}
	if wire[len(wire)-3] != byte(len(wire)-len(plain)) {
		t.Fatalf("bad supplemental size %d", wire[len(wire)-3])
	}
	p, err := Parse(wire)
	if err != nil {
		t.Fatal(err)
	}
	if p.Nonce != 0x2A || len(p.Ranges) != 0 {
		t.Fatalf("%+v", p)
	}
	pt, err := Decrypt(k, p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pt, plain) {
		t.Fatal("roundtrip")
	}
	want, err := hex.DecodeString("b26d9e0bd800885b49c2f8f3413e5ed629fb2793d5871dcaa8942a0cfafa")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(wire, want) {
		t.Fatalf("wire mismatch")
	}
	bad := append([]byte(nil), wire...)
	bad[len(bad)-1] ^= 0xFF
	if _, err := Parse(bad); err == nil {
		t.Fatal("expected bad magic rejection")
	}
	if _, err := Parse(wire[:len(wire)-4]); err == nil {
		t.Fatal("expected truncation rejection")
	}
	bigNonce := uint32(300)
	wire2, used2, err := Encrypt(k, bigNonce, plain, codec.Opus)
	if err != nil || used2 != bigNonce {
		t.Fatalf("%v %x", err, used2)
	}
	p2, err := Parse(wire2)
	if err != nil || p2.Nonce != bigNonce {
		t.Fatalf("%+v %v", p2, err)
	}
	if pt2, err := Decrypt(k, p2); err != nil || !bytes.Equal(pt2, plain) {
		t.Fatal("multibyte nonce roundtrip")
	}
	vp8 := append([]byte{0x01}, bytes.Repeat([]byte{0xAA}, 32)...)
	wire3, _, err := Encrypt(k, 7, vp8, codec.VP8)
	if err != nil {
		t.Fatal(err)
	}
	p3, err := Parse(wire3)
	if err != nil || len(p3.Ranges) != 1 {
		t.Fatalf("%+v %v", p3, err)
	}
	if pt3, err := Decrypt(k, p3); err != nil || !bytes.Equal(pt3, vp8) {
		t.Fatal("vp8 ranged roundtrip")
	}
}
