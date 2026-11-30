package sframe

import (
	"bytes"
	"testing"

	"github.com/brzb0/godave/pkg/codec"
)

func TestULEB128(t *testing.T) {
	for _, v := range []uint64{0, 1, 127, 128, 300, 0xFFFFFFFF} {
		b := AppendULEB128(nil, v)
		got, _, err := ConsumeULEB128(b)
		if err != nil || got != v {
			t.Fatalf("%d: %v %d", v, err, got)
		}
	}
}

func TestFrameOpus(t *testing.T) {
	var k [16]byte
	for i := range k {
		k[i] = byte(i)
	}
	plain := []byte("opus-payload")
	wire, used, err := Encrypt(k, 1, plain, codec.Opus)
	if err != nil {
		t.Fatal(err)
	}
	if used != 1 {
		t.Fatalf("used nonce %d", used)
	}
	p, err := Parse(wire)
	if err != nil {
		t.Fatal(err)
	}
	if p.Nonce != 1 || len(p.Ranges) != 0 {
		t.Fatalf("bad parse %+v", p)
	}
	pt, err := Decrypt(k, p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pt, plain) {
		t.Fatal("mismatch")
	}
}

func TestOversizeRejected(t *testing.T) {
	big := make([]byte, MaxWireBytes+1)
	if _, err := Parse(big); err == nil {
		t.Fatal("expected oversize rejection")
	}
}
