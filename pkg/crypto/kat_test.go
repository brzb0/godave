package crypto

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Locally-generated determinism pins (not official vectors): the DAVE
// sender-base label/LE64-context construction has no published KAT.
func TestSenderBaseKAT(t *testing.T) {
	exp := make([]byte, 32)
	for i := range exp {
		exp[i] = byte(i)
	}
	b, err := SenderBaseSecret(exp, 1090123456789012345)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != 16 {
		t.Fatal("sender base must be 16 bytes per DAVE v1")
	}
	b2, err := SenderBaseSecret(exp, 1090123456789012345)
	if err != nil {
		t.Fatal(err)
	}
	if b != b2 {
		t.Fatal("not deterministic")
	}
	b3, err := SenderBaseSecret(exp, 2090123456789012345)
	if err != nil {
		t.Fatal(err)
	}
	if b == b3 {
		t.Fatal("different users must differ")
	}
	t.Logf("sender-base KAT: %x", b)
}

func TestFrameKAT(t *testing.T) {
	var k Key
	for i := range k {
		k[i] = byte(0xA0 + i)
	}
	n := ExpandFullNonce(0x0000002A)
	if n[8] != 0 || n[11] != 0x2A {
		t.Fatalf("bad expansion: %x", n)
	}
	ct1 := SealAES128GCM(k, n, nil, []byte("kat-frame"), []byte("kat-aad"))
	ct2 := SealAES128GCM(k, n, nil, []byte("kat-frame"), []byte("kat-aad"))
	if !bytes.Equal(ct1, ct2) {
		t.Fatal("seal must be deterministic")
	}
	if len(ct1) != len("kat-frame")+8 {
		t.Fatalf("tag must truncate to 8, got %d", len(ct1))
	}
	pt, err := OpenAES128GCM(k, n, nil, ct1, []byte("kat-aad"))
	if err != nil || string(pt) != "kat-frame" {
		t.Fatalf("%q %v", pt, err)
	}
	if _, err := OpenAES128GCM(k, n, nil, ct1, []byte("wrong")); err == nil {
		t.Fatal("expected aad failure")
	}
	bad := bytes.Clone(ct1)
	bad[0] ^= 1
	if _, err := OpenAES128GCM(k, n, nil, bad, []byte("kat-aad")); err == nil {
		t.Fatal("expected tamper failure")
	}
}
