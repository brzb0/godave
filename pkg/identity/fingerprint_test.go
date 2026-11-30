package identity

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/hex"
	"crypto/elliptic"
	"math/big"
	"strings"
	"testing"
)

func TestFingerprintSymmetric(t *testing.T) {
	a, err := GenerateP256()
	if err != nil {
		t.Fatal(err)
	}
	b, err := GenerateP256()
	if err != nil {
		t.Fatal(err)
	}
	pa := MarshalUncompressed(&a.PublicKey)
	pb := MarshalUncompressed(&b.PublicKey)
	f1, err := FingerprintV0(111, pa, 222, pb)
	if err != nil {
		t.Fatal(err)
	}
	if len(f1) != 64 {
		t.Fatal("must be 64 bytes")
	}
	f2, err := FingerprintV0(222, pb, 111, pa)
	if err != nil {
		t.Fatal(err)
	}
	if string(f1) != string(f2) {
		t.Fatal("fingerprint must be order independent")
	}
	c, _ := GenerateP256()
	f3, err := FingerprintV0(111, pa, 333, MarshalUncompressed(&c.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	if string(f1) == string(f3) {
		t.Fatal("different pairs must differ")
	}
	code, err := FingerprintCode(f1)
	if err != nil {
		t.Fatal(err)
	}
	if len(strings.Split(code, "-")) != 9 {
		t.Fatalf("45-digit code in 9 groups, got %q", code)
	}
}


func hexEncode(b []byte) string { return hex.EncodeToString(b) }

func fixedKey(t *testing.T, seed byte) *ecdsa.PublicKey {
	t.Helper()
	scalar := make([]byte, 32)
	for i := range scalar {
		scalar[i] = seed + byte(i)
	}
	d := new(big.Int).SetBytes(scalar)
	x, y := elliptic.P256().ScalarBaseMult(d.Bytes())
	return &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}
}

// Locally-generated pin with fixed seeds (not an official Discord vector):
// locks the construction; ordering rule verified by symmetry test.
// Locally-generated pin with fixed seeds (not an official Discord vector):
// locks the construction; ordering rule verified by symmetry test.
func TestFingerprintKAT(t *testing.T) {
	pa := MarshalUncompressed(fixedKey(t, 1))
	pb := MarshalUncompressed(fixedKey(t, 0x40))
	fp, err := FingerprintV0(1090123456789012345, pa, 2090123456789012345, pb)
	if err != nil {
		t.Fatal(err)
	}
	code, err := FingerprintCode(fp)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := hexEncode(fp), "2674acc3ba22e337bbbe3bcd7299c29be5f8f6e53bb1c29bbd3e3e04f87f932ea38df1c78b526c05489763175d02f21e93b11c767f100d3e5399239791818c5b"; got != want {
		t.Fatalf("fingerprint KAT mismatch:\ngot  %s", got)
	}
	if code != "36602-68638-10210-29477-91549-85503-63153-26533-98973" {
		t.Fatalf("code KAT mismatch: %s", code)
	}
	if len(code) != 9*5+8 {
		t.Fatalf("bad code %q", code)
	}
	for _, g := range strings.Split(code, "-") {
		if len(g) != 5 {
			t.Fatalf("bad group %q", g)
		}
		for _, ch := range g {
			if ch < '0' || ch > '9' {
				t.Fatalf("non-digit %q", g)
			}
		}
	}
	if _, err := FingerprintV0(1, nil, 2, pb); err == nil {
		t.Fatal("empty pub must fail")
	}
	if _, err := FingerprintV0(1, []byte{0x04, 0x01}, 2, pb); err == nil {
		t.Fatal("invalid point must fail")
	}
}

// Locally-generated pin (not an official vector): fixed seed key, fixed
// session id. Locks the framing; official interop needs a Discord-side KAT.
func TestSelfSignableBytes(t *testing.T) {
	pub := MarshalUncompressed(fixedKey(t, 0x42))
	data, _ := selfSignableData("session-abc-123", pub)
	if !bytes.HasPrefix(data, append([]byte{0x1c}, []byte("MLS 1.0 DiscordSelfSignature")...)) {
		t.Fatal("missing mls label prefix")
	}
	want := "1c4d4c5320312e3020446973636f726453656c665369676e6174757265405173657373696f6e2d6162632d3132333a04ead21b1728c2472ac6a52bd5e073cd3179c9ccd09bc7325d9c9d21cd0f317b2d1c3c0dad00b4f20fd1b89fb88c2febdf99269213a9b628a47a5fe26a9ec57c4e"
	if got := hex.EncodeToString(data); got != want {
		t.Fatalf("signable mismatch:\ngot  %s", got)
	}
}

func TestSelfSignatureRoundtrip(t *testing.T) {
	k, err := GenerateP256()
	if err != nil {
		t.Fatal(err)
	}
	pub := MarshalUncompressed(&k.PublicKey)
	sig, err := SelfSignature(k, "session-abc-123", pub)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifySelfSignature(&k.PublicKey, "session-abc-123", pub, sig) {
		t.Fatal("must verify")
	}
	if VerifySelfSignature(&k.PublicKey, "other-session", pub, sig) {
		t.Fatal("wrong session must fail")
	}
	bad := append([]byte(nil), sig...)
	bad[0] ^= 1
	if VerifySelfSignature(&k.PublicKey, "session-abc-123", pub, bad) {
		t.Fatal("tampered sig must fail")
	}
}
