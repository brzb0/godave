package mls

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"math/big"
	"testing"
)

// leafTestPriv derives a deterministic P-256 key from a seed so tests
// need no randomness for key material (signatures themselves use
// crypto/rand, which is fine because verification is deterministic).
func leafTestPriv(t *testing.T, seed string) *ecdsa.PrivateKey {
	t.Helper()
	h := sha256.Sum256([]byte("godave/mls leaf test v1:" + seed))
	n := elliptic.P256().Params().N
	d := new(big.Int).SetBytes(h[:])
	d.Mod(d, new(big.Int).Sub(n, big.NewInt(1)))
	d.Add(d, big.NewInt(1))
	x, y := elliptic.P256().ScalarBaseMult(d.Bytes())
	return &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, D: d}
}

func leafTestPub(t *testing.T, priv *ecdsa.PrivateKey) []byte {
	t.Helper()
	b := elliptic.Marshal(elliptic.P256(), priv.X, priv.Y)
	if len(b) != SignatureKeySize {
		t.Fatalf("pub len = %d, want %d", len(b), SignatureKeySize)
	}
	return b
}

func leafTestNode(t *testing.T) (LeafNode, *ecdsa.PrivateKey) {
	t.Helper()
	priv := leafTestPriv(t, "leaf")
	n := NewLeafNode(leafTestPub(t, priv), NewBasicCredential(0x0102030405060708), DefaultCapabilities(), Lifetime{NotBefore: 100, NotAfter: 200})
	return n, priv
}

func TestLeafCredentialRoundtrip(t *testing.T) {
	c := NewBasicCredential(0x0102030405060708)
	if c.Type != CredentialTypeBasic {
		t.Fatalf("type = %d", c.Type)
	}
	if got, err := c.Snowflake(); err != nil || got != 0x0102030405060708 {
		t.Fatalf("snowflake = %x, %v", got, err)
	}
	enc, err := c.Encode()
	if err != nil {
		t.Fatal(err)
	}
	dec, n, err := DecodeCredential(enc)
	if err != nil || n != len(enc) {
		t.Fatalf("decode = %v, %d", err, n)
	}
	if dec.Type != c.Type || !bytes.Equal(dec.Identity, c.Identity) {
		t.Fatalf("mismatch %+v vs %+v", dec, c)
	}
	if _, _, err := DecodeCredential(enc[:2]); err == nil {
		t.Fatal("expected error on truncated credential")
	}
	if _, _, err := DecodeCredential(enc[:len(enc)-1]); err == nil {
		t.Fatal("expected error on short identity")
	}
}

func TestLeafCapabilitiesRoundtrip(t *testing.T) {
	c := DefaultCapabilities()
	c.Extensions = []uint16{ExtensionTypeApplicationID}
	c.Proposals = []uint16{1, 2}
	enc, err := c.Encode()
	if err != nil {
		t.Fatal(err)
	}
	dec, n, err := DecodeCapabilities(enc)
	if err != nil || n != len(enc) {
		t.Fatalf("decode = %v, %d", err, n)
	}
	for i, want := range [][]uint16{c.Ciphersuites, c.Extensions, c.Proposals, c.Credentials} {
		var got []uint16
		switch i {
		case 0:
			got = dec.Ciphersuites
		case 1:
			got = dec.Extensions
		case 2:
			got = dec.Proposals
		case 3:
			got = dec.Credentials
		}
		if len(got) != len(want) {
			t.Fatalf("list %d len = %d, want %d", i, len(got), len(want))
		}
		for j := range want {
			if got[j] != want[j] {
				t.Fatalf("list %d[%d] = %d, want %d", i, j, got[j], want[j])
			}
		}
	}
}

func TestLeafLifetimeRoundtrip(t *testing.T) {
	l := Lifetime{NotBefore: 100, NotAfter: 200}
	enc := l.Encode()
	if len(enc) != 16 {
		t.Fatalf("len = %d", len(enc))
	}
	dec, n, err := DecodeLifetime(enc)
	if err != nil || n != 16 || dec != l {
		t.Fatalf("decode = %+v, %d, %v", dec, n, err)
	}
	if _, _, err := DecodeLifetime(enc[:15]); err != ErrTruncated {
		t.Fatalf("got %v", err)
	}
	if _, _, err := DecodeLifetime((&Lifetime{NotBefore: 5, NotAfter: 4}).Encode()); err == nil {
		t.Fatal("expected error for inverted lifetime")
	}
}

func TestLeafNodeEncodeRoundtrip(t *testing.T) {
	n, priv := leafTestNode(t)
	if err := n.Sign(priv); err != nil {
		t.Fatal(err)
	}
	if len(n.Signature) != SignatureSize {
		t.Fatalf("sig len = %d", len(n.Signature))
	}
	enc, err := n.Encode()
	if err != nil {
		t.Fatal(err)
	}
	dec, m, err := DecodeLeafNode(enc)
	if err != nil || m != len(enc) {
		t.Fatalf("decode = %v, %d/%d", err, m, len(enc))
	}
	re, err := dec.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(re, enc) {
		t.Fatal("re-encode mismatch")
	}
	if err := dec.Verify(); err != nil {
		t.Fatalf("verify after roundtrip: %v", err)
	}
}

func TestLeafNodeSignVerify(t *testing.T) {
	n, priv := leafTestNode(t)
	a, err := n.TBS()
	if err != nil {
		t.Fatal(err)
	}
	b, err := n.TBS()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("TBS not deterministic")
	}
	if err := n.Sign(priv); err != nil {
		t.Fatal(err)
	}
	if err := n.Verify(); err != nil {
		t.Fatalf("verify: %v", err)
	}
	bad := n
	bad.Credential.Identity = append([]byte(nil), n.Credential.Identity...)
	bad.Credential.Identity[0] ^= 0xff
	if err := bad.Verify(); err == nil {
		t.Fatal("tampered credential verified")
	}
	bad = n
	bad.Signature = append([]byte(nil), n.Signature...)
	bad.Signature[0] ^= 0x01
	if err := bad.Verify(); err == nil {
		t.Fatal("tampered signature verified")
	}
	other := leafTestPriv(t, "other")
	bad = n
	bad.SignatureKey = leafTestPub(t, other)
	if err := bad.Verify(); err == nil {
		t.Fatal("wrong-key signature verified")
	}
	if err := bad.Sign(other); err != nil {
		t.Fatalf("re-sign with matching key: %v", err)
	}
	if err := bad.Verify(); err != nil {
		t.Fatalf("verify after re-sign: %v", err)
	}
	mismatch := n
	mismatch.SignatureKey = leafTestPub(t, other)
	if err := mismatch.Sign(priv); err == nil {
		t.Fatal("expected signer-mismatch error")
	}
}

func TestLeafNodeTBSLayout(t *testing.T) {
	n, _ := leafTestNode(t)
	tbs, err := n.TBS()
	if err != nil {
		t.Fatal(err)
	}
	if len(tbs) < 2 || tbs[0] != 0 || tbs[1] != byte(Ciphersuite) {
		t.Fatalf("tbs missing ciphersuite prefix: %x", tbs[:2])
	}
	if tbs[len(tbs)-1] != LeafNodeSourceKeyPackage {
		t.Fatalf("tbs trailing source = %d", tbs[len(tbs)-1])
	}
	if !bytes.Contains(tbs, []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}) {
		t.Fatal("tbs missing identity")
	}
	if n.Source != LeafNodeSourceKeyPackage {
		t.Fatalf("default source = %d", n.Source)
	}
	if Ciphersuite != 2 || CredentialTypeBasic != 1 {
		t.Fatal("constant drift")
	}
}

func TestLeafKeyPackageRoundtrip(t *testing.T) {
	n, priv := leafTestNode(t)
	if err := n.Sign(priv); err != nil {
		t.Fatal(err)
	}
	initPriv := leafTestPriv(t, "init")
	kp := NewKeyPackage(leafTestPub(t, initPriv), n, []byte("test-group"))
	if err := kp.Sign(priv); err != nil {
		t.Fatal(err)
	}
	if err := kp.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := kp.Verify(); err != nil {
		t.Fatalf("verify: %v", err)
	}
	enc, err := kp.Encode()
	if err != nil {
		t.Fatal(err)
	}
	dec, m, err := DecodeKeyPackage(enc)
	if err != nil || m != len(enc) {
		t.Fatalf("decode = %v, %d/%d", err, m, len(enc))
	}
	if string(dec.GroupID) != "test-group" {
		t.Fatalf("group = %q", dec.GroupID)
	}
	re, err := dec.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(re, enc) {
		t.Fatal("re-encode mismatch")
	}
	if err := dec.Verify(); err != nil {
		t.Fatalf("verify after roundtrip: %v", err)
	}
	bad := dec
	bad.Signature = append([]byte(nil), dec.Signature...)
	bad.Signature[63] ^= 0x02
	if err := bad.Verify(); err == nil {
		t.Fatal("tampered key package verified")
	}
}

func TestLeafKeyPackageNoGroupID(t *testing.T) {
	n, priv := leafTestNode(t)
	if err := n.Sign(priv); err != nil {
		t.Fatal(err)
	}
	kp := NewKeyPackage(leafTestPub(t, leafTestPriv(t, "init2")), n, nil)
	if err := kp.Sign(priv); err != nil {
		t.Fatal(err)
	}
	enc, err := kp.Encode()
	if err != nil {
		t.Fatal(err)
	}
	dec, m, err := DecodeKeyPackage(enc)
	if err != nil || m != len(enc) {
		t.Fatalf("decode = %v, %d", err, m)
	}
	if len(dec.GroupID) != 0 {
		t.Fatalf("group = %q", dec.GroupID)
	}
	// Strict RFC 9420 form without the trailing DAVE group ID field.
	dec2, m, err := DecodeKeyPackage(enc[:len(enc)-2])
	if err != nil || m != len(enc)-2 {
		t.Fatalf("compat decode = %v, %d", err, m)
	}
	if len(dec2.GroupID) != 0 {
		t.Fatalf("group = %q", dec2.GroupID)
	}
	if err := dec2.Verify(); err != nil {
		t.Fatalf("compat verify: %v", err)
	}
	if _, _, err := DecodeKeyPackage(enc[:len(enc)-1]); err == nil {
		t.Fatal("expected error on truncated key package")
	}
}

func TestLeafValidation(t *testing.T) {
	good, priv := leafTestNode(t)
	cases := map[string]func(*LeafNode){
		"bad credential type": func(n *LeafNode) {
			n.Credential.Type = 2
		},
		"short identity": func(n *LeafNode) {
			n.Credential.Identity = n.Credential.Identity[:7]
		},
		"caps missing ciphersuite": func(n *LeafNode) {
			n.Capabilities.Ciphersuites = []uint16{1}
		},
		"caps missing credential": func(n *LeafNode) {
			n.Capabilities.Credentials = []uint16{2}
		},
		"inverted lifetime": func(n *LeafNode) {
			n.Lifetime = Lifetime{NotBefore: 9, NotAfter: 8}
		},
		"short sigkey": func(n *LeafNode) {
			n.SignatureKey = n.SignatureKey[:64]
		},
		"compressed sigkey": func(n *LeafNode) {
			n.SignatureKey = append([]byte(nil), n.SignatureKey...)
			n.SignatureKey[0] = 5
		},
		"off-curve sigkey": func(n *LeafNode) {
			n.SignatureKey = bytes.Repeat([]byte{0}, SignatureKeySize)
			n.SignatureKey[0] = 4
		},
		"bad source": func(n *LeafNode) {
			n.Source = 9
		},
	}
	for name, mut := range cases {
		bad := good
		mut(&bad)
		if _, err := bad.TBS(); err == nil {
			t.Fatalf("%s: expected TBS error", name)
		}
		if _, err := bad.Encode(); err == nil {
			t.Fatalf("%s: expected encode error", name)
		}
	}
	unsigned := good
	if err := unsigned.Validate(); err == nil {
		t.Fatal("unsigned leaf validated")
	}
	signed := good
	if err := signed.Sign(priv); err != nil {
		t.Fatal(err)
	}
	if err := signed.Validate(); err != nil {
		t.Fatalf("signed leaf: %v", err)
	}
	kpBad := []struct {
		name string
		mut  func(*KeyPackage)
	}{
		{"bad version", func(k *KeyPackage) { k.Version = 0 }},
		{"bad ciphersuite", func(k *KeyPackage) { k.CipherSuite = 1 }},
		{"bad init key", func(k *KeyPackage) { k.InitKey = k.InitKey[:10] }},
		{"unsigned leaf", func(k *KeyPackage) { k.LeafNode.Signature = nil }},
		{"short sig", func(k *KeyPackage) { k.Signature = k.Signature[:63] }},
	}
	for _, tc := range kpBad {
		n, p := leafTestNode(t)
		if err := n.Sign(p); err != nil {
			t.Fatal(err)
		}
		kp := NewKeyPackage(leafTestPub(t, leafTestPriv(t, "k"+tc.name)), n, nil)
		if err := kp.Sign(p); err != nil {
			t.Fatal(err)
		}
		tc.mut(&kp)
		if err := kp.Validate(); err == nil {
			t.Fatalf("%s: expected key package error", tc.name)
		}
		if _, err := kp.Encode(); err == nil {
			t.Fatalf("%s: expected key package encode error", tc.name)
		}
	}
}
