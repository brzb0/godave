package mls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/binary"
	"strings"
	"testing"
)

func secTestSigKey(t *testing.T) []byte {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return elliptic.Marshal(elliptic.P256(), priv.X, priv.Y)
}

func secCommitPrefix(t *testing.T, nProp uint16) []byte {
	t.Helper()
	out := []byte(daveCommitMagic)
	var err error
	if out, err = dgAppendOpaque16(out, []byte("sec-group")); err != nil {
		t.Fatal(err)
	}
	out = binary.BigEndian.AppendUint64(out, 1)
	out = binary.BigEndian.AppendUint32(out, 1)
	out = binary.BigEndian.AppendUint32(out, 0)
	if out, err = dgAppendOpaque16(out, secTestSigKey(t)); err != nil {
		t.Fatal(err)
	}
	if out, err = dgAppendOpaque16(out, []byte("id")); err != nil {
		t.Fatal(err)
	}
	out = binary.BigEndian.AppendUint16(out, nProp)
	return out
}

func TestDaveDecodeRejectsOversizedRoster(t *testing.T) {
	out := []byte(daveWelcomeMagic)
	var err error
	if out, err = dgAppendOpaque16(out, []byte("sec-group")); err != nil {
		t.Fatal(err)
	}
	out = binary.BigEndian.AppendUint64(out, 1)
	out = binary.BigEndian.AppendUint32(out, 1)
	out = append(out, make([]byte, 64)...)
	if out, err = dgAppendOpaque16(out, make([]byte, confirmationTagLen)); err != nil {
		t.Fatal(err)
	}
	out = binary.BigEndian.AppendUint16(out, maxDaveMembers+1)
	if _, err := daveDecodeWelcome(out); err == nil || !strings.Contains(err.Error(), "too many roster") {
		t.Fatalf("oversized roster must fail, got %v", err)
	}
}

func TestDaveDecodeRejectsHugeNodeIndex(t *testing.T) {
	out := secCommitPrefix(t, 0)
	out = binary.BigEndian.AppendUint16(out, 1)
	out = binary.BigEndian.AppendUint32(out, 0xFFFFFFFF)
	if _, err := daveDecodeCommit(out); err == nil || !strings.Contains(err.Error(), "out of range") {
		t.Fatalf("node index 0xFFFFFFFF must fail, got %v", err)
	}
}

func TestDaveTreeRejectsInvalidCurveKey(t *testing.T) {
	bad := make([]byte, 65)
	bad[0] = 4
	tr := NewTree(2)
	if err := tr.SetParentPublicKey(1, bad); err == nil {
		t.Fatal("invalid-curve parent key must fail")
	}
	if err := tr.ApplyUpdatePath([]UpdatePathNode{{NodeIndex: 1, PublicKey: bad}}); err == nil {
		t.Fatal("invalid-curve update path key must fail")
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	good := elliptic.Marshal(elliptic.P256(), priv.X, priv.Y)
	ln := NewLeafNode(good, NewBasicCredential(7), DefaultCapabilities(), Lifetime{NotBefore: 0, NotAfter: 18446744073709551615})
	if err := tr.SetLeaf(0, ln, bad, nil); err == nil {
		t.Fatal("invalid-curve encryption key must fail")
	}
}

func TestDaveSetExternalSenderRejectsInvalidKey(t *testing.T) {
	g, _, err := NewDaveGroup("sec-ext-1", 1001, ExternalSenderInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if err := g.SetExternalSender(ExternalSenderInfo{CredentialType: 1, Identity: []byte("gw"), SignatureKey: []byte{1, 2, 3}}); err == nil {
		t.Fatal("invalid external sender key must fail")
	}
	if err := g.SetExternalSender(ExternalSenderInfo{CredentialType: 1, Identity: []byte("gw"), SignatureKey: secTestSigKey(t)}); err != nil {
		t.Fatal(err)
	}
}

func TestDaveDecodeRejectsTamperedParentKey(t *testing.T) {
	out := secCommitPrefix(t, 0)
	out = binary.BigEndian.AppendUint16(out, 0)
	out = binary.BigEndian.AppendUint16(out, 0)
	out = binary.BigEndian.AppendUint16(out, 0)
	out = binary.BigEndian.AppendUint16(out, 1)
	out = binary.BigEndian.AppendUint32(out, 1)
	bad := make([]byte, 65)
	bad[0] = 4
	var err error
	if out, err = dgAppendOpaque16(out, bad); err != nil {
		t.Fatal(err)
	}
	if _, err := daveDecodeCommit(out); err == nil || !strings.Contains(err.Error(), "P-256") {
		t.Fatalf("tampered parent key must fail, got %v", err)
	}
}

func TestDaveDecodeRejectsOversizedCounts(t *testing.T) {
	out := secCommitPrefix(t, maxDaveMembers+1)
	if _, err := daveDecodeCommit(out); err == nil || !strings.Contains(err.Error(), "too many proposals") {
		t.Fatalf("oversized proposal count must fail, got %v", err)
	}
}
