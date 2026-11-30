package mls

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"github.com/brzb0/godave/pkg/gateway"
)

func TestGatewayKeyPackageRoundtrip(t *testing.T) {
	kp := []byte("test-key-package-bytes")
	wire, err := EncodeKeyPackageForGateway(kp)
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecodeKeyPackageFromGateway(wire)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back, kp) {
		t.Fatalf("roundtrip mismatch: %q vs %q", back, kp)
	}
	direct, err := gateway.DecodeKeyPackage(wire)
	if err != nil || !bytes.Equal(direct.KeyPackage, kp) {
		t.Fatalf("gateway codec interop failed: %+v %v", direct, err)
	}
	if _, err := DecodeKeyPackageFromGateway([]byte{0xFF}); err == nil {
		t.Fatal("bad opcode must fail")
	}
}

func TestGatewayProposalsRoundtrip(t *testing.T) {
	appendWire, err := EncodeProposalsForGateway(3, [][]byte{[]byte("p1"), []byte("p2")}, false)
	if err != nil {
		t.Fatal(err)
	}
	m, err := DecodeProposalsFromGateway(appendWire)
	if err != nil {
		t.Fatal(err)
	}
	if m.SequenceNumber != 3 || m.Revoke || len(m.Proposals) != 2 {
		t.Fatalf("append mismatch: %+v", m)
	}
	direct, err := gateway.DecodeProposals(appendWire)
	if err != nil || len(direct.Proposals) != 2 {
		t.Fatalf("gateway codec interop failed: %+v %v", direct, err)
	}
	revokeWire, err := EncodeProposalsForGateway(4, [][]byte{[]byte("r1")}, true)
	if err != nil {
		t.Fatal(err)
	}
	rm, err := DecodeProposalsFromGateway(revokeWire)
	if err != nil || !rm.Revoke || len(rm.Refs) != 1 {
		t.Fatalf("revoke mismatch: %+v %v", rm, err)
	}
}

func TestGatewayCommitWelcomeRoundtrip(t *testing.T) {
	wire, err := EncodeCommitWelcomeForGateway([]byte("commit"), []byte("welcome"))
	if err != nil {
		t.Fatal(err)
	}
	c, w, err := DecodeCommitWelcomeFromGateway(wire)
	if err != nil || !bytes.Equal(c, []byte("commit")) || !bytes.Equal(w, []byte("welcome")) {
		t.Fatalf("mismatch: %q %q %v", c, w, err)
	}
	direct, err := gateway.DecodeCommitWelcome(wire)
	if err != nil || !bytes.Equal(direct.Commit, []byte("commit")) {
		t.Fatalf("gateway codec interop failed: %+v %v", direct, err)
	}
	solo, err := EncodeCommitWelcomeForGateway([]byte("commit"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if sc, sw, err := DecodeCommitWelcomeFromGateway(solo); err != nil || len(sw) != 0 || !bytes.Equal(sc, []byte("commit")) {
		t.Fatalf("commit-only mismatch: %q %q %v", sc, sw, err)
	}
}

func TestGatewayAnnounceWelcomeRoundtrip(t *testing.T) {
	aw, err := EncodeAnnounceForGateway(9, 42, []byte("c"))
	if err != nil {
		t.Fatal(err)
	}
	dan, err := DecodeAnnounceFromGateway(aw)
	if err != nil || dan.SequenceNumber != 9 || dan.TransitionID != 42 || !bytes.Equal(dan.Commit, []byte("c")) {
		t.Fatalf("announce mismatch: %+v %v", dan, err)
	}
	ww, err := EncodeWelcomeMsgForGateway(10, 43, []byte("wel"))
	if err != nil {
		t.Fatal(err)
	}
	dwm, err := DecodeWelcomeMsgFromGateway(ww)
	if err != nil || dwm.SequenceNumber != 10 || dwm.TransitionID != 43 || !bytes.Equal(dwm.Welcome, []byte("wel")) {
		t.Fatalf("welcome mismatch: %+v %v", dwm, err)
	}
}

func TestGatewayExternalSender(t *testing.T) {
	p := gateway.ExternalSenderPackage{
		SequenceNumber: 7,
		ExternalSender: gateway.ExternalSender{
			CredentialType: 1,
			Identity:       []byte{0, 0, 0, 0, 1, 2, 3, 4},
			SignatureKey:   testGatewaySigKey(t),
		},
	}
	info, err := ExternalSenderFromGateway(p)
	if err != nil {
		t.Fatal(err)
	}
	if info.CredentialType != 1 || !bytes.Equal(info.Identity, p.ExternalSender.Identity) || !bytes.Equal(info.SignatureKey, p.ExternalSender.SignatureKey) {
		t.Fatalf("mapping mismatch: %+v", info)
	}
	if info.Priv != nil {
		t.Fatal("gateway package carries no private key")
	}
	bad := p
	bad.ExternalSender.SignatureKey = []byte{9, 8, 7}
	if _, err := ExternalSenderFromGateway(bad); err == nil {
		t.Fatal("invalid external sender key must fail")
	}
}


func testGatewaySigKey(t *testing.T) []byte {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return elliptic.Marshal(elliptic.P256(), priv.X, priv.Y)
}

func commitWithRefs(t *testing.T, refs [][32]byte) []byte {
	t.Helper()
	c := Commit{}
	for _, r := range refs {
		c.Proposals = append(c.Proposals, NewProposalOrRefReference(r))
	}
	enc, err := c.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return enc
}

func TestGatewayValidateCommitGood(t *testing.T) {
	var r1, r2 [32]byte
	r1[0], r2[0] = 1, 2
	enc := commitWithRefs(t, [][32]byte{r1, r2})
	if err := ValidateCommitForDave(enc, [][]byte{r1[:], r2[:]}); err != nil {
		t.Fatalf("good commit rejected: %v", err)
	}
}

func TestGatewayValidateCommitEmpty(t *testing.T) {
	c := Commit{}
	enc, err := c.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateCommitForDave(enc, nil); err == nil {
		t.Fatal("empty commit must fail")
	}
	if err := ValidateCommitForDave(nil, nil); err == nil {
		t.Fatal("nil commit must fail")
	}
}

func TestGatewayValidateCommitUnknownRef(t *testing.T) {
	var r1, r2 [32]byte
	r1[0], r2[0] = 1, 2
	enc := commitWithRefs(t, [][32]byte{r2})
	if err := ValidateCommitForDave(enc, [][]byte{r1[:]}); err == nil {
		t.Fatal("unknown ref must fail")
	}
	enc2 := commitWithRefs(t, [][32]byte{r1})
	if err := ValidateCommitForDave(enc2, [][]byte{r1[:], r2[:]}); err == nil {
		t.Fatal("missing cached ref must fail")
	}
}

func TestGatewayValidateCommitInline(t *testing.T) {
	c := Commit{Proposals: []ProposalOrRef{NewProposalOrRefProposal(NewAddProposal([]byte("kp-bytes")))}}
	enc, err := c.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateCommitForDave(enc, nil); err == nil {
		t.Fatal("inline proposal must fail")
	}
}
