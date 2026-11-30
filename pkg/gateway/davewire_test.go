package gateway

import (
	"bytes"
	"testing"
)

func TestWireRoundtrips(t *testing.T) {
	es := ExternalSender{CredentialType: 1, Identity: []byte{0, 0, 0, 0, 1, 2, 3, 4}, SignatureKey: testValidSigKey(t)}
	enc, err := EncodeExternalSenderPackage(ExternalSenderPackage{SequenceNumber: 7, ExternalSender: es})
	if err != nil {
		t.Fatal(err)
	}
	dec, err := DecodeExternalSenderPackage(enc)
	if err != nil || dec.SequenceNumber != 7 || dec.ExternalSender.CredentialType != 1 || !bytes.Equal(dec.ExternalSender.Identity, es.Identity) {
		t.Fatalf("%+v %v", dec, err)
	}
	kp, err := EncodeKeyPackage(KeyPackageMsg{KeyPackage: []byte("kp-bytes")})
	if err != nil {
		t.Fatal(err)
	}
	dkp, err := DecodeKeyPackage(kp)
	if err != nil || !bytes.Equal(dkp.KeyPackage, []byte("kp-bytes")) {
		t.Fatalf("%+v %v", dkp, err)
	}
	pr, err := EncodeProposals(ProposalsMsg{SequenceNumber: 3, Proposals: [][]byte{[]byte("p1"), []byte("p2")}})
	if err != nil {
		t.Fatal(err)
	}
	dpr, err := DecodeProposals(pr)
	if err != nil || len(dpr.Proposals) != 2 || dpr.Revoke {
		t.Fatalf("%+v %v", dpr, err)
	}
	rv, err := EncodeProposals(ProposalsMsg{SequenceNumber: 4, Revoke: true, Refs: [][]byte{[]byte("r1")}})
	if err != nil {
		t.Fatal(err)
	}
	drv, err := DecodeProposals(rv)
	if err != nil || !drv.Revoke || len(drv.Refs) != 1 {
		t.Fatalf("%+v %v", drv, err)
	}
	cw, err := EncodeCommitWelcome(CommitWelcomeMsg{Commit: []byte("commit"), Welcome: []byte("welcome")})
	if err != nil {
		t.Fatal(err)
	}
	dcw, err := DecodeCommitWelcome(cw)
	if err != nil || !bytes.Equal(dcw.Commit, []byte("commit")) || !bytes.Equal(dcw.Welcome, []byte("welcome")) {
		t.Fatalf("%+v %v", dcw, err)
	}
	cw2, err := EncodeCommitWelcome(CommitWelcomeMsg{Commit: []byte("commit")})
	if err != nil {
		t.Fatal(err)
	}
	if dcw2, err := DecodeCommitWelcome(cw2); err != nil || len(dcw2.Welcome) != 0 {
		t.Fatalf("%+v %v", dcw2, err)
	}
	an, err := EncodeAnnounceCommit(AnnounceCommitMsg{SequenceNumber: 9, TransitionID: 42, Commit: []byte("c")})
	if err != nil {
		t.Fatal(err)
	}
	dan, err := DecodeAnnounceCommit(an)
	if err != nil || dan.TransitionID != 42 {
		t.Fatalf("%+v %v", dan, err)
	}
	wm, err := EncodeWelcome(WelcomeMsg{SequenceNumber: 10, TransitionID: 43, Welcome: []byte("w")})
	if err != nil {
		t.Fatal(err)
	}
	if dwm, err := DecodeWelcome(wm); err != nil || dwm.TransitionID != 43 {
		t.Fatalf("%+v %v", dwm, err)
	}
	if _, err := DecodeWelcome(wm[:3]); err == nil {
		t.Fatal("expected truncation error")
	}
	if _, err := DecodeProposals(append(pr, 0xFF)); err == nil {
		t.Fatal("expected trailing error")
	}
}

func TestWireNegatives(t *testing.T) {
	if _, err := DecodeKeyPackage([]byte{OpProposals}); err == nil {
		t.Fatal("bad opcode must fail")
	}
	if _, err := DecodeProposals([]byte{0, 3, OpProposals, 2}); err == nil {
		t.Fatal("bad operation must fail")
	}
	if _, err := EncodeKeyPackage(KeyPackageMsg{}); err == nil {
		t.Fatal("empty key package must fail")
	}
	if _, err := EncodeCommitWelcome(CommitWelcomeMsg{}); err == nil {
		t.Fatal("empty commit must fail")
	}
	if _, err := EncodeProposals(ProposalsMsg{Revoke: true, Proposals: [][]byte{[]byte("x")}}); err == nil {
		t.Fatal("mixed revoke/append must fail")
	}
	if _, err := EncodeProposals(ProposalsMsg{Refs: [][]byte{[]byte("x")}}); err == nil {
		t.Fatal("mixed append/refs must fail")
	}
	kp, _ := EncodeKeyPackage(KeyPackageMsg{KeyPackage: []byte("k")})
	if _, err := DecodeKeyPackage(append(kp, 0x00)); err == nil {
		t.Fatal("trailing must fail")
	}
	an, _ := EncodeAnnounceCommit(AnnounceCommitMsg{SequenceNumber: 1, TransitionID: 2, Commit: []byte("c")})
	if _, err := DecodeAnnounceCommit(append(an, 0x00)); err == nil {
		t.Fatal("trailing must fail")
	}
	wm, _ := EncodeWelcome(WelcomeMsg{SequenceNumber: 1, TransitionID: 2, Welcome: []byte("w")})
	if _, err := DecodeWelcome(append(wm, 0x00)); err == nil {
		t.Fatal("trailing must fail")
	}
	if _, err := DecodeWelcome(wm[:3]); err == nil {
		t.Fatal("truncation must fail")
	}
}