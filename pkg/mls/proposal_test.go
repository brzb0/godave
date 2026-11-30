package mls

import (
	"bytes"
	"crypto/elliptic"
	"errors"
	"testing"
)

func proposalTestKeyPackage(t *testing.T) []byte {
	t.Helper()
	kp := make([]byte, 64)
	for i := range kp {
		kp[i] = byte(i + 1)
	}
	return kp
}

func proposalTestMemberContent(t *testing.T) AuthenticatedContent {
	t.Helper()
	priv := leafTestPriv(t, "proposal-member")
	ac := AuthenticatedContent{
		WireFormat: WireFormatPublic,
		Content: FramedContent{
			GroupID:           []byte{0xAA, 0xBB},
			Epoch:             7,
			Sender:            Sender{Type: SenderTypeMember, Index: 3},
			AuthenticatedData: []byte("aad"),
			ContentType:       ContentTypeProposal,
			Proposal:          NewRemoveProposal(3),
		},
	}
	if err := ac.Sign(priv); err != nil {
		t.Fatal(err)
	}
	return ac
}

func TestProposalAddRoundTrip(t *testing.T) {
	kp := proposalTestKeyPackage(t)
	p := NewAddProposal(kp)
	if p.Type != ProposalTypeAdd {
		t.Fatalf("type = %d, want %d", uint16(p.Type), uint16(ProposalTypeAdd))
	}
	enc, err := EncodeProposal(p)
	if err != nil {
		t.Fatal(err)
	}
	dec, n, err := DecodeProposal(enc)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(enc) {
		t.Fatalf("consumed = %d, want %d", n, len(enc))
	}
	if dec.Type != ProposalTypeAdd || !bytes.Equal(dec.AddKeyPackage, kp) {
		t.Fatalf("roundtrip mismatch: %+v", dec)
	}
	if !bytes.Equal(p.AddKeyPackage, kp) {
		t.Fatal("NewAddProposal must copy input")
	}
}

func TestProposalRemoveRoundTrip(t *testing.T) {
	p := NewRemoveProposal(0xDEADBEEF)
	enc, err := EncodeProposal(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(enc) != 6 {
		t.Fatalf("remove encoding len = %d, want 6", len(enc))
	}
	dec, n, err := DecodeProposal(enc)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(enc) || dec.Type != ProposalTypeRemove || dec.RemoveRemoved != 0xDEADBEEF {
		t.Fatalf("roundtrip mismatch: %+v consumed %d", dec, n)
	}
}

func TestProposalSenderRoundTrip(t *testing.T) {
	cases := []Sender{
		{Type: SenderTypeMember, Index: 9},
		{Type: SenderTypeExternal, Index: 4},
		{Type: SenderTypeNewMemberCommit},
		{Type: SenderTypeNewMemberProposal},
	}
	for _, s := range cases {
		enc, err := s.Encode()
		if err != nil {
			t.Fatal(err)
		}
		dec, n, err := DecodeSender(enc)
		if err != nil {
			t.Fatal(err)
		}
		if n != len(enc) || dec != s {
			t.Fatalf("sender %+v roundtrip got %+v (%d bytes)", s, dec, n)
		}
	}
	badSender := Sender{Type: 9}
	if _, err := badSender.Encode(); err == nil {
		t.Fatal("unknown sender type must fail to encode")
	}
	if _, _, err := DecodeSender([]byte{9}); !errors.Is(err, ErrMalformed) {
		t.Fatalf("unknown sender type err = %v", err)
	}
}

func TestProposalRefDeterminism(t *testing.T) {
	ac := proposalTestMemberContent(t)
	r1, err := ProposalRefFor(ac)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := ProposalRefFor(ac)
	if err != nil {
		t.Fatal(err)
	}
	if r1 != r2 {
		t.Fatal("proposal ref not deterministic")
	}
	if r1 == ([32]byte{}) {
		t.Fatal("proposal ref must not be zero")
	}
	other := ac
	other.Content.Epoch++
	r3, err := ProposalRefFor(other)
	if err != nil {
		t.Fatal(err)
	}
	if r3 == r1 {
		t.Fatal("different content must give different proposal ref")
	}
	if _, err := ProposalRefFor(AuthenticatedContent{}); err == nil {
		t.Fatal("unsigned content must fail ProposalRefFor")
	}
}

func TestProposalExternalSignVerify(t *testing.T) {
	priv := leafTestPriv(t, "proposal-external")
	pub := elliptic.Marshal(elliptic.P256(), priv.X, priv.Y)
	ac, err := NewExternalProposal(
		[]byte{0x01, 0x02, 0x03}, 11, 2, []byte("ext-aad"),
		NewAddProposal(proposalTestKeyPackage(t)), priv,
	)
	if err != nil {
		t.Fatal(err)
	}
	if ac.WireFormat != WireFormatPublic {
		t.Fatalf("wire format = %d, want public", uint16(ac.WireFormat))
	}
	if ac.Content.Sender != (Sender{Type: SenderTypeExternal, Index: 2}) {
		t.Fatalf("sender = %+v", ac.Content.Sender)
	}
	if err := ac.Verify(pub); err != nil {
		t.Fatalf("verify: %v", err)
	}
	badSig := ac
	badSig.Signature = bytes.Clone(ac.Signature)
	badSig.Signature[0] ^= 0xFF
	if err := badSig.Verify(pub); err == nil {
		t.Fatal("tampered signature must fail verification")
	}
	tampered := ac
	tampered.Content.Epoch++
	if err := tampered.Verify(pub); err == nil {
		t.Fatal("tampered content must fail verification")
	}
	wrong := leafTestPriv(t, "proposal-external-wrong")
	wrongPub := elliptic.Marshal(elliptic.P256(), wrong.X, wrong.Y)
	if err := ac.Verify(wrongPub); err == nil {
		t.Fatal("wrong key must fail verification")
	}
	if _, err := NewExternalProposal(nil, 0, 0, nil, Proposal{Type: 99}, priv); err == nil {
		t.Fatal("invalid proposal must fail NewExternalProposal")
	}
	if _, err := NewExternalProposal(nil, 0, 0, nil, NewRemoveProposal(1), nil); err == nil {
		t.Fatal("nil signer must fail NewExternalProposal")
	}
}

func TestProposalPublicMessageRoundTrip(t *testing.T) {
	priv := leafTestPriv(t, "proposal-member")
	pub := elliptic.Marshal(elliptic.P256(), priv.X, priv.Y)
	ac := proposalTestMemberContent(t)
	tag := make([]byte, ScheduleHashLen)
	for i := range tag {
		tag[i] = byte(0xF0 + i)
	}
	msg := MLSMessage{WireFormat: WireFormatPublic, Public: &PublicMessage{Content: ac, MembershipTag: tag}}
	enc, err := EncodeMLSMessage(msg)
	if err != nil {
		t.Fatal(err)
	}
	dec, n, err := DecodeMLSMessage(enc)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(enc) {
		t.Fatalf("consumed = %d, want %d", n, len(enc))
	}
	if dec.WireFormat != WireFormatPublic || dec.Public == nil {
		t.Fatalf("decoded message: %+v", dec)
	}
	if err := dec.Public.Content.Verify(pub); err != nil {
		t.Fatalf("decoded signature verify: %v", err)
	}
	if !bytes.Equal(dec.Public.MembershipTag, tag) {
		t.Fatal("membership tag mismatch")
	}
	if dec.Public.Content.Content.Epoch != 7 || dec.Public.Content.Content.Sender.Index != 3 {
		t.Fatalf("decoded content: %+v", dec.Public.Content.Content)
	}
}

func TestProposalCommitRoundTrip(t *testing.T) {
	priv := leafTestPriv(t, "proposal-committer")
	pub := elliptic.Marshal(elliptic.P256(), priv.X, priv.Y)
	ref, err := ProposalRefFor(proposalTestMemberContent(t))
	if err != nil {
		t.Fatal(err)
	}
	ac := AuthenticatedContent{
		WireFormat: WireFormatPublic,
		Content: FramedContent{
			GroupID:     []byte("dave-group"),
			Epoch:       12,
			Sender:      Sender{Type: SenderTypeMember, Index: 0},
			ContentType: ContentTypeCommit,
			Commit: Commit{Proposals: []ProposalOrRef{
				NewProposalOrRefProposal(NewAddProposal(proposalTestKeyPackage(t))),
				NewProposalOrRefReference(ref),
				NewProposalOrRefProposal(NewRemoveProposal(5)),
			}},
		},
	}
	if err := ac.Sign(priv); err != nil {
		t.Fatal(err)
	}
	if err := ac.Verify(pub); err != nil {
		t.Fatal(err)
	}
	enc, err := EncodeMLSMessage(MLSMessage{WireFormat: WireFormatPublic, Public: &PublicMessage{Content: ac}})
	if err != nil {
		t.Fatal(err)
	}
	dec, n, err := DecodeMLSMessage(enc)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(enc) {
		t.Fatalf("consumed = %d, want %d", n, len(enc))
	}
	got := dec.Public.Content.Content.Commit.Proposals
	if len(got) != 3 || got[0].Type != ProposalOrRefProposal || got[1].Type != ProposalOrRefReference || got[2].Type != ProposalOrRefProposal {
		t.Fatalf("commit entries: %+v", got)
	}
	if got[1].Ref != ref || got[2].Proposal.RemoveRemoved != 5 {
		t.Fatalf("commit entry values: %+v", got)
	}
}

func TestProposalTruncation(t *testing.T) {
	addEnc, err := EncodeProposal(NewAddProposal(proposalTestKeyPackage(t)))
	if err != nil {
		t.Fatal(err)
	}
	remEnc, err := EncodeProposal(NewRemoveProposal(1))
	if err != nil {
		t.Fatal(err)
	}
	for name, enc := range map[string][]byte{"add": addEnc, "remove": remEnc} {
		for i := 0; i < len(enc); i++ {
			if _, _, err := DecodeProposal(enc[:i]); !errors.Is(err, ErrTruncated) {
				t.Fatalf("%s prefix %d/%d err = %v, want ErrTruncated", name, i, len(enc), err)
			}
		}
	}
	msgEnc, err := EncodeMLSMessage(MLSMessage{
		WireFormat: WireFormatPublic,
		Public:     &PublicMessage{Content: proposalTestMemberContent(t)},
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < len(msgEnc); i++ {
		if _, _, err := DecodeMLSMessage(msgEnc[:i]); !errors.Is(err, ErrTruncated) {
			t.Fatalf("message prefix %d/%d err = %v, want ErrTruncated", i, len(msgEnc), err)
		}
	}
}

func TestProposalRejectsPrivateMessage(t *testing.T) {
	if _, err := EncodeMLSMessage(MLSMessage{WireFormat: WireFormatPrivate}); !errors.Is(err, ErrPrivateMessage) {
		t.Fatalf("encode private err = %v", err)
	}
	if _, _, err := DecodeMLSMessage([]byte{0x00, byte(WireFormatPrivate)}); !errors.Is(err, ErrPrivateMessage) {
		t.Fatalf("decode private err = %v", err)
	}
	if _, err := EncodeMLSMessage(MLSMessage{WireFormat: WireFormatPublic}); err == nil {
		t.Fatal("nil public content must fail to encode")
	}
}

func TestProposalMalformed(t *testing.T) {
	if _, _, err := DecodeProposal([]byte{0x00, 0x63}); !errors.Is(err, ErrMalformed) {
		t.Fatalf("unknown proposal type err = %v", err)
	}
	if _, _, err := DecodeMLSMessage([]byte{0x00, 0x07}); !errors.Is(err, ErrMalformed) {
		t.Fatalf("unknown wire format err = %v", err)
	}
	if _, _, err := DecodeMLSMessage([]byte{}); !errors.Is(err, ErrTruncated) {
		t.Fatalf("empty message err = %v", err)
	}
	msgEnc, err := EncodeMLSMessage(MLSMessage{
		WireFormat: WireFormatPublic,
		Public:     &PublicMessage{Content: proposalTestMemberContent(t)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := DecodeMLSMessage(append(bytes.Clone(msgEnc), 0x00)); !errors.Is(err, ErrMalformed) {
		t.Fatalf("trailing bytes err = %v", err)
	}
	ac := proposalTestMemberContent(t)
	tbs, err := ac.TBS()
	if err != nil {
		t.Fatal(err)
	}
	shortSig, err := EncodeOpaque([]byte{1, 2, 3}, Opaque16)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := DecodeAuthenticatedContent(append(tbs, shortSig...)); !errors.Is(err, ErrMalformed) {
		t.Fatalf("short signature err = %v", err)
	}
	cb, err := ac.Encode()
	if err != nil {
		t.Fatal(err)
	}
	badTag, err := EncodeOpaque([]byte{1, 2, 3, 4, 5}, Opaque16)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := DecodePublicMessage(append(cb, badTag...)); !errors.Is(err, ErrMalformed) {
		t.Fatalf("bad membership tag err = %v", err)
	}
	fc, err := ac.Content.Encode()
	if err != nil {
		t.Fatal(err)
	}
	senderOff := 2 + len(ac.Content.GroupID) + 8
	if len(fc) <= senderOff {
		t.Fatal("framed content too short for sender patch")
	}
	patched := bytes.Clone(fc)
	patched[senderOff] = 9
	if _, _, err := DecodeFramedContent(patched); !errors.Is(err, ErrMalformed) {
		t.Fatalf("unknown sender type err = %v", err)
	}
	if _, _, err := DecodeFramedContent(append(fc, 0x00)); err != nil {
		t.Fatalf("framed content must allow trailing bytes, err = %v", err)
	}
	if _, err := EncodeOpaque(make([]byte, maxMessageBytes+1), Opaque16); err == nil {
		t.Fatal("oversize opaque16 must fail")
	}
}
