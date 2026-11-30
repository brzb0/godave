package mls

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"math/big"
	"testing"

	"github.com/brzb0/godave/pkg/hpke"
)

func welcomeTestPriv(t *testing.T, seed string) *ecdsa.PrivateKey {
	t.Helper()
	h := sha256.Sum256([]byte("godave/mls welcome test v1:" + seed))
	n := elliptic.P256().Params().N
	d := new(big.Int).SetBytes(h[:])
	d.Mod(d, new(big.Int).Sub(n, big.NewInt(1)))
	d.Add(d, big.NewInt(1))
	x, y := elliptic.P256().ScalarBaseMult(d.Bytes())
	return &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, D: d}
}

func welcomeTestPub(t *testing.T, priv *ecdsa.PrivateKey) []byte {
	t.Helper()
	b := elliptic.Marshal(elliptic.P256(), priv.X, priv.Y)
	if len(b) != SignatureKeySize {
		t.Fatalf("pub len = %d, want %d", len(b), SignatureKeySize)
	}
	return b
}

func welcomeTestGroupContext() GroupContext {
	var th, cth [32]byte
	for i := range th {
		th[i] = byte(0xA0 + i)
		cth[i] = byte(i * 3)
	}
	return GroupContext{
		Version:                 ProtocolVersion,
		CipherSuite:             Ciphersuite,
		GroupID:                 []byte("welcome-test-group"),
		Epoch:                   2,
		TreeHash:                th,
		ConfirmedTranscriptHash: cth,
	}
}

func welcomeTestKeyPackage(t *testing.T, sigPriv *ecdsa.PrivateKey, initKey []byte, id uint64) []byte {
	t.Helper()
	leaf := NewLeafNode(welcomeTestPub(t, sigPriv), NewBasicCredential(id), DefaultCapabilities(), Lifetime{NotBefore: 1, NotAfter: 999})
	if err := leaf.Sign(sigPriv); err != nil {
		t.Fatal(err)
	}
	kp := NewKeyPackage(initKey, leaf, []byte("welcome-test-group"))
	if err := kp.Sign(sigPriv); err != nil {
		t.Fatal(err)
	}
	enc, err := kp.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return enc
}

func TestWelcomeGroupInfoSignVerify(t *testing.T) {
	signer := welcomeTestPriv(t, "groupinfo-signer")
	pub := welcomeTestPub(t, signer)
	ctx := welcomeTestGroupContext()
	tag, err := ComputeConfirmationTag(bytes.Repeat([]byte{0xC0}, 32), ctx.ConfirmedTranscriptHash[:])
	if err != nil {
		t.Fatal(err)
	}
	gi := GroupInfo{
		GroupContext:    ctx,
		Extensions:      []Extension{{Type: ExtensionTypeApplicationID, Data: []byte("chat")}},
		ConfirmationTag: tag,
		Signer:          5,
	}
	if err := gi.Sign(signer); err != nil {
		t.Fatal(err)
	}
	if err := gi.Verify(pub); err != nil {
		t.Fatalf("verify: %v", err)
	}
	enc, err := gi.Encode()
	if err != nil {
		t.Fatal(err)
	}
	dec, n, err := DecodeGroupInfo(enc)
	if err != nil || n != len(enc) {
		t.Fatalf("decode = %v, %d/%d", err, n, len(enc))
	}
	if err := dec.Verify(pub); err != nil {
		t.Fatalf("verify after roundtrip: %v", err)
	}
	re, err := dec.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(re, enc) {
		t.Fatal("re-encode mismatch")
	}
	tampered := dec
	tampered.Signer++
	if err := tampered.Verify(pub); err == nil {
		t.Fatal("tampered signer verified")
	}
	other := welcomeTestPriv(t, "other")
	if err := dec.Verify(welcomeTestPub(t, other)); err == nil {
		t.Fatal("wrong-key signature verified")
	}
	if _, _, err := DecodeGroupInfo(enc[:len(enc)-1]); err == nil {
		t.Fatal("expected error on truncated group info")
	}
}

func TestWelcomeGroupSecretsRoundtrip(t *testing.T) {
	joiner := bytes.Repeat([]byte{0x11}, 32)
	path := bytes.Repeat([]byte{0x22}, 32)
	for _, s := range []GroupSecrets{
		{JoinerSecret: joiner, PathSecret: path},
		{JoinerSecret: joiner},
	} {
		enc, err := s.Encode()
		if err != nil {
			t.Fatal(err)
		}
		dec, n, err := DecodeGroupSecrets(enc)
		if err != nil || n != len(enc) {
			t.Fatalf("decode = %v", err)
		}
		if !bytes.Equal(dec.JoinerSecret, s.JoinerSecret) || !bytes.Equal(dec.PathSecret, s.PathSecret) {
			t.Fatal("mismatch after roundtrip")
		}
	}
	if _, _, err := DecodeGroupSecrets([]byte{1, 2, 3}); err == nil {
		t.Fatal("expected error on short secrets")
	}
	kpBytes := bytes.Repeat([]byte{0x99}, 128)
	id := NewMemberID(kpBytes)
	if len(id) != 16 {
		t.Fatalf("member id len = %d", len(id))
	}
	if !bytes.Equal(id, NewMemberID(kpBytes)) {
		t.Fatal("member id not deterministic")
	}
	if bytes.Equal(id, NewMemberID(append(append([]byte(nil), kpBytes...), 0x00))) {
		t.Fatal("member id must change with input")
	}
}

func TestWelcomeEncryptDecrypt(t *testing.T) {
	sigPriv := welcomeTestPriv(t, "welcome-signer")
	sigPub := welcomeTestPub(t, sigPriv)
	hpkePriv, hpkePub, err := hpke.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	kpBytes := welcomeTestKeyPackage(t, sigPriv, hpkePub, 0x0A0B0C0D0E0F1011)
	memberID := NewMemberID(kpBytes)
	ctx := welcomeTestGroupContext()
	es, err := KeySchedule(1, bytes.Repeat([]byte{0x71}, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	tag, err := ComputeConfirmationTag(es.Confirmation, ctx.ConfirmedTranscriptHash[:])
	if err != nil {
		t.Fatal(err)
	}
	gi := &GroupInfo{GroupContext: ctx, ConfirmationTag: tag, Signer: 0}
	if err := gi.Sign(sigPriv); err != nil {
		t.Fatal(err)
	}
	secrets := GroupSecrets{JoinerSecret: bytes.Repeat([]byte{0x41}, 32), PathSecret: bytes.Repeat([]byte{0x42}, 32)}
	w, err := EncryptWelcome(gi, secrets, es.Welcome, []WelcomeRecipient{{KeyPackage: kpBytes, PublicKey: hpkePub}})
	if err != nil {
		t.Fatal(err)
	}
	enc, err := w.Encode()
	if err != nil {
		t.Fatal(err)
	}
	dec, n, err := DecodeWelcome(enc)
	if err != nil || n != len(enc) {
		t.Fatalf("decode = %v, %d/%d", err, n, len(enc))
	}
	re, err := dec.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(re, enc) {
		t.Fatal("re-encode mismatch")
	}
	gotGI, gotSecrets, err := DecryptWelcome(&dec, es.Welcome, memberID, hpkePriv)
	if err != nil {
		t.Fatal(err)
	}
	if err := gotGI.Verify(sigPub); err != nil {
		t.Fatalf("group info verify: %v", err)
	}
	if !bytes.Equal(gotGI.ConfirmationTag, tag) || gotGI.GroupContext.Epoch != ctx.Epoch {
		t.Fatal("group info mismatch")
	}
	if !bytes.Equal(gotSecrets.JoinerSecret, secrets.JoinerSecret) {
		t.Fatal("joiner secret mismatch")
	}
	if !bytes.Equal(gotSecrets.PathSecret, secrets.PathSecret) {
		t.Fatal("path secret mismatch")
	}
	if _, _, err := DecryptWelcome(&dec, es.Welcome, bytes.Repeat([]byte{0xFF}, 16), hpkePriv); err == nil {
		t.Fatal("unknown member must fail")
	}
	wrongHPKE, _, err := hpke.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := DecryptWelcome(&dec, es.Welcome, memberID, wrongHPKE); err == nil {
		t.Fatal("wrong HPKE key must fail")
	}
	if _, err := dec.DecryptGroupInfo(bytes.Repeat([]byte{0x00}, 32)); err == nil {
		t.Fatal("wrong welcome secret must fail")
	}
	unsigned := *gi
	unsigned.Signature = nil
	if _, err := EncryptWelcome(&unsigned, secrets, es.Welcome, []WelcomeRecipient{{KeyPackage: kpBytes, PublicKey: hpkePub}}); err == nil {
		t.Fatal("unsigned group info must fail EncryptWelcome")
	}
	if _, _, err := DecodeWelcome(enc[:len(enc)-1]); err == nil {
		t.Fatal("expected error on truncated welcome")
	}
}
