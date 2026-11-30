package mls

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"math/big"
	"testing"
)

func commitTestPriv(t *testing.T, seed string) *ecdsa.PrivateKey {
	t.Helper()
	h := sha256.Sum256([]byte("godave/mls commit test v1:" + seed))
	n := elliptic.P256().Params().N
	d := new(big.Int).SetBytes(h[:])
	d.Mod(d, new(big.Int).Sub(n, big.NewInt(1)))
	d.Add(d, big.NewInt(1))
	x, y := elliptic.P256().ScalarBaseMult(d.Bytes())
	return &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, D: d}
}

func commitTestPub(t *testing.T, priv *ecdsa.PrivateKey) []byte {
	t.Helper()
	b := elliptic.Marshal(elliptic.P256(), priv.X, priv.Y)
	if len(b) != SignatureKeySize {
		t.Fatalf("pub len = %d, want %d", len(b), SignatureKeySize)
	}
	return b
}

func commitTestLeaf(t *testing.T, seed string, id uint64) (LeafNode, *ecdsa.PrivateKey) {
	t.Helper()
	priv := commitTestPriv(t, seed)
	n := NewLeafNode(commitTestPub(t, priv), NewBasicCredential(id), DefaultCapabilities(), Lifetime{NotBefore: 100, NotAfter: 200})
	n.Source = LeafNodeSourceCommit
	if err := n.Sign(priv); err != nil {
		t.Fatal(err)
	}
	return n, priv
}

func commitTestGroupContext() GroupContext {
	var th, cth [32]byte
	for i := range th {
		th[i] = byte(i)
		cth[i] = byte(0xff - i)
	}
	return GroupContext{
		Version:                 ProtocolVersion,
		CipherSuite:             Ciphersuite,
		GroupID:                 []byte("commit-test-group"),
		Epoch:                   7,
		TreeHash:                th,
		ConfirmedTranscriptHash: cth,
		Extensions:              []Extension{{Type: ExtensionTypeApplicationID, Data: []byte("app")}},
	}
}

func TestCommitGroupContextRoundtrip(t *testing.T) {
	g := commitTestGroupContext()
	enc, err := g.Encode()
	if err != nil {
		t.Fatal(err)
	}
	dec, n, err := DecodeGroupContext(enc)
	if err != nil || n != len(enc) {
		t.Fatalf("decode = %v, %d/%d", err, n, len(enc))
	}
	if dec.Version != g.Version || dec.CipherSuite != g.CipherSuite || dec.Epoch != g.Epoch {
		t.Fatalf("header mismatch %+v", dec)
	}
	if !bytes.Equal(dec.GroupID, g.GroupID) {
		t.Fatal("group id mismatch")
	}
	if dec.TreeHash != g.TreeHash || dec.ConfirmedTranscriptHash != g.ConfirmedTranscriptHash {
		t.Fatal("hash mismatch")
	}
	if len(dec.Extensions) != 1 || dec.Extensions[0].Type != ExtensionTypeApplicationID {
		t.Fatalf("extensions %+v", dec.Extensions)
	}
	re, err := dec.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(re, enc) {
		t.Fatal("re-encode mismatch")
	}
	if _, _, err := DecodeGroupContext(enc[:len(enc)-1]); err == nil {
		t.Fatal("expected error on truncated context")
	}
	bad := g
	bad.Version = 0
	if _, err := bad.Encode(); err == nil {
		t.Fatal("expected error on bad version")
	}
	bad = g
	bad.CipherSuite = 1
	if _, err := bad.Encode(); err == nil {
		t.Fatal("expected error on bad ciphersuite")
	}
}

func commitTestPath(t *testing.T) UpdatePath {
	t.Helper()
	leaf, _ := commitTestLeaf(t, "committer", 0x0102030405060708)
	kem := bytes.Repeat([]byte{0x11}, 65)
	nodes := []UpdatePathNode{
		{NodeIndex: 1, PublicKey: bytes.Repeat([]byte{0x22}, 65), EncryptedPathSecrets: []EncryptedPathSecret{
			{KemOutput: append([]byte(nil), kem...), Ciphertext: bytes.Repeat([]byte{0x33}, 32)},
		}},
		{NodeIndex: 3, PublicKey: bytes.Repeat([]byte{0x44}, 65), EncryptedPathSecrets: []EncryptedPathSecret{
			{KemOutput: append([]byte(nil), kem...), Ciphertext: bytes.Repeat([]byte{0x55}, 48)},
			{KemOutput: append([]byte(nil), kem...), Ciphertext: bytes.Repeat([]byte{0x66}, 48)},
		}},
	}
	return UpdatePath{Leaf: leaf, Nodes: nodes}
}

func TestCommitRoundtrip(t *testing.T) {
	path := commitTestPath(t)
	c := CommitBundle{
		Proposals: []ProposalRef{bytes.Repeat([]byte{0xAA}, 32), bytes.Repeat([]byte{0xBB}, 16)},
		Path:      &path,
	}
	enc, err := c.Encode()
	if err != nil {
		t.Fatal(err)
	}
	dec, n, err := DecodeCommitBundle(enc)
	if err != nil || n != len(enc) {
		t.Fatalf("decode = %v, %d/%d", err, n, len(enc))
	}
	if len(dec.Proposals) != 2 || !bytes.Equal(dec.Proposals[0], c.Proposals[0]) {
		t.Fatalf("proposals %+v", dec.Proposals)
	}
	if dec.Path == nil || len(dec.Path.Nodes) != 2 {
		t.Fatalf("path %+v", dec.Path)
	}
	if dec.Path.Nodes[0].NodeIndex != 1 || dec.Path.Nodes[1].NodeIndex != 3 {
		t.Fatal("node index mismatch")
	}
	if len(dec.Path.Nodes[1].EncryptedPathSecrets) != 2 {
		t.Fatal("secret count mismatch")
	}
	re, err := dec.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(re, enc) {
		t.Fatal("re-encode mismatch")
	}
	bare := CommitBundle{Proposals: []ProposalRef{bytes.Repeat([]byte{0xCC}, 32)}}
	benc, err := bare.Encode()
	if err != nil {
		t.Fatal(err)
	}
	bdec, n, err := DecodeCommitBundle(benc)
	if err != nil || n != len(benc) {
		t.Fatalf("bare decode = %v", err)
	}
	if bdec.Path != nil || len(bdec.Proposals) != 1 {
		t.Fatalf("bare %+v", bdec)
	}
	if _, _, err := DecodeCommitBundle(enc[:len(enc)-1]); err == nil {
		t.Fatal("expected error on truncated commit")
	}
	if _, _, err := DecodeCommitBundle(append(append([]byte(nil), enc...), 0x00)); err == nil {
		t.Fatal("expected error on trailing bytes")
	}
}

func TestCommitFramedContentSignVerify(t *testing.T) {
	_, signer := commitTestLeaf(t, "framer", 42)
	pub := commitTestPub(t, signer)
	path := commitTestPath(t)
	f := FramedCommit{
		GroupID:           []byte("frame-group"),
		Epoch:             9,
		Sender:            3,
		AuthenticatedData: []byte("aad"),
		Commit:            CommitBundle{Proposals: []ProposalRef{bytes.Repeat([]byte{0x07}, 32)}, Path: &path},
	}
	if err := f.Sign(signer); err != nil {
		t.Fatal(err)
	}
	if len(f.Signature) != SignatureSize {
		t.Fatalf("sig len = %d", len(f.Signature))
	}
	if err := f.Verify(pub); err != nil {
		t.Fatalf("verify: %v", err)
	}
	enc, err := f.Encode()
	if err != nil {
		t.Fatal(err)
	}
	dec, n, err := DecodeFramedCommit(enc)
	if err != nil || n != len(enc) {
		t.Fatalf("decode = %v", err)
	}
	if err := dec.Verify(pub); err != nil {
		t.Fatalf("verify after roundtrip: %v", err)
	}
	tampered := dec
	tampered.Epoch++
	if err := tampered.Verify(pub); err == nil {
		t.Fatal("tampered epoch verified")
	}
	tampered = dec
	tampered.Commit.Proposals[0][0] ^= 0xff
	if err := tampered.Verify(pub); err == nil {
		t.Fatal("tampered commit verified")
	}
	other := commitTestPriv(t, "other-signer")
	if err := dec.Verify(commitTestPub(t, other)); err == nil {
		t.Fatal("wrong-key signature verified")
	}
	if _, _, err := DecodeFramedCommit(enc[:len(enc)-1]); err == nil {
		t.Fatal("expected error on truncated framed content")
	}
}

func TestCommitConfirmationTag(t *testing.T) {
	joiner := bytes.Repeat([]byte{0x5A}, ScheduleHashLen)
	for i := range joiner {
		joiner[i] ^= byte(i)
	}
	es, err := KeySchedule(4, joiner, nil)
	if err != nil {
		t.Fatal(err)
	}
	transcript := bytes.Repeat([]byte{0xEE}, 32)
	tag, err := ComputeConfirmationTag(es.Confirmation, transcript)
	if err != nil {
		t.Fatal(err)
	}
	if len(tag) != 32 {
		t.Fatalf("tag len = %d", len(tag))
	}
	tag2, err := ComputeConfirmationTag(es.Confirmation, transcript)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(tag, tag2) {
		t.Fatal("tag not deterministic")
	}
	if err := VerifyConfirmationTag(es.Confirmation, transcript, tag); err != nil {
		t.Fatalf("verify: %v", err)
	}
	bad := append([]byte(nil), tag...)
	bad[0] ^= 0x01
	if err := VerifyConfirmationTag(es.Confirmation, transcript, bad); err == nil {
		t.Fatal("tampered tag verified")
	}
	if err := VerifyConfirmationTag(es.Confirmation, bytes.Repeat([]byte{0x00}, 32), tag); err == nil {
		t.Fatal("wrong transcript verified")
	}
	if _, err := ComputeConfirmationTag([]byte{1, 2, 3}, transcript); err == nil {
		t.Fatal("expected error on short key")
	}
}
