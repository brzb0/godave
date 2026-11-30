package mls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/brzb0/godave/pkg/group"
)

func daveSecSetup(t *testing.T, gid string, uids ...uint64) (ExternalSenderInfo, map[uint64]*DaveGroup) {
	t.Helper()
	ext := daveTestExternalSigner(t, true)
	pubOnly := ext
	pubOnly.Priv = nil
	founder := uids[0]
	alice, _, err := NewDaveGroup(gid, founder, ext)
	if err != nil {
		t.Fatal(err)
	}
	gs := map[uint64]*DaveGroup{founder: alice}
	var kps [][]byte
	for _, uid := range uids[1:] {
		kp, err := alice.GenerateKeyPackage(uid)
		if err != nil {
			t.Fatal(err)
		}
		kps = append(kps, kp)
	}
	for _, kp := range kps {
		if err := alice.ProposeAdd(kp); err != nil {
			t.Fatal(err)
		}
	}
	_, welcome, _, err := alice.CreateCommit()
	if err != nil {
		t.Fatal(err)
	}
	for _, uid := range uids[1:] {
		g, _, err := NewDaveGroup(gid, uid, pubOnly)
		if err != nil {
			t.Fatal(err)
		}
		if err := g.ProcessWelcome(welcome); err != nil {
			t.Fatal(err)
		}
		gs[uid] = g
	}
	return ext, gs
}

func daveMustDecodeCommit(t *testing.T, commit []byte) *daveCommit {
	t.Helper()
	c, err := daveDecodeCommit(commit)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func daveResignCommit(t *testing.T, signer *ecdsa.PrivateKey, body []byte, tag []byte) []byte {
	t.Helper()
	digest := leafDigest("DaveCommit", body)
	sig, err := leafSignRaw(signer, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	out, err := dgAppendOpaque16(body, sig)
	if err != nil {
		t.Fatal(err)
	}
	out, err = dgAppendOpaque16(out, tag)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestDaveSecuritySnapshotSubstitution(t *testing.T) {
	_, gs := daveSecSetup(t, "dave-sec-c3", 1001, 1002, 1003)
	alice, bob, carol := gs[1001], gs[1002], gs[1003]

	commit, _, _, err := alice.CreateCommit()
	if err != nil {
		t.Fatal(err)
	}
	c := daveMustDecodeCommit(t, commit)

	atkPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	atkPub := elliptic.Marshal(elliptic.P256(), atkPriv.X, atkPriv.Y)
	atkLeaf := NewLeafNode(atkPub, NewBasicCredential(1002), DefaultCapabilities(), Lifetime{NotBefore: 0, NotAfter: math.MaxUint64})
	atkLeaf.Source = LeafNodeSourceKeyPackage
	if err := atkLeaf.Sign(atkPriv); err != nil {
		t.Fatal(err)
	}
	atkBytes, err := atkLeaf.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := atkLeaf.Verify(); err != nil {
		t.Fatal("attacker leaf must be self-consistent")
	}

	tamper := func(mut func(node []byte) []byte) []byte {
		evilSnap := append([]daveLeafEntry(nil), c.snapshot...)
		found := false
		for i, e := range evilSnap {
			if e.leaf == bob.myLeaf {
				evilSnap[i] = daveLeafEntry{leaf: e.leaf, encPub: append([]byte(nil), e.encPub...), node: mut(e.node)}
				found = true
			}
		}
		if !found {
			t.Fatal("victim leaf missing from snapshot")
		}
		evilBody, err := alice.encodeCommitBodyLocked(c.epoch, c.committerSigKey, c.committerIdentity, nil, nil, c.path, c.seals, evilSnap, c.parents)
		if err != nil {
			t.Fatal(err)
		}
		return daveResignCommit(t, alice.signer, evilBody, c.confirmationTag)
	}

	evilSub := tamper(func(node []byte) []byte { return append([]byte(nil), atkBytes...) })
	if err := bob.ProcessCommit(evilSub); err == nil || !strings.Contains(err.Error(), "substitutes key for unchanged member") {
		t.Fatalf("key substitution accepted: %v", err)
	}
	if err := carol.ProcessCommit(evilSub); err == nil || !strings.Contains(err.Error(), "substitutes key for unchanged member") {
		t.Fatalf("key substitution accepted by second verifier: %v", err)
	}

	evilPin := tamper(func(node []byte) []byte {
		out := append([]byte(nil), node...)
		out[len(out)-1] ^= 0x01
		return out
	})
	if err := bob.ProcessCommit(evilPin); err == nil || !strings.Contains(err.Error(), "substitutes key for unchanged member") {
		t.Fatalf("unpinned member accepted: %v", err)
	}

	if err := bob.ProcessCommit(commit); err != nil {
		t.Fatalf("honest commit rejected: %v", err)
	}
	if err := carol.ProcessCommit(commit); err != nil {
		t.Fatalf("honest commit rejected by carol: %v", err)
	}
}

func TestDaveSecuritySnapshotAddMismatch(t *testing.T) {
	_, gs := daveSecSetup(t, "dave-sec-c3add", 1001, 1002)
	alice, bob := gs[1001], gs[1002]

	kpDave, err := alice.GenerateKeyPackage(1004)
	if err != nil {
		t.Fatal(err)
	}
	if err := alice.ProposeAdd(kpDave); err != nil {
		t.Fatal(err)
	}
	savedKP := append([]byte(nil), alice.pendingAdds[1004]...)
	commit, _, _, err := alice.CreateCommit()
	if err != nil {
		t.Fatal(err)
	}
	c := daveMustDecodeCommit(t, commit)

	atkPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	atkPub := elliptic.Marshal(elliptic.P256(), atkPriv.X, atkPriv.Y)
	atkLeaf := NewLeafNode(atkPub, NewBasicCredential(1004), DefaultCapabilities(), Lifetime{NotBefore: 0, NotAfter: math.MaxUint64})
	atkLeaf.Source = LeafNodeSourceKeyPackage
	if err := atkLeaf.Sign(atkPriv); err != nil {
		t.Fatal(err)
	}
	atkBytes, err := atkLeaf.Encode()
	if err != nil {
		t.Fatal(err)
	}
	evilSnap := append([]daveLeafEntry(nil), c.snapshot...)
	found := false
	for i, e := range evilSnap {
		ln, _, err := DecodeLeafNode(e.node)
		if err != nil {
			t.Fatal(err)
		}
		uid, err := ln.Credential.Snowflake()
		if err != nil {
			t.Fatal(err)
		}
		if uid == 1004 {
			evilSnap[i] = daveLeafEntry{leaf: e.leaf, encPub: append([]byte(nil), e.encPub...), node: atkBytes}
			found = true
		}
	}
	if !found {
		t.Fatal("added leaf missing from snapshot")
	}
	alice.pendingAdds[1004] = savedKP
	evilBody, err := alice.encodeCommitBodyLocked(c.epoch, c.committerSigKey, c.committerIdentity, []uint64{1004}, nil, c.path, c.seals, evilSnap, c.parents)
	delete(alice.pendingAdds, 1004)
	if err != nil {
		t.Fatal(err)
	}
	if err := bob.ProcessCommit(daveResignCommit(t, alice.signer, evilBody, c.confirmationTag)); err == nil ||
		!strings.Contains(err.Error(), "does not match key package") {
		t.Fatalf("substituted add accepted: %v", err)
	}
	if err := bob.ProcessCommit(commit); err != nil {
		t.Fatalf("honest add commit rejected: %v", err)
	}
}

func TestDaveSecurityRemoveEpochBinding(t *testing.T) {
	_, gs := daveSecSetup(t, "dave-sec-h2", 1001, 1002, 1003)
	alice := gs[1001]

	if err := alice.ProposeRemove(1003); err != nil {
		t.Fatal(err)
	}
	stale := append([]byte(nil), alice.pendingRemoves[1003]...)
	d1 := daveRemoveDigest("dave-sec-h2", 1, []byte("voice-gw"), 1003, 2, alice.daveRemoveConfirmedLocked())
	if _, _, _, err := alice.CreateCommit(); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Rotate(); err != nil {
		t.Fatal(err)
	}
	d2 := daveRemoveDigest("dave-sec-h2", 1, []byte("voice-gw"), 1003, 3, alice.daveRemoveConfirmedLocked())
	if d1 == d2 {
		t.Fatal("remove digest does not bind epoch/transcript")
	}
	alice.pendingRemoves[1002] = stale
	if _, _, _, err := alice.CreateCommit(); err == nil {
		t.Fatal("stale-epoch remove signature accepted at commit creation")
	} else if !strings.Contains(err.Error(), "remove") && !strings.Contains(err.Error(), "Remove") {
		t.Fatalf("unexpected error for stale remove: %v", err)
	}
	delete(alice.pendingRemoves, 1002)
}

func TestDaveSecurityRemoveTamperedSig(t *testing.T) {
	_, gs := daveSecSetup(t, "dave-sec-h2b", 1001, 1002, 1003, 1004)
	alice, bob := gs[1001], gs[1002]

	if err := alice.ProposeRemove(1004); err != nil {
		t.Fatal(err)
	}
	commit, _, _, err := alice.CreateCommit()
	if err != nil {
		t.Fatal(err)
	}
	c := daveMustDecodeCommit(t, commit)
	if len(c.removes) != 1 {
		t.Fatalf("want 1 remove, got %d", len(c.removes))
	}
	garbage := make([]byte, 64)
	for i := range garbage {
		garbage[i] = byte(i + 1)
	}
	alice.pendingRemoves[1004] = garbage
	evilBody, err := alice.encodeCommitBodyLocked(c.epoch, c.committerSigKey, c.committerIdentity, nil, []uint64{1004}, c.path, c.seals, c.snapshot, c.parents)
	delete(alice.pendingRemoves, 1004)
	if err != nil {
		t.Fatal(err)
	}
	evil := daveResignCommit(t, alice.signer, evilBody, c.confirmationTag)
	if err := bob.ProcessCommit(evil); err == nil || !strings.Contains(err.Error(), "remove signature") {
		t.Fatalf("tampered remove accepted: %v", err)
	}
	if err := bob.ProcessCommit(commit); err != nil {
		t.Fatalf("honest remove commit rejected: %v", err)
	}
}

func TestDaveSecurityRemoveRequiresGateway(t *testing.T) {
	noPriv := daveTestExternalSigner(t, false)
	g, _, err := NewDaveGroup("dave-sec-h3", 7, noPriv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.AddMember(8); err != nil {
		t.Fatal(err)
	}
	if err := g.ProposeRemove(8); err == nil || !strings.Contains(err.Error(), "gateway") {
		t.Fatalf("member-initiated remove accepted: %v", err)
	}
	if _, err := g.RemoveMember(8); err == nil || !strings.Contains(err.Error(), "gateway") {
		t.Fatalf("member-initiated eviction accepted: %v", err)
	}
	if _, err := g.BuildRemoveAuth(8); err == nil {
		t.Fatal("auth built without gateway key")
	}
	if err := g.ProposeRemoveSigned(8, make([]byte, 64)); err == nil {
		t.Fatal("unsigned remove ingested")
	}

	_, gs := daveSecSetup(t, "dave-sec-h3b", 1001, 1002, 1003)
	alice, bob := gs[1001], gs[1002]
	sig, err := alice.BuildRemoveAuth(1003)
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != 64 {
		t.Fatalf("auth length = %d, want 64", len(sig))
	}
	if err := bob.ProposeRemoveSigned(1003, sig); err != nil {
		t.Fatalf("gateway-signed remove rejected: %v", err)
	}
	commit, _, _, err := bob.CreateCommit()
	if err != nil {
		t.Fatal(err)
	}
	if err := alice.ProcessCommit(commit); err != nil {
		t.Fatalf("gateway-moderated remove commit rejected: %v", err)
	}
	if alice.IsMember(1003) || bob.IsMember(1003) {
		t.Fatal("evicted member still present")
	}
}

func TestDaveSecurityCensorship(t *testing.T) {
	_, gs := daveSecSetup(t, "dave-sec-m1", 1001, 1002)
	alice, bob := gs[1001], gs[1002]

	kpDave, err := alice.GenerateKeyPackage(1004)
	if err != nil {
		t.Fatal(err)
	}
	if err := bob.ProposeAdd(kpDave); err != nil {
		t.Fatal(err)
	}
	commit, _, _, err := alice.CreateCommit()
	if err != nil {
		t.Fatal(err)
	}
	if err := bob.ProcessCommit(commit); err == nil || !strings.Contains(err.Error(), "censors cached add") {
		t.Fatalf("censoring commit accepted: %v", err)
	}
	bob.Reset()
	if err := bob.ProcessCommit(commit); err != nil {
		t.Fatalf("commit rejected after reset: %v", err)
	}

	_, gs3 := daveSecSetup(t, "dave-sec-m1b", 1001, 1002, 1003)
	a3, b3 := gs3[1001], gs3[1002]
	sig, err := a3.BuildRemoveAuth(1003)
	if err != nil {
		t.Fatal(err)
	}
	if err := b3.ProposeRemoveSigned(1003, sig); err != nil {
		t.Fatal(err)
	}
	commit3, _, _, err := a3.CreateCommit()
	if err != nil {
		t.Fatal(err)
	}
	if err := b3.ProcessCommit(commit3); err == nil || !strings.Contains(err.Error(), "censors cached remove") {
		t.Fatalf("censoring commit accepted: %v", err)
	}
	b3.Reset()
	if err := b3.ProcessCommit(commit3); err != nil {
		t.Fatalf("commit rejected after reset: %v", err)
	}
}

func TestDaveSecurityLifetime(t *testing.T) {
	ext := daveTestExternalSigner(t, true)
	alice, _, err := NewDaveGroup("dave-sec-m2", 1001, ext)
	if err != nil {
		t.Fatal(err)
	}
	mkKP := func(uid uint64, lt Lifetime) []byte {
		t.Helper()
		raw, err := alice.GenerateKeyPackage(uid)
		if err != nil {
			t.Fatal(err)
		}
		kp, _, err := DecodeKeyPackage(raw)
		if err != nil {
			t.Fatal(err)
		}
		pend := daveRegLoad(string(kp.InitKey))
		if pend == nil {
			t.Fatal("registry missing fresh key package")
		}
		kp.LeafNode.Lifetime = lt
		if err := kp.LeafNode.Sign(pend.sigPriv); err != nil {
			t.Fatal(err)
		}
		if err := kp.Sign(pend.sigPriv); err != nil {
			t.Fatal(err)
		}
		enc, err := kp.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return enc
	}
	expired := mkKP(1002, Lifetime{NotBefore: 0, NotAfter: 1000})
	if err := alice.ProposeAdd(expired); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired key package accepted: %v", err)
	}
	future := mkKP(1003, Lifetime{NotBefore: uint64(time.Now().Unix()) + 3600, NotAfter: math.MaxUint64})
	if err := alice.ProposeAdd(future); err == nil || !strings.Contains(err.Error(), "not yet valid") {
		t.Fatalf("not-yet-valid key package accepted: %v", err)
	}
	uid := uint64(1004)
	alice.pendingAdds[uid] = expired
	if _, _, _, err := alice.CreateCommit(); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("commit with expired add accepted: %v", err)
	}
	delete(alice.pendingAdds, uid)
}

func TestDaveSecurityRegistryBounds(t *testing.T) {
	const gid = "dave-sec-m3"
	for i := 0; i < 1030; i++ {
		daveRegStore(fmt.Sprintf("m3key-%d", i), &daveKPPending{userID: uint64(i + 1), groupID: gid, createdAt: time.Now()})
	}
	daveKPReg.Lock()
	n := len(daveKPReg.m)
	daveKPReg.Unlock()
	if n > daveKPRegMax {
		t.Fatalf("registry grew to %d, cap %d", n, daveKPRegMax)
	}
	daveRegPurgeGroup(gid)
	daveRegStore("m3ttl", &daveKPPending{userID: 9, groupID: gid, createdAt: time.Now().Add(-25 * time.Hour)})
	if p := daveRegLoad("m3ttl"); p != nil {
		t.Fatal("expired registry entry survived TTL")
	}
	daveRegDelete("m3ttl")
}

func TestDaveSecurityWelcomeConsumesRegistry(t *testing.T) {
	ext := daveTestExternalSigner(t, true)
	pubOnly := ext
	pubOnly.Priv = nil
	alice, _, err := NewDaveGroup("dave-sec-m3c", 1001, ext)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := alice.GenerateKeyPackage(1002)
	if err != nil {
		t.Fatal(err)
	}
	kp, _, err := DecodeKeyPackage(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := alice.ProposeAdd(raw); err != nil {
		t.Fatal(err)
	}
	_, welcome, _, err := alice.CreateCommit()
	if err != nil {
		t.Fatal(err)
	}
	if p := daveRegLoad(string(kp.InitKey)); p == nil {
		t.Fatal("fresh key package missing from registry")
	}
	bob, _, err := NewDaveGroup("dave-sec-m3c", 1002, pubOnly)
	if err != nil {
		t.Fatal(err)
	}
	if err := bob.ProcessWelcome(welcome); err != nil {
		t.Fatal(err)
	}
	if p := daveRegLoad(string(kp.InitKey)); p != nil {
		t.Fatal("consumed welcome key package still in registry")
	}
	if _, ok := bob.pendingKP[string(kp.InitKey)]; ok {
		t.Fatal("consumed welcome key package still in local cache")
	}
}

func TestDaveSecurityBlobSyncDiverged(t *testing.T) {
	ext := daveTestExternalSigner(t, true)
	alice, _, err := NewDaveGroup("dave-sec-m4", 1001, ext)
	if err != nil {
		t.Fatal(err)
	}
	bobKP, err := alice.GenerateKeyPackage(1002)
	if err != nil {
		t.Fatal(err)
	}
	if err := alice.ProposeAdd(bobKP); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := alice.CreateCommit(); err != nil {
		t.Fatal(err)
	}
	blob1 := alice.ExportJoinBlob()
	if _, err := alice.Rotate(); err != nil {
		t.Fatal(err)
	}
	blob2 := alice.ExportJoinBlob()

	h, _, err := NewDaveGroup("dave-sec-m4", 1001, ext)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.ImportJoinBlob(blob1); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Rotate(); !errors.Is(err, group.ErrDiverged) {
		t.Fatalf("blob-synced group committed: %v", err)
	}

	h2, _, err := NewDaveGroup("dave-sec-m4", 1001, ext)
	if err != nil {
		t.Fatal(err)
	}
	if err := h2.ImportJoinBlob(blob1); err != nil {
		t.Fatal(err)
	}
	if err := h2.ImportJoinBlob(blob1); err != nil {
		t.Fatalf("same-epoch re-affirm rejected: %v", err)
	}
	if err := h2.ImportSyncBlob(blob2); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := h2.CreateCommit(); !errors.Is(err, group.ErrDiverged) {
		t.Fatalf("sync-blob group committed: %v", err)
	}
}

func TestDaveSecuritySealFailure(t *testing.T) {
	_, gs := daveSecSetup(t, "dave-sec-m6", 1001, 1002, 1003)
	alice := gs[1001]
	if err := alice.tree.BlankLeaf(gs[1002].myLeaf); err != nil {
		t.Fatal(err)
	}
	secret := make([]byte, 32)
	if _, err := alice.sealJoinerLocked(secret, []byte("ctx"), nil); err == nil || !strings.Contains(err.Error(), "1002") {
		t.Fatalf("seal gap not reported with member: %v", err)
	}
	if _, _, _, err := alice.CreateCommit(); err == nil {
		t.Fatal("commit with an unsealed member accepted")
	}
}

func TestDaveSecuritySignedRemoveRefEncoding(t *testing.T) {
	sig := make([]byte, 64)
	for i := range sig {
		sig[i] = byte(i + 1)
	}
	ref, err := EncodeSignedRemoveRef(1002, sig)
	if err != nil {
		t.Fatal(err)
	}
	if len(ref) != 72 {
		t.Fatalf("ref length = %d, want 72", len(ref))
	}
	uid, back, err := DecodeSignedRemoveRef(ref)
	if err != nil {
		t.Fatal(err)
	}
	if uid != 1002 || string(back) != string(sig) {
		t.Fatal("ref roundtrip mismatch")
	}
	for _, bad := range [][]byte{make([]byte, 8), make([]byte, 32), make([]byte, 71), make([]byte, 73), nil} {
		if _, _, err := DecodeSignedRemoveRef(bad); err == nil {
			t.Fatalf("bad ref length %d accepted", len(bad))
		}
	}
	if _, err := EncodeSignedRemoveRef(0, sig); err == nil {
		t.Fatal("zero user id accepted")
	}
	if _, err := EncodeSignedRemoveRef(1002, make([]byte, 32)); err == nil {
		t.Fatal("short signature accepted")
	}
	wire, err := EncodeProposalsRevokeForGateway(7, [][]byte{ref})
	if err != nil {
		t.Fatal(err)
	}
	msg, err := DecodeProposalsFromGateway(wire)
	if err != nil {
		t.Fatal(err)
	}
	if !msg.Revoke || len(msg.Refs) != 1 || string(msg.Refs[0]) != string(ref) {
		t.Fatalf("revoke roundtrip mismatch: %+v", msg)
	}
	rawUID := make([]byte, 8)
	if _, err := EncodeProposalsRevokeForGateway(7, [][]byte{rawUID}); err == nil {
		t.Fatal("raw 8-byte UID accepted on revoke path")
	}
}
