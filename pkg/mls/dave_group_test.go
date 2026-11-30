package mls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/brzb0/godave/pkg/group"
)

func daveTestExternalSigner(t *testing.T, withPriv bool) ExternalSenderInfo {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := elliptic.Marshal(elliptic.P256(), priv.X, priv.Y)
	ext := ExternalSenderInfo{CredentialType: CredentialTypeBasic, Identity: []byte("voice-gw"), SignatureKey: pub}
	if withPriv {
		ext.Priv = priv
	}
	return ext
}

func daveExporters(t *testing.T, gs ...*DaveGroup) [][32]byte {
	t.Helper()
	out := make([][32]byte, len(gs))
	for i, g := range gs {
		epoch, exp := g.Exporter()
		if exp == ([32]byte{}) {
			t.Fatalf("group %d has zero exporter at epoch %d", i, epoch)
		}
		out[i] = exp
	}
	return out
}

func TestDaveGroupInterop(t *testing.T) {
	ext := daveTestExternalSigner(t, true)
	alice, _, err := NewDaveGroup("dave-interop-1", 1001, ext)
	if err != nil {
		t.Fatal(err)
	}
	if alice.Epoch() != 0 {
		t.Fatalf("fresh group epoch = %d, want 0", alice.Epoch())
	}
	bobKP, err := alice.GenerateKeyPackage(1002)
	if err != nil {
		t.Fatal(err)
	}
	carolKP, err := alice.GenerateKeyPackage(1003)
	if err != nil {
		t.Fatal(err)
	}
	if err := alice.ProposeAdd(bobKP); err != nil {
		t.Fatal(err)
	}
	if err := alice.ProposeAdd(carolKP); err != nil {
		t.Fatal(err)
	}
	commit1, welcome1, epoch1, err := alice.CreateCommit()
	if err != nil {
		t.Fatal(err)
	}
	if epoch1 != 1 {
		t.Fatalf("epoch = %d, want 1", epoch1)
	}
	if len(commit1) == 0 || len(welcome1) == 0 {
		t.Fatal("empty commit or welcome")
	}
	pubOnly := ext
	pubOnly.Priv = nil
	bob, _, err := NewDaveGroup("dave-interop-1", 1002, pubOnly)
	if err != nil {
		t.Fatal(err)
	}
	carol, _, err := NewDaveGroup("dave-interop-1", 1003, pubOnly)
	if err != nil {
		t.Fatal(err)
	}
	if err := bob.ProcessWelcome(welcome1); err != nil {
		t.Fatal(err)
	}
	if err := carol.ProcessWelcome(welcome1); err != nil {
		t.Fatal(err)
	}
	for _, g := range []*DaveGroup{alice, bob, carol} {
		if g.Epoch() != 1 {
			t.Fatalf("epoch = %d, want 1", g.Epoch())
		}
		if got := g.Members(); len(got) != 3 || got[0] != 1001 || got[1] != 1002 || got[2] != 1003 {
			t.Fatalf("members = %v", got)
		}
	}
	exps := daveExporters(t, alice, bob, carol)
	if exps[0] != exps[1] || exps[1] != exps[2] {
		t.Fatal("exporters diverged after welcome")
	}
	if err := bob.ProcessCommit([]byte("junk")); err == nil {
		t.Fatal("expected error for garbage commit")
	}
}

func TestDaveGroupRemoveFlowReal(t *testing.T) {
	ext := daveTestExternalSigner(t, true)
	pubOnly := ext
	pubOnly.Priv = nil
	alice, _, err := NewDaveGroup("dave-remove-2", 1001, ext)
	if err != nil {
		t.Fatal(err)
	}
	bobKP, _ := alice.GenerateKeyPackage(1002)
	carolKP, _ := alice.GenerateKeyPackage(1003)
	if err := alice.ProposeAdd(bobKP); err != nil {
		t.Fatal(err)
	}
	if err := alice.ProposeAdd(carolKP); err != nil {
		t.Fatal(err)
	}
	_, welcome1, _, err := alice.CreateCommit()
	if err != nil {
		t.Fatal(err)
	}
	bob, _, _ := NewDaveGroup("dave-remove-2", 1002, pubOnly)
	carol, _, _ := NewDaveGroup("dave-remove-2", 1003, pubOnly)
	if err := bob.ProcessWelcome(welcome1); err != nil {
		t.Fatal(err)
	}
	if err := carol.ProcessWelcome(welcome1); err != nil {
		t.Fatal(err)
	}
	_, expBefore := alice.Exporter()
	if err := alice.ProposeRemove(1003); err != nil {
		t.Fatal(err)
	}
	commit2, _, epoch2, err := alice.CreateCommit()
	if err != nil {
		t.Fatal(err)
	}
	if epoch2 != 2 {
		t.Fatalf("epoch = %d, want 2", epoch2)
	}
	if err := bob.ProcessCommit(commit2); err != nil {
		t.Fatal(err)
	}
	if bob.Epoch() != 2 || alice.Epoch() != 2 {
		t.Fatalf("epochs alice=%d bob=%d, want 2", alice.Epoch(), bob.Epoch())
	}
	for _, g := range []*DaveGroup{alice, bob} {
		if got := g.Members(); len(got) != 2 || got[0] != 1001 || got[1] != 1002 {
			t.Fatalf("members = %v", got)
		}
	}
	exps := daveExporters(t, alice, bob)
	if exps[0] != exps[1] {
		t.Fatal("exporters diverged after remove commit")
	}
	if _, expAfter := alice.Exporter(); expAfter == expBefore {
		t.Fatal("exporter did not change across remove commit")
	}
	if err := carol.ProcessCommit(commit2); !errors.Is(err, ErrSelfRemoved) {
		t.Fatalf("carol ProcessCommit = %v, want ErrSelfRemoved", err)
	}
}

func TestDaveGroupProvider(t *testing.T) {
	// DAVE profile: eviction needs the gateway external-sender key, so the
	// provider exercises RemoveMember with it installed.
	ext := daveTestExternalSigner(t, true)
	g, _, err := NewDaveGroup("dave-provider-1", 7, ext)
	if err != nil {
		t.Fatal(err)
	}
	if !g.HasMembers() || !g.IsMember(7) || !g.KnownSender(7) || g.KnownSender(99) {
		t.Fatal("bad initial membership view")
	}
	_, exp0 := g.Exporter()
	ep, err := g.AddMember(8)
	if err != nil {
		t.Fatal(err)
	}
	if ep != 1 {
		t.Fatalf("epoch = %d, want 1", ep)
	}
	if ep2, err := g.AddMember(8); err != nil || ep2 != 1 {
		t.Fatalf("idempotent add = %d, %v", ep2, err)
	}
	_, exp1 := g.Exporter()
	if exp1 == exp0 {
		t.Fatal("exporter did not change after add")
	}
	if ep, err := g.Rotate(); err != nil || ep != 2 {
		t.Fatalf("rotate = %d, %v", ep, err)
	}
	_, exp2 := g.Exporter()
	if exp2 == exp1 {
		t.Fatal("exporter did not change after rotate")
	}
	if ep, err := g.RemoveMember(99); err != nil || ep != 2 {
		t.Fatalf("remove non-member = %d, %v", ep, err)
	}
	if ep, err := g.RemoveMember(8); err != nil || ep != 3 {
		t.Fatalf("remove = %d, %v", ep, err)
	}
	_, exp3 := g.Exporter()
	if exp3 == exp2 {
		t.Fatal("exporter did not change after remove")
	}
	if got := g.Members(); len(got) != 1 || got[0] != 7 {
		t.Fatalf("members = %v", got)
	}
	if _, err := g.AddMember(0); !errors.Is(err, group.ErrInvalidUserID) {
		t.Fatalf("add zero = %v", err)
	}
}

func TestDaveGroupJoinBlob(t *testing.T) {
	ext := daveTestExternalSigner(t, false)
	g, _, err := NewDaveGroup("dave-blob-1", 7, ext)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.AddMember(8); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Rotate(); err != nil {
		t.Fatal(err)
	}
	blob := g.ExportJoinBlob()
	if blob.GroupID != "dave-blob-1" || blob.Epoch != 2 || len(blob.Members) != 2 {
		t.Fatalf("blob = %+v", blob)
	}
	h, _, err := NewDaveGroup("dave-blob-1", 7, ext)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.ImportJoinBlob(blob); err != nil {
		t.Fatal(err)
	}
	if h.Epoch() != 2 {
		t.Fatalf("imported epoch = %d", h.Epoch())
	}
	_, expG := g.Exporter()
	_, expH := h.Exporter()
	if expG != expH {
		t.Fatal("imported exporter mismatch")
	}
	if err := h.ImportJoinBlob(blob); err != nil {
		t.Fatalf("same-epoch re-affirm = %v", err)
	}
	bad := blob
	bb := []byte(blob.Exporter)
	if bb[5] == 'A' {
		bb[5] = 'B'
	} else {
		bb[5] = 'A'
	}
	bad.Exporter = string(bb)
	if err := h.ImportJoinBlob(bad); !errors.Is(err, group.ErrExporterMismatch) {
		t.Fatalf("tampered exporter = %v", err)
	}
	if err := h.ImportJoinBlob(group.JoinBlob{GroupID: "other", Epoch: 2, Exporter: blob.Exporter, Members: blob.Members}); !errors.Is(err, group.ErrGroupMismatch) {
		t.Fatal("expected group mismatch")
	}
	if err := g.ImportJoinBlob(group.JoinBlob{GroupID: blob.GroupID, Epoch: 1, Exporter: blob.Exporter, Members: []uint64{7}}); !errors.Is(err, group.ErrStaleBlob) {
		t.Fatalf("stale = %v", err)
	}
	far := blob
	far.Epoch = 100
	if err := h.ImportJoinBlob(far); !errors.Is(err, group.ErrJumpAhead) {
		t.Fatalf("far jump = %v", err)
	}
	if _, err := g.Rotate(); err != nil {
		t.Fatal(err)
	}
	syncBlob := g.ExportJoinBlob()
	if err := h.ImportSyncBlob(syncBlob); err != nil {
		t.Fatal(err)
	}
	if h.Epoch() != 3 {
		t.Fatalf("synced epoch = %d", h.Epoch())
	}
	if err := h.ImportSyncBlob(syncBlob); err != nil {
		t.Fatalf("sync re-affirm = %v", err)
	}
	if err := h.ImportSyncBlob(blob); !errors.Is(err, group.ErrStaleBlob) {
		t.Fatalf("sync stale = %v", err)
	}
	hm, gm := h.ExportJoinBlob().Members, g.ExportJoinBlob().Members
	if len(hm) != len(gm) {
		t.Fatal("rosters diverged after sync")
	}
	for i := range hm {
		if hm[i] != gm[i] {
			t.Fatal("rosters diverged after sync")
		}
	}
}
