package godave

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"github.com/brzb0/godave/pkg/dave"
	"github.com/brzb0/godave/pkg/gateway"
	"github.com/brzb0/godave/pkg/group"
)

func validInteropSigKey(t *testing.T) []byte {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return elliptic.Marshal(elliptic.P256(), priv.X, priv.Y)
}

func mustEnc(t *testing.T, b []byte, err error) []byte {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func encExtSender(t *testing.T, p gateway.ExternalSenderPackage) []byte {
	t.Helper()
	b, err := gateway.EncodeExternalSenderPackage(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func encKeyPackage(t *testing.T, m gateway.KeyPackageMsg) []byte {
	t.Helper()
	b, err := gateway.EncodeKeyPackage(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func encProposals(t *testing.T, m gateway.ProposalsMsg) []byte {
	t.Helper()
	b, err := gateway.EncodeProposals(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func encAnnounce(t *testing.T, m gateway.AnnounceCommitMsg) []byte {
	t.Helper()
	b, err := gateway.EncodeAnnounceCommit(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func encWelcome(t *testing.T, m gateway.WelcomeMsg) []byte {
	t.Helper()
	b, err := gateway.EncodeWelcome(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func encCommitWelcome(t *testing.T, m gateway.CommitWelcomeMsg) []byte {
	t.Helper()
	b, err := gateway.EncodeCommitWelcome(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestFullStackSignalingInterop(t *testing.T) {
	ctx := context.Background()

	alice, err := New(WithGroupID("interop-voice"), WithUserID(111))
	if err != nil {
		t.Fatal(err)
	}
	if err := alice.Join(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.AddMember(222); err != nil {
		t.Fatal(err)
	}
	bob, err := New(WithGroupID("interop-voice"), WithUserID(222))
	if err != nil {
		t.Fatal(err)
	}
	if err := bob.AdoptBlobAndJoin(alice.ExportJoinBlob()); err != nil {
		t.Fatal(err)
	}
	if alice.Epoch() != 2 || bob.Epoch() != 2 {
		t.Fatalf("post-adopt epochs must be 2, got %d %d", alice.Epoch(), bob.Epoch())
	}
	for _, m := range []uint64{111, 222} {
		if !alice.isKnownSender(m) || !bob.isKnownSender(m) {
			t.Fatalf("roster must match on both sides for %d", m)
		}
	}
	ae, aeExp := alice.grp.Exporter()
	be, beExp := bob.grp.Exporter()
	if ae != be || aeExp != beExp {
		t.Fatal("exporter must match after adopt")
	}
	pre, err := alice.ProtectVoice([]byte("pre-transition"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bob.Unprotect(pre); err != nil {
		t.Fatalf("pre-rotation media: %v", err)
	}
	if !bob.isKnownSender(111) || !alice.isKnownSender(222) {
		t.Fatal("roster must travel with the epoch")
	}

	mgr := dave.NewManager([]uint64{111, 222}, alice.Epoch())
	tr, err := mgr.Prepare(1, alice.Epoch()+1)
	if err != nil {
		t.Fatal(err)
	}

	esBytes := encExtSender(t, gateway.ExternalSenderPackage{
		SequenceNumber: 1,
		ExternalSender: gateway.ExternalSender{CredentialType: 1, Identity: []byte{0, 0, 0, 0, 0, 0, 0, 9}, SignatureKey: validInteropSigKey(t)},
	})
	if _, err := gateway.DecodeExternalSenderPackage(esBytes); err != nil {
		t.Fatalf("extsender gateway leg: %v", err)
	}

	kpBytes := encKeyPackage(t, gateway.KeyPackageMsg{KeyPackage: []byte("bob-keypackage")})
	kp, err := gateway.DecodeKeyPackage(kpBytes)
	if err != nil || string(kp.KeyPackage) != "bob-keypackage" {
		t.Fatalf("keypackage gateway leg: %+v %v", kp, err)
	}

	propBytes := encProposals(t, gateway.ProposalsMsg{
		SequenceNumber: 2, Proposals: [][]byte{[]byte("add-222")},
	})
	props, err := gateway.DecodeProposals(propBytes)
	if err != nil || len(props.Proposals) != 1 || string(props.Proposals[0]) != "add-222" {
		t.Fatalf("proposals gateway leg: %+v %v", props, err)
	}

	if _, err := mgr.Announce(tr.ID, []byte("commit-bytes")); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.MarkReady(tr.ID, 111); err != nil {
		t.Fatal(err)
	}
	if done, err := mgr.MarkReady(tr.ID, 222); err != nil || !done {
		t.Fatalf("quorum: %v %v", done, err)
	}

	annBytes := encAnnounce(t, gateway.AnnounceCommitMsg{
		SequenceNumber: 3, TransitionID: tr.ID, Commit: []byte("commit-bytes"),
	})
	ann, err := gateway.DecodeAnnounceCommit(annBytes)
	if err != nil || ann.TransitionID != tr.ID || string(ann.Commit) != "commit-bytes" {
		t.Fatalf("announce gateway leg: %+v %v", ann, err)
	}

	wlcBytes := encWelcome(t, gateway.WelcomeMsg{
		SequenceNumber: 4, TransitionID: tr.ID, Welcome: []byte("welcome-bytes"),
	})
	wlc, err := gateway.DecodeWelcome(wlcBytes)
	if err != nil || wlc.TransitionID != tr.ID || string(wlc.Welcome) != "welcome-bytes" {
		t.Fatalf("welcome gateway leg: %+v %v", wlc, err)
	}

	cwBytes := encCommitWelcome(t, gateway.CommitWelcomeMsg{Commit: []byte("c"), Welcome: []byte("w")})
	if _, err := gateway.DecodeCommitWelcome(cwBytes); err != nil {
		t.Fatalf("commit-welcome gateway leg: %v", err)
	}

	if _, err := mgr.Execute(tr.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Rotate(); err != nil {
		t.Fatal(err)
	}
	var fresh group.JoinBlob
	fresh = alice.ExportJoinBlob()
	if err := bob.SyncFromBlob(fresh); err != nil {
		t.Fatal(err)
	}
	if alice.Epoch() != 3 || bob.Epoch() != 3 {
		t.Fatalf("epochs %d %d", alice.Epoch(), bob.Epoch())
	}

	for i := 0; i < 5; i++ {
		f, err := alice.ProtectVoice([]byte("hello"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := bob.Unprotect(f); err != nil {
			t.Fatalf("a->b voice %d: %v", i, err)
		}
		g, err := bob.ProtectVideo([]byte{0x01, 0x02, 0x03})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := alice.Unprotect(g); err != nil {
			t.Fatalf("b->a video %d: %v", i, err)
		}
	}
}
