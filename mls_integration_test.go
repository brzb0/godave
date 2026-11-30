package godave

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/brzb0/godave/pkg/gateway"
	"github.com/brzb0/godave/pkg/mls"
)

func validMLSIntegrationSigKey(t *testing.T) []byte {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return elliptic.Marshal(elliptic.P256(), priv.X, priv.Y)
}

func TestMLSIntegration(t *testing.T) {
	const gid = "mls-chan-1"
	gA, _, err := mls.NewDaveGroup(gid, 111, mls.ExternalSenderInfo{})
	if err != nil {
		t.Fatal(err)
	}
	gB, _, err := mls.NewDaveGroup(gid, 222, mls.ExternalSenderInfo{})
	if err != nil {
		t.Fatal(err)
	}
	alice, err := New(WithGroupID(gid), WithUserID(111), WithGroup(gA))
	if err != nil {
		t.Fatal(err)
	}
	bob, err := New(WithGroupID(gid), WithUserID(222), WithGroup(gB))
	if err != nil {
		t.Fatal(err)
	}

	bobKP, err := bob.PublishKeyPackage()
	if err != nil {
		t.Fatal(err)
	}
	if len(bobKP) == 0 {
		t.Fatal("empty key package")
	}
	if err := alice.HandleProposals([][]byte{bobKP}, nil); err != nil {
		t.Fatal(err)
	}
	commit, welcome, epoch, err := alice.CreateCommitWelcome()
	if err != nil {
		t.Fatal(err)
	}
	if epoch != 1 {
		t.Fatalf("commit epoch = %d, want 1", epoch)
	}
	if len(commit) == 0 || len(welcome) == 0 {
		t.Fatal("empty commit/welcome")
	}
	if err := bob.HandleWelcome(welcome); err != nil {
		t.Fatal(err)
	}
	if alice.Epoch() != 1 || bob.Epoch() != 1 {
		t.Fatalf("epochs alice=%d bob=%d, want 1/1", alice.Epoch(), bob.Epoch())
	}
	_, aExp := gA.Exporter()
	_, bExp := gB.Exporter()
	if aExp == ([32]byte{}) || bExp == ([32]byte{}) {
		t.Fatal("empty exporter")
	}
	if aExp != bExp {
		t.Fatal("exporter mismatch after welcome")
	}
	ct, err := alice.ProtectVoice([]byte("hello-mls"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := bob.Unprotect(ct)
	if err != nil {
		t.Fatal(err)
	}
	if string(pt) != "hello-mls" {
		t.Fatalf("got %q", pt)
	}
	ct2, err := bob.ProtectVoice([]byte("reply-mls"))
	if err != nil {
		t.Fatal(err)
	}
	pt2, err := alice.Unprotect(ct2)
	if err != nil {
		t.Fatal(err)
	}
	if string(pt2) != "reply-mls" {
		t.Fatalf("got %q", pt2)
	}
}

func TestMLSIntegrationGatewayPaths(t *testing.T) {
	const gid = "mls-chan-gw"
	gA, _, err := mls.NewDaveGroup(gid, 111, mls.ExternalSenderInfo{})
	if err != nil {
		t.Fatal(err)
	}
	gB, _, err := mls.NewDaveGroup(gid, 222, mls.ExternalSenderInfo{})
	if err != nil {
		t.Fatal(err)
	}
	alice, err := New(WithGroupID(gid), WithUserID(111), WithGroup(gA))
	if err != nil {
		t.Fatal(err)
	}
	bob, err := New(WithGroupID(gid), WithUserID(222), WithGroup(gB))
	if err != nil {
		t.Fatal(err)
	}
	if err := alice.HandleExternalSender(gateway.ExternalSenderPackage{
		ExternalSender: gateway.ExternalSender{CredentialType: 1, Identity: []byte{9}, SignatureKey: validMLSIntegrationSigKey(t)},
	}); err != nil {
		t.Fatal(err)
	}
	if err := alice.HandleExternalSender(gateway.ExternalSenderPackage{
		ExternalSender: gateway.ExternalSender{CredentialType: 1, Identity: []byte{9}, SignatureKey: []byte{8}},
	}); err == nil {
		t.Fatal("invalid external sender key must fail")
	}
	bobKP, err := bob.PublishKeyPackage()
	if err != nil {
		t.Fatal(err)
	}
	if err := alice.HandleProposals([][]byte{bobKP}, nil); err != nil {
		t.Fatal(err)
	}
	// Invalid commit: drop pending proposals, epoch must not advance.
	if err := alice.HandleInvalidCommitWelcome(); err != nil {
		t.Fatal(err)
	}
	if alice.Epoch() != 0 {
		t.Fatalf("epoch moved on invalid commit: %d", alice.Epoch())
	}
	// Re-propose after reset and commit for real.
	if err := alice.HandleProposals([][]byte{bobKP}, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := alice.CreateCommitWelcome(); err != nil {
		t.Fatal(err)
	}
	// Non-MLS backend must report ErrNotSupported.
	plain, err := New(WithGroupID("plain-g"), WithUserID(1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plain.PublishKeyPackage(); err != ErrNotSupported {
		t.Fatalf("want ErrNotSupported, got %v", err)
	}
	if err := plain.HandleProposals(nil, nil); err != ErrNotSupported {
		t.Fatalf("want ErrNotSupported, got %v", err)
	}
	if _, _, _, err := plain.CreateCommitWelcome(); err != ErrNotSupported {
		t.Fatalf("want ErrNotSupported, got %v", err)
	}
	if err := plain.HandleAnnounceCommit([]byte("x")); err != ErrNotSupported {
		t.Fatalf("want ErrNotSupported, got %v", err)
	}
	if err := plain.HandleWelcome([]byte("x")); err != ErrNotSupported {
		t.Fatalf("want ErrNotSupported, got %v", err)
	}
	if err := plain.HandleInvalidCommitWelcome(); err != ErrNotSupported {
		t.Fatalf("want ErrNotSupported, got %v", err)
	}
	if err := plain.HandleExternalSender(gateway.ExternalSenderPackage{}); err != ErrNotSupported {
		t.Fatalf("want ErrNotSupported, got %v", err)
	}
}
func TestMLSIntegrationGatewayModeratedRemove(t *testing.T) {
	const gid = "mls-chan-gwremove"
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	full := mls.ExternalSenderInfo{
		CredentialType: mls.CredentialTypeBasic,
		Identity:       []byte("voice-gw"),
		SignatureKey:   elliptic.Marshal(elliptic.P256(), priv.X, priv.Y),
		Priv:           priv,
	}
	pubOnly := full
	pubOnly.Priv = nil
	gA, _, err := mls.NewDaveGroup(gid, 111, full)
	if err != nil {
		t.Fatal(err)
	}
	gB, _, err := mls.NewDaveGroup(gid, 222, pubOnly)
	if err != nil {
		t.Fatal(err)
	}
	gC, _, err := mls.NewDaveGroup(gid, 333, pubOnly)
	if err != nil {
		t.Fatal(err)
	}
	alice, err := New(WithGroupID(gid), WithUserID(111), WithGroup(gA))
	if err != nil {
		t.Fatal(err)
	}
	bob, err := New(WithGroupID(gid), WithUserID(222), WithGroup(gB))
	if err != nil {
		t.Fatal(err)
	}
	carol, err := New(WithGroupID(gid), WithUserID(333), WithGroup(gC))
	if err != nil {
		t.Fatal(err)
	}
	bobKP, err := bob.PublishKeyPackage()
	if err != nil {
		t.Fatal(err)
	}
	carolKP, err := carol.PublishKeyPackage()
	if err != nil {
		t.Fatal(err)
	}
	if err := alice.HandleProposals([][]byte{bobKP, carolKP}, nil); err != nil {
		t.Fatal(err)
	}
	commit, welcome, _, err := alice.CreateCommitWelcome()
	if err != nil {
		t.Fatal(err)
	}
	if err := bob.HandleWelcome(welcome); err != nil {
		t.Fatal(err)
	}
	if err := carol.HandleWelcome(welcome); err != nil {
		t.Fatal(err)
	}
	_ = commit

	sig, err := gA.BuildRemoveAuth(333)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := mls.EncodeSignedRemoveRef(333, sig)
	if err != nil {
		t.Fatal(err)
	}
	if err := alice.HandleProposals(nil, [][]byte{{0, 0, 0, 0, 0, 0, 1, 77}}); err == nil {
		t.Fatal("raw 8-byte UID remove accepted, want signed envelope")
	}
	wire, err := mls.EncodeProposalsRevokeForGateway(9, [][]byte{ref})
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := mls.DecodeProposalsFromGateway(wire)
	if err != nil || !revoked.Revoke || len(revoked.Refs) != 1 {
		t.Fatalf("gateway revoke path mismatch: %+v %v", revoked, err)
	}
	if err := alice.HandleProposals(nil, [][]byte{ref}); err != nil {
		t.Fatal(err)
	}
	commit2, _, epoch2, err := alice.CreateCommitWelcome()
	if err != nil {
		t.Fatal(err)
	}
	if epoch2 != 2 {
		t.Fatalf("epoch = %d, want 2", epoch2)
	}
	if err := bob.HandleAnnounceCommit(commit2); err != nil {
		t.Fatal(err)
	}
	if err := carol.HandleAnnounceCommit(commit2); !errors.Is(err, mls.ErrSelfRemoved) {
		t.Fatalf("carol announce = %v, want ErrSelfRemoved", err)
	}
	if bob.Epoch() != 2 {
		t.Fatalf("bob epoch = %d, want 2", bob.Epoch())
	}
}

