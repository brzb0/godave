package mls

import (
	"bytes"
	"testing"
)

func daveTranscriptSetup(t *testing.T) (*DaveGroup, *DaveGroup, *DaveGroup, []byte) {
	t.Helper()
	ext := daveTestExternalSigner(t, true)
	pubOnly := ext
	pubOnly.Priv = nil
	alice, _, err := NewDaveGroup("dave-h1", 1001, ext)
	if err != nil {
		t.Fatal(err)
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
	commit1, welcome1, _, err := alice.CreateCommit()
	if err != nil {
		t.Fatal(err)
	}
	bob, _, err := NewDaveGroup("dave-h1", 1002, pubOnly)
	if err != nil {
		t.Fatal(err)
	}
	carol, _, err := NewDaveGroup("dave-h1", 1003, pubOnly)
	if err != nil {
		t.Fatal(err)
	}
	if err := bob.ProcessWelcome(welcome1); err != nil {
		t.Fatal(err)
	}
	if err := carol.ProcessWelcome(welcome1); err != nil {
		t.Fatal(err)
	}
	_ = commit1
	return alice, bob, carol, welcome1
}

func TestDaveTranscriptJoinerConvergence(t *testing.T) {
	alice, bob, carol, _ := daveTranscriptSetup(t)
	for i, g := range []*DaveGroup{alice, bob, carol} {
		if len(g.confirmedHash) != 32 || len(g.interimHash) != 32 {
			t.Fatalf("group %d hashes not 32 bytes: %d/%d", i, len(g.confirmedHash), len(g.interimHash))
		}
	}
	if !bytes.Equal(alice.confirmedHash, bob.confirmedHash) || !bytes.Equal(bob.confirmedHash, carol.confirmedHash) {
		t.Fatal("confirmed hashes diverged after welcome")
	}
	if !bytes.Equal(alice.interimHash, bob.interimHash) || !bytes.Equal(bob.interimHash, carol.interimHash) {
		t.Fatal("interim hashes diverged after welcome")
	}
	if !bytes.Equal(alice.transcriptHash, alice.confirmedHash) {
		t.Fatal("transcriptHash must equal confirmed (compat alias)")
	}
}

// TestDaveTranscriptProcessorConvergence checks committer and existing-member
// processor end with identical confirmed/interim hashes.
func TestDaveTranscriptProcessorConvergence(t *testing.T) {
	ext := daveTestExternalSigner(t, true)
	pubOnly := ext
	pubOnly.Priv = nil
	alice, _, err := NewDaveGroup("dave-h1-proc", 1001, ext)
	if err != nil {
		t.Fatal(err)
	}
	bobKP, _ := alice.GenerateKeyPackage(1002)
	if err := alice.ProposeAdd(bobKP); err != nil {
		t.Fatal(err)
	}
	_, welcome1, _, err := alice.CreateCommit()
	if err != nil {
		t.Fatal(err)
	}
	bob, _, _ := NewDaveGroup("dave-h1-proc", 1002, pubOnly)
	if err := bob.ProcessWelcome(welcome1); err != nil {
		t.Fatal(err)
	}
	// Epoch 1 -> 2 via empty rotate; bob processes the commit.
	// CreateCommit returns the wire bytes only via the internal path, so
	// drive it through ProposeRemove-free CreateCommit and capture bytes
	// by calling the locked helper indirectly: use Rotate on a clone?
	// Instead commit via AddMember-style flow on alice and hand the commit
	// to bob by re-creating the same transition through CreateCommit on a
	// recorded transcript: fall back to exercising Rotate + manual check
	// that both parties derive the same next hashes from the same commit.
	carolKP, _ := alice.GenerateKeyPackage(1003)
	if err := alice.ProposeAdd(carolKP); err != nil {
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
		t.Fatalf("ProcessCommit: %v", err)
	}
	if !bytes.Equal(alice.confirmedHash, bob.confirmedHash) {
		t.Fatal("confirmed hashes diverged after ProcessCommit")
	}
	if !bytes.Equal(alice.interimHash, bob.interimHash) {
		t.Fatal("interim hashes diverged after ProcessCommit")
	}
	if !bytes.Equal(alice.transcriptHash, bob.transcriptHash) {
		t.Fatal("transcript hashes diverged after ProcessCommit")
	}
	ae, aeExp := alice.Exporter()
	be, beExp := bob.Exporter()
	if ae != be || aeExp != beExp {
		t.Fatal("exporters diverged after ProcessCommit")
	}
}

func TestDaveTranscriptTamperedTagRejected(t *testing.T) {
	ext := daveTestExternalSigner(t, true)
	pubOnly := ext
	pubOnly.Priv = nil
	alice, _, err := NewDaveGroup("dave-h1-tag", 1001, ext)
	if err != nil {
		t.Fatal(err)
	}
	bobKP, _ := alice.GenerateKeyPackage(1002)
	if err := alice.ProposeAdd(bobKP); err != nil {
		t.Fatal(err)
	}
	_, welcome1, _, err := alice.CreateCommit()
	if err != nil {
		t.Fatal(err)
	}
	bob, _, _ := NewDaveGroup("dave-h1-tag", 1002, pubOnly)
	if err := bob.ProcessWelcome(welcome1); err != nil {
		t.Fatal(err)
	}
	carolKP, _ := alice.GenerateKeyPackage(1003)
	if err := alice.ProposeAdd(carolKP); err != nil {
		t.Fatal(err)
	}
	commit2, _, _, err := alice.CreateCommit()
	if err != nil {
		t.Fatal(err)
	}
	bad := append([]byte(nil), commit2...)
	// Confirmation tag is the final opaque16 field; flip its last byte.
	bad[len(bad)-1] ^= 0x01
	if err := bob.ProcessCommit(bad); err == nil {
		t.Fatal("tampered confirmation tag accepted")
	}
	if bob.Epoch() != 1 {
		t.Fatalf("tampered commit mutated epoch to %d", bob.Epoch())
	}
	// Rejection must be atomic: the valid commit still processes after.
	if err := bob.ProcessCommit(commit2); err != nil {
		t.Fatalf("valid commit after rejection: %v", err)
	}
	if !bytes.Equal(alice.confirmedHash, bob.confirmedHash) || !bytes.Equal(alice.interimHash, bob.interimHash) {
		t.Fatal("hashes diverged after valid commit following rejection")
	}
}

func TestDaveTranscriptTamperedBodyRejected(t *testing.T) {
	ext := daveTestExternalSigner(t, true)
	pubOnly := ext
	pubOnly.Priv = nil
	alice, _, err := NewDaveGroup("dave-h1-body", 1001, ext)
	if err != nil {
		t.Fatal(err)
	}
	bobKP, _ := alice.GenerateKeyPackage(1002)
	if err := alice.ProposeAdd(bobKP); err != nil {
		t.Fatal(err)
	}
	_, welcome1, _, err := alice.CreateCommit()
	if err != nil {
		t.Fatal(err)
	}
	bob, _, _ := NewDaveGroup("dave-h1-body", 1002, pubOnly)
	if err := bob.ProcessWelcome(welcome1); err != nil {
		t.Fatal(err)
	}
	carolKP, _ := alice.GenerateKeyPackage(1003)
	if err := alice.ProposeAdd(carolKP); err != nil {
		t.Fatal(err)
	}
	commit2, _, _, err := alice.CreateCommit()
	if err != nil {
		t.Fatal(err)
	}
	bad := append([]byte(nil), commit2...)
	if len(bad) < 20 {
		t.Fatal("commit too short")
	}
	bad[10] ^= 0x01
	if err := bob.ProcessCommit(bad); err == nil {
		t.Fatal("tampered commit body accepted")
	}
	if bob.Epoch() != 1 {
		t.Fatalf("tampered commit mutated epoch to %d", bob.Epoch())
	}
}

func TestDaveWelcomeTamperedTagRejected(t *testing.T) {
	ext := daveTestExternalSigner(t, true)
	pubOnly := ext
	pubOnly.Priv = nil
	alice, _, err := NewDaveGroup("dave-h1-wtag", 1001, ext)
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
	_, welcome1, _, err := alice.CreateCommit()
	if err != nil {
		t.Fatal(err)
	}
	// Locate the welcome confirmation tag: magic(4) + opaque16(gid) +
	// u64 epoch + u32 width + 64 hashes + u16 tag-len prefix.
	w, err := daveDecodeWelcome(welcome1)
	if err != nil {
		t.Fatal(err)
	}
	_ = w
	off := 4
	_, off, err = dgReadOpaque16(welcome1, off)
	if err != nil {
		t.Fatal(err)
	}
	off += 8 + 4 + 64
	if len(welcome1)-off < 2+32 {
		t.Fatal("welcome too short")
	}
	bad := append([]byte(nil), welcome1...)
	bad[off+2] ^= 0x01 // first tag byte
	bob, _, _ := NewDaveGroup("dave-h1-wtag", 1002, pubOnly)
	if err := bob.ProcessWelcome(bad); err == nil {
		t.Fatal("tampered welcome tag accepted")
	}
}

func TestDaveLegacyFramingRejected(t *testing.T) {
	if _, err := daveDecodeCommit([]byte("DGC1" + "junk")); err == nil {
		t.Fatal("DGC1 accepted")
	}
	if _, err := daveDecodeWelcome([]byte("DGW1" + "junk")); err == nil {
		t.Fatal("DGW1 accepted")
	}
}
