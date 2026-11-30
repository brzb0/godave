package mls

import (
	"encoding/binary"
	"strings"
	"testing"
)

// Fixture: alice (1001) commits adding bob (1002); returns alice, the
// welcome, and an external-sender package without private key material.
func daveWelcomeAuthFixture(t *testing.T) (*DaveGroup, []byte, ExternalSenderInfo) {
	t.Helper()
	ext := daveTestExternalSigner(t, true)
	alice, _, err := NewDaveGroup("dave-welcome-auth", 1001, ext)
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
	_, welcome, epoch, err := alice.CreateCommit()
	if err != nil {
		t.Fatal(err)
	}
	if epoch != 1 || len(welcome) == 0 {
		t.Fatalf("bad commit epoch=%d welcomeLen=%d", epoch, len(welcome))
	}
	pubOnly := ext
	pubOnly.Priv = nil
	return alice, welcome, pubOnly
}

func daveWelcomeAuthJoiner(t *testing.T, pubOnly ExternalSenderInfo) *DaveGroup {
	t.Helper()
	g, _, err := NewDaveGroup("dave-welcome-auth", 1002, pubOnly)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// daveWelcomeAuthOffsets locates the mutable regions of DGW2 framing:
// magic(4) gidLen(2) gid epoch(8) treeWidth(4) treeHash(32)
// confirmedHash(32) tagLen(2) tag rosterCount(2) roster entries...
func daveWelcomeAuthOffsets(t *testing.T, welcome []byte) (treeHash, confirmed, roster int) {
	t.Helper()
	if len(welcome) < 8 || string(welcome[:4]) != "DGW2" {
		t.Fatalf("bad magic %q", welcome[:4])
	}
	gidLen := int(binary.BigEndian.Uint16(welcome[4:6]))
	base := 4 + 2 + gidLen
	treeHash = base + 8 + 4
	confirmed = treeHash + 32
	tagLen := int(binary.BigEndian.Uint16(welcome[confirmed+32:]))
	roster = confirmed + 32 + 2 + tagLen + 2
	if roster >= len(welcome) {
		t.Fatal("welcome too short for roster")
	}
	return treeHash, confirmed, roster
}

func mustWelcomeFail(t *testing.T, pubOnly ExternalSenderInfo, welcome []byte, why string) {
	t.Helper()
	if err := daveWelcomeAuthJoiner(t, pubOnly).ProcessWelcome(welcome); err == nil {
		t.Fatalf("tampered welcome accepted (%s)", why)
	}
}

func TestDaveWelcomeAuthHappyPath(t *testing.T) {
	alice, welcome, pubOnly := daveWelcomeAuthFixture(t)
	bob := daveWelcomeAuthJoiner(t, pubOnly)
	if err := bob.ProcessWelcome(welcome); err != nil {
		t.Fatalf("ProcessWelcome: %v", err)
	}
	ae, aexp := alice.Exporter()
	be, bexp := bob.Exporter()
	if ae != be || aexp != bexp {
		t.Fatal("exporters diverged after welcome")
	}
	if got := bob.Members(); len(got) != 2 || got[0] != 1001 || got[1] != 1002 {
		t.Fatalf("members = %v", got)
	}
}

func TestDaveWelcomeAuthRosterTamper(t *testing.T) {
	_, welcome, pubOnly := daveWelcomeAuthFixture(t)
	_, _, roster := daveWelcomeAuthOffsets(t, welcome)
	bad := append([]byte(nil), welcome...)
	bad[roster] ^= 0xff
	mustWelcomeFail(t, pubOnly, bad, "roster byte flipped")
}

func TestDaveWelcomeAuthTreeHashTamper(t *testing.T) {
	_, welcome, pubOnly := daveWelcomeAuthFixture(t)
	treeHash, _, _ := daveWelcomeAuthOffsets(t, welcome)
	bad := append([]byte(nil), welcome...)
	bad[treeHash] ^= 0x01
	mustWelcomeFail(t, pubOnly, bad, "treeHash byte flipped")
}

func TestDaveWelcomeAuthConfirmedHashTamper(t *testing.T) {
	_, welcome, pubOnly := daveWelcomeAuthFixture(t)
	_, confirmed, _ := daveWelcomeAuthOffsets(t, welcome)
	bad := append([]byte(nil), welcome...)
	bad[confirmed] ^= 0x01
	mustWelcomeFail(t, pubOnly, bad, "confirmedHash byte flipped")
}

func TestDaveWelcomeAuthSignatureTamper(t *testing.T) {
	_, welcome, pubOnly := daveWelcomeAuthFixture(t)
	bad := append([]byte(nil), welcome...)
	bad[len(bad)-1] ^= 0x01
	mustWelcomeFail(t, pubOnly, bad, "signature byte flipped")
}

func TestDaveWelcomeAuthDGW1Rejected(t *testing.T) {
	_, welcome, pubOnly := daveWelcomeAuthFixture(t)
	bad := append([]byte(nil), welcome...)
	copy(bad[:4], "DGW1")
	err := daveWelcomeAuthJoiner(t, pubOnly).ProcessWelcome(bad)
	if err == nil || !strings.Contains(err.Error(), "DGW1") {
		t.Fatalf("expected DGW1 rejection, got %v", err)
	}
}
