package media

import "testing"


func TestReplayStreamCap(t *testing.T) {
	f := NewReplayFilter()
	for s := uint64(1); s <= 256; s++ {
		if !f.Claim(s, 0, 1) {
			t.Fatalf("stream %d must be admitted", s)
		}
	}
	if f.Claim(9999, 0, 1) {
		t.Fatal("stream 257 must be rejected")
	}
	if !f.Claim(1, 0, 2) {
		t.Fatal("existing stream must keep working")
	}
}

func TestReplayOldNonceAfterEviction(t *testing.T) {
	f := NewReplayFilter()
	if !f.Claim(1, 0, 100000) {
		t.Fatal("first claim")
	}
	if f.Claim(1, 0, 0) {
		t.Fatal("ancient nonce must be rejected as too old")
	}
	if !f.Claim(1, 0, 99999) {
		t.Fatal("in-window nonce accepted")
	}
	if f.Claim(1, 0, 99999) {
		t.Fatal("replay must be rejected")
	}
	if !f.IsSeen(1, 0, 100000) {
		t.Fatal("max must stay seen")
	}
}
