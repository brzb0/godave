package ratchet

import "testing"

func TestRatchetForward(t *testing.T) {
	var b [16]byte
	for i := range b {
		b[i] = byte(i + 1)
	}
	r := New(b)
	k0, err := r.Get(0)
	if err != nil {
		t.Fatal(err)
	}
	k1, err := r.Get(1)
	if err != nil {
		t.Fatal(err)
	}
	if k0 == k1 {
		t.Fatal("generations must differ")
	}
	k0b, err := r.Get(0)
	if err != nil {
		t.Fatal(err)
	}
	if k0 != k0b {
		t.Fatal("cached generation must match")
	}
	if GenerationOf(0x02000001) != 2 {
		t.Fatal("generation is MSB of nonce")
	}
}


func TestPeekNoMutateConfirmIdempotent(t *testing.T) {
	var b [16]byte
	r := New(b)
	k0, err := r.Peek(0)
	if err != nil {
		t.Fatal(err)
	}
	if r.secretGen != 0 {
		t.Fatal("peek must not advance")
	}
	if err := r.Confirm(0); err != nil {
		t.Fatal(err)
	}
	if err := r.Confirm(0); err != nil {
		t.Fatal("confirm idempotent")
	}
	k0b, err := r.Get(0)
	if err != nil || k0 != k0b {
		t.Fatal("cached")
	}
	r.Destroy()
	r.Destroy()
	if _, err := r.Get(0); err != ErrErased {
		t.Fatalf("got %v", err)
	}
}

func TestRatchetJumpCapped(t *testing.T) {
	var b [16]byte
	r := New(b)
	if _, err := r.Get(MaxGenerationJump + 1); err != ErrTooFar {
		t.Fatalf("expected ErrTooFar, got %v", err)
	}
}
