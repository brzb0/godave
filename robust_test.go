package godave

import (
	"context"
	"errors"
	"github.com/brzb0/godave/pkg/group"
	"math"
	"sync"
	"testing"
)

func TestNonceExhaustion(t *testing.T) {
	a, _ := twoClients(t)
	a.sendMu.Lock()
	a.sendNonce = math.MaxUint32
	a.sendMu.Unlock()
	if _, err := a.ProtectVoice([]byte("x")); !errors.Is(err, ErrNonceExhausted) {
		t.Fatalf("got %v", err)
	}
}

func TestEpochGraceDecrypt(t *testing.T) {
	a, b := twoClients(t)
	ct, err := a.ProtectVoice([]byte("inflight"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Rotate(); err != nil {
		t.Fatal(err)
	}
	if err := b.SyncFromBlob(a.ExportJoinBlob()); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Unprotect(ct); !errors.Is(err, ErrStaleEpoch) {
		t.Fatalf("old epoch without retention must be stale, got %v", err)
	}
}

func TestNoRawErrorsLeak(t *testing.T) {
	a, b := twoClients(t)
	ct, err := a.ProtectVoice([]byte("s"))
	if err != nil {
		t.Fatal(err)
	}
	ct.Wire[0] ^= 1
	ct.Wire[len(ct.Wire)-1] ^= 1
	err = func() error { _, e := b.Unprotect(ct); return e }()
	if !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("must be ErrDecryptFailed, got %#v", err)
	}
}

func TestConcurrentProtect(t *testing.T) {
	a, b := twoClients(t)
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				f, err := a.ProtectVoice([]byte("v"))
			if err != nil {
				errs <- err
				return
			}
			if _, err := b.Unprotect(f); err != nil {
				errs <- err
				return
			}
		}
	}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}


func TestEpochGraceRetained(t *testing.T) {
	a, b := twoClients(t)
	first, err := a.ProtectVoice([]byte("before"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Unprotect(first); err != nil {
		t.Fatal(err)
	}
	second, err := a.ProtectVoice([]byte("inflight"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Rotate(); err != nil {
		t.Fatal(err)
	}
	if err := b.SyncFromBlob(a.ExportJoinBlob()); err != nil {
		t.Fatal(err)
	}
	pt, err := b.Unprotect(second)
	if err != nil {
		t.Fatalf("retained epoch must still decrypt: %v", err)
	}
	if string(pt) != "inflight" {
		t.Fatalf("got %q", pt)
	}
}


func TestUnknownSenderRejected(t *testing.T) {
	a, b := twoClients(t)
	ct, err := a.ProtectVoice([]byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	ct.Sender = 999999
	if _, err := b.Unprotect(ct); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("got %v", err)
	}
	b.ratchetMu.Lock()
	n := 0
	for _, er := range b.ratchets {
		n += len(er.bySender)
	}
	b.ratchetMu.Unlock()
	if n > 1 {
		t.Fatalf("unknown senders must not grow ratchet state: %d", n)
	}
}

func TestAdoptJumpSemantics(t *testing.T) {
	a, _ := twoClients(t)
	blob := a.ExportJoinBlob()
	blob.Epoch = blob.Epoch + 10
	b, err := New(WithGroupID("chan-1"), WithUserID(7))
	if err != nil {
		t.Fatal(err)
	}
	if err := b.AdoptBlobAndJoin(blob); err != nil {
		t.Fatal(err)
	}
	if err := b.SyncFromBlob(blob); err != nil {
		t.Fatalf("same-epoch re-affirm must be accepted: %v", err)
	}
	if err := b.SyncFromBlob(group.JoinBlob{GroupID: "other", Epoch: 99, Exporter: blob.Exporter}); err == nil {
		t.Fatal("cross-group blob must be rejected")
	}
	if _, err := b.Rotate(); err != nil {
		t.Fatalf("fresh join must not diverge: %v", err)
	}
}


func TestUnknownSenderNoStateGrowth(t *testing.T) {
	a, b := twoClients(t)
	ct, err := a.ProtectVoice([]byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		bad := ct
		bad.Sender = uint64(900000 + i)
		if _, err := b.Unprotect(bad); !errors.Is(err, ErrDecryptFailed) {
			t.Fatalf("got %v", err)
		}
	}
	b.ratchetMu.RLock()
	n := 0
	for _, er := range b.ratchets {
		n += len(er.bySender)
	}
	b.ratchetMu.RUnlock()
	if n != 0 {
		t.Fatalf("unknown senders must not grow ratchet state: %d", n)
	}
}

func TestSyncJumpRejected(t *testing.T) {
	a, b := twoClients(t)
	blob := a.ExportJoinBlob()
	blob.Epoch += 2
	if err := b.SyncFromBlob(blob); !errors.Is(err, ErrEpochJump) {
		t.Fatalf("got %v", err)
	}
}


func TestStrictSenders(t *testing.T) {
	a, err := New(WithGroupID("g1"), WithUserID(1), WithStrictSenders(true))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Join(context.Background()); err != nil {
		t.Fatal(err)
	}
	b, err := New(WithGroupID("g1"), WithUserID(2), WithStrictSenders(true))
	if err != nil {
		t.Fatal(err)
	}
	if err := b.AdoptBlobAndJoin(a.ExportJoinBlob()); err != nil {
		t.Fatal(err)
	}
	ct, err := a.ProtectVoice([]byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	ct.Sender = 999
	if _, err := b.Unprotect(ct); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("strict mode must reject unknown sender, got %v", err)
	}
	ct2, err := a.ProtectVoice([]byte("y"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Unprotect(ct2); err != nil {
		t.Fatalf("rostered sender must be accepted, got %v", err)
	}
}

func TestBlobLengthCap(t *testing.T) {
	a, b := twoClients(t)
	blob := a.ExportJoinBlob()
	blob.Exporter = string(make([]byte, 65))
	if err := b.SyncFromBlob(blob); err == nil {
		t.Fatal("oversize blob must be rejected")
	}
}


func TestConcurrentDuplicateAdd(t *testing.T) {
	a, _ := twoClients(t)
	var mu sync.Mutex
	calls := 0
	b, err := New(WithGroupID("chan-1"), WithUserID(9), WithOnPeer(func(id uint64, joined bool) {
		if joined && id == 77 {
			mu.Lock()
		calls++
		mu.Unlock()
	}
	}))
	if err != nil {
		t.Fatal(err)
	}
	if err := b.AdoptBlobAndJoin(a.ExportJoinBlob()); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
		if _, err := b.AddMember(77); err != nil {
			t.Error(err)
		}
	}()
	}
	wg.Wait()
	mu.Lock()
	defer mu.Unlock()
	if calls != 1 {
		t.Fatalf("single OnPeer expected, got %d", calls)
	}
}

func TestNonceResetsOnEpochChange(t *testing.T) {
	a, b := twoClients(t)
	if _, err := a.ProtectVoice([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Rotate(); err != nil {
		t.Fatal(err)
	}
	if err := b.SyncFromBlob(a.ExportJoinBlob()); err != nil {
		t.Fatal(err)
	}
	ct, err := a.ProtectVoice([]byte("y"))
	if err != nil {
		t.Fatal(err)
	}
	if ct.Nonce != 1 && ct.Nonce != 2 {
		t.Fatalf("nonce should restart after epoch change, got %d", ct.Nonce)
	}
	if _, err := b.Unprotect(ct); err != nil {
		t.Fatal(err)
	}
}

func TestDestroy(t *testing.T) {
	a, _ := twoClients(t)
	a.Destroy()
	if _, err := a.ProtectVoice([]byte("x")); !errors.Is(err, ErrNotJoined) {
		t.Fatalf("got %v", err)
	}
}
