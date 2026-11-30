package dave

import "testing"


func TestAbortAndBounds(t *testing.T) {
	m := NewManager([]uint64{1}, 1)
	tr, err := m.Prepare(1, 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Abort(tr.ID + 99); err != ErrNoTransition {
		t.Fatalf("got %v", err)
	}
	if err := m.Abort(tr.ID); err != nil {
		t.Fatal(err)
	}
	tr2, err := m.Prepare(1, 2)
	if err != nil {
		t.Fatalf("after abort must accept: %v", err)
	}
	if err := m.Abort(tr2.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Prepare(0, 3); err != ErrInvalidTransition {
		t.Fatalf("got %v", err)
	}
	if _, err := m.Prepare(1, 1+33); err != ErrEpochTooFar {
		t.Fatalf("got %v", err)
	}
	if _, err := m.Announce(999, []byte("x")); err != ErrNoTransition {
		t.Fatalf("got %v", err)
	}
	tr3, err := m.Prepare(1, 3)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Announce(tr3.ID, nil); err != ErrInvalidTransition {
		t.Fatalf("got %v", err)
	}
	if _, err := m.Announce(tr.ID, []byte("x")); err != ErrNoTransition {
		t.Fatalf("aborted id must be gone, got %v", err)
	}
}

func TestEmptyMembersCannotExecute(t *testing.T) {
	m := NewManager(nil, 0)
	tr, err := m.Prepare(1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Announce(tr.ID, []byte("c")); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Execute(tr.ID); err != ErrNotReady {
		t.Fatalf("got %v", err)
	}
}

func TestDoubleMarkReadyIdempotent(t *testing.T) {
	m := NewManager([]uint64{1, 2}, 5)
	tr, _ := m.Prepare(1, 6)
	if _, err := m.Announce(tr.ID, []byte("c")); err != nil {
		t.Fatal(err)
	}
	if done, _ := m.MarkReady(tr.ID, 1); done {
		t.Fatal("1/2 is not quorum")
	}
	if done, _ := m.MarkReady(tr.ID, 1); done {
		t.Fatal("repeat must stay 1/2")
	}
	if done, _ := m.MarkReady(tr.ID, 2); !done {
		t.Fatal("2/2 is quorum")
	}
}


func TestSyncMembersNoOpWhileBusy(t *testing.T) {
	m := NewManager([]uint64{1, 2}, 1)
	tr, err := m.Prepare(1, 2)
	if err != nil {
		t.Fatal(err)
	}
	m.SyncMembers([]uint64{9})
	if _, err := m.Announce(tr.ID, []byte("c")); err != nil {
		t.Fatal(err)
	}
	if _, err := m.MarkReady(tr.ID, 9); err != ErrUnknownMember {
		t.Fatalf("roster must stay frozen while busy, got %v", err)
	}
	if _, err := m.MarkReady(tr.ID, 1); err != nil {
		t.Fatal(err)
	}
}

func TestSyncMembersWhileIdle(t *testing.T) {
	m := NewManager([]uint64{1}, 0)
	m.SyncMembers([]uint64{1, 2, 3})
	tr, err := m.Prepare(1, 1)
	if err != nil {
		t.Fatal(err)
	}
	m.SyncMembers([]uint64{9})
	if _, err := m.Announce(tr.ID, []byte("c")); err != nil {
		t.Fatal(err)
	}
	if _, err := m.MarkReady(tr.ID, 9); err != ErrUnknownMember {
		t.Fatalf("roster must be frozen during transition, got %v", err)
	}
}

func TestTransitionFlow(t *testing.T) {
	m := NewManager([]uint64{1, 2}, 1)
	tr, err := m.Prepare(1, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Prepare(1, 3); err != ErrTransitionBusy {
		t.Fatalf("expected busy, got %v", err)
	}
	if _, err := m.MarkReady(tr.ID, 1); err != ErrNotAnnounced {
		t.Fatalf("expected not-announced, got %v", err)
	}
	if _, err := m.Execute(tr.ID); err != ErrNotAnnounced {
		t.Fatalf("expected not-announced, got %v", err)
	}
	if _, err := m.Announce(tr.ID, []byte("commit-bytes")); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Execute(tr.ID); err != ErrNotReady {
		t.Fatalf("expected not-ready, got %v", err)
	}
	if _, err := m.MarkReady(tr.ID, 9); err != ErrUnknownMember {
		t.Fatalf("expected unknown member, got %v", err)
	}
	done, err := m.MarkReady(tr.ID, 1)
	if err != nil || done {
		t.Fatalf("%v %v", done, err)
	}
	done, err = m.MarkReady(tr.ID, 2)
	if err != nil || !done {
		t.Fatalf("%v %v", done, err)
	}
	ex, err := m.Execute(tr.ID)
	if err != nil || ex.Epoch != 2 {
		t.Fatalf("%+v %v", ex, err)
	}
	if ex.State != Executed {
		t.Fatal("bad state")
	}
	if m.ExecutedEpoch() != 2 {
		t.Fatal("epoch not advanced")
	}
	if _, err := m.Prepare(1, 2); err != ErrStaleTransition {
		t.Fatalf("expected stale, got %v", err)
	}
	if _, err := m.Announce(tr.ID, []byte("x")); err != ErrNoTransition {
		t.Fatalf("executed id must be gone, got %v", err)
	}
}
