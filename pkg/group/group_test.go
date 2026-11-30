package group

import "testing"


func TestRosterEdges(t *testing.T) {
	g, _ := New("g")
	if _, err := g.AddMember(1); err != nil {
		t.Fatal(err)
	}
	if _, err := g.AddMember(1); err != nil {
		t.Fatal(err)
	}
	if got := len(g.Members()); got != 1 {
		t.Fatalf("duplicate add must be idempotent, got %d", got)
	}
	b := g.ExportJoinBlob()
	if len(b.Members) != 1 || b.Members[0] != 1 {
		t.Fatalf("%+v", b)
	}
	if _, err := g.AddMember(0); err == nil {
		t.Fatal("zero user must be rejected")
	}
	g2, _ := New("g")
	empty := b
	empty.Members = nil
	if err := g2.ImportJoinBlob(empty); err == nil {
		t.Fatal("empty roster at epoch>0 must be rejected")
	}
	if err := g2.ImportJoinBlob(b); err != nil {
		t.Fatal(err)
	}
	if !g2.IsMember(1) {
		t.Fatal("roster must transfer")
	}
	if err := g2.ImportJoinBlob(b); err != nil {
		t.Fatal("same-epoch re-affirm must be a no-op")
	}
	huge := b
	huge.Epoch = g2.Epoch() + 1
	huge.Members = make([]uint64, MaxMembers+1)
	for i := range huge.Members {
		huge.Members[i] = uint64(i + 1)
	}
	if err := g2.ImportJoinBlob(huge); err != ErrTooManyMembers {
		t.Fatalf("oversize roster must be rejected, got %v", err)
	}
	fwd := b
	fwd.Epoch = b.Epoch + 2
	same := b
	same.Members = []uint64{1, 999}
	if err := g2.ImportJoinBlob(same); err != ErrRosterMismatch {
		t.Fatalf("same-epoch roster fork must be rejected, got %v", err)
	}
	if err := g2.ImportJoinBlob(fwd); err != nil {
		t.Fatal(err)
	}
	if _, err := g2.Rotate(); err != ErrDiverged {
		t.Fatalf("jump-adopted state must not advance, got %v", err)
	}
}

func TestEpochAdvances(t *testing.T) {
	g, err := New("g1")
	if err != nil {
		t.Fatal(err)
	}
	if g.Epoch() != 0 {
		t.Fatal("start at 0")
	}
	e1, _ := g.AddMember(1)
	if e1 != 1 {
		t.Fatalf("got %d", e1)
	}
	b := g.ExportJoinBlob()
	g2, _ := New("g1")
	if err := g2.ImportJoinBlob(b); err != nil {
		t.Fatal(err)
	}
	if g2.Epoch() != 1 {
		t.Fatal("import epoch")
	}
	if err := g2.ImportJoinBlob(b); err != nil {
		t.Fatal("same epoch must be accepted")
	}
	g3, _ := New("g1")
	if err := g3.ImportJoinBlob(JoinBlob{GroupID: "g1", Epoch: 11, Exporter: b.Exporter, Members: []uint64{1}}); err != nil {
		t.Fatal(err)
	}
	if _, err := g3.Rotate(); err != nil {
		t.Fatalf("fresh join must not diverge: %v", err)
	}
	if err := g2.ImportJoinBlob(JoinBlob{GroupID: "g1", Epoch: 11, Exporter: b.Exporter, Members: []uint64{1}}); err != nil {
		t.Fatal(err)
	}
	if _, err := g2.Rotate(); err != ErrDiverged {
		t.Fatalf("non-fresh jump must diverge, got %v", err)
	}
	stale := b
	stale.Epoch = 0
	if err := g2.ImportJoinBlob(stale); err == nil {
		t.Fatal("rollback must be rejected")
	}
	wrong := b
	wrong.GroupID = "other"
	if err := g2.ImportJoinBlob(wrong); err == nil {
		t.Fatal("group mismatch must be rejected")
	}
	if _, err := g.AddMember(0); err == nil {
		t.Fatal("user 0 must be rejected")
	}
	e2, _ := g.AddMember(1)
	if e2 != e1 {
		t.Fatal("duplicate add must not bump epoch")
	}
}
