package group

import "testing"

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
