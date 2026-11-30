package godave

import (
	"errors"
	"testing"

	"github.com/brzb0/godave/pkg/group"
)

type errProvider struct{ group.State }

func TestForeignProviderRejected(t *testing.T) {
	g, err := group.New("other-group")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(WithGroupID("chan-1"), WithUserID(1), WithGroup(g)); !errors.Is(err, ErrInvalidGroupID) {
		t.Fatalf("mismatched provider group must be rejected, got %v", err)
	}
	c2, err := New(WithGroupID("g"), WithUserID(1), WithGroup((*group.State)(nil)))
	if err != nil {
		t.Fatal(err)
	}
	if c2.GroupID() != "g" || c2.Epoch() != 0 {
		t.Fatal("typed-nil provider must fall back to a fresh group")
	}
}
