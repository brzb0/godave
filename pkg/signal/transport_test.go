package signal

import (
	"context"
	"testing"
	"time"
)

func TestCloseWakesRecv(t *testing.T) {
	a, b := NewInMemoryPair(1)
	done := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := b.Recv(ctx)
		done <- err
	}()
	time.Sleep(50 * time.Millisecond)
	_ = a.Close()
	_ = b.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected error after close")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("recv not woken by close")
	}
}
