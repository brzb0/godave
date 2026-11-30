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


func TestDrainBufferedOnClose(t *testing.T) {
	a, b := NewInMemoryPair(2)
	if err := a.Send(context.Background(), Envelope{Type: MsgCommit, From: 1}); err != nil {
		t.Fatal(err)
	}
	if err := a.Send(context.Background(), Envelope{Type: MsgCommit, From: 2}); err != nil {
		t.Fatal(err)
	}
	_ = a.Close()
	_ = b.Close()
	for i := 0; i < 2; i++ {
		if _, err := b.Recv(context.Background()); err != nil {
			t.Fatalf("buffered msg %d lost: %v", i, err)
		}
	}
	if _, err := b.Recv(context.Background()); err != ErrClosed {
		t.Fatalf("got %v", err)
	}
	if err := a.Close(); err != nil {
		t.Fatalf("double close: %v", err)
	}
}

func TestSendAfterClose(t *testing.T) {
	a, _ := NewInMemoryPair(1)
	_ = a.Close()
	if err := a.Send(context.Background(), Envelope{}); err != ErrClosed {
		t.Fatalf("got %v", err)
	}
}
