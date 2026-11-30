package signal

import (
	"context"
	"errors"
	"sync"

	"github.com/brzb0/godave/pkg/group"
)

type MsgType string

const (
	MsgCommit     MsgType = "commit"
	MsgWelcome    MsgType = "welcome"
	MsgKeyPackage MsgType = "key-package"
	MsgLeave      MsgType = "leave"
)

type Envelope struct {
	Type    MsgType        `json:"type"`
	From    uint64         `json:"from"`
	GroupID string         `json:"group"`
	Blob    group.JoinBlob `json:"blob"`
}

type Transport interface {
	Send(ctx context.Context, env Envelope) error
	Recv(ctx context.Context) (Envelope, error)
	Close() error
}

var ErrClosed = errors.New("godave/signal: transport closed")

type InMemoryPair struct {
	a2b chan Envelope
	b2a chan Envelope
}

func NewInMemoryPair(buffer int) (Transport, Transport) {
	if buffer <= 0 {
		buffer = 16
	}
	p := &InMemoryPair{a2b: make(chan Envelope, buffer), b2a: make(chan Envelope, buffer)}
	return &inMemEnd{chOut: p.a2b, chIn: p.b2a, done: make(chan struct{})}, &inMemEnd{chOut: p.b2a, chIn: p.a2b, done: make(chan struct{})}
}

type inMemEnd struct {
	mu     sync.Mutex
	closed bool
	done   chan struct{}
	chOut  chan Envelope
	chIn   chan Envelope
	closeOnce sync.Once
}

func (e *inMemEnd) Send(ctx context.Context, env Envelope) error {
	e.mu.Lock()
	closed := e.closed
	e.mu.Unlock()
	if closed {
		return ErrClosed
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-e.done:
		return ErrClosed
	case e.chOut <- env:
		return nil
	}
}

func (e *inMemEnd) Recv(ctx context.Context) (Envelope, error) {
	select {
	case <-ctx.Done():
		return Envelope{}, ctx.Err()
	case <-e.done:
		return Envelope{}, ErrClosed
	case env, ok := <-e.chIn:
		if !ok {
			return Envelope{}, ErrClosed
		}
		return env, nil
	}
}

func (e *inMemEnd) Close() error {
	e.closeOnce.Do(func() {
		e.mu.Lock()
		e.closed = true
		e.mu.Unlock()
		close(e.done)
	})
	return nil
}
