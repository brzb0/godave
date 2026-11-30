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

type sharedDone struct {
	done chan struct{}
	once sync.Once
}

type inMemEnd struct {
	shared *sharedDone
	chOut  chan Envelope
	chIn   chan Envelope
}

func NewInMemoryPair(buffer int) (Transport, Transport) {
	if buffer <= 0 {
		buffer = 16
	}
	a2b := make(chan Envelope, buffer)
	b2a := make(chan Envelope, buffer)
	shared := &sharedDone{done: make(chan struct{})}
	return &inMemEnd{shared: shared, chOut: a2b, chIn: b2a}, &inMemEnd{shared: shared, chOut: b2a, chIn: a2b}
}

func (e *inMemEnd) Send(ctx context.Context, env Envelope) error {
	select {
	case <-e.shared.done:
		return ErrClosed
	default:
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-e.shared.done:
		return ErrClosed
	case e.chOut <- env:
		return nil
	}
}

func (e *inMemEnd) Recv(ctx context.Context) (Envelope, error) {
	select {
	case env, ok := <-e.chIn:
		if !ok {
			return Envelope{}, ErrClosed
		}
		return env, nil
	default:
	}
	select {
	case <-ctx.Done():
		return Envelope{}, ctx.Err()
	case <-e.shared.done:
		select {
		case env, ok := <-e.chIn:
			if !ok {
				return Envelope{}, ErrClosed
			}
			return env, nil
		default:
			return Envelope{}, ErrClosed
		}
	case env, ok := <-e.chIn:
		if !ok {
			return Envelope{}, ErrClosed
		}
		return env, nil
	}
}

func (e *inMemEnd) Close() error {
	e.shared.once.Do(func() {
		close(e.shared.done)
	})
	return nil
}
