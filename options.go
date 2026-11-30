package godave

import (
	"github.com/brzb0/godave/pkg/codec"
	"github.com/brzb0/godave/pkg/group"
	"github.com/brzb0/godave/pkg/signal"
)

type Options struct {
	GroupID   string
	UserID    uint64
	Transport signal.Transport
	Group     *group.State
	VideoCodec codec.Codec

	OnEpoch func(epoch uint64)
	OnPeer  func(userID uint64, joined bool)
}

type Option func(*Options)

func WithGroupID(id string) Option {
	return func(o *Options) { o.GroupID = id }
}

func WithUserID(id uint64) Option {
	return func(o *Options) { o.UserID = id }
}

func WithTransport(t signal.Transport) Option {
	return func(o *Options) { o.Transport = t }
}

func WithGroup(g *group.State) Option {
	return func(o *Options) { o.Group = g }
}

func WithVideoCodec(c codec.Codec) Option {
	return func(o *Options) { o.VideoCodec = c }
}

func WithOnEpoch(fn func(uint64)) Option {
	return func(o *Options) { o.OnEpoch = fn }
}

func WithOnPeer(fn func(uint64, bool)) Option {
	return func(o *Options) { o.OnPeer = fn }
}
