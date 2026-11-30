package mls

import "github.com/brzb0/godave/pkg/group"

type Provider interface {
	GroupID() string
	Epoch() uint64
	Exporter() (uint64, [32]byte)
	AddMember(userID uint64) (uint64, error)
	RemoveMember(userID uint64) (uint64, error)
	Rotate() (uint64, error)
	ExportJoinBlob() group.JoinBlob
	ImportJoinBlob(blob group.JoinBlob) error
}

var _ Provider = (*group.State)(nil)
