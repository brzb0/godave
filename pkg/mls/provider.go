package mls

import "github.com/brzb0/godave/pkg/group"

// Provider is the control-plane contract a group key agreement backend must
// satisfy. Implementations must be goroutine-safe and behave like
// group.State: idempotent add/remove; ImportJoinBlob allows jumps up to +32 (fresh joins) and marks diverged followers, ImportSyncBlob allows only the next epoch (+1) and heals diverged; ErrStaleBlob on rollback; same-epoch re-affirm requires equal exporter plus equal roster, else
// an equal exporter, and no silent roster mutation outside membership
// changes. Custom backends (e.g. a full RFC 9420 TreeKEM) plug in via
// godave.WithGroup without touching the media path.

type Provider interface {
	GroupID() string
	Epoch() uint64
	Exporter() (uint64, [32]byte)
	AddMember(userID uint64) (uint64, error)
	RemoveMember(userID uint64) (uint64, error)
	Rotate() (uint64, error)
	ExportJoinBlob() group.JoinBlob
	ImportJoinBlob(blob group.JoinBlob) error
	ImportSyncBlob(blob group.JoinBlob) error
	HasMembers() bool
	Members() []uint64
	IsMember(userID uint64) bool
	KnownSender(userID uint64) bool
	Destroy()
}

var _ Provider = (*group.State)(nil)
