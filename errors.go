package godave

import "errors"

var (
	ErrNotJoined      = errors.New("godave: client is not joined")
	ErrAlreadyJoined  = errors.New("godave: client is already joined")
	ErrUnknownSender  = errors.New("godave: unknown sender")
	ErrDecryptFailed  = errors.New("godave: frame authentication failed")
	ErrReplayedFrame  = errors.New("godave: replayed frame")
	ErrStaleEpoch     = errors.New("godave: frame epoch is stale")
	ErrFutureEpoch    = errors.New("godave: frame epoch is from the future")
	ErrFrameTooShort  = errors.New("godave: cipher frame too short")
	ErrFrameTooLarge  = errors.New("godave: plain frame too large")
	ErrInvalidGroupID = errors.New("godave: group id must not be empty")
	ErrInvalidUserID  = errors.New("godave: user id must not be empty")
	ErrTransportNil   = errors.New("godave: transport must not be nil")
	ErrNonceExhausted = errors.New("godave: nonce space exhausted, rotate required")
	ErrInvalidCodec   = errors.New("godave: unknown codec")
	ErrNonceMismatch  = errors.New("godave: frame nonce mismatch")
	ErrEpochJump      = errors.New("godave: epoch jump too far, rejoin required")
	ErrTooManySenders = errors.New("godave: too many senders for epoch")
	ErrNotSupported   = errors.New("godave: operation not supported by group backend")
)
