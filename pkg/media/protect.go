package media

import (
	"errors"

	"github.com/brzb0/godave/pkg/codec"
	"github.com/brzb0/godave/pkg/ratchet"
	"github.com/brzb0/godave/pkg/sframe"
)

var (
	ErrAuthFailed = errors.New("godave/media: authentication failed")
	ErrTooLarge   = errors.New("godave/media: plain frame too large")
)

type RatchetProvider func(sender uint64, epoch uint64) (*ratchet.Ratchet, error)

func Protect(epoch uint64, sender uint64, plain []byte, nonce uint32, c codec.Codec, rp RatchetProvider) ([]byte, uint32, error) {
	if len(plain) > MaxPlainBytes {
		return nil, 0, ErrTooLarge
	}
	if IsSilencePacket(plain) {
		out := make([]byte, 3)
		copy(out, plain)
		return out, 0, nil
	}
	r, err := rp(sender, epoch)
	if err != nil {
		return nil, 0, err
	}
	gen := ratchet.GenerationOf(nonce)
	key, err := r.Get(gen)
	if err != nil {
		return nil, 0, err
	}
	wire, used, err := sframe.Encrypt(key, nonce, plain, c)
	if err != nil {
		return nil, 0, err
	}
	return wire, used, nil
}

func Unprotect(wire []byte, sender uint64, epoch uint64, rp RatchetProvider) ([]byte, uint32, error) {
	if len(wire) > sframe.MaxWireBytes {
		return nil, 0, ErrAuthFailed
	}
	if IsSilencePacket(wire) {
		out := make([]byte, 3)
		copy(out, wire)
		return out, 0, nil
	}
	if !sframe.LooksLikeProtocolFrame(wire) {
		return nil, 0, ErrAuthFailed
	}
	parsed, err := sframe.Parse(wire)
	if err != nil {
		return nil, 0, ErrAuthFailed
	}
	r, err := rp(sender, epoch)
	if err != nil {
		return nil, 0, err
	}
	gen := ratchet.GenerationOf(parsed.Nonce)
	key, err := r.Get(gen)
	if err != nil {
		return nil, 0, err
	}
	pt, err := sframe.Decrypt(key, parsed)
	if err != nil {
		return nil, 0, ErrAuthFailed
	}
	return pt, parsed.Nonce, nil
}
