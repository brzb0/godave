package mls

import (
	"encoding/binary"
	"errors"
)

var ErrTruncated = errors.New("godave/mls: truncated message")

const maxMessageBytes = 64 * 1024

func EncodeBlob(blob []byte) ([]byte, error) {
	if len(blob) > maxMessageBytes {
		return nil, errors.New("godave/mls: message too large")
	}
	out := make([]byte, 4+len(blob))
	binary.BigEndian.PutUint32(out[:4], uint32(len(blob)))
	copy(out[4:], blob)
	return out, nil
}

func DecodeBlob(buf []byte) ([]byte, int, error) {
	if len(buf) < 4 {
		return nil, 0, ErrTruncated
	}
	n := binary.BigEndian.Uint32(buf[:4])
	if n > maxMessageBytes {
		return nil, 0, errors.New("godave/mls: message too large")
	}
	if uint64(len(buf)-4) < uint64(n) {
		return nil, 0, ErrTruncated
	}
	return buf[4 : 4+n], 4 + int(n), nil
}

// EncodeUint16 encodes v big-endian. The returned slice aliases a stack
// buffer that escapes to the heap; treat it as read-only.
func EncodeUint16(v uint16) []byte {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return b[:]
}
