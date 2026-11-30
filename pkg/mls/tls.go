package mls

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// ErrMalformed is returned when encoded data is structurally invalid:
// an out-of-range value, an illegal length prefix size, a length that
// exceeds its prefix, or a presence byte other than 0 or 1.
//
// ErrTruncated (defined in message.go) is returned when the input ends
// before a complete value could be read.
var ErrMalformed = errors.New("godave/mls: malformed message")

// Opaque length-prefix sizes (in bytes) for TLS opaque<V> vectors.
const (
	Opaque8  = 1
	Opaque16 = 2
	Opaque32 = 4
)

const (
	maxU8  = 0xff
	maxU16 = 0xffff
	maxU24 = 1<<24 - 1
	maxU32 = uint64(1<<32 - 1)
	maxVec = uint64(1<<32 - 1)
)

// PrefixSizeForLen returns the minimal TLS length-prefix size (1, 2 or 4
// bytes) that can hold a vector of n bytes: 1 byte for n < 256, 2 bytes
// for n < 65536, 4 bytes otherwise.
func PrefixSizeForLen(n int) int {
	switch {
	case n < 0:
		return -1
	case n < 256:
		return Opaque8
	case n < 65536:
		return Opaque16
	default:
		return Opaque32
	}
}

// MaxLenForPrefix returns the maximum payload length a prefixSize-byte
// length header can describe, or -1 for an illegal prefix size.
func MaxLenForPrefix(prefixSize int) int64 {
	switch prefixSize {
	case Opaque8:
		return maxU8
	case Opaque16:
		return maxU16
	case Opaque32:
		return int64(maxU32)
	default:
		return -1
	}
}

func checkPrefix(prefixSize int) error {
	switch prefixSize {
	case Opaque8, Opaque16, Opaque32:
		return nil
	default:
		return fmt.Errorf("%w: illegal opaque length prefix size %d", ErrMalformed, prefixSize)
	}
}

// EncodeU8 encodes v as a single byte.
func EncodeU8(v uint8) []byte { return []byte{v} }

// EncodeU16 encodes v big-endian.
func EncodeU16(v uint16) []byte {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return b[:]
}

// EncodeU24 encodes v as a 3-byte big-endian uint24.
// It returns an error wrapping ErrMalformed if v >= 2^24.
func EncodeU24(v uint32) ([]byte, error) {
	if v > maxU24 {
		return nil, fmt.Errorf("%w: uint24 overflow %d", ErrMalformed, v)
	}
	return []byte{byte(v >> 16), byte(v >> 8), byte(v)}, nil
}

// EncodeU32 encodes v big-endian.
func EncodeU32(v uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return b[:]
}

// EncodeU64 encodes v big-endian.
func EncodeU64(v uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	return b[:]
}

// DecodeU8 reads one byte, returning the value and 1 consumed byte.
func DecodeU8(buf []byte) (uint8, int, error) {
	if len(buf) < 1 {
		return 0, 0, ErrTruncated
	}
	return buf[0], 1, nil
}

// DecodeU16 reads a big-endian uint16.
func DecodeU16(buf []byte) (uint16, int, error) {
	if len(buf) < 2 {
		return 0, 0, ErrTruncated
	}
	return binary.BigEndian.Uint16(buf[:2]), 2, nil
}

// DecodeU24 reads a 3-byte big-endian uint24.
func DecodeU24(buf []byte) (uint32, int, error) {
	if len(buf) < 3 {
		return 0, 0, ErrTruncated
	}
	return uint32(buf[0])<<16 | uint32(buf[1])<<8 | uint32(buf[2]), 3, nil
}

// DecodeU32 reads a big-endian uint32.
func DecodeU32(buf []byte) (uint32, int, error) {
	if len(buf) < 4 {
		return 0, 0, ErrTruncated
	}
	return binary.BigEndian.Uint32(buf[:4]), 4, nil
}

// DecodeU64 reads a big-endian uint64.
func DecodeU64(buf []byte) (uint64, int, error) {
	if len(buf) < 8 {
		return 0, 0, ErrTruncated
	}
	return binary.BigEndian.Uint64(buf[:8]), 8, nil
}

// EncodeOpaque encodes data as opaque<V>: a prefixSize-byte big-endian
// length header followed by the raw bytes. prefixSize must be 1, 2 or 4.
// Lengths that do not fit the prefix are rejected with an error wrapping
// ErrMalformed.
func EncodeOpaque(data []byte, prefixSize int) ([]byte, error) {
	if err := checkPrefix(prefixSize); err != nil {
		return nil, err
	}
	if max := MaxLenForPrefix(prefixSize); int64(len(data)) > max {
		return nil, fmt.Errorf("%w: opaque<%d> holds %d bytes, max %d", ErrMalformed, prefixSize, len(data), max)
	}
	out := make([]byte, prefixSize+len(data))
	switch prefixSize {
	case Opaque8:
		out[0] = byte(len(data))
	case Opaque16:
		binary.BigEndian.PutUint16(out[:2], uint16(len(data)))
	case Opaque32:
		binary.BigEndian.PutUint32(out[:4], uint32(len(data)))
	}
	copy(out[prefixSize:], data)
	return out, nil
}

// DecodeOpaque decodes one opaque<V> value with a prefixSize-byte length
// header. It returns a sub-slice aliasing buf plus the total bytes
// consumed (header + payload); copy the payload if it must outlive buf.
// Short buffers yield ErrTruncated, inconsistent lengths ErrMalformed.
func DecodeOpaque(buf []byte, prefixSize int) ([]byte, int, error) {
	if err := checkPrefix(prefixSize); err != nil {
		return nil, 0, err
	}
	if len(buf) < prefixSize {
		return nil, 0, ErrTruncated
	}
	var n uint64
	switch prefixSize {
	case Opaque8:
		n = uint64(buf[0])
	case Opaque16:
		n = uint64(binary.BigEndian.Uint16(buf[:2]))
	case Opaque32:
		n = uint64(binary.BigEndian.Uint32(buf[:4]))
	}
	if n > maxVec {
		return nil, 0, fmt.Errorf("%w: opaque length %d exceeds 2^32-1", ErrMalformed, n)
	}
	if uint64(len(buf)-prefixSize) < n {
		return nil, 0, ErrTruncated
	}
	return buf[prefixSize : prefixSize+int(n)], prefixSize + int(n), nil
}

// EncodeVarLenVec encodes data with the minimal TLS length header:
// 1 byte for len < 256, 2 bytes for len < 65536, 4 bytes otherwise
// (RFC 9420 Section 2 variable-size vectors).
func EncodeVarLenVec(data []byte) ([]byte, error) {
	if uint64(len(data)) > maxVec {
		return nil, fmt.Errorf("%w: vector of %d bytes exceeds 2^32-1", ErrMalformed, len(data))
	}
	return EncodeOpaque(data, PrefixSizeForLen(len(data)))
}

// DecodeVarLenVec decodes one variable-size vector whose header is
// prefixSize bytes wide. The caller must know the header width from the
// schema (or via PrefixSizeForLen); see EncodeVarLenVec.
func DecodeVarLenVec(buf []byte, prefixSize int) ([]byte, int, error) {
	return DecodeOpaque(buf, prefixSize)
}

// EncodeFixed returns a copy of exactly the raw bytes of a fixed-size
// array (no length header).
func EncodeFixed(data []byte) []byte {
	out := make([]byte, len(data))
	copy(out, data)
	return out
}

// DecodeFixed reads exactly n raw bytes (no length header), returning a
// sub-slice aliasing buf plus the bytes consumed.
func DecodeFixed(buf []byte, n int) ([]byte, int, error) {
	if n < 0 {
		return nil, 0, fmt.Errorf("%w: negative fixed length %d", ErrMalformed, n)
	}
	if len(buf) < n {
		return nil, 0, ErrTruncated
	}
	return buf[:n], n, nil
}

// EncodeOptional encodes optional<T> as a 0/1 presence byte followed by
// the already-encoded payload when present.
func EncodeOptional(present bool, payload []byte) []byte {
	if !present {
		return []byte{0}
	}
	out := make([]byte, 1+len(payload))
	out[0] = 1
	copy(out[1:], payload)
	return out
}

// DecodeOptional reads the presence byte of an optional<T>. It returns
// the presence flag and the unconsumed remainder (the encoded T when
// present, which the caller then decodes). A byte other than 0 or 1
// yields an error wrapping ErrMalformed.
func DecodeOptional(buf []byte) (bool, []byte, error) {
	if len(buf) < 1 {
		return false, nil, ErrTruncated
	}
	switch buf[0] {
	case 0:
		return false, buf[1:], nil
	case 1:
		return true, buf[1:], nil
	default:
		return false, nil, fmt.Errorf("%w: bad optional presence byte %#02x", ErrMalformed, buf[0])
	}
}

// Writer accumulates TLS-encoded values. The zero value is ready to use.
// A Writer must not be shared across goroutines; package-level encode
// functions are stateless and safe for concurrent use.
type Writer struct {
	buf []byte
	err error
}

// NewWriter returns a Writer with preallocated capacity.
func NewWriter(capacity int) *Writer {
	if capacity < 0 {
		capacity = 0
	}
	return &Writer{buf: make([]byte, 0, capacity)}
}

func (w *Writer) fail(err error) error {
	if w.err == nil {
		w.err = err
	}
	return w.err
}

// WriteU8 appends a single byte.
func (w *Writer) WriteU8(v uint8) {
	if w.err != nil {
		return
	}
	w.buf = append(w.buf, v)
}

// WriteU16 appends a big-endian uint16.
func (w *Writer) WriteU16(v uint16) {
	if w.err != nil {
		return
	}
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	w.buf = append(w.buf, b[:]...)
}

// WriteU24 appends a 3-byte big-endian uint24, recording a sticky error
// wrapping ErrMalformed if v >= 2^24.
func (w *Writer) WriteU24(v uint32) error {
	if w.err != nil {
		return w.err
	}
	if v > maxU24 {
		return w.fail(fmt.Errorf("%w: uint24 overflow %d", ErrMalformed, v))
	}
	w.buf = append(w.buf, byte(v>>16), byte(v>>8), byte(v))
	return nil
}

// WriteU32 appends a big-endian uint32.
func (w *Writer) WriteU32(v uint32) {
	if w.err != nil {
		return
	}
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	w.buf = append(w.buf, b[:]...)
}

// WriteU64 appends a big-endian uint64.
func (w *Writer) WriteU64(v uint64) {
	if w.err != nil {
		return
	}
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	w.buf = append(w.buf, b[:]...)
}

// WriteBytes appends raw bytes (fixed-size array, no header).
func (w *Writer) WriteBytes(b []byte) {
	if w.err != nil {
		return
	}
	w.buf = append(w.buf, b...)
}

// WriteOpaque appends an opaque<V> value with a prefixSize-byte header.
func (w *Writer) WriteOpaque(b []byte, prefixSize int) error {
	if w.err != nil {
		return w.err
	}
	enc, err := EncodeOpaque(b, prefixSize)
	if err != nil {
		return w.fail(err)
	}
	w.buf = append(w.buf, enc...)
	return nil
}

// WriteVarLenVec appends a variable-size vector with a minimal header.
func (w *Writer) WriteVarLenVec(b []byte) error {
	if w.err != nil {
		return w.err
	}
	enc, err := EncodeVarLenVec(b)
	if err != nil {
		return w.fail(err)
	}
	w.buf = append(w.buf, enc...)
	return nil
}

// WriteOptional appends the presence byte and, when present, payload.
func (w *Writer) WriteOptional(present bool, payload []byte) {
	if w.err != nil {
		return
	}
	if !present {
		w.buf = append(w.buf, 0)
		return
	}
	w.buf = append(w.buf, 1)
	w.buf = append(w.buf, payload...)
}

// Err returns the first sticky error, if any.
func (w *Writer) Err() error { return w.err }

// Bytes returns the accumulated encoding, or nil if a sticky error
// occurred. The result is only valid until the next Write/Reset call.
func (w *Writer) Bytes() []byte {
	if w.err != nil {
		return nil
	}
	return w.buf
}

// Len returns the number of bytes accumulated.
func (w *Writer) Len() int { return len(w.buf) }

// Reset clears the buffer and the sticky error.
func (w *Writer) Reset() {
	w.buf = w.buf[:0]
	w.err = nil
}

// Reader is a bounds-checked cursor over TLS-encoded data. It must not
// be shared across goroutines.
type Reader struct {
	buf []byte
	off int
}

// NewReader returns a Reader over buf. buf is not copied.
func NewReader(buf []byte) *Reader { return &Reader{buf: buf} }

// Remaining returns the number of unread bytes.
func (r *Reader) Remaining() int { return len(r.buf) - r.off }

// Consumed returns the number of bytes read so far.
func (r *Reader) Consumed() int { return r.off }

// ReadU8 reads one byte.
func (r *Reader) ReadU8() (uint8, error) {
	v, n, err := DecodeU8(r.buf[r.off:])
	if err != nil {
		return 0, err
	}
	r.off += n
	return v, nil
}

// ReadU16 reads a big-endian uint16.
func (r *Reader) ReadU16() (uint16, error) {
	v, n, err := DecodeU16(r.buf[r.off:])
	if err != nil {
		return 0, err
	}
	r.off += n
	return v, nil
}

// ReadU24 reads a 3-byte big-endian uint24.
func (r *Reader) ReadU24() (uint32, error) {
	v, n, err := DecodeU24(r.buf[r.off:])
	if err != nil {
		return 0, err
	}
	r.off += n
	return v, nil
}

// ReadU32 reads a big-endian uint32.
func (r *Reader) ReadU32() (uint32, error) {
	v, n, err := DecodeU32(r.buf[r.off:])
	if err != nil {
		return 0, err
	}
	r.off += n
	return v, nil
}

// ReadU64 reads a big-endian uint64.
func (r *Reader) ReadU64() (uint64, error) {
	v, n, err := DecodeU64(r.buf[r.off:])
	if err != nil {
		return 0, err
	}
	r.off += n
	return v, nil
}

// ReadBytes reads exactly n raw bytes (fixed-size array).
func (r *Reader) ReadBytes(n int) ([]byte, error) {
	v, taken, err := DecodeFixed(r.buf[r.off:], n)
	if err != nil {
		return nil, err
	}
	r.off += taken
	return v, nil
}

// ReadOpaque reads one opaque<V> value with a prefixSize-byte header.
func (r *Reader) ReadOpaque(prefixSize int) ([]byte, error) {
	v, taken, err := DecodeOpaque(r.buf[r.off:], prefixSize)
	if err != nil {
		return nil, err
	}
	r.off += taken
	return v, nil
}

// ReadVarLenVec reads one variable-size vector with a prefixSize-byte
// header.
func (r *Reader) ReadVarLenVec(prefixSize int) ([]byte, error) {
	return r.ReadOpaque(prefixSize)
}

// ReadOptional reads an optional<T> presence byte.
func (r *Reader) ReadOptional() (bool, error) {
	present, rest, err := DecodeOptional(r.buf[r.off:])
	if err != nil {
		return false, err
	}
	r.off = len(r.buf) - len(rest)
	return present, nil
}

// ExpectEnd reports an error wrapping ErrMalformed if unread bytes
// remain.
func (r *Reader) ExpectEnd() error {
	if r.Remaining() != 0 {
		return fmt.Errorf("%w: %d trailing byte(s)", ErrMalformed, r.Remaining())
	}
	return nil
}
