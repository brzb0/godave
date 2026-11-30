package quicvarint

import "errors"

var ErrVarint = errors.New("godave/quicvarint: invalid or out-of-range varint")

const Max = (uint64(1) << 62) - 1

func Append(dst []byte, v uint64) ([]byte, error) {
	if v > Max {
		return dst, ErrVarint
	}
	if v < 64 {
		return append(dst, byte(v)), nil
	}
	if v < 16384 {
		return append(dst, byte(0x40|byte(v>>8)), byte(v)), nil
	}
	if v < 1073741824 {
		return append(dst, byte(0x80|byte(v>>24)), byte(v>>16), byte(v>>8), byte(v)), nil
	}
	return append(dst, byte(0xC0|byte(v>>56)), byte(v>>48), byte(v>>40), byte(v>>32), byte(v>>24), byte(v>>16), byte(v>>8), byte(v)), nil
}

func Len(v uint64) int {
	switch {
	case v < 64:
		return 1
	case v < 16384:
		return 2
	case v < 1073741824:
		return 4
	default:
		return 8
	}
}

func Consume(b []byte) (uint64, int, error) {
	if len(b) == 0 {
		return 0, 0, ErrVarint
	}
	var v uint64
	var n int
	switch b[0] >> 6 {
	case 0:
		v, n = uint64(b[0]&0x3F), 1
	case 1:
		if len(b) < 2 {
			return 0, 0, ErrVarint
		}
		v, n = uint64(b[0]&0x3F)<<8 | uint64(b[1]), 2
	case 2:
		if len(b) < 4 {
			return 0, 0, ErrVarint
		}
		v, n = uint64(b[0]&0x3F)<<24 | uint64(b[1])<<16 | uint64(b[2])<<8 | uint64(b[3]), 4
	default:
		if len(b) < 8 {
			return 0, 0, ErrVarint
		}
		v = uint64(b[0] & 0x3F)
		for i := 1; i < 8; i++ {
			v = v<<8 | uint64(b[i])
		}
		n = 8
	}
	if v > Max {
		return 0, 0, ErrVarint
	}
	if Len(v) != n {
		return 0, 0, ErrVarint
	}
	return v, n, nil
}
