package sframe

import "errors"

var ErrULEB128 = errors.New("godave/sframe: invalid uleb128")

func AppendULEB128(dst []byte, v uint64) []byte {
	for v >= 0x80 {
		dst = append(dst, byte(0x80|(v&0x7F)))
		v >>= 7
	}
	return append(dst, byte(v))
}

func ulebLen(v uint64) int {
	n := 1
	for v >= 0x80 {
		n++
		v >>= 7
	}
	return n
}

func ConsumeULEB128(b []byte) (uint64, int, error) {
	var v uint64
	var shift uint
	for i, bte := range b {
		if i >= 10 || shift >= 64 {
			return 0, 0, ErrULEB128
		}
		if shift == 63 && bte&0x7F > 1 {
			return 0, 0, ErrULEB128
		}
		v |= uint64(bte&0x7F) << shift
		if bte&0x80 == 0 {
			if ulebLen(v) != i+1 {
				return 0, 0, ErrULEB128
			}
			return v, i + 1, nil
		}
		shift += 7
	}
	return 0, 0, ErrULEB128
}
