package sframe

import (
	"errors"

	"github.com/brzb0/godave/pkg/codec"
	gdcrypto "github.com/brzb0/godave/pkg/crypto"
)

var (
	ErrTooSmall     = errors.New("godave/sframe: frame too small")
	ErrBadMagic     = errors.New("godave/sframe: bad magic")
	ErrBadRanges    = errors.New("godave/sframe: bad unencrypted ranges")
	ErrSealFailed   = errors.New("godave/sframe: seal failed")
	ErrSupplTooBig  = errors.New("godave/sframe: supplemental too large")
	ErrTooBig       = errors.New("godave/sframe: frame too large")
	ErrStartCode    = errors.New("godave/sframe: start code collision")
	Magic0    byte = 0xFA
	Magic1    byte = 0xFA
)

const MaxWireBytes = MaxPlainBytes + 8 + 5 + 2*maxRanges*5 + 3

const MaxPlainBytes = 1024 * 1024

type Parsed struct {
	Interleaved []byte
	Tag         [8]byte
	Nonce       uint32
	Ranges      []codec.Range
	SupplSize   int
}

func splitRanges(frame []byte, ranges []codec.Range) (ciphertext, aad []byte, err error) {
	if len(ranges) == 0 {
		return frame, nil, nil
	}
	prev := 0
	for _, r := range ranges {
		if r.Offset < prev || r.Length < 0 || r.Offset+r.Length > len(frame) {
			return nil, nil, ErrBadRanges
		}
		prev = r.Offset + r.Length
	}
	encLen := len(frame)
	for _, r := range ranges {
		encLen -= r.Length
	}
	ct := make([]byte, 0, encLen)
	aadOut := make([]byte, 0, len(frame)-encLen)
	pos := 0
	for _, r := range ranges {
		ct = append(ct, frame[pos:r.Offset]...)
		aadOut = append(aadOut, frame[r.Offset:r.Offset+r.Length]...)
		pos = r.Offset + r.Length
	}
	ct = append(ct, frame[pos:]...)
	return ct, aadOut, nil
}

func interleave(plainCT, orig []byte, ranges []codec.Range) []byte {
	if len(ranges) == 0 {
		out := make([]byte, len(plainCT))
		copy(out, plainCT)
		return out
	}
	out := make([]byte, len(orig))
	ctPos := 0
	pos := 0
	for _, r := range ranges {
		enc := r.Offset - pos
		copy(out[pos:r.Offset], plainCT[ctPos:ctPos+enc])
		ctPos += enc
		copy(out[r.Offset:r.Offset+r.Length], orig[r.Offset:r.Offset+r.Length])
		pos = r.Offset + r.Length
	}
	copy(out[pos:], plainCT[ctPos:])
	return out
}

const maxRanges = 16

func Encrypt(key gdcrypto.Key, nonce uint32, frame []byte, c codec.Codec) ([]byte, uint32, error) {
	var rangeBuf [16]codec.Range
	ranges := codec.UnencryptedRangesInto(c, frame, rangeBuf[:0])
	if len(ranges) > maxRanges {
		return nil, 0, ErrBadRanges
	}
	ct, aad, err := splitRanges(frame, ranges)
	if err != nil {
		return nil, 0, err
	}
	gen := nonce >> 24
	var (
		interleaved []byte
		useTag      [8]byte
		useNonce    uint32
	)
	for attempt := 0; attempt < 10; attempt++ {
		n := nonce + uint32(attempt)
		if n>>24 != gen {
			return nil, 0, ErrStartCode
		}
		fn := gdcrypto.ExpandFullNonce(n)
		sealed := gdcrypto.SealAES128GCM(key, fn, nil, ct, aad)
		if sealed == nil {
			return nil, 0, ErrSealFailed
		}
		encLen := len(sealed) - gdcrypto.MediaTagLen
		copy(useTag[:], sealed[encLen:])
		interleaved = interleave(sealed[:encLen], frame, ranges)
		useNonce = n
		var suppl [40]byte
		s := suppl[:0]
		s = append(s, useTag[:]...)
		s = AppendULEB128(s, uint64(useNonce))
		for _, r := range ranges {
			s = AppendULEB128(s, uint64(r.Offset))
			s = AppendULEB128(s, uint64(r.Length))
		}
		supplSize := len(s) + 1 + 2
		if supplSize > 255 {
			return nil, 0, ErrSupplTooBig
		}
		if c == codec.H264 || c == codec.H265 {
			if codec.HasStartCode(sealed[:encLen]) || codec.HasStartCode(s) {
				continue
			}
		}
		out := make([]byte, 0, len(interleaved)+len(s)+3)
		out = append(out, interleaved...)
		out = append(out, s...)
		out = append(out, byte(supplSize))
		out = append(out, Magic0, Magic1)
		return out, useNonce, nil
	}
	return nil, 0, ErrStartCode
}

func LooksLikeProtocolFrame(frame []byte) bool {
	if len(frame) < 8+1+1+2 {
		return false
	}
	if frame[len(frame)-2] != Magic0 || frame[len(frame)-1] != Magic1 {
		return false
	}
	return true
}

func Parse(frame []byte) (Parsed, error) {
	if len(frame) > MaxWireBytes {
		return Parsed{}, ErrTooBig
	}
	if len(frame) < 1+2+8+1 {
		return Parsed{}, ErrTooSmall
	}
	if frame[len(frame)-2] != Magic0 || frame[len(frame)-1] != Magic1 {
		return Parsed{}, ErrBadMagic
	}
	supplSize := int(frame[len(frame)-3])
	if supplSize < 8+1+1+2 || supplSize > len(frame) {
		return Parsed{}, ErrBadRanges
	}
	supplStart := len(frame) - supplSize
	if supplStart < 0 {
		return Parsed{}, ErrBadRanges
	}
	suppl := frame[supplStart : len(frame)-3]
	if len(suppl) < 8 {
		return Parsed{}, ErrBadRanges
	}
	var tag [8]byte
	copy(tag[:], suppl[:8])
	rest := suppl[8:]
	nonce64, n, err := ConsumeULEB128(rest)
	if err != nil || nonce64 > 0xFFFFFFFF {
		return Parsed{}, ErrBadRanges
	}
	rest = rest[n:]
	var ranges []codec.Range
	last := -1
	for len(rest) > 0 {
		off, m, err := ConsumeULEB128(rest)
		if err != nil {
			return Parsed{}, ErrBadRanges
		}
		rest = rest[m:]
		sz, k, err := ConsumeULEB128(rest)
		if err != nil {
			return Parsed{}, ErrBadRanges
		}
		rest = rest[k:]
		if off > uint64(MaxWireBytes) || sz > uint64(MaxWireBytes) {
			return Parsed{}, ErrBadRanges
		}
		if int(off) <= last {
			return Parsed{}, ErrBadRanges
		}
		last = int(off)
		if len(ranges) >= maxRanges {
			return Parsed{}, ErrBadRanges
		}
		ranges = append(ranges, codec.Range{Offset: int(off), Length: int(sz)})
	}
	interleavedLen := supplStart
	for _, r := range ranges {
		if r.Offset < 0 || r.Length < 0 || r.Offset > interleavedLen || r.Length > interleavedLen-r.Offset {
			return Parsed{}, ErrBadRanges
		}
	}
	for i := 1; i < len(ranges); i++ {
		if ranges[i].Offset < ranges[i-1].Offset+ranges[i-1].Length {
			return Parsed{}, ErrBadRanges
		}
	}
	return Parsed{Interleaved: frame[:supplStart], Tag: tag, Nonce: uint32(nonce64), Ranges: ranges, SupplSize: supplSize}, nil
}

func Decrypt(key gdcrypto.Key, parsed Parsed) ([]byte, error) {
	ct, aad, err := splitRanges(parsed.Interleaved, parsed.Ranges)
	if err != nil {
		return nil, err
	}
	fullNonce := gdcrypto.ExpandFullNonce(parsed.Nonce)
	wire := make([]byte, 0, len(ct)+8)
	wire = append(wire, ct...)
	wire = append(wire, parsed.Tag[:]...)
	pt, err := gdcrypto.OpenAES128GCM(key, fullNonce, nil, wire, aad)
	if err != nil {
		return nil, err
	}
	if len(parsed.Ranges) > maxRanges {
		return nil, ErrBadRanges
	}
	out := make([]byte, len(parsed.Interleaved))
	ptPos := 0
	pos := 0
	for _, r := range parsed.Ranges {
		if r.Offset < pos || r.Offset > len(out) || r.Length < 0 || r.Length > len(out)-r.Offset {
			return nil, ErrBadRanges
		}
		enc := r.Offset - pos
		if enc < 0 || ptPos+enc > len(pt) {
			return nil, ErrBadRanges
		}
		copy(out[pos:r.Offset], pt[ptPos:ptPos+enc])
		ptPos += enc
		copy(out[r.Offset:r.Offset+r.Length], parsed.Interleaved[r.Offset:r.Offset+r.Length])
		pos = r.Offset + r.Length
	}
	if ptPos > len(pt) || pos > len(out) || len(pt)-ptPos != len(out)-pos {
		return nil, ErrBadRanges
	}
	copy(out[pos:], pt[ptPos:])
	return out, nil
}
