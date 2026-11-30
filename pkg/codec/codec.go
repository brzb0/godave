package codec

type Codec int

const (
	Opus Codec = iota
	VP8
	VP9
	H264
	H265
	AV1
)

type Range struct {
	Offset int
	Length int
}

func Valid(c Codec) bool {
	switch c {
	case Opus, VP8, VP9, H264, H265, AV1:
		return true
	default:
		return false
	}
}

func UnencryptedRanges(c Codec, frame []byte) []Range {
	return UnencryptedRangesInto(c, frame, nil)
}

func UnencryptedRangesInto(c Codec, frame []byte, dst []Range) []Range {
	switch c {
	case Opus, VP9:
		return dst
	case VP8:
		return vp8Ranges(frame, dst)
	case H264:
		return h264Ranges(frame, dst)
	case H265:
		return h265Ranges(frame, dst)
	case AV1:
		return av1Ranges(frame, dst)
	default:
		return dst
	}
}

const MaxRanges = 16

func vp8Ranges(frame []byte, dst []Range) []Range {
	if len(frame) == 0 {
		return dst
	}
	if frame[0]&0x01 == 0 {
		if len(frame) < 10 {
			return dst
		}
		return append(dst, Range{Offset: 0, Length: 10})
	}
	return append(dst, Range{Offset: 0, Length: 1})
}

type nal struct {
	headerOff int
	headerLen int
	payloadOff int
	payloadLen int
}

func splitAnnexB(frame []byte) ([]nal, bool) {
	var units []nal
	i := 0
	for i < len(frame) {
		start := -1
		codeLen := 0
		for j := i; j+2 < len(frame); j++ {
			if frame[j] == 0 && frame[j+1] == 0 {
				if frame[j+2] == 1 {
					start, codeLen = j, 3
					break
				}
				if j+3 < len(frame) && frame[j+2] == 0 && frame[j+3] == 1 {
					start, codeLen = j, 4
					break
				}
			}
		}
		if start < 0 {
			break
		}
		hdr := start + codeLen
		if hdr >= len(frame) {
			return nil, false
		}
		next := len(frame)
		for j := hdr; j+2 < len(frame); j++ {
			if frame[j] == 0 && frame[j+1] == 0 && (frame[j+2] == 1 || (j+3 < len(frame) && frame[j+2] == 0 && frame[j+3] == 1)) {
				next = j
				break
			}
		}
		units = append(units, nal{headerOff: start, headerLen: 0, payloadOff: hdr, payloadLen: next - hdr})
		units[len(units)-1].headerLen = hdr - start
		i = next
		if len(units) > 64 {
			return nil, false
		}
	}
	if len(units) == 0 {
		return nil, false
	}
	return units, true
}

func h264Ranges(frame []byte, dst []Range) []Range {
	units, ok := splitAnnexB(frame)
	if !ok {
		return dst
	}
	for _, u := range units {
		if u.payloadLen == 0 {
			continue
		}
		if len(dst) >= MaxRanges {
			break
		}
		typ := frame[u.payloadOff] & 0x1F
		if typ >= 1 && typ <= 5 {
			if u.payloadLen > 1 {
				dst = append(dst, Range{Offset: u.payloadOff, Length: 1})
			}
		} else {
			dst = append(dst, Range{Offset: u.headerOff, Length: u.payloadLen + u.headerLen})
		}
		if len(dst) > 16 {
			return dst
		}
	}
	return dst
}

func h265Ranges(frame []byte, dst []Range) []Range {
	units, ok := splitAnnexB(frame)
	if !ok {
		return dst
	}
	for _, u := range units {
		if u.payloadLen == 0 {
			continue
		}
		if len(dst) >= MaxRanges {
			break
		}
		if u.payloadLen < 2 {
			dst = append(dst, Range{Offset: u.headerOff, Length: u.payloadLen + u.headerLen})
			continue
		}
		typ := (frame[u.payloadOff] >> 1) & 0x3F
		vcl := typ <= 9 || (typ >= 16 && typ <= 21)
		if vcl && u.payloadLen > 2 {
			dst = append(dst, Range{Offset: u.payloadOff, Length: 2})
		} else {
			dst = append(dst, Range{Offset: u.headerOff, Length: u.payloadLen + u.headerLen})
		}
		if len(dst) > 16 {
			return dst
		}
	}
	return dst
}

func readLEB128(b []byte) (uint64, int) {
	var v uint64
	var shift uint
	for i, bt := range b {
		if i >= 8 {
			return 0, -1
		}
		v |= uint64(bt&0x7F) << shift
		if bt&0x80 == 0 {
			return v, i + 1
		}
		shift += 7
	}
	return 0, -1
}

func appendLEB128(dst []byte, v uint64) []byte {
	for v >= 0x80 {
		dst = append(dst, byte(0x80|(v&0x7F)))
		v >>= 7
	}
	return append(dst, byte(v))
}

// AVCC (length-prefixed) input has no start codes and yields no ranges:
// it is fully encrypted. Annex-B is required for selective encryption.
func av1Ranges(frame []byte, dst []Range) []Range {
	pos := 0
	for pos < len(frame) {
		if pos+1 > len(frame) {
			return dst
		}
		hdr := frame[pos]
		if hdr&0x80 != 0 {
			return nil
		}
		typ := (hdr >> 3) & 0x0F
		ext := (hdr >> 2) & 0x01
		hasSize := (hdr >> 1) & 0x01
		off := pos
		pos++
		if ext == 1 {
			if pos >= len(frame) {
				return nil
			}
			pos++
		}
		var payloadLen int
		if hasSize == 1 {
			sz, n := readLEB128(frame[pos:])
			if n < 0 || sz > uint64(len(frame)) || uint64(pos+n)+sz > uint64(len(frame)) {
				return nil
			}
			pos += n
			payloadLen = int(sz)
		} else {
			payloadLen = len(frame) - pos
		}
		if len(dst) >= MaxRanges {
			break
		}
		if typ == 2 || typ == 8 || typ == 15 {
			pos += payloadLen
			continue
		}
		dst = append(dst, Range{Offset: off, Length: pos - off})
		if len(dst) > 16 {
			return dst
		}
		pos += payloadLen
		if hasSize == 0 {
			break
		}
	}
	return dst
}

func HasStartCode(b []byte) bool {
	for i := 0; i+2 < len(b); i++ {
		if b[i] == 0 && b[i+1] == 0 && b[i+2] == 1 {
			return true
		}
		if i+3 < len(b) && b[i] == 0 && b[i+1] == 0 && b[i+2] == 0 && b[i+3] == 1 {
			return true
		}
	}
	return false
}
