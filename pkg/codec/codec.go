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

func UnencryptedRanges(c Codec, frame []byte) []Range {
	switch c {
	case Opus, VP9:
		return nil
	case VP8:
		if len(frame) == 0 {
			return nil
		}
		// P flag is bit 0 of first byte per RFC 7741 payload header view used by DAVE.
		// P=0 -> key frame -> 10 bytes unencrypted, else 1 byte.
		if frame[0]&0x01 == 0 {
			if len(frame) < 10 {
				return []Range{{Offset: 0, Length: len(frame)}}
			}
			return []Range{{Offset: 0, Length: 10}}
		}
		return []Range{{Offset: 0, Length: 1}}
	case H264, H265, AV1:
		return nil
	default:
		return nil
	}
}

func Valid(c Codec) bool {
	switch c {
	case Opus, VP8, VP9, H264, H265, AV1:
		return true
	default:
		return false
	}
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
