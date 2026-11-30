package media

import "github.com/brzb0/godave/pkg/codec"

const (
	MediaVoice byte = 0x01
	MediaVideo byte = 0x02

	MaxPlainBytes = 1024 * 1024
	OverheadBytes = 8 + 5 + 3

	Silence0 byte = 0xF8
	Silence1 byte = 0xFF
	Silence2 byte = 0xFE
)

type CipherFrame struct {
	GroupID string
	Epoch   uint64
	Media   byte
	Sender  uint64
	Nonce   uint32
	Codec   codec.Codec
	Wire    []byte
}

type PlainFrame struct {
	GroupID string
	Epoch   uint64
	Media   byte
	Sender  uint64
	Nonce   uint32
	Payload []byte
}

func IsSilencePacket(b []byte) bool {
	return len(b) == 3 && b[0] == Silence0 && b[1] == Silence1 && b[2] == Silence2
}

func MediaName(m byte) string {
	switch m {
	case MediaVideo:
		return "video"
	default:
		return "voice"
	}
}

func DefaultCodec(m byte) codec.Codec {
	if m == MediaVideo {
		return codec.VP9
	}
	return codec.Opus
}
