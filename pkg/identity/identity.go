package identity

import (
	"encoding/binary"
	"fmt"
	"strconv"
)

func SnowflakeFromString(s string) (uint64, error) {
	return strconv.ParseUint(s, 10, 64)
}

func CredentialIdentityBE(userID uint64) [8]byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], userID)
	return b
}

func ExporterContextLE(userID uint64) [8]byte {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], userID)
	return b
}

func DisplayableCode(input []byte, codeLen, groupSize int) (string, error) {
	if len(input) < codeLen {
		return "", fmt.Errorf("godave/identity: input too short")
	}
	if codeLen%groupSize != 0 || groupSize >= 8 {
		return "", fmt.Errorf("godave/identity: bad code params")
	}
	out := ""
	for g := 0; g < codeLen/groupSize; g++ {
		var v uint64
		for i := 0; i < groupSize; i++ {
			v = v<<8 | uint64(input[g*groupSize+i])
		}
		mod := uint64(1)
		for i := 0; i < groupSize; i++ {
			mod *= 10
		}
		v %= mod
		s := fmt.Sprintf("%0*d", groupSize, v)
		if g > 0 {
			out += "-"
		}
		out += s
	}
	return out, nil
}

func EpochAuthenticatorCode(exporterSecret []byte) (string, error) {
	return DisplayableCode(exporterSecret, 30, 5)
}
