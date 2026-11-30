package crypto

import (
	"crypto/rand"
	"encoding/binary"
)

const (
	ExporterLen = 32

	SenderBaseLabel = "Discord Secure Frames v0"
	SenderBaseLen   = 16
)

func NewGroupSecret() ([32]byte, error) {
	var s [32]byte
	if _, err := rand.Read(s[:]); err != nil {
		return s, err
	}
	return s, nil
}

func ExporterFromGroupSecret(groupSecret [32]byte) ([32]byte, error) {
	out, err := HKDFSHA256(groupSecret[:], nil, []byte("godave/dave-v1/dev-exporter/v0"), ExporterLen)
	if err != nil {
		return [32]byte{}, err
	}
	var e [32]byte
	copy(e[:], out)
	for i := range out {
		out[i] = 0
	}
	return e, nil
}

func AdvanceGroupSecret(prev [32]byte, nextEpoch uint64) ([32]byte, error) {
	var fresh [32]byte
	if _, err := rand.Read(fresh[:]); err != nil {
		return [32]byte{}, err
	}
	var epochBytes [8]byte
	binary.BigEndian.PutUint64(epochBytes[:], nextEpoch)
	info := append([]byte("godave/dave-v1/dev-advance/v0/"), epochBytes[:]...)
	mix := make([]byte, 0, 64)
	mix = append(mix, prev[:]...)
	mix = append(mix, fresh[:]...)
	out, err := HKDFSHA256(mix, nil, info, 32)
	for i := range mix {
		mix[i] = 0
	}
	for i := range fresh {
		fresh[i] = 0
	}
	if err != nil {
		return [32]byte{}, err
	}
	var n [32]byte
	copy(n[:], out)
	for i := range out {
		out[i] = 0
	}
	return n, nil
}

func SenderBaseSecret(exporterSecret []byte, userID uint64) ([16]byte, error) {
	var ctx [8]byte
	binary.LittleEndian.PutUint64(ctx[:], userID)
	out, err := MLSExporter(exporterSecret, SenderBaseLabel, ctx[:], SenderBaseLen)
	if err != nil {
		return [16]byte{}, err
	}
	var b [16]byte
	copy(b[:], out)
	for i := range out {
		out[i] = 0
	}
	return b, nil
}
