package crypto

import (
	"crypto/sha256"
	"encoding/binary"
	"io"

	"golang.org/x/crypto/hkdf"
)

const maxHKDFOutput = 1024

func HKDFSHA256(secret, salt, info []byte, outLen int) ([]byte, error) {
	if outLen <= 0 || outLen > maxHKDFOutput {
		return nil, errInvalidLength
	}
	var s []byte
	if len(salt) > 0 {
		s = salt
	}
	r := hkdf.New(sha256.New, secret, s, info)
	out := make([]byte, outLen)
	if _, err := io.ReadFull(r, out); err != nil {
		return nil, err
	}
	return out, nil
}

func HKDFSHA256Into(secret, salt, info []byte, out []byte) error {
	if len(out) == 0 || len(out) > maxHKDFOutput {
		return errInvalidLength
	}
	var s []byte
	if len(salt) > 0 {
		s = salt
	}
	r := hkdf.New(sha256.New, secret, s, info)
	if _, err := io.ReadFull(r, out); err != nil {
		return err
	}
	return nil
}

func expandLabelInto(secret []byte, label, context []byte, out []byte) error {
	if len(out) == 0 || len(out) > maxHKDFOutput {
		return errInvalidLength
	}
	info := make([]byte, 0, 2+7+len(label)+len(context))
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(out)))
	info = append(info, lb[:]...)
	mlsLabel := append([]byte("MLS 1.0 "), label...)
	if len(mlsLabel) > 255 {
		return errInvalidLength
	}
	info = append(info, byte(len(mlsLabel)))
	info = append(info, mlsLabel...)
	if len(context) > 0xffffffff {
		return errInvalidLength
	}
	var cb [4]byte
	binary.BigEndian.PutUint32(cb[:], uint32(len(context)))
	info = append(info, cb[:]...)
	info = append(info, context...)
	return HKDFSHA256Into(secret, nil, info, out)
}

func ExpandWithLabel(secret []byte, label string, context []byte, outLen int) ([]byte, error) {
	out := make([]byte, outLen)
	if err := expandLabelInto(secret, []byte(label), context, out); err != nil {
		return nil, err
	}
	return out, nil
}

func DeriveSecret(secret []byte, label string, context []byte) ([]byte, error) {
	return ExpandWithLabel(secret, label, context, sha256.Size)
}

func MLSExporter(exporterSecret []byte, label string, context []byte, outLen int) ([]byte, error) {
	return ExpandWithLabel(exporterSecret, label, context, outLen)
}
