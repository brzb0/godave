package crypto

import (
	"crypto/sha256"
	"encoding/binary"
	"io"

	"golang.org/x/crypto/hkdf"

	quicvarint "github.com/brzb0/godave/internal/quicvarint"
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
	if len(label) > 512 || len(context) > 1<<20 {
		return errInvalidLength
	}
	mlsLabel := append([]byte("MLS 1.0 "), label...)
	info := make([]byte, 0, 2+8+len(mlsLabel)+8+len(context))
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(out)))
	info = append(info, lb[:]...)
	var err error
	info, err = quicvarint.Append(info, uint64(len(mlsLabel)))
	if err != nil {
		return err
	}
	info = append(info, mlsLabel...)
	info, err = quicvarint.Append(info, uint64(len(context)))
	if err != nil {
		return err
	}
	info = append(info, context...)
	r := hkdf.Expand(sha256.New, secret, info)
	if _, err := io.ReadFull(r, out); err != nil {
		return err
	}
	return nil
}

func ExpandWithLabel(secret []byte, label string, context []byte, outLen int) ([]byte, error) {
	if outLen <= 0 || outLen > maxHKDFOutput {
		return nil, errInvalidLength
	}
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
	if len(exporterSecret) != 32 {
		return nil, errInvalidLength
	}
	ctxHash := sha256.Sum256(context)
	tmp, err := DeriveSecret(exporterSecret, label, nil)
	if err != nil {
		return nil, err
	}
	defer func() {
		for i := range tmp {
			tmp[i] = 0
		}
	}()
	return ExpandWithLabel(tmp, "exported", ctxHash[:], outLen)
}
