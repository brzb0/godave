package gateway

import (
	"crypto/elliptic"
	"encoding/binary"
	"fmt"
)

type ExternalSender struct {
	CredentialType uint16
	Identity       []byte
	SignatureKey   []byte
}

func EncodeExternalSender(es ExternalSender) ([]byte, error) {
	if len(es.Identity) == 0 || len(es.SignatureKey) == 0 || len(es.Identity) > 0xFFFF || len(es.SignatureKey) > 0xFFFF {
		return nil, fmt.Errorf("godave/gateway: field too large: %w", ErrWireMalformed)
	}
	out := make([]byte, 0, 2+2+len(es.Identity)+2+len(es.SignatureKey))
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], es.CredentialType)
	out = append(out, b[:]...)
	binary.BigEndian.PutUint16(b[:], uint16(len(es.Identity)))
	out = append(out, b[:]...)
	out = append(out, es.Identity...)
	binary.BigEndian.PutUint16(b[:], uint16(len(es.SignatureKey)))
	out = append(out, b[:]...)
	out = append(out, es.SignatureKey...)
	return out, nil
}

func DecodeExternalSender(buf []byte) (ExternalSender, error) {
	var es ExternalSender
	if len(buf) < 6 {
		return es, ErrWireTruncated
	}
	es.CredentialType = binary.BigEndian.Uint16(buf[:2])
	il := int(binary.BigEndian.Uint16(buf[2:4]))
	if len(buf) < 4+il+2 {
		return es, ErrWireTruncated
	}
	es.Identity = append([]byte(nil), buf[4:4+il]...)
	rest := buf[4+il:]
	kl := int(binary.BigEndian.Uint16(rest[:2]))
	if len(rest) < 2+kl {
		return es, ErrWireTruncated
	}
	if il == 0 || kl == 0 {
		return ExternalSender{}, fmt.Errorf("godave/gateway: empty sender field: %w", ErrWireMalformed)
	}
	es.SignatureKey = append([]byte(nil), rest[2:2+kl]...)
	if len(rest) != 2+kl {
		return ExternalSender{}, fmt.Errorf("godave/gateway: trailing bytes: %w", ErrWireMalformed)
	}
	x, y := elliptic.Unmarshal(elliptic.P256(), es.SignatureKey)
	if len(es.SignatureKey) != 65 || es.SignatureKey[0] != 4 || x == nil || y == nil {
		return ExternalSender{}, fmt.Errorf("godave/gateway: invalid external sender key: %w", ErrWireMalformed)
	}
	return es, nil
}
