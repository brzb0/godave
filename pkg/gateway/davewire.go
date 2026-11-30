package gateway

import (
	"encoding/binary"
	"errors"
	"fmt"

	quicvarint "github.com/brzb0/godave/internal/quicvarint"
)

var ErrWireTruncated = errors.New("godave/gateway: truncated wire message")

func malformed(msg string) error {
	return fmt.Errorf("godave/gateway: %s: %w", msg, ErrWireMalformed)
}

var ErrWireMalformed = errors.New("godave/gateway: malformed wire message")

const maxProposals = 256

func putUvarint(dst []byte, v uint64) ([]byte, error) {
	return quicvarint.Append(dst, v)
}

func consumeUvarint(b []byte) (uint64, int, error) {
	if len(b) == 0 {
		return 0, 0, ErrWireTruncated
	}
	need := 1 << (uint(b[0] >> 6))
	if len(b) < need {
		return 0, 0, ErrWireTruncated
	}
	v, n, err := quicvarint.Consume(b)
	if err != nil {
		return 0, 0, ErrWireMalformed
	}
	return v, n, nil
}

func putU16(dst []byte, v uint16) []byte {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return append(dst, b[:]...)
}

const maxOpaqueBytes = 16 * 1024 * 1024

func putOpaque(dst, v []byte) ([]byte, error) {
	if len(v) > maxOpaqueBytes {
		return dst, malformed("opaque too large")
	}
	var err error
	dst, err = putUvarint(dst, uint64(len(v)))
	if err != nil {
		return dst, err
	}
	return append(dst, v...), nil
}

func consumeOpaque(b []byte) ([]byte, []byte, error) {
	n, m, err := consumeUvarint(b)
	if err != nil {
		return nil, nil, err
	}
	if n > maxOpaqueBytes {
		return nil, nil, ErrWireMalformed
	}
	if uint64(len(b[m:])) < n {
		return nil, nil, ErrWireTruncated
	}
	return b[m : m+int(n)], b[m+int(n):], nil
}

type ExternalSenderPackage struct {
	SequenceNumber uint16
	ExternalSender ExternalSender
}

func EncodeExternalSenderPackage(p ExternalSenderPackage) ([]byte, error) {
	es, err := EncodeExternalSender(p.ExternalSender)
	if err != nil {
		return nil, err
	}
	out := putU16(nil, p.SequenceNumber)
	out = append(out, OpExternalSenderPackage)
	return append(out, es...), nil
}

func DecodeExternalSenderPackage(buf []byte) (ExternalSenderPackage, error) {
	var p ExternalSenderPackage
	if len(buf) < 3 {
		return p, ErrWireTruncated
	}
	p.SequenceNumber = binary.BigEndian.Uint16(buf[:2])
	if buf[2] != OpExternalSenderPackage {
		return p, malformed("bad opcode")
	}
	es, err := DecodeExternalSender(buf[3:])
	if err != nil {
		return p, err
	}
	p.ExternalSender = es
	return p, nil
}

type KeyPackageMsg struct {
	KeyPackage []byte
}

func EncodeKeyPackage(m KeyPackageMsg) ([]byte, error) {
	if len(m.KeyPackage) == 0 {
		return nil, malformed("empty key package")
	}
	out := []byte{OpKeyPackage}
	return putOpaque(out, m.KeyPackage)
}

func DecodeKeyPackage(buf []byte) (KeyPackageMsg, error) {
	var m KeyPackageMsg
	if len(buf) < 1 || buf[0] != OpKeyPackage {
		return m, malformed("bad opcode")
	}
	kp, rest, err := consumeOpaque(buf[1:])
	if err != nil {
		return m, err
	}
	if len(rest) != 0 {
		return m, malformed("trailing bytes")
	}
	if len(kp) == 0 {
		return m, malformed("empty key package")
	}
	m.KeyPackage = append([]byte(nil), kp...)
	return m, nil
}

type ProposalsMsg struct {
	SequenceNumber uint16
	Revoke         bool
	Proposals      [][]byte
	Refs           [][]byte
}

func EncodeProposals(m ProposalsMsg) ([]byte, error) {
	out := putU16(nil, m.SequenceNumber)
	out = append(out, OpProposals)
	if m.Revoke {
		if len(m.Proposals) != 0 {
			return nil, malformed("proposals set on revoke")
		}
		if len(m.Refs) == 0 || len(m.Refs) > maxProposals {
			return nil, malformed("too many proposal refs")
		}
		out = append(out, 1)
		var err error
		out, err = putUvarint(out, uint64(len(m.Refs)))
		if err != nil {
			return nil, err
		}
		for _, r := range m.Refs {
			if len(r) == 0 {
				return nil, malformed("empty proposal ref")
			}
			if out, err = putOpaque(out, r); err != nil {
				return nil, err
			}
		}
		return out, nil
	}
	if len(m.Refs) != 0 {
		return nil, malformed("refs set on append")
	}
	if len(m.Proposals) == 0 || len(m.Proposals) > maxProposals {
		return nil, malformed("too many proposals")
	}
	out = append(out, 0)
	var err error
	out, err = putUvarint(out, uint64(len(m.Proposals)))
	if err != nil {
		return nil, err
	}
	for _, p := range m.Proposals {
		if len(p) == 0 {
			return nil, malformed("empty proposal")
		}
		if out, err = putOpaque(out, p); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func DecodeProposals(buf []byte) (ProposalsMsg, error) {
	var m ProposalsMsg
	if len(buf) < 4 {
		return m, ErrWireTruncated
	}
	m.SequenceNumber = binary.BigEndian.Uint16(buf[:2])
	if buf[2] != OpProposals {
		return m, malformed("bad opcode")
	}
	rest := buf[4:]
	switch buf[3] {
	case 0:
		n, k, err := consumeUvarint(rest)
		if err != nil {
			return m, err
		}
		if n == 0 || n > maxProposals {
			return m, malformed("bad proposal count")
		}
		rest = rest[k:]
		for i := uint64(0); i < n; i++ {
			var p []byte
			p, rest, err = consumeOpaque(rest)
			if err != nil {
				return m, err
			}
			if len(p) == 0 {
				return m, malformed("empty proposal")
			}
			m.Proposals = append(m.Proposals, append([]byte(nil), p...))
		}
	case 1:
		m.Revoke = true
		n, k, err := consumeUvarint(rest)
		if err != nil {
			return m, err
		}
		if n == 0 || n > maxProposals {
		return m, malformed("bad proposal ref count")
	}
		rest = rest[k:]
		for i := uint64(0); i < n; i++ {
			var r []byte
			r, rest, err = consumeOpaque(rest)
		if err != nil {
			return m, err
		}
		if len(r) == 0 {
			return m, malformed("empty proposal ref")
		}
		m.Refs = append(m.Refs, append([]byte(nil), r...))
		}
	default:
		return m, malformed("bad operation")
	}
	if len(rest) != 0 {
		return m, malformed("trailing bytes")
	}
	return m, nil
}

type CommitWelcomeMsg struct {
	Commit  []byte
	Welcome []byte
}

func EncodeCommitWelcome(m CommitWelcomeMsg) ([]byte, error) {
	if len(m.Commit) == 0 {
		return nil, malformed("empty commit")
	}
	out := []byte{OpCommitWelcome}
	var err error
	if out, err = putOpaque(out, m.Commit); err != nil {
		return nil, err
	}
	if len(m.Welcome) > 0 {
		if out, err = putOpaque(out, m.Welcome); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func DecodeCommitWelcome(buf []byte) (CommitWelcomeMsg, error) {
	var m CommitWelcomeMsg
	if len(buf) < 1 || buf[0] != OpCommitWelcome {
		return m, malformed("bad opcode")
	}
	rest := buf[1:]
	c, rest2, err := consumeOpaque(rest)
	if err != nil {
		return m, err
	}
	if len(c) == 0 {
		return m, malformed("empty commit")
	}
	m.Commit = append([]byte(nil), c...)
	if len(rest2) > 0 {
		w, tail, err := consumeOpaque(rest2)
		if err != nil {
			return m, err
		}
		if len(w) == 0 {
			return m, malformed("empty welcome")
		}
		if len(tail) != 0 {
			return m, malformed("trailing bytes")
		}
		m.Welcome = append([]byte(nil), w...)
	}
	return m, nil
}

type AnnounceCommitMsg struct {
	SequenceNumber uint16
	TransitionID   uint16
	Commit         []byte
}

func EncodeAnnounceCommit(m AnnounceCommitMsg) ([]byte, error) {
	if len(m.Commit) == 0 {
		return nil, malformed("empty commit")
	}
	out := putU16(nil, m.SequenceNumber)
	out = append(out, OpAnnounceCommitTransition)
	out = putU16(out, m.TransitionID)
	return putOpaque(out, m.Commit)
}

func DecodeAnnounceCommit(buf []byte) (AnnounceCommitMsg, error) {
	var m AnnounceCommitMsg
	if len(buf) < 5 {
		return m, ErrWireTruncated
	}
	m.SequenceNumber = binary.BigEndian.Uint16(buf[:2])
	if buf[2] != OpAnnounceCommitTransition {
		return m, malformed("bad opcode")
	}
	m.TransitionID = binary.BigEndian.Uint16(buf[3:5])
	c, rest, err := consumeOpaque(buf[5:])
	if err != nil {
		return m, err
	}
	if len(rest) != 0 {
		return m, malformed("trailing bytes")
	}
	if len(c) == 0 {
		return m, malformed("empty commit")
	}
	m.Commit = append([]byte(nil), c...)
	return m, nil
}

type WelcomeMsg struct {
	SequenceNumber uint16
	TransitionID   uint16
	Welcome        []byte
}

func EncodeWelcome(m WelcomeMsg) ([]byte, error) {
	if len(m.Welcome) == 0 {
		return nil, malformed("empty welcome")
	}
	out := putU16(nil, m.SequenceNumber)
	out = append(out, OpWelcome)
	out = putU16(out, m.TransitionID)
	return putOpaque(out, m.Welcome)
}

func DecodeWelcome(buf []byte) (WelcomeMsg, error) {
	var m WelcomeMsg
	if len(buf) < 5 {
		return m, ErrWireTruncated
	}
	m.SequenceNumber = binary.BigEndian.Uint16(buf[:2])
	if buf[2] != OpWelcome {
		return m, malformed("bad opcode")
	}
	m.TransitionID = binary.BigEndian.Uint16(buf[3:5])
	w, rest, err := consumeOpaque(buf[5:])
	if err != nil {
		return m, err
	}
	if len(rest) != 0 {
		return m, malformed("trailing bytes")
	}
	if len(w) == 0 {
		return m, malformed("empty welcome")
	}
	m.Welcome = append([]byte(nil), w...)
	return m, nil
}
