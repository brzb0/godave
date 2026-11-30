package mls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

// MLSMessage framing and the Add/Remove proposal subset for the Discord
// DAVE control plane (RFC 9420 Sections 6, 7.5 and 12). Ciphersuite 2
// (MLS_128_DHKEMP256_AES128GCM_SHA256_P256) only.
//
// DAVE carries MLS handshake traffic as plaintext PublicMessage objects:
// PrivateMessage (MLS ciphertext) is rejected on both encode and decode in
// this file. Only the Add and Remove proposal types are supported; commits
// carry an ordered list of inline proposals or proposal references.
// Variable-length vectors use the TLS presentation language (big-endian
// integers, length-prefixed opaque vectors) via the tls.go codec, and
// signatures are raw 64-byte P-256 ECDSA R||S exactly like leaf.go.

// WireFormat identifies the MLSMessage payload type (RFC 9420 Section 6.4).
type WireFormat uint16

const (
	WireFormatReserved   WireFormat = 0
	WireFormatPrivate    WireFormat = 1
	WireFormatPublic     WireFormat = 2
	WireFormatWelcome    WireFormat = 3
	WireFormatGroupInfo  WireFormat = 4
	WireFormatKeyPackage WireFormat = 5
)

// ErrPrivateMessage is returned when a PrivateMessage (MLS ciphertext) is
// passed to EncodeMLSMessage or encountered by DecodeMLSMessage. DAVE
// requires handshake traffic as plaintext PublicMessage objects.
var ErrPrivateMessage = errors.New("godave/mls: private messages not supported (DAVE requires plaintext public messages)")

// SenderType identifies which kind of sender produced a FramedContent
// (RFC 9420 Section 6.2).
type SenderType uint8

const (
	SenderTypeMember            SenderType = 1
	SenderTypeExternal          SenderType = 2
	SenderTypeNewMemberCommit   SenderType = 3
	SenderTypeNewMemberProposal SenderType = 4
)

// ContentType identifies the FramedContent body (RFC 9420 Section 6.3).
type ContentType uint8

const (
	ContentTypeApplication ContentType = 1
	ContentTypeProposal    ContentType = 2
	ContentTypeCommit      ContentType = 3
)

// ProposalType identifies the proposal payload (RFC 9420 Section 12).
// The DAVE subset implements Add (1) and Remove (3) only.
type ProposalType uint16

const (
	ProposalTypeAdd    ProposalType = 0x0001
	ProposalTypeRemove ProposalType = 0x0003
)

// ProposalOrRefType selects the Commit entry encoding (RFC 9420 Section 12).
type ProposalOrRefType uint8

const (
	ProposalOrRefProposal  ProposalOrRefType = 1
	ProposalOrRefReference ProposalOrRefType = 2
)

// proposalRefLabel is the RFC 9420 Section 7.5 RefHash domain-separation
// label used for proposal references.
const proposalRefLabel = "MLS 1.0 ProposalOrRef Proposal"

// Sender identifies the FramedContent sender: a member leaf index, an
// external sender index, or (for the new-member variants) no index.
type Sender struct {
	Type  SenderType
	Index uint32
}

// Encode serializes the sender as u8 type followed by a u32 index for the
// member and external variants.
func (s Sender) Encode() ([]byte, error) {
	switch s.Type {
	case SenderTypeMember, SenderTypeExternal,
		SenderTypeNewMemberCommit, SenderTypeNewMemberProposal:
	default:
		return nil, fmt.Errorf("%w: unknown sender type %d", ErrMalformed, uint8(s.Type))
	}
	w := NewWriter(5)
	w.WriteU8(uint8(s.Type))
	if s.Type == SenderTypeMember || s.Type == SenderTypeExternal {
		w.WriteU32(s.Index)
	}
	if err := w.Err(); err != nil {
		return nil, err
	}
	return w.Bytes(), nil
}

// DecodeSender parses one Sender, reporting bytes consumed.
func DecodeSender(buf []byte) (Sender, int, error) {
	var s Sender
	r := NewReader(buf)
	t, err := r.ReadU8()
	if err != nil {
		return Sender{}, 0, err
	}
	s.Type = SenderType(t)
	switch s.Type {
	case SenderTypeMember, SenderTypeExternal:
		idx, err := r.ReadU32()
		if err != nil {
			return Sender{}, 0, err
		}
		s.Index = idx
	case SenderTypeNewMemberCommit, SenderTypeNewMemberProposal:
	default:
		return Sender{}, 0, fmt.Errorf("%w: unknown sender type %d", ErrMalformed, t)
	}
	return s, r.Consumed(), nil
}

// Proposal is one DAVE membership proposal: an Add carrying an encoded
// KeyPackage, or a Remove carrying the removed leaf index.
type Proposal struct {
	Type          ProposalType
	AddKeyPackage []byte
	RemoveRemoved uint32
}

// NewAddProposal builds an Add proposal carrying an encoded KeyPackage.
func NewAddProposal(keyPackage []byte) Proposal {
	return Proposal{Type: ProposalTypeAdd, AddKeyPackage: append([]byte(nil), keyPackage...)}
}

// NewRemoveProposal builds a Remove proposal for a leaf index.
func NewRemoveProposal(removed uint32) Proposal {
	return Proposal{Type: ProposalTypeRemove, RemoveRemoved: removed}
}

// Validate checks the proposal type and payload bounds.
func (p Proposal) Validate() error {
	switch p.Type {
	case ProposalTypeAdd:
		if len(p.AddKeyPackage) == 0 {
			return fmt.Errorf("%w: add proposal missing key package", ErrMalformed)
		}
		if len(p.AddKeyPackage) > maxMessageBytes {
			return fmt.Errorf("%w: add proposal key package %d bytes exceeds %d", ErrMalformed, len(p.AddKeyPackage), maxMessageBytes)
		}
		return nil
	case ProposalTypeRemove:
		return nil
	default:
		return fmt.Errorf("%w: unsupported proposal type %d", ErrMalformed, uint16(p.Type))
	}
}

// EncodeProposal serializes a proposal as u16 type followed by the payload:
// an opaque16 KeyPackage for Add, a u32 leaf index for Remove.
func EncodeProposal(p Proposal) ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	w := NewWriter(2 + len(p.AddKeyPackage) + 4)
	w.WriteU16(uint16(p.Type))
	switch p.Type {
	case ProposalTypeAdd:
		if err := w.WriteOpaque(p.AddKeyPackage, Opaque16); err != nil {
			return nil, err
		}
	case ProposalTypeRemove:
		w.WriteU32(p.RemoveRemoved)
	}
	if err := w.Err(); err != nil {
		return nil, err
	}
	return w.Bytes(), nil
}

// DecodeProposal parses one proposal, reporting bytes consumed. Short
// buffers yield ErrTruncated; unknown types yield an error wrapping
// ErrMalformed.
func DecodeProposal(buf []byte) (Proposal, int, error) {
	var p Proposal
	r := NewReader(buf)
	t, err := r.ReadU16()
	if err != nil {
		return Proposal{}, 0, err
	}
	p.Type = ProposalType(t)
	switch p.Type {
	case ProposalTypeAdd:
		kp, err := r.ReadOpaque(Opaque16)
		if err != nil {
			return Proposal{}, 0, err
		}
		p.AddKeyPackage = append([]byte(nil), kp...)
	case ProposalTypeRemove:
		v, err := r.ReadU32()
		if err != nil {
			return Proposal{}, 0, err
		}
		p.RemoveRemoved = v
	default:
		return Proposal{}, 0, fmt.Errorf("%w: unsupported proposal type %d", ErrMalformed, t)
	}
	if err := p.Validate(); err != nil {
		return Proposal{}, 0, err
	}
	return p, r.Consumed(), nil
}

// ProposalOrRef is one Commit entry: either an inline proposal or a
// 32-byte proposal reference (RFC 9420 Section 12).
type ProposalOrRef struct {
	Type     ProposalOrRefType
	Proposal Proposal
	Ref      [32]byte
}

// NewProposalOrRefProposal wraps an inline proposal as a Commit entry.
func NewProposalOrRefProposal(p Proposal) ProposalOrRef {
	return ProposalOrRef{Type: ProposalOrRefProposal, Proposal: p}
}

// NewProposalOrRefReference wraps a proposal reference as a Commit entry.
func NewProposalOrRefReference(ref [32]byte) ProposalOrRef {
	return ProposalOrRef{Type: ProposalOrRefReference, Ref: ref}
}

// Encode serializes the entry as u8 type followed by the inline proposal
// or the raw 32-byte reference.
func (v ProposalOrRef) Encode() ([]byte, error) {
	w := NewWriter(37)
	switch v.Type {
	case ProposalOrRefProposal:
		pb, err := EncodeProposal(v.Proposal)
		if err != nil {
			return nil, err
		}
		w.WriteU8(uint8(v.Type))
		w.WriteBytes(pb)
	case ProposalOrRefReference:
		w.WriteU8(uint8(v.Type))
		w.WriteBytes(v.Ref[:])
	default:
		return nil, fmt.Errorf("%w: unknown proposal-or-ref type %d", ErrMalformed, uint8(v.Type))
	}
	if err := w.Err(); err != nil {
		return nil, err
	}
	return w.Bytes(), nil
}

// DecodeProposalOrRef parses one Commit entry, reporting bytes consumed.
func DecodeProposalOrRef(buf []byte) (ProposalOrRef, int, error) {
	var v ProposalOrRef
	r := NewReader(buf)
	t, err := r.ReadU8()
	if err != nil {
		return ProposalOrRef{}, 0, err
	}
	v.Type = ProposalOrRefType(t)
	switch v.Type {
	case ProposalOrRefProposal:
		p, n, err := DecodeProposal(buf[r.Consumed():])
		if err != nil {
			return ProposalOrRef{}, 0, err
		}
		v.Proposal = p
		return v, r.Consumed() + n, nil
	case ProposalOrRefReference:
		raw, err := r.ReadBytes(32)
		if err != nil {
			return ProposalOrRef{}, 0, err
		}
		copy(v.Ref[:], raw)
		return v, r.Consumed(), nil
	default:
		return ProposalOrRef{}, 0, fmt.Errorf("%w: unknown proposal-or-ref type %d", ErrMalformed, t)
	}
}

// ProposalCommit is the DAVE control-plane commit subset (RFC 9420 Section
// 12.4): an ordered list of proposal entries. It is used by
// ValidateCommitForDave and is not interchangeable with CommitBundle (the
// TreeKEM commit carrying proposal refs plus an UpdatePath) or the DGC
// commit framing in dave_group.go, where the TreeKEM update path is handled
// by the TreeKEM layer instead.
type ProposalCommit struct {
	Proposals []ProposalOrRef
}

// Commit is a deprecated alias for ProposalCommit, kept for compatibility.
//
// Deprecated: use ProposalCommit.
type Commit = ProposalCommit

// Encode serializes the commit as an opaque16 byte vector of entries.
func (c ProposalCommit) Encode() ([]byte, error) {
	inner := NewWriter(64)
	for i, v := range c.Proposals {
		b, err := v.Encode()
		if err != nil {
			return nil, fmt.Errorf("godave/mls: commit proposal %d: %w", i, err)
		}
		inner.WriteBytes(b)
	}
	if err := inner.Err(); err != nil {
		return nil, err
	}
	return EncodeOpaque(inner.Bytes(), Opaque16)
}

// DecodeCommit parses one ProposalCommit, reporting bytes consumed.
func DecodeCommit(buf []byte) (ProposalCommit, int, error) {
	var c ProposalCommit
	r := NewReader(buf)
	raw, err := r.ReadOpaque(Opaque16)
	if err != nil {
		return ProposalCommit{}, 0, err
	}
	off := 0
	for off < len(raw) {
		v, n, err := DecodeProposalOrRef(raw[off:])
		if err != nil {
			return ProposalCommit{}, 0, err
		}
		c.Proposals = append(c.Proposals, v)
		off += n
	}
	return c, r.Consumed(), nil
}

// FramedContent is the signed message body (RFC 9420 Section 6.3, DAVE
// subset): group routing, sender, opaque authenticated data, and one
// application, proposal, or commit payload. A commit payload here is a
// ProposalCommit (ordered proposal entries for ValidateCommitForDave), not
// a FramedCommit (commit.go, TreeKEM commit path carrying an UpdatePath).
type FramedContent struct {
	GroupID           []byte
	Epoch             uint64
	Sender            Sender
	AuthenticatedData []byte
	ContentType       ContentType
	Proposal          Proposal
	Commit            ProposalCommit
	ApplicationData   []byte
}

// Validate checks the content type, payload bounds, and payload presence.
func (c FramedContent) Validate() error {
	if len(c.GroupID) > maxMessageBytes {
		return fmt.Errorf("%w: group id %d bytes exceeds %d", ErrMalformed, len(c.GroupID), maxMessageBytes)
	}
	if len(c.AuthenticatedData) > maxMessageBytes {
		return fmt.Errorf("%w: authenticated data %d bytes exceeds %d", ErrMalformed, len(c.AuthenticatedData), maxMessageBytes)
	}
	switch c.ContentType {
	case ContentTypeApplication:
		if len(c.ApplicationData) > maxMessageBytes {
			return fmt.Errorf("%w: application data %d bytes exceeds %d", ErrMalformed, len(c.ApplicationData), maxMessageBytes)
		}
		return nil
	case ContentTypeProposal:
		return c.Proposal.Validate()
	case ContentTypeCommit:
		for i, v := range c.Commit.Proposals {
			if v.Type == ProposalOrRefProposal {
				if err := v.Proposal.Validate(); err != nil {
					return fmt.Errorf("godave/mls: commit proposal %d: %w", i, err)
				}
			}
		}
		return nil
	default:
		return fmt.Errorf("%w: unknown content type %d", ErrMalformed, uint8(c.ContentType))
	}
}

// Encode serializes the framed content: opaque16 group id, u64 epoch,
// sender, opaque32 authenticated data, u8 content type, then the body
// (opaque32 bytes for application, inline bytes for proposal/commit).
func (c FramedContent) Encode() ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	w := NewWriter(128)
	if err := w.WriteOpaque(c.GroupID, Opaque16); err != nil {
		return nil, err
	}
	w.WriteU64(c.Epoch)
	sb, err := c.Sender.Encode()
	if err != nil {
		return nil, err
	}
	w.WriteBytes(sb)
	if err := w.WriteOpaque(c.AuthenticatedData, Opaque32); err != nil {
		return nil, err
	}
	w.WriteU8(uint8(c.ContentType))
	switch c.ContentType {
	case ContentTypeApplication:
		if err := w.WriteOpaque(c.ApplicationData, Opaque32); err != nil {
			return nil, err
		}
	case ContentTypeProposal:
		pb, err := EncodeProposal(c.Proposal)
		if err != nil {
			return nil, err
		}
		w.WriteBytes(pb)
	case ContentTypeCommit:
		cb, err := c.Commit.Encode()
		if err != nil {
			return nil, err
		}
		w.WriteBytes(cb)
	}
	if err := w.Err(); err != nil {
		return nil, err
	}
	return w.Bytes(), nil
}

// DecodeFramedContent parses one framed content, reporting bytes consumed.
func DecodeFramedContent(buf []byte) (FramedContent, int, error) {
	var c FramedContent
	r := NewReader(buf)
	gid, err := r.ReadOpaque(Opaque16)
	if err != nil {
		return FramedContent{}, 0, err
	}
	c.GroupID = append([]byte(nil), gid...)
	epoch, err := r.ReadU64()
	if err != nil {
		return FramedContent{}, 0, err
	}
	c.Epoch = epoch
	sender, n, err := DecodeSender(buf[r.Consumed():])
	if err != nil {
		return FramedContent{}, 0, err
	}
	c.Sender = sender
	off := r.Consumed() + n
	r2 := NewReader(buf[off:])
	ad, err := r2.ReadOpaque(Opaque32)
	if err != nil {
		return FramedContent{}, 0, err
	}
	c.AuthenticatedData = append([]byte(nil), ad...)
	ct, err := r2.ReadU8()
	if err != nil {
		return FramedContent{}, 0, err
	}
	c.ContentType = ContentType(ct)
	off += r2.Consumed()
	switch c.ContentType {
	case ContentTypeApplication:
		appR := NewReader(buf[off:])
		app, err := appR.ReadOpaque(Opaque32)
		if err != nil {
			return FramedContent{}, 0, err
		}
		c.ApplicationData = append([]byte(nil), app...)
		off += appR.Consumed()
	case ContentTypeProposal:
		p, n, err := DecodeProposal(buf[off:])
		if err != nil {
			return FramedContent{}, 0, err
		}
		c.Proposal = p
		off += n
	case ContentTypeCommit:
		cm, n, err := DecodeCommit(buf[off:])
		if err != nil {
			return FramedContent{}, 0, err
		}
		c.Commit = cm
		off += n
	default:
		return FramedContent{}, 0, fmt.Errorf("%w: unknown content type %d", ErrMalformed, ct)
	}
	if err := c.Validate(); err != nil {
		return FramedContent{}, 0, err
	}
	return c, off, nil
}

// AuthenticatedContent is a FramedContent bound to its wire format with a
// P-256 ECDSA signature (RFC 9420 Section 6.1, DAVE subset). The signature
// covers the FramedContentTBS: u16 wire format followed by the framed
// content encoding.
type AuthenticatedContent struct {
	WireFormat WireFormat
	Content    FramedContent
	Signature  []byte
}

// Validate checks the wire format discriminator and signature length.
func (a AuthenticatedContent) Validate() error {
	switch a.WireFormat {
	case WireFormatPrivate, WireFormatPublic,
		WireFormatWelcome, WireFormatGroupInfo, WireFormatKeyPackage:
	default:
		return fmt.Errorf("%w: unknown wire format %d", ErrMalformed, uint16(a.WireFormat))
	}
	if len(a.Signature) != SignatureSize {
		return fmt.Errorf("%w: content signature must be %d bytes, got %d", ErrMalformed, SignatureSize, len(a.Signature))
	}
	return a.Content.Validate()
}

// TBS returns the FramedContentTBS bytes covered by the signature.
func (a AuthenticatedContent) TBS() ([]byte, error) {
	switch a.WireFormat {
	case WireFormatPrivate, WireFormatPublic,
		WireFormatWelcome, WireFormatGroupInfo, WireFormatKeyPackage:
	default:
		return nil, fmt.Errorf("%w: unknown wire format %d", ErrMalformed, uint16(a.WireFormat))
	}
	if err := a.Content.Validate(); err != nil {
		return nil, err
	}
	cb, err := a.Content.Encode()
	if err != nil {
		return nil, err
	}
	out := EncodeU16(uint16(a.WireFormat))
	return append(out, cb...), nil
}

// Encode serializes the content as wire format || framed content ||
// opaque16 signature.
func (a AuthenticatedContent) Encode() ([]byte, error) {
	tbs, err := a.TBS()
	if err != nil {
		return nil, err
	}
	if len(a.Signature) != SignatureSize {
		return nil, fmt.Errorf("%w: content signature must be %d bytes, got %d", ErrMalformed, SignatureSize, len(a.Signature))
	}
	sb, err := EncodeOpaque(a.Signature, Opaque16)
	if err != nil {
		return nil, err
	}
	return append(tbs, sb...), nil
}

// DecodeAuthenticatedContent parses one authenticated content, reporting
// bytes consumed.
func DecodeAuthenticatedContent(buf []byte) (AuthenticatedContent, int, error) {
	var a AuthenticatedContent
	r := NewReader(buf)
	wf, err := r.ReadU16()
	if err != nil {
		return AuthenticatedContent{}, 0, err
	}
	a.WireFormat = WireFormat(wf)
	switch a.WireFormat {
	case WireFormatPrivate, WireFormatPublic,
		WireFormatWelcome, WireFormatGroupInfo, WireFormatKeyPackage:
	default:
		return AuthenticatedContent{}, 0, fmt.Errorf("%w: unknown wire format %d", ErrMalformed, wf)
	}
	fc, n, err := DecodeFramedContent(buf[r.Consumed():])
	if err != nil {
		return AuthenticatedContent{}, 0, err
	}
	a.Content = fc
	off := r.Consumed() + n
	sr := NewReader(buf[off:])
	sig, err := sr.ReadOpaque(Opaque16)
	if err != nil {
		return AuthenticatedContent{}, 0, err
	}
	if len(sig) != SignatureSize {
		return AuthenticatedContent{}, 0, fmt.Errorf("%w: content signature must be %d bytes, got %d", ErrMalformed, SignatureSize, len(sig))
	}
	a.Signature = append([]byte(nil), sig...)
	return a, off + sr.Consumed(), nil
}

// Sign computes the FramedContentTBS digest and signs it with priv, storing
// the raw 64-byte R||S signature. priv must be a P-256 key.
func (a *AuthenticatedContent) Sign(priv *ecdsa.PrivateKey) error {
	if a == nil {
		return errors.New("godave/mls: nil authenticated content")
	}
	if priv == nil {
		return errors.New("godave/mls: nil signer")
	}
	if priv.Curve != elliptic.P256() {
		return errors.New("godave/mls: signer must be P-256")
	}
	tbs, err := a.TBS()
	if err != nil {
		return err
	}
	d := leafDigest("FramedContentTBS", tbs)
	sig, err := leafSignRaw(priv, d[:])
	if err != nil {
		return err
	}
	a.Signature = sig
	return nil
}

// Verify re-computes the FramedContentTBS digest and verifies the stored
// signature against the given 65-byte uncompressed P-256 public key.
func (a AuthenticatedContent) Verify(pubKey []byte) error {
	tbs, err := a.TBS()
	if err != nil {
		return err
	}
	pub, err := leafParseP256Pub(pubKey)
	if err != nil {
		return err
	}
	d := leafDigest("FramedContentTBS", tbs)
	return leafVerifyRaw(pub, d[:], a.Signature)
}

// NewExternalProposal builds a signed external proposal: the sender is the
// external index and the FramedContentTBS is signed with the external
// sender key. The result uses the public wire format.
func NewExternalProposal(groupID []byte, epoch uint64, externalIndex uint32, authenticatedData []byte, p Proposal, signer *ecdsa.PrivateKey) (AuthenticatedContent, error) {
	if err := p.Validate(); err != nil {
		return AuthenticatedContent{}, err
	}
	if len(groupID) > maxMessageBytes || len(authenticatedData) > maxMessageBytes {
		return AuthenticatedContent{}, fmt.Errorf("%w: proposal field too large", ErrMalformed)
	}
	ac := AuthenticatedContent{
		WireFormat: WireFormatPublic,
		Content: FramedContent{
			GroupID:           append([]byte(nil), groupID...),
			Epoch:             epoch,
			Sender:            Sender{Type: SenderTypeExternal, Index: externalIndex},
			AuthenticatedData: append([]byte(nil), authenticatedData...),
			ContentType:       ContentTypeProposal,
			Proposal:          p,
		},
	}
	if err := ac.Sign(signer); err != nil {
		return AuthenticatedContent{}, err
	}
	return ac, nil
}

// ProposalRefFor returns the proposal reference for an authenticated
// content holding a proposal: the RFC 9420 Section 7.5 RefHash,
// SHA-256 over the domain-separated label and the encoded content.
func ProposalRefFor(content AuthenticatedContent) ([32]byte, error) {
	enc, err := content.Encode()
	if err != nil {
		return [32]byte{}, err
	}
	buf := make([]byte, 0, 2+len(proposalRefLabel)+len(enc))
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(proposalRefLabel)))
	buf = append(buf, proposalRefLabel...)
	buf = append(buf, enc...)
	return sha256.Sum256(buf), nil
}

// PublicMessage is the plaintext MLS message (RFC 9420 Section 6.4.1): an
// authenticated content plus a membership tag. Member senders attach the
// 32-byte MAC; external senders leave it empty.
type PublicMessage struct {
	Content       AuthenticatedContent
	MembershipTag []byte
}

// Validate checks the content and requires the membership tag to be empty
// (external sender) or exactly one hash length (member sender).
func (m PublicMessage) Validate() error {
	if err := m.Content.Validate(); err != nil {
		return err
	}
	if len(m.MembershipTag) != 0 && len(m.MembershipTag) != ScheduleHashLen {
		return fmt.Errorf("%w: membership tag must be empty or %d bytes, got %d", ErrMalformed, ScheduleHashLen, len(m.MembershipTag))
	}
	return nil
}

// Encode serializes the message as authenticated content followed by the
// opaque16 membership tag.
func (m PublicMessage) Encode() ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	cb, err := m.Content.Encode()
	if err != nil {
		return nil, err
	}
	tb, err := EncodeOpaque(m.MembershipTag, Opaque16)
	if err != nil {
		return nil, err
	}
	return append(cb, tb...), nil
}

// DecodePublicMessage parses one public message, reporting bytes consumed.
func DecodePublicMessage(buf []byte) (PublicMessage, int, error) {
	var m PublicMessage
	ac, n, err := DecodeAuthenticatedContent(buf)
	if err != nil {
		return PublicMessage{}, 0, err
	}
	m.Content = ac
	r := NewReader(buf[n:])
	tag, err := r.ReadOpaque(Opaque16)
	if err != nil {
		return PublicMessage{}, 0, err
	}
	m.MembershipTag = append([]byte(nil), tag...)
	if err := m.Validate(); err != nil {
		return PublicMessage{}, 0, err
	}
	return m, n + r.Consumed(), nil
}

// MLSMessage is the top-level framing envelope (RFC 9420 Section 6.4). The
// DAVE subset supports the public (plaintext) path plus opaque Welcome,
// GroupInfo, and KeyPackage payloads. PrivateMessage is rejected.
type MLSMessage struct {
	WireFormat WireFormat
	Public     *PublicMessage
	Body       []byte
}

// EncodeMLSMessage serializes a message as u16 wire format followed by the
// public message encoding or the raw body bytes. PrivateMessage input is
// rejected: DAVE handshake traffic must be plaintext.
func EncodeMLSMessage(m MLSMessage) ([]byte, error) {
	switch m.WireFormat {
	case WireFormatPublic:
		if m.Public == nil {
			return nil, errors.New("godave/mls: public message missing content")
		}
		pb, err := m.Public.Encode()
		if err != nil {
			return nil, err
		}
		return append(EncodeU16(uint16(WireFormatPublic)), pb...), nil
	case WireFormatWelcome, WireFormatGroupInfo, WireFormatKeyPackage:
		if len(m.Body) > maxMessageBytes {
			return nil, fmt.Errorf("%w: message body %d bytes exceeds %d", ErrMalformed, len(m.Body), maxMessageBytes)
		}
		out := EncodeU16(uint16(m.WireFormat))
		return append(out, m.Body...), nil
	case WireFormatPrivate:
		return nil, ErrPrivateMessage
	default:
		return nil, fmt.Errorf("%w: unknown wire format %d", ErrMalformed, uint16(m.WireFormat))
	}
}

// DecodeMLSMessage parses one message, reporting bytes consumed. Private
// wire format input is rejected; trailing bytes after a public message
// yield an error wrapping ErrMalformed.
func DecodeMLSMessage(buf []byte) (MLSMessage, int, error) {
	var m MLSMessage
	r := NewReader(buf)
	wf, err := r.ReadU16()
	if err != nil {
		return MLSMessage{}, 0, err
	}
	m.WireFormat = WireFormat(wf)
	switch m.WireFormat {
	case WireFormatPrivate:
		return MLSMessage{}, 0, ErrPrivateMessage
	case WireFormatPublic:
		pm, n, err := DecodePublicMessage(buf[r.Consumed():])
		if err != nil {
			return MLSMessage{}, 0, err
		}
		if total := r.Consumed() + n; total != len(buf) {
			return MLSMessage{}, 0, fmt.Errorf("%w: %d trailing byte(s) after public message", ErrMalformed, len(buf)-total)
		}
		m.Public = &pm
		return m, len(buf), nil
	case WireFormatWelcome, WireFormatGroupInfo, WireFormatKeyPackage:
		m.Body = append([]byte(nil), buf[r.Consumed():]...)
		return m, len(buf), nil
	default:
		return MLSMessage{}, 0, fmt.Errorf("%w: unknown wire format %d", ErrMalformed, wf)
	}
}
