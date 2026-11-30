package mls

import (
	"bytes"
	"crypto/ecdsa"
	"errors"
	"fmt"
)

const (
	maxProposals      = 1 << 16
	maxUpdateNodes    = 1 << 16
	maxPathSecrets    = 1 << 16
	confirmationTagLen = 32
)

// GroupContext is the RFC 9420 Section 5.2 subset used here for
// ciphersuite 2. Wire layout:
//
//	uint16 version (must be ProtocolVersion)
//	uint16 cipher_suite (must be Ciphersuite, i.e. 2)
//	opaque16 group_id
//	uint64 epoch
//	[32]byte tree_hash (fixed, no length header)
//	[32]byte confirmed_transcript_hash (fixed, no length header)
//	opaque16 extensions vector (each: uint16 type || opaque16 data)
type GroupContext struct {
	Version                 uint16
	CipherSuite             uint16
	GroupID                 []byte
	Epoch                   uint64
	TreeHash                [32]byte
	ConfirmedTranscriptHash [32]byte
	Extensions              []Extension
}

// Validate checks version, ciphersuite and group ID presence.
func (g *GroupContext) Validate() error {
	if g == nil {
		return errors.New("godave/mls: nil group context")
	}
	if g.Version != ProtocolVersion {
		return errors.New("godave/mls: unsupported group context version")
	}
	if g.CipherSuite != Ciphersuite {
		return errors.New("godave/mls: unsupported group context ciphersuite")
	}
	if len(g.GroupID) == 0 {
		return errors.New("godave/mls: empty group id")
	}
	return nil
}

// Encode serializes the group context.
func (g *GroupContext) Encode() ([]byte, error) {
	if err := g.Validate(); err != nil {
		return nil, err
	}
	w := NewWriter(64 + len(g.GroupID))
	w.WriteU16(g.Version)
	w.WriteU16(g.CipherSuite)
	if err := w.WriteOpaque(g.GroupID, Opaque16); err != nil {
		return nil, err
	}
	w.WriteU64(g.Epoch)
	w.WriteBytes(g.TreeHash[:])
	w.WriteBytes(g.ConfirmedTranscriptHash[:])
	if err := writeExtVec(w, g.Extensions); err != nil {
		return nil, err
	}
	if err := w.Err(); err != nil {
		return nil, err
	}
	return w.Bytes(), nil
}

// DecodeGroupContext parses one group context, returning bytes consumed.
// A trailing byte check is applied: the input must hold exactly one value.
func DecodeGroupContext(buf []byte) (GroupContext, int, error) {
	r := NewReader(buf)
	g, err := readGroupContext(r)
	if err != nil {
		return GroupContext{}, 0, err
	}
	if err := r.ExpectEnd(); err != nil {
		return GroupContext{}, 0, err
	}
	return g, r.Consumed(), nil
}

func readGroupContext(r *Reader) (GroupContext, error) {
	var g GroupContext
	v, err := r.ReadU16()
	if err != nil {
		return GroupContext{}, err
	}
	g.Version = v
	cs, err := r.ReadU16()
	if err != nil {
		return GroupContext{}, err
	}
	g.CipherSuite = cs
	gid, err := r.ReadOpaque(Opaque16)
	if err != nil {
		return GroupContext{}, err
	}
	g.GroupID = append([]byte(nil), gid...)
	epoch, err := r.ReadU64()
	if err != nil {
		return GroupContext{}, err
	}
	g.Epoch = epoch
	th, err := r.ReadBytes(32)
	if err != nil {
		return GroupContext{}, err
	}
	copy(g.TreeHash[:], th)
	cth, err := r.ReadBytes(32)
	if err != nil {
		return GroupContext{}, err
	}
	copy(g.ConfirmedTranscriptHash[:], cth)
	exts, err := readExtVec(r)
	if err != nil {
		return GroupContext{}, err
	}
	g.Extensions = exts
	if err := g.Validate(); err != nil {
		return GroupContext{}, err
	}
	return g, nil
}

func writeExtVec(w *Writer, exts []Extension) error {
	inner := NewWriter(16)
	for _, e := range exts {
		inner.WriteU16(e.Type)
		if err := inner.WriteOpaque(e.Data, Opaque16); err != nil {
			return err
		}
	}
	if err := inner.Err(); err != nil {
		return err
	}
	return w.WriteOpaque(inner.Bytes(), Opaque16)
}

func readExtVec(r *Reader) ([]Extension, error) {
	raw, err := r.ReadOpaque(Opaque16)
	if err != nil {
		return nil, err
	}
	inner := NewReader(raw)
	var out []Extension
	for inner.Remaining() > 0 {
		typ, err := inner.ReadU16()
		if err != nil {
			return nil, err
		}
		data, err := inner.ReadOpaque(Opaque16)
		if err != nil {
			return nil, err
		}
		out = append(out, Extension{Type: typ, Data: append([]byte(nil), data...)})
	}
	return out, nil
}

// ProposalRef is a reference (hash) of a proposal. Each ref is encoded
// as opaque with a 4-byte length header (Opaque32, "opaque32 varlen").
type ProposalRef []byte

// UpdatePath is the committer's new leaf plus the fresh parent nodes.
// UpdatePathNode is defined in tree.go; its wire encoding is defined
// here to keep all commit wire logic in one file:
//
//	opaque32 leaf_node bytes (LeafNode.Encode)
//	uint32 num_nodes
//	per node: uint32 node_index || opaque16 public_key ||
//	  uint32 num_secrets || per secret: opaque16 kem_output ||
//	  opaque16 ciphertext
type UpdatePath struct {
	Leaf  LeafNode
	Nodes []UpdatePathNode
}

// CommitBundle is the RFC 9420 Section 12.3 subset used here: an ordered
// list of proposal references plus the committer's TreeKEM update path.
// It complements the proposals-only ProposalCommit in proposal.go, which
// models the DAVE control-plane view without TreeKEM data. Wire layout:
//
//	uint32 num_proposals
//	for each: opaque32 proposal_ref (4-byte length prefix)
//	uint8 path_present (0/1, see EncodeOptional) || UpdatePath if present
type CommitBundle struct {
	Proposals []ProposalRef
	Path      *UpdatePath
}

// Validate checks proposal and path sizes.
func (c *CommitBundle) Validate() error {
	if c == nil {
		return errors.New("godave/mls: nil commit bundle")
	}
	if len(c.Proposals) > maxProposals {
		return fmt.Errorf("%w: %d proposals", ErrMalformed, len(c.Proposals))
	}
	if c.Path != nil && len(c.Path.Nodes) > maxUpdateNodes {
		return fmt.Errorf("%w: %d update path nodes", ErrMalformed, len(c.Path.Nodes))
	}
	return nil
}

// Encode serializes the commit bundle.
func (c *CommitBundle) Encode() ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	w := NewWriter(64)
	w.WriteU32(uint32(len(c.Proposals)))
	for _, p := range c.Proposals {
		if err := w.WriteOpaque(p, Opaque32); err != nil {
			return nil, err
		}
	}
	if c.Path == nil {
		w.WriteOptional(false, nil)
	} else {
		pb, err := c.Path.Encode()
		if err != nil {
			return nil, err
		}
		w.WriteOptional(true, pb)
	}
	if err := w.Err(); err != nil {
		return nil, err
	}
	return w.Bytes(), nil
}

// DecodeCommitBundle parses one commit bundle; the input must hold
// exactly one value.
func DecodeCommitBundle(buf []byte) (CommitBundle, int, error) {
	r := NewReader(buf)
	c, err := readCommitBundle(r)
	if err != nil {
		return CommitBundle{}, 0, err
	}
	if err := r.ExpectEnd(); err != nil {
		return CommitBundle{}, 0, err
	}
	return c, r.Consumed(), nil
}

func readCommitBundle(r *Reader) (CommitBundle, error) {
	var c CommitBundle
	n, err := r.ReadU32()
	if err != nil {
		return CommitBundle{}, err
	}
	if n > maxProposals {
		return CommitBundle{}, fmt.Errorf("%w: %d proposals", ErrMalformed, n)
	}
	for i := uint32(0); i < n; i++ {
		ref, err := r.ReadOpaque(Opaque32)
		if err != nil {
			return CommitBundle{}, err
		}
		c.Proposals = append(c.Proposals, append([]byte(nil), ref...))
	}
	present, err := r.ReadOptional()
	if err != nil {
		return CommitBundle{}, err
	}
	if present {
		p, err := readUpdatePath(r)
		if err != nil {
			return CommitBundle{}, err
		}
		c.Path = &p
	}
	if err := c.Validate(); err != nil {
		return CommitBundle{}, err
	}
	return c, nil
}

// Encode serializes the update path.
func (p *UpdatePath) Encode() ([]byte, error) {
	if p == nil {
		return nil, errors.New("godave/mls: nil update path")
	}
	if len(p.Nodes) > maxUpdateNodes {
		return nil, fmt.Errorf("%w: %d update path nodes", ErrMalformed, len(p.Nodes))
	}
	leafBytes, err := p.Leaf.Encode()
	if err != nil {
		return nil, err
	}
	w := NewWriter(len(leafBytes) + 64)
	if err := w.WriteOpaque(leafBytes, Opaque32); err != nil {
		return nil, err
	}
	w.WriteU32(uint32(len(p.Nodes)))
	for i := range p.Nodes {
		nb, err := p.Nodes[i].Encode()
		if err != nil {
			return nil, err
		}
		w.WriteBytes(nb)
	}
	if err := w.Err(); err != nil {
		return nil, err
	}
	return w.Bytes(), nil
}

// DecodeUpdatePath parses one update path; input must hold exactly one value.
func DecodeUpdatePath(buf []byte) (UpdatePath, int, error) {
	r := NewReader(buf)
	p, err := readUpdatePath(r)
	if err != nil {
		return UpdatePath{}, 0, err
	}
	if err := r.ExpectEnd(); err != nil {
		return UpdatePath{}, 0, err
	}
	return p, r.Consumed(), nil
}

func readUpdatePath(r *Reader) (UpdatePath, error) {
	var p UpdatePath
	leafBytes, err := r.ReadOpaque(Opaque32)
	if err != nil {
		return UpdatePath{}, err
	}
	leaf, used, err := DecodeLeafNode(leafBytes)
	if err != nil {
		return UpdatePath{}, err
	}
	if used != len(leafBytes) {
		return UpdatePath{}, fmt.Errorf("%w: trailing bytes in update path leaf", ErrMalformed)
	}
	p.Leaf = leaf
	n, err := r.ReadU32()
	if err != nil {
		return UpdatePath{}, err
	}
	if n > maxUpdateNodes {
		return UpdatePath{}, fmt.Errorf("%w: %d update path nodes", ErrMalformed, n)
	}
	for i := uint32(0); i < n; i++ {
		node, err := readUpdatePathNode(r)
		if err != nil {
			return UpdatePath{}, err
		}
		p.Nodes = append(p.Nodes, node)
	}
	return p, nil
}

// Encode serializes one update path node (UpdatePathNode is defined in
// tree.go).
func (n *UpdatePathNode) Encode() ([]byte, error) {
	if n == nil {
		return nil, errors.New("godave/mls: nil update path node")
	}
	if len(n.PublicKey) == 0 {
		return nil, errors.New("godave/mls: empty update path public key")
	}
	if len(n.EncryptedPathSecrets) == 0 {
		return nil, errors.New("godave/mls: update path node without secrets")
	}
	if len(n.EncryptedPathSecrets) > maxPathSecrets {
		return nil, fmt.Errorf("%w: %d path secrets", ErrMalformed, len(n.EncryptedPathSecrets))
	}
	w := NewWriter(128)
	w.WriteU32(n.NodeIndex)
	if err := w.WriteOpaque(n.PublicKey, Opaque16); err != nil {
		return nil, err
	}
	w.WriteU32(uint32(len(n.EncryptedPathSecrets)))
	for _, es := range n.EncryptedPathSecrets {
		eb, err := es.Encode()
		if err != nil {
			return nil, err
		}
		w.WriteBytes(eb)
	}
	if err := w.Err(); err != nil {
		return nil, err
	}
	return w.Bytes(), nil
}

func readUpdatePathNode(r *Reader) (UpdatePathNode, error) {
	var n UpdatePathNode
	idx, err := r.ReadU32()
	if err != nil {
		return UpdatePathNode{}, err
	}
	n.NodeIndex = idx
	pub, err := r.ReadOpaque(Opaque16)
	if err != nil {
		return UpdatePathNode{}, err
	}
	if len(pub) == 0 {
		return UpdatePathNode{}, fmt.Errorf("%w: empty update path public key", ErrMalformed)
	}
	n.PublicKey = append([]byte(nil), pub...)
	m, err := r.ReadU32()
	if err != nil {
		return UpdatePathNode{}, err
	}
	if m == 0 || m > maxPathSecrets {
		return UpdatePathNode{}, fmt.Errorf("%w: bad path secret count %d", ErrMalformed, m)
	}
	for i := uint32(0); i < m; i++ {
		es, err := readEncryptedPathSecret(r)
		if err != nil {
			return UpdatePathNode{}, err
		}
		n.EncryptedPathSecrets = append(n.EncryptedPathSecrets, es)
	}
	return n, nil
}

// Encode serializes one encrypted path secret (EncryptedPathSecret is
// defined in tree.go): opaque16 kem_output || opaque16 ciphertext.
func (e *EncryptedPathSecret) Encode() ([]byte, error) {
	if e == nil {
		return nil, errors.New("godave/mls: nil encrypted path secret")
	}
	if len(e.KemOutput) == 0 || len(e.Ciphertext) == 0 {
		return nil, errors.New("godave/mls: empty encrypted path secret")
	}
	w := NewWriter(len(e.KemOutput) + len(e.Ciphertext) + 4)
	if err := w.WriteOpaque(e.KemOutput, Opaque16); err != nil {
		return nil, err
	}
	if err := w.WriteOpaque(e.Ciphertext, Opaque16); err != nil {
		return nil, err
	}
	if err := w.Err(); err != nil {
		return nil, err
	}
	return w.Bytes(), nil
}

func readEncryptedPathSecret(r *Reader) (EncryptedPathSecret, error) {
	var e EncryptedPathSecret
	kem, err := r.ReadOpaque(Opaque16)
	if err != nil {
		return EncryptedPathSecret{}, err
	}
	ct, err := r.ReadOpaque(Opaque16)
	if err != nil {
		return EncryptedPathSecret{}, err
	}
	if len(kem) == 0 || len(ct) == 0 {
		return EncryptedPathSecret{}, fmt.Errorf("%w: empty encrypted path secret", ErrMalformed)
	}
	e.KemOutput = append([]byte(nil), kem...)
	e.Ciphertext = append([]byte(nil), ct...)
	return e, nil
}

// FramedCommit is the authenticated commit container subset used here
// (RFC 9420 Section 6.1, commit content type only). It complements the
// general FramedContent/AuthenticatedContent pair in proposal.go with a
// standalone commit-only form for the TreeKEM commit path. Wire layout
// of the to-be-signed bytes (TBS):
//
//	opaque16 group_id || uint64 epoch || uint32 sender (leaf index) ||
//	opaque16 authenticated_data || CommitBundle encoding (no signature)
//
// The full encoding appends opaque16 signature (raw 64-byte R||S).
// Standalone commit-only form for the TreeKEM commit path; not
// interchangeable with FramedContent (proposal.go), which carries a
// ProposalCommit payload.
type FramedCommit struct {
	GroupID           []byte
	Epoch             uint64
	Sender            uint32
	AuthenticatedData []byte
	Commit            CommitBundle
	Signature         []byte
}

// Validate checks group ID presence and the 64-byte signature.
func (f *FramedCommit) Validate() error {
	if f == nil {
		return errors.New("godave/mls: nil framed commit")
	}
	if len(f.GroupID) == 0 {
		return errors.New("godave/mls: empty framed commit group id")
	}
	if len(f.Signature) != SignatureSize {
		return errors.New("godave/mls: framed commit signature must be 64 bytes")
	}
	return f.Commit.Validate()
}

// TBS returns the FramedContentTBS bytes covered by the signature.
func (f *FramedCommit) TBS() ([]byte, error) {
	if f == nil {
		return nil, errors.New("godave/mls: nil framed commit")
	}
	if len(f.GroupID) == 0 {
		return nil, errors.New("godave/mls: empty framed commit group id")
	}
	if err := f.Commit.Validate(); err != nil {
		return nil, err
	}
	commitBytes, err := f.Commit.Encode()
	if err != nil {
		return nil, err
	}
	w := NewWriter(len(f.GroupID) + len(commitBytes) + 32)
	if err := w.WriteOpaque(f.GroupID, Opaque16); err != nil {
		return nil, err
	}
	w.WriteU64(f.Epoch)
	w.WriteU32(f.Sender)
	if err := w.WriteOpaque(f.AuthenticatedData, Opaque16); err != nil {
		return nil, err
	}
	w.WriteBytes(commitBytes)
	if err := w.Err(); err != nil {
		return nil, err
	}
	return w.Bytes(), nil
}

// Encode serializes the framed commit including the signature.
func (f *FramedCommit) Encode() ([]byte, error) {
	if err := f.Validate(); err != nil {
		return nil, err
	}
	tbs, err := f.TBS()
	if err != nil {
		return nil, err
	}
	w := NewWriter(len(tbs) + 66)
	w.WriteBytes(tbs)
	if err := w.WriteOpaque(f.Signature, Opaque16); err != nil {
		return nil, err
	}
	if err := w.Err(); err != nil {
		return nil, err
	}
	return w.Bytes(), nil
}

// DecodeFramedCommit parses one framed commit; input must hold exactly
// one value.
func DecodeFramedCommit(buf []byte) (FramedCommit, int, error) {
	r := NewReader(buf)
	var f FramedCommit
	gid, err := r.ReadOpaque(Opaque16)
	if err != nil {
		return FramedCommit{}, 0, err
	}
	f.GroupID = append([]byte(nil), gid...)
	if f.Epoch, err = r.ReadU64(); err != nil {
		return FramedCommit{}, 0, err
	}
	if f.Sender, err = r.ReadU32(); err != nil {
		return FramedCommit{}, 0, err
	}
	aad, err := r.ReadOpaque(Opaque16)
	if err != nil {
		return FramedCommit{}, 0, err
	}
	f.AuthenticatedData = append([]byte(nil), aad...)
	if f.Commit, err = readCommitBundle(r); err != nil {
		return FramedCommit{}, 0, err
	}
	sig, err := r.ReadOpaque(Opaque16)
	if err != nil {
		return FramedCommit{}, 0, err
	}
	f.Signature = append([]byte(nil), sig...)
	if err := r.ExpectEnd(); err != nil {
		return FramedCommit{}, 0, err
	}
	if err := f.Validate(); err != nil {
		return FramedCommit{}, 0, err
	}
	return f, r.Consumed(), nil
}

// Sign computes FramedContentTBS and signs it with priv. The digest is
// SHA256 over opaque16("MLS 1.0 FramedContentTBS") || TBS per RFC 9420
// Section 6.1, reusing the leaf.go pattern; the raw 64-byte R||S
// signature is stored.
func (f *FramedCommit) Sign(priv *ecdsa.PrivateKey) error {
	if f == nil {
		return errors.New("godave/mls: nil framed commit")
	}
	if priv == nil {
		return errors.New("godave/mls: nil signer")
	}
	tbs, err := f.TBS()
	if err != nil {
		return err
	}
	d := leafDigest("FramedContentTBS", tbs)
	sig, err := leafSignRaw(priv, d[:])
	if err != nil {
		return err
	}
	f.Signature = sig
	return nil
}

// Verify re-computes FramedContentTBS and verifies the stored signature
// against the 65-byte uncompressed P-256 public key pubKey.
func (f *FramedCommit) Verify(pubKey []byte) error {
	if f == nil {
		return errors.New("godave/mls: nil framed commit")
	}
	if len(f.Signature) != SignatureSize {
		return errors.New("godave/mls: framed commit signature must be 64 bytes")
	}
	tbs, err := f.TBS()
	if err != nil {
		return err
	}
	pub, err := leafParseP256Pub(pubKey)
	if err != nil {
		return err
	}
	d := leafDigest("FramedContentTBS", tbs)
	return leafVerifyRaw(pub, d[:], f.Signature)
}

// ComputeConfirmationTag returns the RFC 9420 Section 8.5 confirmation
// tag: HMAC-SHA256 over confirmed_transcript_hash keyed with the epoch
// confirmation_key. It delegates to ComputeEpochAuthenticator, which is
// exactly that MAC.
func ComputeConfirmationTag(confirmationKey, confirmedTranscriptHash []byte) ([]byte, error) {
	return ComputeEpochAuthenticator(confirmationKey, confirmedTranscriptHash)
}

// VerifyConfirmationTag recomputes the tag and compares it against want,
// which must be confirmationTagLen bytes.
func VerifyConfirmationTag(confirmationKey, confirmedTranscriptHash, want []byte) error {
	if len(want) != confirmationTagLen {
		return errors.New("godave/mls: bad confirmation tag length")
	}
	got, err := ComputeConfirmationTag(confirmationKey, confirmedTranscriptHash)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, want) {
		return errors.New("godave/mls: confirmation tag mismatch")
	}
	return nil
}
