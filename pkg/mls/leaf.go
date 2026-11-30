package mls

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"math/big"
)

// LeafNode / KeyPackage subset of RFC 9420 (Sections 5-7, 10) for the
// Discord DAVE MLS stack. Ciphersuite 2
// (MLS_128_DHKEMP256_AES128GCM_SHA256_P256) only. Wire encoding uses the
// RFC 8446 TLS presentation language: fixed integers are big-endian,
// variable-length vectors are prefixed with a 2-byte byte length
// (opaque<V>). This file is self-contained: it uses leaf-prefixed local
// helpers so it does not depend on tls.go, which may be added separately.
const (
	Ciphersuite                                   uint16 = 2
	CiphersuiteMLS128DHKEMP256AES128GCMSHA256P256 uint16 = 2
	ProtocolVersion                               uint16 = 1
	CredentialTypeBasic                           uint16 = 1
	ExtensionTypeApplicationID                    uint16 = 1
	LeafNodeSourceReserved                        uint8  = 0
	LeafNodeSourceKeyPackage                      uint8  = 1
	LeafNodeSourceUpdate                          uint8  = 2
	LeafNodeSourceCommit                          uint8  = 3
	SignatureKeySize                                     = 65
	InitKeySize                                          = 65
	SignatureSize                                        = 64
	IdentitySize                                         = 8
)

// Credential is an RFC 9420 basic credential. Identity holds an 8-byte
// big-endian Discord snowflake.
type Credential struct {
	Type     uint16
	Identity []byte
}

// Capabilities is the RFC 9420 LeafNode capabilities vector set.
type Capabilities struct {
	Ciphersuites []uint16
	Extensions   []uint16
	Proposals    []uint16
	Credentials  []uint16
}

// Lifetime is the RFC 9420 validity interval in seconds.
type Lifetime struct {
	NotBefore uint64
	NotAfter  uint64
}

// Extension is a single RFC 9420 extension (type + opaque data).
type Extension struct {
	Type uint16
	Data []byte
}

// LeafNode is the RFC 9420 Section 7 subset used here: signature key
// (65-byte uncompressed P-256), credential, capabilities, lifetime,
// extensions, raw 64-byte R||S signature, and the leaf node source.
// The HPKE encryption key is managed by the TreeKEM layer, not here.
type LeafNode struct {
	SignatureKey []byte
	Credential   Credential
	Capabilities Capabilities
	Lifetime     Lifetime
	Extensions   []Extension
	Signature    []byte
	Source       uint8
}

// KeyPackage is the RFC 9420 Section 10 subset: version, ciphersuite,
// HPKE init key (65-byte uncompressed P-256), leaf node, extensions,
// raw 64-byte R||S signature, plus a DAVE-local trailing GroupID
// (opaque<V>; absent on decode means empty) for join routing.
type KeyPackage struct {
	Version     uint16
	CipherSuite uint16
	InitKey     []byte
	LeafNode    LeafNode
	Extensions  []Extension
	Signature   []byte
	GroupID     []byte
}

// NewBasicCredential builds a basic credential for a snowflake user ID.
func NewBasicCredential(snowflake uint64) Credential {
	var id [8]byte
	binary.BigEndian.PutUint64(id[:], snowflake)
	return Credential{Type: CredentialTypeBasic, Identity: append([]byte(nil), id[:]...)}
}

// Snowflake returns the user ID carried by a basic credential.
func (c Credential) Snowflake() (uint64, error) {
	if c.Type != CredentialTypeBasic {
		return 0, errors.New("godave/mls: unsupported credential type")
	}
	if len(c.Identity) != IdentitySize {
		return 0, errors.New("godave/mls: basic credential identity must be 8 bytes")
	}
	return binary.BigEndian.Uint64(c.Identity), nil
}

// Validate checks the credential type and identity length.
func (c Credential) Validate() error {
	if c.Type != CredentialTypeBasic {
		return errors.New("godave/mls: unsupported credential type")
	}
	if len(c.Identity) != IdentitySize {
		return errors.New("godave/mls: basic credential identity must be 8 bytes")
	}
	return nil
}

// Encode serializes the credential: u16 type || opaque<V> identity.
func (c Credential) Encode() ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	out := make([]byte, 0, 4+len(c.Identity))
	out = binary.BigEndian.AppendUint16(out, c.Type)
	return leafAppendOpaque16(out, c.Identity)
}

// DecodeCredential parses one credential and reports bytes consumed.
func DecodeCredential(buf []byte) (Credential, int, error) {
	var c Credential
	if len(buf) < 2 {
		return c, 0, ErrTruncated
	}
	c.Type = binary.BigEndian.Uint16(buf)
	id, next, err := leafReadOpaque16(buf, 2)
	if err != nil {
		return Credential{}, 0, err
	}
	c.Identity = append([]byte(nil), id...)
	if err := c.Validate(); err != nil {
		return Credential{}, 0, err
	}
	return c, next, nil
}

// DefaultCapabilities returns capabilities listing ciphersuite 2 and the
// basic credential type with no extensions or proposals.
func DefaultCapabilities() Capabilities {
	return Capabilities{
		Ciphersuites: []uint16{Ciphersuite},
		Extensions:   []uint16{},
		Proposals:    []uint16{},
		Credentials:  []uint16{CredentialTypeBasic},
	}
}

// Validate requires the capabilities to list ciphersuite 2 and the
// basic credential type.
func (c Capabilities) Validate() error {
	if !leafContainsU16(c.Ciphersuites, Ciphersuite) {
		return errors.New("godave/mls: capabilities must list ciphersuite 2")
	}
	if !leafContainsU16(c.Credentials, CredentialTypeBasic) {
		return errors.New("godave/mls: capabilities must list basic credential")
	}
	return nil
}

// Encode serializes the four uint16 vectors.
func (c Capabilities) Encode() ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	out := make([]byte, 0, 16)
	var err error
	lists := [][]uint16{c.Ciphersuites, c.Extensions, c.Proposals, c.Credentials}
	for _, l := range lists {
		if out, err = leafAppendVecU16(out, l); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// DecodeCapabilities parses one capabilities block, returning bytes consumed.
func DecodeCapabilities(buf []byte) (Capabilities, int, error) {
	var c Capabilities
	off := 0
	for i := 0; i < 4; i++ {
		v, next, err := leafReadVecU16(buf, off)
		if err != nil {
			return Capabilities{}, 0, err
		}
		off = next
		switch i {
		case 0:
			c.Ciphersuites = v
		case 1:
			c.Extensions = v
		case 2:
			c.Proposals = v
		case 3:
			c.Credentials = v
		}
	}
	if err := c.Validate(); err != nil {
		return Capabilities{}, 0, err
	}
	return c, off, nil
}

// Validate requires NotBefore <= NotAfter.
func (l Lifetime) Validate() error {
	if l.NotBefore > l.NotAfter {
		return errors.New("godave/mls: lifetime not_before after not_after")
	}
	return nil
}

// Encode serializes the lifetime as u64 || u64.
func (l Lifetime) Encode() []byte {
	out := make([]byte, 0, 16)
	out = binary.BigEndian.AppendUint64(out, l.NotBefore)
	out = binary.BigEndian.AppendUint64(out, l.NotAfter)
	return out
}

// DecodeLifetime parses 16 bytes into a lifetime.
func DecodeLifetime(buf []byte) (Lifetime, int, error) {
	var l Lifetime
	if len(buf) < 16 {
		return l, 0, ErrTruncated
	}
	l.NotBefore = binary.BigEndian.Uint64(buf)
	l.NotAfter = binary.BigEndian.Uint64(buf[8:])
	if err := l.Validate(); err != nil {
		return Lifetime{}, 0, err
	}
	return l, 16, nil
}

// NewLeafNode builds an unsigned key-package-source leaf node.
func NewLeafNode(sigKey []byte, cred Credential, caps Capabilities, lt Lifetime) LeafNode {
	return LeafNode{
		SignatureKey: append([]byte(nil), sigKey...),
		Credential:   cred,
		Capabilities: caps,
		Lifetime:     lt,
		Source:       LeafNodeSourceKeyPackage,
	}
}

func (n *LeafNode) validateSource() error {
	switch n.Source {
	case LeafNodeSourceReserved, LeafNodeSourceKeyPackage, LeafNodeSourceUpdate, LeafNodeSourceCommit:
		return nil
	}
	return errors.New("godave/mls: unknown leaf node source")
}

func (n *LeafNode) validateFields() error {
	if n == nil {
		return errors.New("godave/mls: nil leaf node")
	}
	if err := leafValidateP256Point(n.SignatureKey, "signature key"); err != nil {
		return err
	}
	if err := n.Credential.Validate(); err != nil {
		return err
	}
	if err := n.Capabilities.Validate(); err != nil {
		return err
	}
	return n.Lifetime.Validate()
}

// Validate checks source, fields, and the presence of a 64-byte signature.
func (n *LeafNode) Validate() error {
	if err := n.validateFields(); err != nil {
		return err
	}
	if err := n.validateSource(); err != nil {
		return err
	}
	if len(n.Signature) != SignatureSize {
		return errors.New("godave/mls: leaf signature must be 64 bytes")
	}
	return nil
}

// TBS returns the LeafNodeTBS bytes per RFC 9420 Section 7.2:
// ciphersuite || signature_key || credential || capabilities ||
// lifetime || extensions || leaf_node_source.
func (n *LeafNode) TBS() ([]byte, error) {
	if err := n.validateFields(); err != nil {
		return nil, err
	}
	if err := n.validateSource(); err != nil {
		return nil, err
	}
	out := make([]byte, 0, 256)
	out = binary.BigEndian.AppendUint16(out, Ciphersuite)
	var err error
	if out, err = leafAppendOpaque16(out, n.SignatureKey); err != nil {
		return nil, err
	}
	var b []byte
	if b, err = n.Credential.Encode(); err != nil {
		return nil, err
	}
	out = append(out, b...)
	if b, err = n.Capabilities.Encode(); err != nil {
		return nil, err
	}
	out = append(out, b...)
	out = append(out, n.Lifetime.Encode()...)
	if out, err = leafAppendExtensions(out, n.Extensions); err != nil {
		return nil, err
	}
	return append(out, n.Source), nil
}

// Encode serializes the full leaf node including the signature.
func (n *LeafNode) Encode() ([]byte, error) {
	if err := n.Validate(); err != nil {
		return nil, err
	}
	out := make([]byte, 0, 256)
	var err error
	if out, err = leafAppendOpaque16(out, n.SignatureKey); err != nil {
		return nil, err
	}
	var b []byte
	if b, err = n.Credential.Encode(); err != nil {
		return nil, err
	}
	out = append(out, b...)
	if b, err = n.Capabilities.Encode(); err != nil {
		return nil, err
	}
	out = append(out, b...)
	out = append(out, n.Lifetime.Encode()...)
	if out, err = leafAppendExtensions(out, n.Extensions); err != nil {
		return nil, err
	}
	if out, err = leafAppendOpaque16(out, n.Signature); err != nil {
		return nil, err
	}
	return append(out, n.Source), nil
}

// DecodeLeafNode parses one leaf node, returning bytes consumed.
func DecodeLeafNode(buf []byte) (LeafNode, int, error) {
	var n LeafNode
	sigkey, off, err := leafReadOpaque16(buf, 0)
	if err != nil {
		return LeafNode{}, 0, err
	}
	n.SignatureKey = append([]byte(nil), sigkey...)
	cred, used, err := DecodeCredential(buf[off:])
	if err != nil {
		return LeafNode{}, 0, err
	}
	n.Credential = cred
	off += used
	caps, used, err := DecodeCapabilities(buf[off:])
	if err != nil {
		return LeafNode{}, 0, err
	}
	n.Capabilities = caps
	off += used
	lt, used, err := DecodeLifetime(buf[off:])
	if err != nil {
		return LeafNode{}, 0, err
	}
	n.Lifetime = lt
	off += used
	exts, next, err := leafReadExtensions(buf, off)
	if err != nil {
		return LeafNode{}, 0, err
	}
	n.Extensions = exts
	off = next
	sig, next, err := leafReadOpaque16(buf, off)
	if err != nil {
		return LeafNode{}, 0, err
	}
	n.Signature = append([]byte(nil), sig...)
	off = next
	if off+1 > len(buf) {
		return LeafNode{}, 0, ErrTruncated
	}
	n.Source = buf[off]
	off++
	if err := n.Validate(); err != nil {
		return LeafNode{}, 0, err
	}
	return n, off, nil
}

// Sign computes the LeafNodeTBS and signs it with priv, which must match
// the node's signature key. The raw 64-byte R||S signature is stored.
func (n *LeafNode) Sign(priv *ecdsa.PrivateKey) error {
	if n == nil {
		return errors.New("godave/mls: nil leaf node")
	}
	if err := leafCheckSigner(n.SignatureKey, priv); err != nil {
		return err
	}
	tbs, err := n.TBS()
	if err != nil {
		return err
	}
	d := leafDigest("LeafNodeTBS", tbs)
	sig, err := leafSignRaw(priv, d[:])
	if err != nil {
		return err
	}
	n.Signature = sig
	return nil
}

// Verify re-computes the LeafNodeTBS and verifies the stored signature
// against the node's signature key.
func (n *LeafNode) Verify() error {
	if n == nil {
		return errors.New("godave/mls: nil leaf node")
	}
	tbs, err := n.TBS()
	if err != nil {
		return err
	}
	pub, err := leafParseP256Pub(n.SignatureKey)
	if err != nil {
		return err
	}
	d := leafDigest("LeafNodeTBS", tbs)
	return leafVerifyRaw(pub, d[:], n.Signature)
}

// NewKeyPackage builds an unsigned key package for the given init key,
// signed leaf node, and optional group ID.
func NewKeyPackage(initKey []byte, leaf LeafNode, groupID []byte) KeyPackage {
	return KeyPackage{
		Version:     ProtocolVersion,
		CipherSuite: Ciphersuite,
		InitKey:     append([]byte(nil), initKey...),
		LeafNode:    leaf,
		GroupID:     append([]byte(nil), groupID...),
	}
}

// Validate checks version, ciphersuite, init key, leaf node, and the
// presence of a 64-byte signature.
func (k *KeyPackage) Validate() error {
	if k == nil {
		return errors.New("godave/mls: nil key package")
	}
	if k.Version != ProtocolVersion {
		return errors.New("godave/mls: unsupported key package version")
	}
	if k.CipherSuite != Ciphersuite {
		return errors.New("godave/mls: unsupported key package ciphersuite")
	}
	if err := leafValidateP256Point(k.InitKey, "init key"); err != nil {
		return err
	}
	if err := k.LeafNode.Validate(); err != nil {
		return err
	}
	if len(k.Signature) != SignatureSize {
		return errors.New("godave/mls: key package signature must be 64 bytes")
	}
	return nil
}

// TBS returns the KeyPackageTBS bytes per RFC 9420 Section 10:
// version || ciphersuite || init_key || leaf_node || extensions.
// GroupID and the outer signature are not covered, matching the RFC.
func (k *KeyPackage) TBS() ([]byte, error) {
	if k == nil {
		return nil, errors.New("godave/mls: nil key package")
	}
	if k.Version != ProtocolVersion {
		return nil, errors.New("godave/mls: unsupported key package version")
	}
	if k.CipherSuite != Ciphersuite {
		return nil, errors.New("godave/mls: unsupported key package ciphersuite")
	}
	if err := leafValidateP256Point(k.InitKey, "init key"); err != nil {
		return nil, err
	}
	leafBytes, err := k.LeafNode.Encode()
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, 512)
	out = binary.BigEndian.AppendUint16(out, k.Version)
	out = binary.BigEndian.AppendUint16(out, k.CipherSuite)
	if out, err = leafAppendOpaque16(out, k.InitKey); err != nil {
		return nil, err
	}
	out = append(out, leafBytes...)
	return leafAppendExtensions(out, k.Extensions)
}

// Encode serializes the key package: TBS || signature || group ID.
func (k *KeyPackage) Encode() ([]byte, error) {
	tbs, err := k.TBS()
	if err != nil {
		return nil, err
	}
	if len(k.Signature) != SignatureSize {
		return nil, errors.New("godave/mls: key package signature must be 64 bytes")
	}
	if tbs, err = leafAppendOpaque16(tbs, k.Signature); err != nil {
		return nil, err
	}
	return leafAppendOpaque16(tbs, k.GroupID)
}

// DecodeKeyPackage parses one key package, returning bytes consumed. A
// missing trailing group ID field decodes as empty for compatibility
// with strict RFC 9420 encodings.
func DecodeKeyPackage(buf []byte) (KeyPackage, int, error) {
	var k KeyPackage
	if len(buf) < 4 {
		return k, 0, ErrTruncated
	}
	k.Version = binary.BigEndian.Uint16(buf)
	k.CipherSuite = binary.BigEndian.Uint16(buf[2:])
	initKey, off, err := leafReadOpaque16(buf, 4)
	if err != nil {
		return KeyPackage{}, 0, err
	}
	k.InitKey = append([]byte(nil), initKey...)
	leaf, used, err := DecodeLeafNode(buf[off:])
	if err != nil {
		return KeyPackage{}, 0, err
	}
	k.LeafNode = leaf
	off += used
	exts, next, err := leafReadExtensions(buf, off)
	if err != nil {
		return KeyPackage{}, 0, err
	}
	k.Extensions = exts
	off = next
	sig, next, err := leafReadOpaque16(buf, off)
	if err != nil {
		return KeyPackage{}, 0, err
	}
	k.Signature = append([]byte(nil), sig...)
	off = next
	if off < len(buf) {
		gid, next, err := leafReadOpaque16(buf, off)
		if err != nil {
			return KeyPackage{}, 0, err
		}
		k.GroupID = append([]byte(nil), gid...)
		off = next
	}
	if off != len(buf) {
		return KeyPackage{}, 0, errors.New("godave/mls: trailing bytes in key package")
	}
	if err := k.Validate(); err != nil {
		return KeyPackage{}, 0, err
	}
	return k, off, nil
}

// Sign computes the KeyPackageTBS and signs it with priv, which must
// match the leaf node's signature key.
func (k *KeyPackage) Sign(priv *ecdsa.PrivateKey) error {
	if k == nil {
		return errors.New("godave/mls: nil key package")
	}
	if err := leafCheckSigner(k.LeafNode.SignatureKey, priv); err != nil {
		return err
	}
	tbs, err := k.TBS()
	if err != nil {
		return err
	}
	d := leafDigest("KeyPackageTBS", tbs)
	sig, err := leafSignRaw(priv, d[:])
	if err != nil {
		return err
	}
	k.Signature = sig
	return nil
}

// Verify re-computes the KeyPackageTBS and verifies the outer signature
// against the leaf node's signature key.
func (k *KeyPackage) Verify() error {
	if k == nil {
		return errors.New("godave/mls: nil key package")
	}
	tbs, err := k.TBS()
	if err != nil {
		return err
	}
	pub, err := leafParseP256Pub(k.LeafNode.SignatureKey)
	if err != nil {
		return err
	}
	d := leafDigest("KeyPackageTBS", tbs)
	return leafVerifyRaw(pub, d[:], k.Signature)
}

func leafContainsU16(list []uint16, v uint16) bool {
	for _, e := range list {
		if e == v {
			return true
		}
	}
	return false
}

func leafAppendOpaque16(dst, v []byte) ([]byte, error) {
	if len(v) > 0xffff {
		return nil, errors.New("godave/mls: opaque value too large")
	}
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(v)))
	return append(dst, v...), nil
}

func leafAppendVecU16(dst []byte, elems []uint16) ([]byte, error) {
	if len(elems) > 0x7fff {
		return nil, errors.New("godave/mls: vector too large")
	}
	dst = binary.BigEndian.AppendUint16(dst, uint16(2*len(elems)))
	for _, e := range elems {
		dst = binary.BigEndian.AppendUint16(dst, e)
	}
	return dst, nil
}

func leafAppendExtensions(dst []byte, exts []Extension) ([]byte, error) {
	inner := make([]byte, 0)
	for _, e := range exts {
		inner = binary.BigEndian.AppendUint16(inner, e.Type)
		var err error
		if inner, err = leafAppendOpaque16(inner, e.Data); err != nil {
			return nil, err
		}
	}
	return leafAppendOpaque16(dst, inner)
}

func leafReadOpaque16(buf []byte, off int) ([]byte, int, error) {
	if off < 0 || len(buf)-off < 2 {
		return nil, 0, ErrTruncated
	}
	n := int(binary.BigEndian.Uint16(buf[off:]))
	off += 2
	if len(buf)-off < n {
		return nil, 0, ErrTruncated
	}
	return buf[off : off+n], off + n, nil
}

func leafReadVecU16(buf []byte, off int) ([]uint16, int, error) {
	raw, next, err := leafReadOpaque16(buf, off)
	if err != nil {
		return nil, 0, err
	}
	if len(raw)%2 != 0 {
		return nil, 0, errors.New("godave/mls: odd-length uint16 vector")
	}
	out := make([]uint16, 0, len(raw)/2)
	for i := 0; i < len(raw); i += 2 {
		out = append(out, binary.BigEndian.Uint16(raw[i:]))
	}
	return out, next, nil
}

func leafReadExtensions(buf []byte, off int) ([]Extension, int, error) {
	raw, next, err := leafReadOpaque16(buf, off)
	if err != nil {
		return nil, 0, err
	}
	var out []Extension
	for i := 0; i < len(raw); {
		if len(raw)-i < 4 {
			return nil, 0, ErrTruncated
		}
		typ := binary.BigEndian.Uint16(raw[i:])
		n := int(binary.BigEndian.Uint16(raw[i+2:]))
		i += 4
		if len(raw)-i < n {
			return nil, 0, ErrTruncated
		}
		out = append(out, Extension{Type: typ, Data: append([]byte(nil), raw[i:i+n]...)})
		i += n
	}
	return out, next, nil
}

func leafValidateP256Point(raw []byte, what string) error {
	if len(raw) != SignatureKeySize {
		return errors.New("godave/mls: " + what + " must be 65 bytes")
	}
	if raw[0] != 4 {
		return errors.New("godave/mls: " + what + " must be uncompressed P-256")
	}
	if _, err := leafParseP256Pub(raw); err != nil {
		return err
	}
	if _, err := ecdh.P256().NewPublicKey(raw); err != nil {
		return errors.New("godave/mls: " + what + " is not a valid P-256 point")
	}
	return nil
}

// ValidateP256Point checks that pub is a valid uncompressed P-256 public
// key: 65 bytes, 0x04 prefix, on-curve point. Peer-supplied keys (update
// paths, parent keys, snapshots, external senders) must pass this before
// use; malformed points are rejected fail-closed.
func ValidateP256Point(pub []byte) error {
	return leafValidateP256Point(pub, "P-256 public key")
}

func leafParseP256Pub(raw []byte) (*ecdsa.PublicKey, error) {
	x, y := elliptic.Unmarshal(elliptic.P256(), raw)
	if x == nil {
		return nil, errors.New("godave/mls: invalid P-256 public key")
	}
	return &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, nil
}

func leafCheckSigner(pubBytes []byte, priv *ecdsa.PrivateKey) error {
	if priv == nil {
		return errors.New("godave/mls: nil signer")
	}
	if priv.Curve != elliptic.P256() {
		return errors.New("godave/mls: signer must be P-256")
	}
	ours := elliptic.Marshal(elliptic.P256(), priv.X, priv.Y)
	if !bytes.Equal(ours, pubBytes) {
		return errors.New("godave/mls: signer does not match signature key")
	}
	return nil
}

// leafDigest builds the RFC 9420 SignContent digest: SHA256 over
// opaque<V>("MLS 1.0 " + label) || content, signed with ECDSA P-256.
func leafDigest(label string, content []byte) [32]byte {
	prefix := "MLS 1.0 " + label
	buf := make([]byte, 0, 2+len(prefix)+len(content))
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(prefix)))
	buf = append(buf, prefix...)
	buf = append(buf, content...)
	return sha256.Sum256(buf)
}

type leafASN1Sig struct {
	R, S *big.Int
}

func leafSignRaw(priv *ecdsa.PrivateKey, digest []byte) ([]byte, error) {
	der, err := priv.Sign(rand.Reader, digest, nil)
	if err != nil {
		return nil, err
	}
	var rs leafASN1Sig
	if _, err := asn1.Unmarshal(der, &rs); err != nil {
		return nil, err
	}
	out := make([]byte, SignatureSize)
	rb := rs.R.Bytes()
	sb := rs.S.Bytes()
	if len(rb) > 32 || len(sb) > 32 {
		return nil, errors.New("godave/mls: ecdsa component out of range")
	}
	copy(out[32-len(rb):32], rb)
	copy(out[64-len(sb):], sb)
	return out, nil
}

func leafVerifyRaw(pub *ecdsa.PublicKey, digest, sig []byte) error {
	if len(sig) != SignatureSize {
		return errors.New("godave/mls: bad signature length")
	}
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(pub, digest, r, s) {
		return errors.New("godave/mls: signature verification failed")
	}
	return nil
}
