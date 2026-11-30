package mls

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/brzb0/godave/pkg/hpke"
)

const (
	joinerSecretLen   = 32
	pathSecretLen     = 32
	newMemberIDLen    = 16
	hpkeEncLen        = 65
	maxWelcomeSecrets = 1 << 16
	maxGroupInfoLen   = 1 << 20
)

// GroupSecrets is the per-joiner secret bundle (RFC 9420 Section 12.4
// subset). Wire layout:
//
//	[32]byte joiner_secret (fixed, no header)
//	uint8 path_present (0/1) || [32]byte path_secret if present
//	opaque16 psks (opaque blob; empty in this DAVE profile, which uses
//	no PSKs)
//
// Each new member receives these HPKE-encrypted with the GroupInfo TBS
// as the HPKE info string (see EncryptGroupSecrets).
type GroupSecrets struct {
	JoinerSecret []byte
	PathSecret   []byte
	PSKs         []byte
}

// Validate checks secret lengths: joiner must be 32 bytes, path empty
// or 32 bytes.
func (s *GroupSecrets) Validate() error {
	if s == nil {
		return errors.New("godave/mls: nil group secrets")
	}
	if len(s.JoinerSecret) != joinerSecretLen {
		return errors.New("godave/mls: joiner secret must be 32 bytes")
	}
	if len(s.PathSecret) != 0 && len(s.PathSecret) != pathSecretLen {
		return errors.New("godave/mls: path secret must be empty or 32 bytes")
	}
	return nil
}

// Encode serializes the group secrets.
func (s *GroupSecrets) Encode() ([]byte, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	w := NewWriter(joinerSecretLen + pathSecretLen + len(s.PSKs) + 8)
	w.WriteBytes(s.JoinerSecret)
	if len(s.PathSecret) == 0 {
		w.WriteOptional(false, nil)
	} else {
		w.WriteOptional(true, s.PathSecret)
	}
	if err := w.WriteOpaque(s.PSKs, Opaque16); err != nil {
		return nil, err
	}
	if err := w.Err(); err != nil {
		return nil, err
	}
	return w.Bytes(), nil
}

// DecodeGroupSecrets parses one group secrets value; the input must
// hold exactly one value.
func DecodeGroupSecrets(buf []byte) (GroupSecrets, int, error) {
	r := NewReader(buf)
	s, err := readGroupSecrets(r)
	if err != nil {
		return GroupSecrets{}, 0, err
	}
	if err := r.ExpectEnd(); err != nil {
		return GroupSecrets{}, 0, err
	}
	return s, r.Consumed(), nil
}

func readGroupSecrets(r *Reader) (GroupSecrets, error) {
	var s GroupSecrets
	joiner, err := r.ReadBytes(joinerSecretLen)
	if err != nil {
		return GroupSecrets{}, err
	}
	s.JoinerSecret = append([]byte(nil), joiner...)
	present, err := r.ReadOptional()
	if err != nil {
		return GroupSecrets{}, err
	}
	if present {
		ps, err := r.ReadBytes(pathSecretLen)
		if err != nil {
			return GroupSecrets{}, err
		}
		s.PathSecret = append([]byte(nil), ps...)
	}
	psks, err := r.ReadOpaque(Opaque16)
	if err != nil {
		return GroupSecrets{}, err
	}
	s.PSKs = append([]byte(nil), psks...)
	if err := s.Validate(); err != nil {
		return GroupSecrets{}, err
	}
	return s, nil
}

// NewMemberID derives the 16-byte new_member identifier from the raw
// KeyPackage bytes: SHA256(key_package)[0:16]. KeyPackageRef hashing is
// simplified to this document-local rule so Welcome can route secrets
// without a full KeyPackageRef implementation.
func NewMemberID(keyPackageBytes []byte) []byte {
	h := sha256.Sum256(keyPackageBytes)
	return append([]byte(nil), h[:newMemberIDLen]...)
}

// EncryptedGroupSecrets is one HPKE-encrypted GroupSecrets bundle
// (RFC 9420 Section 12.4 subset). Wire layout:
//
//	opaque16 new_member (16 bytes, see NewMemberID)
//	opaque16 sealed_blob = enc (65-byte uncompressed P-256 HPKE kem
//	output) || HPKE ciphertext of the encoded GroupSecrets
//
// The 65/remaining split is fixed because ciphersuite 2 uses
// uncompressed P-256 ephemeral keys.
type EncryptedGroupSecrets struct {
	NewMember  []byte
	Enc        []byte
	Ciphertext []byte
}

// Validate checks field lengths.
func (e *EncryptedGroupSecrets) Validate() error {
	if e == nil {
		return errors.New("godave/mls: nil encrypted group secrets")
	}
	if len(e.NewMember) != newMemberIDLen {
		return errors.New("godave/mls: new member id must be 16 bytes")
	}
	if len(e.Enc) != hpkeEncLen {
		return errors.New("godave/mls: HPKE enc must be 65 bytes")
	}
	if len(e.Ciphertext) == 0 {
		return errors.New("godave/mls: empty group secrets ciphertext")
	}
	return nil
}

// Encode serializes the encrypted group secrets.
func (e *EncryptedGroupSecrets) Encode() ([]byte, error) {
	if err := e.Validate(); err != nil {
		return nil, err
	}
	blob := make([]byte, 0, len(e.Enc)+len(e.Ciphertext))
	blob = append(blob, e.Enc...)
	blob = append(blob, e.Ciphertext...)
	w := NewWriter(len(e.NewMember) + len(blob) + 4)
	if err := w.WriteOpaque(e.NewMember, Opaque16); err != nil {
		return nil, err
	}
	if err := w.WriteOpaque(blob, Opaque16); err != nil {
		return nil, err
	}
	if err := w.Err(); err != nil {
		return nil, err
	}
	return w.Bytes(), nil
}

// DecodeEncryptedGroupSecrets parses one value; input must hold exactly
// one value.
func DecodeEncryptedGroupSecrets(buf []byte) (EncryptedGroupSecrets, int, error) {
	r := NewReader(buf)
	e, err := readEncryptedGroupSecrets(r)
	if err != nil {
		return EncryptedGroupSecrets{}, 0, err
	}
	if err := r.ExpectEnd(); err != nil {
		return EncryptedGroupSecrets{}, 0, err
	}
	return e, r.Consumed(), nil
}

func readEncryptedGroupSecrets(r *Reader) (EncryptedGroupSecrets, error) {
	var e EncryptedGroupSecrets
	nm, err := r.ReadOpaque(Opaque16)
	if err != nil {
		return EncryptedGroupSecrets{}, err
	}
	blob, err := r.ReadOpaque(Opaque16)
	if err != nil {
		return EncryptedGroupSecrets{}, err
	}
	if len(nm) != newMemberIDLen {
		return EncryptedGroupSecrets{}, fmt.Errorf("%w: new member id must be 16 bytes", ErrMalformed)
	}
	if len(blob) < hpkeEncLen+1 {
		return EncryptedGroupSecrets{}, fmt.Errorf("%w: sealed blob too short", ErrMalformed)
	}
	e.NewMember = append([]byte(nil), nm...)
	e.Enc = append([]byte(nil), blob[:hpkeEncLen]...)
	e.Ciphertext = append([]byte(nil), blob[hpkeEncLen:]...)
	if err := e.Validate(); err != nil {
		return EncryptedGroupSecrets{}, err
	}
	return e, nil
}

// GroupInfo is the join routing bundle (RFC 9420 Section 12.4 subset).
// Wire layout of the to-be-signed bytes (TBS):
//
//	GroupContext encoding (inline, self-delimiting)
//	opaque16 extensions vector (each: uint16 type || opaque16 data)
//	opaque16 confirmation_tag (32 bytes)
//	uint32 signer (leaf index)
//
// The full encoding appends opaque16 signature (raw 64-byte R||S over
// TBS with label "GroupInfoTBS").
type GroupInfo struct {
	GroupContext    GroupContext
	Extensions      []Extension
	ConfirmationTag []byte
	Signer          uint32
	Signature       []byte
}

// Validate checks the context, tag and signature lengths.
func (g *GroupInfo) Validate() error {
	if g == nil {
		return errors.New("godave/mls: nil group info")
	}
	if err := g.GroupContext.Validate(); err != nil {
		return err
	}
	if len(g.ConfirmationTag) != confirmationTagLen {
		return errors.New("godave/mls: confirmation tag must be 32 bytes")
	}
	if len(g.Signature) != SignatureSize {
		return errors.New("godave/mls: group info signature must be 64 bytes")
	}
	return nil
}

// TBS returns the GroupInfoTBS bytes covered by the signature.
func (g *GroupInfo) TBS() ([]byte, error) {
	if g == nil {
		return nil, errors.New("godave/mls: nil group info")
	}
	if len(g.ConfirmationTag) != confirmationTagLen {
		return nil, errors.New("godave/mls: confirmation tag must be 32 bytes")
	}
	ctxBytes, err := g.GroupContext.Encode()
	if err != nil {
		return nil, err
	}
	w := NewWriter(len(ctxBytes) + 64)
	w.WriteBytes(ctxBytes)
	if err := writeExtVec(w, g.Extensions); err != nil {
		return nil, err
	}
	if err := w.WriteOpaque(g.ConfirmationTag, Opaque16); err != nil {
		return nil, err
	}
	w.WriteU32(g.Signer)
	if err := w.Err(); err != nil {
		return nil, err
	}
	return w.Bytes(), nil
}

// Encode serializes the group info including the signature.
func (g *GroupInfo) Encode() ([]byte, error) {
	tbs, err := g.TBS()
	if err != nil {
		return nil, err
	}
	if len(g.Signature) != SignatureSize {
		return nil, errors.New("godave/mls: group info signature must be 64 bytes")
	}
	w := NewWriter(len(tbs) + 66)
	w.WriteBytes(tbs)
	if err := w.WriteOpaque(g.Signature, Opaque16); err != nil {
		return nil, err
	}
	if err := w.Err(); err != nil {
		return nil, err
	}
	return w.Bytes(), nil
}

// DecodeGroupInfo parses one group info; input must hold exactly one
// value.
func DecodeGroupInfo(buf []byte) (GroupInfo, int, error) {
	r := NewReader(buf)
	g, err := readGroupInfo(r)
	if err != nil {
		return GroupInfo{}, 0, err
	}
	if err := r.ExpectEnd(); err != nil {
		return GroupInfo{}, 0, err
	}
	return g, r.Consumed(), nil
}

func readGroupInfo(r *Reader) (GroupInfo, error) {
	var g GroupInfo
	ctx, err := readGroupContext(r)
	if err != nil {
		return GroupInfo{}, err
	}
	g.GroupContext = ctx
	exts, err := readExtVec(r)
	if err != nil {
		return GroupInfo{}, err
	}
	g.Extensions = exts
	tag, err := r.ReadOpaque(Opaque16)
	if err != nil {
		return GroupInfo{}, err
	}
	g.ConfirmationTag = append([]byte(nil), tag...)
	if g.Signer, err = r.ReadU32(); err != nil {
		return GroupInfo{}, err
	}
	sig, err := r.ReadOpaque(Opaque16)
	if err != nil {
		return GroupInfo{}, err
	}
	g.Signature = append([]byte(nil), sig...)
	if err := g.Validate(); err != nil {
		return GroupInfo{}, err
	}
	return g, nil
}

// Sign computes GroupInfoTBS and signs it with priv, reusing the
// leaf.go pattern with label "GroupInfoTBS". The raw 64-byte R||S
// signature is stored.
func (g *GroupInfo) Sign(priv *ecdsa.PrivateKey) error {
	if g == nil {
		return errors.New("godave/mls: nil group info")
	}
	if priv == nil {
		return errors.New("godave/mls: nil signer")
	}
	tbs, err := g.TBS()
	if err != nil {
		return err
	}
	d := leafDigest("GroupInfoTBS", tbs)
	sig, err := leafSignRaw(priv, d[:])
	if err != nil {
		return err
	}
	g.Signature = sig
	return nil
}

// Verify re-computes GroupInfoTBS and verifies the stored signature
// against the 65-byte uncompressed P-256 public key pubKey.
func (g *GroupInfo) Verify(pubKey []byte) error {
	if g == nil {
		return errors.New("godave/mls: nil group info")
	}
	if len(g.Signature) != SignatureSize {
		return errors.New("godave/mls: group info signature must be 64 bytes")
	}
	tbs, err := g.TBS()
	if err != nil {
		return err
	}
	pub, err := leafParseP256Pub(pubKey)
	if err != nil {
		return err
	}
	d := leafDigest("GroupInfoTBS", tbs)
	return leafVerifyRaw(pub, d[:], g.Signature)
}

// Welcome is the join bundle (RFC 9420 Section 12.4 subset):
//
//	uint16 cipher_suite (must be Ciphersuite)
//	uint32 num_secrets || per secret: EncryptedGroupSecrets encoding
//	opaque32 encrypted_group_info (AES-128-GCM of the encoded GroupInfo
//	sealed with the welcome key/nonce from WelcomeKeys, empty AAD)
type Welcome struct {
	CipherSuite        uint16
	Secrets            []EncryptedGroupSecrets
	EncryptedGroupInfo []byte
}

// Validate checks ciphersuite and secret count.
func (w *Welcome) Validate() error {
	if w == nil {
		return errors.New("godave/mls: nil welcome")
	}
	if w.CipherSuite != Ciphersuite {
		return errors.New("godave/mls: unsupported welcome ciphersuite")
	}
	if len(w.Secrets) > maxWelcomeSecrets {
		return fmt.Errorf("%w: %d welcome secrets", ErrMalformed, len(w.Secrets))
	}
	if len(w.EncryptedGroupInfo) == 0 {
		return errors.New("godave/mls: empty encrypted group info")
	}
	return nil
}

// Encode serializes the welcome.
func (w *Welcome) Encode() ([]byte, error) {
	if err := w.Validate(); err != nil {
		return nil, err
	}
	out := NewWriter(64 + len(w.EncryptedGroupInfo))
	out.WriteU16(w.CipherSuite)
	out.WriteU32(uint32(len(w.Secrets)))
	for i := range w.Secrets {
		eb, err := w.Secrets[i].Encode()
		if err != nil {
			return nil, err
		}
		out.WriteBytes(eb)
	}
	if err := out.WriteOpaque(w.EncryptedGroupInfo, Opaque32); err != nil {
		return nil, err
	}
	if err := out.Err(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// DecodeWelcome parses one welcome; input must hold exactly one value.
func DecodeWelcome(buf []byte) (Welcome, int, error) {
	r := NewReader(buf)
	var w Welcome
	cs, err := r.ReadU16()
	if err != nil {
		return Welcome{}, 0, err
	}
	w.CipherSuite = cs
	n, err := r.ReadU32()
	if err != nil {
		return Welcome{}, 0, err
	}
	if n > maxWelcomeSecrets {
		return Welcome{}, 0, fmt.Errorf("%w: %d welcome secrets", ErrMalformed, n)
	}
	for i := uint32(0); i < n; i++ {
		e, err := readEncryptedGroupSecrets(r)
		if err != nil {
			return Welcome{}, 0, err
		}
		w.Secrets = append(w.Secrets, e)
	}
	gi, err := r.ReadOpaque(Opaque32)
	if err != nil {
		return Welcome{}, 0, err
	}
	w.EncryptedGroupInfo = append([]byte(nil), gi...)
	if err := r.ExpectEnd(); err != nil {
		return Welcome{}, 0, err
	}
	if err := w.Validate(); err != nil {
		return Welcome{}, 0, err
	}
	return w, r.Consumed(), nil
}

// EncryptGroupSecrets HPKE-encrypts secrets for one recipient public key
// (65-byte uncompressed P-256) with info as the HPKE info string and
// AAD. Callers pass the GroupInfo TBS as info to bind the secrets to
// the group state. Returns the 65-byte enc and the ciphertext.
func EncryptGroupSecrets(secrets GroupSecrets, recipientPub, info []byte) (enc, ct []byte, err error) {
	pt, err := secrets.Encode()
	if err != nil {
		return nil, nil, err
	}
	enc, ctx, err := hpke.SetupBaseS(recipientPub, info)
	if err != nil {
		return nil, nil, err
	}
	ct, err = ctx.Seal(info, pt)
	if err != nil {
		return nil, nil, err
	}
	return enc, ct, nil
}

// DecryptGroupSecrets decrypts one HPKE bundle with the recipient
// private key and the same info string used at encryption.
func DecryptGroupSecrets(enc, ct []byte, recipientPriv *ecdh.PrivateKey, info []byte) (GroupSecrets, error) {
	if recipientPriv == nil {
		return GroupSecrets{}, errors.New("godave/mls: nil recipient key")
	}
	ctx, err := hpke.SetupBaseR(enc, recipientPriv, info)
	if err != nil {
		return GroupSecrets{}, err
	}
	pt, err := ctx.Open(info, ct)
	if err != nil {
		return GroupSecrets{}, err
	}
	s, n, err := DecodeGroupSecrets(pt)
	if err != nil {
		return GroupSecrets{}, err
	}
	if n != len(pt) {
		return GroupSecrets{}, fmt.Errorf("%w: trailing bytes in group secrets", ErrMalformed)
	}
	return s, nil
}

// SealGroupInfo encrypts encodedGroupInfo with AES-128-GCM under the
// welcome key/nonce derived by WelcomeKeys(welcomeSecret, nil context)
// with empty AAD. The KDF context is fixed to nil so decryption needs
// no plaintext GroupInfo bytes up front; the HPKE layer already binds
// secrets to the GroupInfo TBS.
func SealGroupInfo(encodedGroupInfo, welcomeSecret []byte) ([]byte, error) {
	if len(encodedGroupInfo) == 0 || len(encodedGroupInfo) > maxGroupInfoLen {
		return nil, errors.New("godave/mls: bad group info length")
	}
	key, nonce, err := WelcomeKeys(welcomeSecret, nil)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nonce[:], encodedGroupInfo, nil), nil
}

// OpenGroupInfo decrypts a sealed group info blob with the welcome
// secret (inverse of SealGroupInfo).
func OpenGroupInfo(sealed, welcomeSecret []byte) ([]byte, error) {
	if len(sealed) == 0 || len(sealed) > maxGroupInfoLen+aes.BlockSize {
		return nil, errors.New("godave/mls: bad sealed group info length")
	}
	key, nonce, err := WelcomeKeys(welcomeSecret, nil)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nonce[:], sealed, nil)
}

// WelcomeRecipient identifies one joiner: the raw KeyPackage bytes
// (used only to derive the new_member id) and the 65-byte HPKE public
// key the secrets are encrypted to (normally the KeyPackage init key).
type WelcomeRecipient struct {
	KeyPackage []byte
	PublicKey  []byte
}

// EncryptWelcome builds a Welcome for the signed groupInfo and the
// given secrets: each recipient gets a per-member HPKE bundle keyed by
// NewMemberID, and the encoded GroupInfo is sealed with the welcome
// secret. groupInfo must already carry a valid signature.
func EncryptWelcome(groupInfo *GroupInfo, secrets GroupSecrets, welcomeSecret []byte, recipients []WelcomeRecipient) (*Welcome, error) {
	if groupInfo == nil {
		return nil, errors.New("godave/mls: nil group info")
	}
	if len(groupInfo.Signature) != SignatureSize {
		return nil, errors.New("godave/mls: group info must be signed before EncryptWelcome")
	}
	if len(recipients) == 0 || len(recipients) > maxWelcomeSecrets {
		return nil, fmt.Errorf("%w: bad recipient count %d", ErrMalformed, len(recipients))
	}
	if err := secrets.Validate(); err != nil {
		return nil, err
	}
	info, err := groupInfo.TBS()
	if err != nil {
		return nil, err
	}
	w := &Welcome{CipherSuite: Ciphersuite}
	for _, rcpt := range recipients {
		if len(rcpt.KeyPackage) == 0 || len(rcpt.PublicKey) == 0 {
			return nil, errors.New("godave/mls: empty welcome recipient")
		}
		enc, ct, err := EncryptGroupSecrets(secrets, rcpt.PublicKey, info)
		if err != nil {
			return nil, err
		}
		w.Secrets = append(w.Secrets, EncryptedGroupSecrets{
			NewMember:  NewMemberID(rcpt.KeyPackage),
			Enc:        enc,
			Ciphertext: ct,
		})
	}
	giBytes, err := groupInfo.Encode()
	if err != nil {
		return nil, err
	}
	sealed, err := SealGroupInfo(giBytes, welcomeSecret)
	if err != nil {
		return nil, err
	}
	w.EncryptedGroupInfo = sealed
	if err := w.Validate(); err != nil {
		return nil, err
	}
	return w, nil
}

// DecryptGroupInfo opens and decodes the embedded GroupInfo with the
// welcome secret.
func (w *Welcome) DecryptGroupInfo(welcomeSecret []byte) (*GroupInfo, error) {
	if w == nil {
		return nil, errors.New("godave/mls: nil welcome")
	}
	pt, err := OpenGroupInfo(w.EncryptedGroupInfo, welcomeSecret)
	if err != nil {
		return nil, err
	}
	gi, n, err := DecodeGroupInfo(pt)
	if err != nil {
		return nil, err
	}
	if n != len(pt) {
		return nil, fmt.Errorf("%w: trailing bytes in group info", ErrMalformed)
	}
	return &gi, nil
}

// DecryptSecretsFor finds this member's bundle by id and decrypts it
// with priv. groupInfoTBS must be the TBS of the GroupInfo obtained
// from DecryptGroupInfo.
func (w *Welcome) DecryptSecretsFor(memberID []byte, priv *ecdh.PrivateKey, groupInfoTBS []byte) (GroupSecrets, error) {
	if w == nil {
		return GroupSecrets{}, errors.New("godave/mls: nil welcome")
	}
	for _, s := range w.Secrets {
		if bytes.Equal(s.NewMember, memberID) {
			return DecryptGroupSecrets(s.Enc, s.Ciphertext, priv, groupInfoTBS)
		}
	}
	return GroupSecrets{}, errors.New("godave/mls: no secrets for member")
}

// DecryptWelcome opens the GroupInfo and the calling member's secrets
// in one step. It returns the decoded GroupInfo (call Verify on it
// with the sender's signature key before trusting it) and the member's
// GroupSecrets.
func DecryptWelcome(w *Welcome, welcomeSecret, memberID []byte, priv *ecdh.PrivateKey) (*GroupInfo, GroupSecrets, error) {
	if w == nil {
		return nil, GroupSecrets{}, errors.New("godave/mls: nil welcome")
	}
	gi, err := w.DecryptGroupInfo(welcomeSecret)
	if err != nil {
		return nil, GroupSecrets{}, err
	}
	tbs, err := gi.TBS()
	if err != nil {
		return nil, GroupSecrets{}, err
	}
	secrets, err := w.DecryptSecretsFor(memberID, priv, tbs)
	if err != nil {
		return nil, GroupSecrets{}, err
	}
	return gi, secrets, nil
}
