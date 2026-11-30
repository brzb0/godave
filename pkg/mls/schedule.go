package mls

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"

	"golang.org/x/crypto/hkdf"

	quicvarint "github.com/brzb0/godave/internal/quicvarint"
	godavecrypto "github.com/brzb0/godave/pkg/crypto"
)

// RFC 9420 Section 8 key schedule for ciphersuite 2
// (MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519): SHA-256 hash (Nh=32),
// HKDF-SHA256 KDF, AES-128-GCM AEAD (Nk=16, Nn=12).
const (
	// ScheduleHashLen is Nh for suite 2 (SHA-256 output size).
	ScheduleHashLen = 32
	// ScheduleKeyLen is Nk for suite 2 (AES-128-GCM key size).
	ScheduleKeyLen = 16
	// ScheduleNonceLen is Nn for suite 2 (AES-128-GCM nonce size).
	ScheduleNonceLen = 12

	maxScheduleOutput = 1024
)

var errScheduleLength = errors.New("godave/mls: invalid secret or output length")

// EpochSecrets holds the suite-2 key schedule for one epoch (RFC 9420 8.1-8.5).
// Every secret is Nh=32 bytes. Handshake and Application are DAVE stubs
// derived from the RFC 9420 encryption_secret (see KeySchedule).
// Resumption is the RFC 9420 Table 4 "resumption" secret; Confirmation is
// derived with the RFC 9420 Table 4 label "confirm".
type EpochSecrets struct {
	Epoch uint64
	EpochSecret []byte
	Joiner []byte
	Welcome []byte
	Init []byte
	SenderData []byte
	Handshake []byte
	Application []byte
	Exporter []byte
	EpochAuthenticator []byte
	External []byte
	Confirmation []byte
	Membership []byte
	Resumption []byte
}

// Extract is KDF.Extract for suite 2: HKDF-Extract(salt, IKM) with SHA-256.
// An empty salt becomes HashLen zeroes per RFC 5869.
func Extract(salt, ikm []byte) ([]byte, error) {
	if len(ikm) == 0 {
		return nil, errScheduleLength
	}
	key := salt
	if len(key) == 0 {
		key = make([]byte, ScheduleHashLen)
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(ikm)
	return mac.Sum(nil), nil
}

// ExpandWithLabel is KDF.ExpandWithLabel for suite 2 (RFC 9420 8.2):
// KDFLabel = struct { uint16 length; opaque label<V>; opaque context<V> }
// with label = "MLS 1.0 " + Label and QUIC-varint lengths, expanded via
// HKDF-Expand. Encoding matches pkg/crypto ExpandWithLabel byte-for-byte.
func ExpandWithLabel(secret []byte, label string, context []byte, outLen int) ([]byte, error) {
	if outLen <= 0 || outLen > maxScheduleOutput {
		return nil, errScheduleLength
	}
	if len(secret) == 0 {
		return nil, errScheduleLength
	}
	if len(label) > 512 || len(context) > 1<<20 {
		return nil, errScheduleLength
	}
	mlsLabel := append([]byte("MLS 1.0 "), label...)
	info := make([]byte, 0, 2+8+len(mlsLabel)+8+len(context))
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(outLen))
	info = append(info, lb[:]...)
	var err error
	info, err = quicvarint.Append(info, uint64(len(mlsLabel)))
	if err != nil {
		return nil, err
	}
	info = append(info, mlsLabel...)
	info, err = quicvarint.Append(info, uint64(len(context)))
	if err != nil {
		return nil, err
	}
	info = append(info, context...)
	r := hkdf.Expand(sha256.New, secret, info)
	out := make([]byte, outLen)
	if _, err := io.ReadFull(r, out); err != nil {
		return nil, err
	}
	return out, nil
}

// DeriveSecret is KDF.DeriveSecret for suite 2 (RFC 9420 8.2):
// ExpandWithLabel with Nh=32 output.
func DeriveSecret(secret []byte, label string, context []byte) ([]byte, error) {
	return ExpandWithLabel(secret, label, context, ScheduleHashLen)
}

// ExtractExpand runs Extract(salt, ikm) then ExpandWithLabel on the result.
func ExtractExpand(salt, ikm []byte, label string, context []byte, outLen int) ([]byte, error) {
	prk, err := Extract(salt, ikm)
	if err != nil {
		return nil, err
	}
	defer clearBytes(prk)
	return ExpandWithLabel(prk, label, context, outLen)
}

// DeriveTreeSecret derives generation-indexed secrets (RFC 9420 8.4):
// ExpandWithLabel with the uint32 big-endian generation as context.
func DeriveTreeSecret(secret []byte, label string, generation uint32, outLen int) ([]byte, error) {
	var ctx [4]byte
	binary.BigEndian.PutUint32(ctx[:], generation)
	return ExpandWithLabel(secret, label, ctx[:], outLen)
}

// ConfirmationKey derives the epoch confirmation_key (RFC 9420 Table 4,
// label "confirm").
func ConfirmationKey(epochSecret []byte) ([]byte, error) {
	return DeriveSecret(epochSecret, "confirm", nil)
}

// MembershipKey derives the epoch membership_key (RFC 9420 8.2, label
// "membership").
func MembershipKey(epochSecret []byte) ([]byte, error) {
	return DeriveSecret(epochSecret, "membership", nil)
}

// EpochAuthenticator derives the epoch_authenticator (RFC 9420 Table 4):
// DeriveSecret(epoch_secret, "authentication") with an empty context. This
// IS the epoch authenticator value itself, not a MAC.
func EpochAuthenticator(epochSecret []byte) ([]byte, error) {
	return DeriveSecret(epochSecret, "authentication", nil)
}

// ComputeEpochAuthenticator computes the RFC 9420 Section 8.5 confirmation
// tag: HMAC-SHA256 over confirmed_transcript_hash keyed with the epoch
// confirmation_key (the "confirm" secret). Despite its legacy name it does
// NOT derive the epoch_authenticator; use EpochAuthenticator for that.
// commit.go's ComputeConfirmationTag is the preferred alias for this MAC.
func ComputeEpochAuthenticator(confirmKey, confirmedTranscriptHash []byte) ([]byte, error) {
	if len(confirmKey) != ScheduleHashLen {
		return nil, errScheduleLength
	}
	mac := hmac.New(sha256.New, confirmKey)
	mac.Write(confirmedTranscriptHash)
	return mac.Sum(nil), nil
}

// SenderDataKeys derives the AEAD key/nonce shielding one SenderData object
// (RFC 9420 9.3): ExpandWithLabel(sender_data_secret, "key"/"nonce",
// sender_data ciphertext, Nk/Nn).
func SenderDataKeys(senderDataSecret, senderDataCiphertext []byte) (key [ScheduleKeyLen]byte, nonce [ScheduleNonceLen]byte, err error) {
	if len(senderDataSecret) != ScheduleHashLen {
		return key, nonce, errScheduleLength
	}
	kb, err := ExpandWithLabel(senderDataSecret, "key", senderDataCiphertext, ScheduleKeyLen)
	if err != nil {
		return key, nonce, err
	}
	defer clearBytes(kb)
	nb, err := ExpandWithLabel(senderDataSecret, "nonce", senderDataCiphertext, ScheduleNonceLen)
	if err != nil {
		return key, nonce, err
	}
	defer clearBytes(nb)
	copy(key[:], kb)
	copy(nonce[:], nb)
	return key, nonce, nil
}

// WelcomeKeys derives the HPKE wrapping key/nonce for one Welcome (RFC 9420
// 8.5): ExpandWithLabel(welcome_secret, "key"/"nonce", GroupInfo TGS context,
// Nk/Nn).
func WelcomeKeys(welcomeSecret, groupInfoContext []byte) (key [ScheduleKeyLen]byte, nonce [ScheduleNonceLen]byte, err error) {
	if len(welcomeSecret) != ScheduleHashLen {
		return key, nonce, errScheduleLength
	}
	kb, err := ExpandWithLabel(welcomeSecret, "key", groupInfoContext, ScheduleKeyLen)
	if err != nil {
		return key, nonce, err
	}
	defer clearBytes(kb)
	nb, err := ExpandWithLabel(welcomeSecret, "nonce", groupInfoContext, ScheduleNonceLen)
	if err != nil {
		return key, nonce, err
	}
	defer clearBytes(nb)
	copy(key[:], kb)
	copy(nonce[:], nb)
	return key, nonce, nil
}

// populateEpochSecrets derives every per-epoch secret from epochSecret with
// an empty context (RFC 9420 Table 4 labels) plus the DAVE handshake /
// application stubs derived from the encryption secret. The welcome secret is NOT derived here: per RFC 9420 it comes from the pre-epoch-expansion secret, so each caller sets es.Welcome explicitly. joiner is kept on
// the result for callers that need to re-derive or seal it.
func populateEpochSecrets(epoch uint64, epochSecret, joiner []byte) (*EpochSecrets, error) {
	derive := func(label string) ([]byte, error) {
		return DeriveSecret(epochSecret, label, nil)
	}
	es := &EpochSecrets{Epoch: epoch, EpochSecret: append([]byte(nil), epochSecret...)}
	fields := []struct {
		label string
		dst   *[]byte
	}{
		{"init", &es.Init},
		{"sender data", &es.SenderData},
		{"exporter", &es.Exporter},
		{"authentication", &es.EpochAuthenticator},
		{"external", &es.External},
		{"confirm", &es.Confirmation},
		{"membership", &es.Membership},
		{"resumption", &es.Resumption},
	}
	for _, f := range fields {
		s, err := derive(f.label)
		if err != nil {
			return nil, err
		}
		*f.dst = s
	}
	es.Joiner = append([]byte(nil), joiner...)
	enc, err := derive("encryption")
	if err != nil {
		return nil, err
	}
	defer clearBytes(enc)
	if es.Handshake, err = DeriveSecret(enc, "handshake", nil); err != nil {
		return nil, err
	}
	if es.Application, err = DeriveSecret(enc, "application", nil); err != nil {
		return nil, err
	}
	return es, nil
}

func zeroOrSecret(s []byte) ([]byte, error) {
	if len(s) == 0 {
		return make([]byte, ScheduleHashLen), nil
	}
	if len(s) != ScheduleHashLen {
		return nil, errScheduleLength
	}
	return s, nil
}

// KeySchedule runs DAVE's simplified legacy suite-2 epoch key schedule:
//
//	joiner_secret  (input, e.g. from the commit Secret tree)
//	epoch_secret   = Extract(salt=joiner_secret, IKM=psk_secret)
//	<each secret>  = DeriveSecret(epoch_secret, <RFC Table 4 label>)
//
// A nil or empty pskSecret selects the no-PSK case: psk_secret is 32 zero
// bytes (DAVE uses no PSKs). The epoch number is stored on the result for
// transcript binding by the caller; the KDF chain itself does not mix it
// in.
//
// Deviation from RFC 9420 Section 8.1 (documented for interop): the full
// schedule chains init_secret_[n-1] and commit_secret into a joiner bound to
// the encoded GroupContext, and mixes the GroupContext into epoch_secret.
// KeySchedule skips both mixes (equivalent to an empty GroupContext with
// the caller-supplied joiner used directly). New code that can build the
// GroupContext MUST prefer KeyScheduleRFC (members continuing a group) or
// KeyScheduleFromJoiner (members joining via Welcome); KeySchedule remains
// for local single-epoch bootstrapping and backward compatibility.
func KeySchedule(epoch uint64, joinerSecret, pskSecret []byte) (*EpochSecrets, error) {
	if len(joinerSecret) != ScheduleHashLen {
		return nil, errScheduleLength
	}
	psk, err := zeroOrSecret(pskSecret)
	if err != nil {
		return nil, err
	}
	epochSecret, err := Extract(joinerSecret, psk)
	if err != nil {
		return nil, err
	}
	defer clearBytes(epochSecret)
	es, err := populateEpochSecrets(epoch, epochSecret, joinerSecret)
	if err != nil {
		return nil, err
	}
	// Legacy schedule: epoch_secret doubles as the pre-expansion secret, so
	// welcome derives from it exactly as RFC 9420 derives welcome from prk.
	if es.Welcome, err = DeriveSecret(epochSecret, "welcome", nil); err != nil {
		return nil, err
	}
	return es, nil
}

// KeyScheduleRFC runs the exact RFC 9420 Section 8.1 key schedule for
// ciphersuite 2 (Nh=32):
//
//	intermediate  = Extract(salt=init_secret_[n-1], IKM=commit_secret)
//	joiner        = ExpandWithLabel(intermediate, "joiner", GroupContext, 32)
//	intermediate2 = Extract(salt=joiner, IKM=psk_secret_or_zero32)
//	welcome       = DeriveSecret(intermediate2, "welcome") // empty context
//	epoch_secret  = ExpandWithLabel(intermediate2, "epoch", GroupContext, 32)
//	<each secret> = DeriveSecret(epoch_secret, <Table 4 label>, empty)
//
// groupContext is the encoded RFC 9420 GroupContext for the new epoch
// (GroupContext.Encode). Empty initPrev, commitSecret or pskSecret select
// 32 zero bytes (no-PSK DAVE profile; zero commit_secret when the Commit
// carries no UpdatePath). The confirmation tag itself is NOT derived here;
// compute it as HMAC-SHA256(confirm_key, confirmed_transcript_hash) via
// ComputeConfirmationTag.
func KeyScheduleRFC(groupContext, initPrev, commitSecret, pskSecret []byte, epoch uint64) (*EpochSecrets, error) {
	init, err := zeroOrSecret(initPrev)
	if err != nil {
		return nil, err
	}
	commit, err := zeroOrSecret(commitSecret)
	if err != nil {
		return nil, err
	}
	psk, err := zeroOrSecret(pskSecret)
	if err != nil {
		return nil, err
	}
	intermediate, err := Extract(init, commit)
	if err != nil {
		return nil, err
	}
	defer clearBytes(intermediate)
	joiner, err := ExpandWithLabel(intermediate, "joiner", groupContext, ScheduleHashLen)
	if err != nil {
		return nil, err
	}
	defer clearBytes(joiner)
	return finishRFCFromJoiner(epoch, groupContext, joiner, psk)
}

// KeyScheduleFromJoiner runs the second half of the RFC 9420 Section 8.1
// schedule for a member that learned the joiner_secret out of band (e.g.
// decrypted from a Welcome): intermediate2 = Extract(joiner, psk), then
// the same welcome/epoch/secret derivations as KeyScheduleRFC. It yields
// secrets identical to KeyScheduleRFC for the same (groupContext, joiner,
// psk) triple without needing init_secret_[n-1] or commit_secret.
func KeyScheduleFromJoiner(groupContext, joinerSecret, pskSecret []byte, epoch uint64) (*EpochSecrets, error) {
	if len(joinerSecret) != ScheduleHashLen {
		return nil, errScheduleLength
	}
	psk, err := zeroOrSecret(pskSecret)
	if err != nil {
		return nil, err
	}
	return finishRFCFromJoiner(epoch, groupContext, joinerSecret, psk)
}

func finishRFCFromJoiner(epoch uint64, groupContext, joiner, psk []byte) (*EpochSecrets, error) {
	intermediate2, err := Extract(joiner, psk)
	if err != nil {
		return nil, err
	}
	defer clearBytes(intermediate2)
	welcome, err := DeriveSecret(intermediate2, "welcome", nil)
	if err != nil {
		return nil, err
	}
	defer clearBytes(welcome)
	epochSecret, err := ExpandWithLabel(intermediate2, "epoch", groupContext, ScheduleHashLen)
	if err != nil {
		return nil, err
	}
	defer clearBytes(epochSecret)
	es, err := populateEpochSecrets(epoch, epochSecret, joiner)
	if err != nil {
		return nil, err
	}
	es.Welcome = append([]byte(nil), welcome...)
	return es, nil
}

// MLSExporter is the RFC 9420 8.6 MLS-Exporter for suite 2. It delegates to
// pkg/crypto MLSExporter, so output matches that package (and its
// TestMLSExporterRFC9420Suite2 vector) by construction.
func MLSExporter(exporterSecret []byte, label string, context []byte, outLen int) ([]byte, error) {
	return godavecrypto.MLSExporter(exporterSecret, label, context, outLen)
}

// Export runs MLS-Exporter against this epoch's exporter_secret.
func (es *EpochSecrets) Export(label string, context []byte, outLen int) ([]byte, error) {
	if es == nil || len(es.Exporter) == 0 {
		return nil, errScheduleLength
	}
	return MLSExporter(es.Exporter, label, context, outLen)
}

func clearBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
