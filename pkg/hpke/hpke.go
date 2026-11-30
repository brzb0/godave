// Package hpke implements RFC 9180 Hybrid Public Key Encryption (Base mode only; no PSK/Auth modes;
// for ciphersuite DHKEM(P-256, HKDF-SHA256) / HKDF-SHA256 / AES-128-GCM
// (kem_id 0x0010) in pure Go. It is verified byte-exact against the official
// CFRG test vectors and exists to support DAVE/MLS Welcome and KeyPackage
// decryption without cgo.
package hpke

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"golang.org/x/crypto/hkdf"
)

// Cipher suite identifiers and sizes for DHKEM(P-256, HKDF-SHA256) with
// HKDF-SHA256 and AES-128-GCM (RFC 9180, kem_id 0x0010). Nh/Nk/Nn/Nt are
// the hash/key/nonce/tag lengths; Nsk is the P-256 private key length.
// maxPlaintext caps single-shot Seal/Open payloads (1 MiB, control-plane
// use only; not an RFC limit).
const (
	kemID  = 0x0010
	kdfID  = 0x0001
	aeadID = 0x0001

	Nh = 32
	Nk = 16
	Nn = 12
	Nt = 16
	Nsk = 32

	maxPlaintext = 1 << 20
)

var hpkeIDPrefix = []byte("HPKE-v1") // shared label prefix; kept as documentation of the wire constant

var suiteID = hpkeSuiteID()

func hpkeSuiteID() []byte {
	return []byte{'H', 'P', 'K', 'E', byte(kemID >> 8), byte(kemID), byte(kdfID >> 8), byte(kdfID), byte(aeadID >> 8), byte(aeadID)}
}

var kemSuiteID = []byte{'K', 'E', 'M', byte(kemID >> 8), byte(kemID)}

func labeledExtract(salt []byte, label string, ikm []byte) ([]byte, error) {
	return labeledExtractWithSuite(suiteID, salt, label, ikm)
}

func kemExtract(salt []byte, label string, ikm []byte) ([]byte, error) {
	return labeledExtractWithSuite(kemSuiteID, salt, label, ikm)
}

func labeledExtractWithSuite(suite, salt []byte, label string, ikm []byte) ([]byte, error) {
	labeled := make([]byte, 0, 7+len(suite)+len(label)+len(ikm))
	labeled = append(labeled, hpkeIDPrefix...)
	labeled = append(labeled, suite...)
	labeled = append(labeled, label...)
	labeled = append(labeled, ikm...)
	return hkdf.Extract(sha256.New, labeled, salt), nil
}

func labeledExpandWithSuite(suite, prk []byte, label string, info []byte, outLen int) ([]byte, error) {
	if outLen <= 0 || outLen > 255*Nh {
		return nil, errors.New("godave/hpke: invalid output length")
	}
	labeled := make([]byte, 0, 2+7+len(suite)+len(label)+len(info))
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(outLen))
	labeled = append(labeled, lb[:]...)
	labeled = append(labeled, hpkeIDPrefix...)
	labeled = append(labeled, suite...)
	labeled = append(labeled, label...)
	labeled = append(labeled, info...)
	r := hkdf.Expand(sha256.New, prk, labeled)
	out := make([]byte, outLen)
	n := 0
	for n < outLen {
		m, err := r.Read(out[n:])
		if err != nil && m == 0 {
			return nil, err
		}
		n += m
	}
	return out, nil
}

func labeledExpand(prk []byte, label string, info []byte, outLen int) ([]byte, error) {
	return labeledExpandWithSuite(suiteID, prk, label, info, outLen)
}

func kemExpand(prk []byte, label string, info []byte, outLen int) ([]byte, error) {
	return labeledExpandWithSuite(kemSuiteID, prk, label, info, outLen)
}

// DeriveKeyPair deterministically derives a P-256 keypair from ikm per RFC 9180 section 7.1.3.
func DeriveKeyPair(ikm []byte) (*ecdh.PrivateKey, *ecdh.PublicKey, error) {
	dkpPRK, err := kemExtract(nil, "dkp_prk", ikm)
	if err != nil {
		return nil, nil, err
	}
	for counter := 0; counter <= 255; counter++ {
		skBytes, err := kemExpand(dkpPRK, "candidate", []byte{byte(counter)}, Nsk)
		if err != nil {
			return nil, nil, err
		}
		sk, err := ecdh.P256().NewPrivateKey(skBytes)
		if err != nil {
			continue
		}
		return sk, sk.PublicKey(), nil
	}
	return nil, nil, errors.New("godave/hpke: DeriveKeyPair failed")
}

// GenerateKeyPair creates a fresh random P-256 keypair, returning the private key and the 65-byte uncompressed public key.
func GenerateKeyPair() (*ecdh.PrivateKey, []byte, error) {
	ikm := make([]byte, Nsk)
	if _, err := rand.Read(ikm); err != nil {
		return nil, nil, fmt.Errorf("godave/hpke: rand: %w", err)
	}
	sk, pub, err := DeriveKeyPair(ikm)
	if err != nil {
		return nil, nil, err
	}
	return sk, pub.Bytes(), nil
}

func extractAndExpand(dh, kemContext []byte) ([]byte, error) {
	eaePRK, err := kemExtract(nil, "eae_prk", dh)
	if err != nil {
		return nil, err
	}
	return kemExpand(eaePRK, "shared_secret", kemContext, Nsk)
}

func encapKem(eph *ecdh.PrivateKey, pkR *ecdh.PublicKey) (enc, shared []byte, err error) {
	dh, err := eph.ECDH(pkR)
	if err != nil {
		return nil, nil, fmt.Errorf("godave/hpke: encap: %w", err)
	}
	enc = eph.PublicKey().Bytes()
	kemCtx := append(append([]byte{}, enc...), pkR.Bytes()...)
	shared, err = extractAndExpand(dh, kemCtx)
	if err != nil {
		return nil, nil, err
	}
	return enc, shared, nil
}

func decapKem(enc []byte, skR *ecdh.PrivateKey) (shared []byte, err error) {
	pkE, err := ecdh.P256().NewPublicKey(enc)
	if err != nil {
		return nil, fmt.Errorf("godave/hpke: bad peer key: %w", err)
	}
	dh, err := skR.ECDH(pkE)
	if err != nil {
		return nil, fmt.Errorf("godave/hpke: decap: %w", err)
	}
	kemCtx := append(append([]byte{}, enc...), skR.PublicKey().Bytes()...)
	shared, err = extractAndExpand(dh, kemCtx)
	if err != nil {
		return nil, fmt.Errorf("godave/hpke: shared secret: %w", err)
	}
	return shared, nil
}

// Context is an RFC 9180 Base-mode session. It is safe for concurrent use;
// Seal and Open serialize on an internal mutex and advance a shared sequence
// counter. Do not copy a Context after first use.
type Context struct {
	mu           sync.Mutex
	key          [16]byte
	baseNonce    [12]byte
	seq          uint64
	aead         cipher.AEAD
	exporterSecret []byte
}

func newContext(key, baseNonce, exporterSecret []byte) (*Context, error) {
	if len(key) != Nk || len(baseNonce) != Nn {
		return nil, errors.New("godave/hpke: bad key material")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("godave/hpke: aes: %w", err)
	}
	a, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("godave/hpke: gcm: %w", err)
	}
	c := &Context{exporterSecret: append([]byte(nil), exporterSecret...), aead: a}
	copy(c.key[:], key)
	copy(c.baseNonce[:], baseNonce)
	return c, nil
}

func (c *Context) nonce() ([12]byte, error) {
	if c.seq >= 1<<48 {
		return [12]byte{}, errors.New("godave/hpke: sequence overflow")
	}
	var n [12]byte
	copy(n[:], c.baseNonce[:])
	for i := 0; i < 8; i++ {
		n[4+i] ^= byte(c.seq >> (8 * (7 - i)))
	}
	return n, nil
}

// Seal encrypts with the next sequence number; safe for concurrent use.
func (c *Context) Seal(aad, plaintext []byte) ([]byte, error) {
	if len(plaintext) > maxPlaintext {
		return nil, errors.New("godave/hpke: plaintext too large")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	n, err := c.nonce()
	if err != nil {
		return nil, err
	}
	c.seq++
	return c.aead.Seal(nil, n[:], plaintext, aad), nil
}

// Open decrypts; the sequence advances only on successful authentication.
func (c *Context) Open(aad, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) > maxPlaintext+Nt {
		return nil, errors.New("godave/hpke: ciphertext too large")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	n, err := c.nonce()
	if err != nil {
		return nil, err
	}
	pt, err := c.aead.Open(nil, n[:], ciphertext, aad)
	if err != nil {
		return nil, err
	}
	c.seq++
	return pt, nil
}

// Export derives outLen bytes bound to exporterContext (max 255*Nh per RFC 9180). Safe for concurrent use.
func (c *Context) Export(exporterContext []byte, outLen int) ([]byte, error) {
	if outLen <= 0 || outLen > 255*Nh {
		return nil, fmt.Errorf("godave/hpke: invalid export length %d", outLen)
	}
	return labeledExpand(c.exporterSecret, "sec", exporterContext, outLen)
}

func keySchedule(sharedSecret, info []byte) ([]byte, *Context, error) {
	pskIDHash, err := labeledExtract(nil, "psk_id_hash", nil)
	if err != nil {
		return nil, nil, err
	}
	infoHash, err := labeledExtract(nil, "info_hash", info)
	if err != nil {
		return nil, nil, err
	}
	secret, err := labeledExtract(sharedSecret, "secret", nil)
	if err != nil {
		return nil, nil, err
	}
	ctx := append([]byte{0x00}, pskIDHash...)
	ctx = append(ctx, infoHash...)
	key, err := labeledExpand(secret, "key", ctx, Nk)
	if err != nil {
		return nil, nil, err
	}
	nonce, err := labeledExpand(secret, "base_nonce", ctx, Nn)
	if err != nil {
		return nil, nil, err
	}
	exp, err := labeledExpand(secret, "exp", ctx, Nh)
	if err != nil {
		return nil, nil, err
	}
	c, err := newContext(key, nonce, exp)
	if err != nil {
		return nil, nil, err
	}
	return secret, c, nil
}

func encapWithEphemeral(eph *ecdh.PrivateKey, pkRBytes, info []byte) (enc []byte, ctx *Context, err error) {
	pkR, err := ecdh.P256().NewPublicKey(pkRBytes)
	if err != nil {
		return nil, nil, err
	}
	enc, shared, err := encapKem(eph, pkR)
	if err != nil {
		return nil, nil, err
	}
	_, ctx, err = keySchedule(shared, info)
	if err != nil {
		return nil, nil, err
	}
	return enc, ctx, nil
}

// SetupBaseS implements HPKE Base-mode sender setup for a recipient public key (65-byte uncompressed P-256). Returns enc and a send Context.
func SetupBaseS(pkR, info []byte) (enc []byte, ctx *Context, err error) {
	eph, _, err := GenerateKeyPair()
	if err != nil {
		return nil, nil, err
	}
	return encapWithEphemeral(eph, pkR, info)
}

// SetupBaseR implements HPKE Base-mode recipient setup. enc must be the 65-byte uncompressed ephemeral public key from SetupBaseS.
func SetupBaseR(enc []byte, skR *ecdh.PrivateKey, info []byte) (*Context, error) {
	if len(enc) != 65 {
		return nil, errors.New("godave/hpke: bad enc length")
	}
	shared, err := decapKem(enc, skR)
	if err != nil {
		return nil, err
	}
	_, ctx, err := keySchedule(shared, info)
	if err != nil {
		return nil, err
	}
	return ctx, nil
}
