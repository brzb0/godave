package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"errors"
	"sync"
)

var ErrSealFailed = errors.New("godave/crypto: seal failed")

const (
	MediaKeyLen   = 16
	MediaNonceLen = 12
	MediaTagLen   = 8
	fullTagLen    = 16
)

type Key [16]byte

type cachedAEAD struct {
	block cipher.Block
	gcm   cipher.AEAD
}

var aeadCache sync.Map

func getGCM(key Key) (cipher.AEAD, error) {
	if v, ok := aeadCache.Load(key); ok {
		return v.(*cachedAEAD).gcm, nil
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	c := &cachedAEAD{block: block, gcm: g}
	actual, _ := aeadCache.LoadOrStore(key, c)
	return actual.(*cachedAEAD).gcm, nil
}

func getBlock(key Key) (cipher.Block, error) {
	if v, ok := aeadCache.Load(key); ok {
		return v.(*cachedAEAD).block, nil
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	c := &cachedAEAD{block: block, gcm: g}
	actual, _ := aeadCache.LoadOrStore(key, c)
	return actual.(*cachedAEAD).block, nil
}

func SealAES128GCM(key Key, nonce12 [12]byte, dst, plaintext, aad []byte) []byte {
	a, err := getGCM(key)
	if err != nil {
		return nil
	}
	full := a.Seal(dst, nonce12[:], plaintext, aad)
	if full == nil || len(full) < fullTagLen {
		return nil
	}
	ctLen := len(full) - fullTagLen
	for i := ctLen + MediaTagLen; i < len(full); i++ {
		full[i] = 0
	}
	return full[:ctLen+MediaTagLen]
}

func OpenAES128GCM(key Key, nonce12 [12]byte, dst, ciphertextAndTag, aad []byte) ([]byte, error) {
	if len(ciphertextAndTag) < MediaTagLen {
		return nil, errors.New("godave/crypto: auth failed")
	}
	ctLen := len(ciphertextAndTag) - MediaTagLen
	ct := ciphertextAndTag[:ctLen]
	tag8 := ciphertextAndTag[ctLen:]
	plain, err := ctrDecrypt(key, nonce12, ct)
	if err != nil {
		return nil, errors.New("godave/crypto: auth failed")
	}
	a, err := getGCM(key)
	if err != nil {
		zero(plain)
		return nil, errors.New("godave/crypto: auth failed")
	}
	expected := a.Seal(nil, nonce12[:], plain, aad)
	if len(expected) != ctLen+fullTagLen {
		zero(plain)
		return nil, errors.New("godave/crypto: auth failed")
	}
	ctOK := subtle.ConstantTimeCompare(expected[:ctLen], ct)
	tagOK := subtle.ConstantTimeCompare(expected[ctLen:ctLen+MediaTagLen], tag8)
	if (ctOK & tagOK) != 1 {
		zero(plain)
		return nil, errors.New("godave/crypto: auth failed")
	}
	if dst == nil {
		return plain, nil
	}
	dst = append(dst, plain...)
	zero(plain)
	return dst, nil
}

func ctrDecrypt(key Key, nonce12 [12]byte, ct []byte) ([]byte, error) {
	block, err := getBlock(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(ct))
	var ctr [16]byte
	copy(ctr[:12], nonce12[:])
	ctr[12], ctr[13], ctr[14] = 0, 0, 0
	lo := uint32(2)
	var blk [16]byte
	for off := 0; off < len(ct); {
		ctr[15] = byte(lo)
		ctr[14] = byte(lo >> 8)
		ctr[13] = byte(lo >> 16)
		ctr[12] = byte(lo >> 24)
		block.Encrypt(blk[:], ctr[:])
		n := 16
		if len(ct)-off < 16 {
			n = len(ct) - off
		}
		for i := 0; i < n; i++ {
			out[off+i] = ct[off+i] ^ blk[i]
		}
		off += n
		lo++
	}
	return out, nil
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func ExpandFullNonce(truncated uint32) [12]byte {
	var n [12]byte
	n[8] = byte(truncated >> 24)
	n[9] = byte(truncated >> 16)
	n[10] = byte(truncated >> 8)
	n[11] = byte(truncated)
	return n
}
