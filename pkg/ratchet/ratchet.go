package ratchet

import (
	"errors"
	"sync"
	"time"

	gdcrypto "github.com/brzb0/godave/pkg/crypto"
)

var (
	ErrErased  = errors.New("godave/ratchet: generation erased")
	ErrTooFar  = errors.New("godave/ratchet: generation jump too far")
)

const MaxGenerationJump = 8

type entry struct {
	key       gdcrypto.Key
	expiresAt time.Time
}

type Ratchet struct {
	mu        sync.Mutex
	destroyed bool
	secret    []byte
	secretGen uint32
	keys      map[uint32]entry
	lastSweep time.Time
	retain    time.Duration
}

func New(baseSecret [16]byte) *Ratchet {
	s := make([]byte, 16)
	copy(s, baseSecret[:])
	return &Ratchet{secret: s, keys: make(map[uint32]entry, 16), retain: 10 * time.Second}
}

func (r *Ratchet) Destroy() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.destroyed {
		return
	}
	r.destroyed = true
	for g := range r.keys {
		e := r.keys[g]
		for i := range e.key {
			e.key[i] = 0
		}
		r.keys[g] = e
		delete(r.keys, g)
	}
	for i := range r.secret {
		r.secret[i] = 0
	}
}

func (r *Ratchet) deriveKey(secret []byte) (gdcrypto.Key, error) {
	out, err := gdcrypto.ExpandWithLabel(secret, "key", nil, gdcrypto.MediaKeyLen)
	if err != nil {
		return gdcrypto.Key{}, err
	}
	var k gdcrypto.Key
	copy(k[:], out)
	for i := range out {
		out[i] = 0
	}
	return k, nil
}

func (r *Ratchet) stepSecret(secret []byte) ([]byte, error) {
	return gdcrypto.DeriveSecret(secret, "secret", nil)
}

func (r *Ratchet) peekConfirm(generation uint32, commit bool) (gdcrypto.Key, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.destroyed {
		return gdcrypto.Key{}, ErrErased
	}
	if e, ok := r.keys[generation]; ok {
		if time.Now().Before(e.expiresAt) {
			return e.key, nil
		}
		delete(r.keys, generation)
	}
	if generation < r.secretGen {
		return gdcrypto.Key{}, ErrErased
	}
	if generation > r.secretGen+MaxGenerationJump {
		return gdcrypto.Key{}, ErrTooFar
	}
	now := time.Now()
	if len(r.keys) > 64 || now.Sub(r.lastSweep) > time.Second {
		for g, e := range r.keys {
			if now.After(e.expiresAt) {
				delete(r.keys, g)
			}
		}
		r.lastSweep = now
	}
	if !commit {
		secret := append([]byte(nil), r.secret...)
		defer func() {
			for i := range secret {
				secret[i] = 0
			}
		}()
		for g := r.secretGen; g <= generation; g++ {
			k, err := r.deriveKey(secret)
			if g != generation {
				for i := range k {
					k[i] = 0
				}
			}
			if err != nil {
				return gdcrypto.Key{}, err
			}
			if g == generation {
				return k, nil
			}
			ns, err := r.stepSecret(secret)
			if err != nil {
				return gdcrypto.Key{}, err
			}
			for i := range secret {
				secret[i] = 0
			}
			secret = ns
		}
		return gdcrypto.Key{}, ErrErased
	}
	if len(r.keys) > 64 {
		for g := range r.keys {
			if g+16 < r.secretGen {
				delete(r.keys, g)
			}
		}
	}
	for r.secretGen <= generation {
		k, err := r.deriveKey(r.secret)
		if err != nil {
			return gdcrypto.Key{}, err
		}
		r.keys[r.secretGen] = entry{key: k, expiresAt: now.Add(r.retain)}
		if r.secretGen == generation {
			return k, nil
		}
		ns, err := r.stepSecret(r.secret)
		if err != nil {
			return gdcrypto.Key{}, err
		}
		for i := range r.secret {
			r.secret[i] = 0
		}
		r.secret = ns
		r.secretGen++
	}
	return gdcrypto.Key{}, ErrErased
}

func (r *Ratchet) Peek(generation uint32) (gdcrypto.Key, error) {
	return r.peekConfirm(generation, false)
}

func (r *Ratchet) Get(generation uint32) (gdcrypto.Key, error) {
	return r.peekConfirm(generation, true)
}

func (r *Ratchet) Confirm(generation uint32) error {
	_, err := r.peekConfirm(generation, true)
	return err
}

func GenerationOf(truncatedNonce uint32) uint32 { return truncatedNonce >> 24 }
