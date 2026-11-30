package identity

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/big"

	"golang.org/x/crypto/scrypt"

	quicvarint "github.com/brzb0/godave/internal/quicvarint"
)

var scryptSalt = []byte{0x24, 0xca, 0xb1, 0x7a, 0x7a, 0xf8, 0xec, 0x2b, 0x82, 0xb4, 0x12, 0xb9, 0x2d, 0xab, 0x19, 0x2e}

const (
	FingerprintVersion uint16 = 0x0000
	FingerprintLen           = 64
)

func GenerateP256() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

func MarshalUncompressed(pub *ecdsa.PublicKey) []byte {
	if pub == nil || pub.X == nil || pub.Y == nil {
		return nil
	}
	return elliptic.Marshal(elliptic.P256(), pub.X, pub.Y)
}

func UnmarshalUncompressed(b []byte) (*ecdsa.PublicKey, error) {
	x, y := elliptic.Unmarshal(elliptic.P256(), b)
	if x == nil {
		return nil, errors.New("godave/identity: invalid p256 public key")
	}
	return &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, nil
}

func userBuf(userID uint64, pub []byte) []byte {
	buf := make([]byte, 0, 2+len(pub)+8)
	var v [2]byte
	binary.BigEndian.PutUint16(v[:], FingerprintVersion)
	buf = append(buf, v[:]...)
	buf = append(buf, pub...)
	var id [8]byte
	binary.BigEndian.PutUint64(id[:], userID)
	buf = append(buf, id[:]...)
	return buf
}

func validPoint(pub []byte) bool {
	p, err := UnmarshalUncompressed(pub)
	if err != nil {
		return false
	}
	return p.X != nil
}

func FingerprintV0(localID uint64, localPub []byte, remoteID uint64, remotePub []byte) ([]byte, error) {
	if !validPoint(localPub) || !validPoint(remotePub) {
		return nil, errors.New("godave/identity: invalid p256 public key")
	}
	a := userBuf(localID, localPub)
	b := userBuf(remoteID, remotePub)
	p := make([]byte, 0, len(a)+len(b))
	if bytes.Compare(a, b) <= 0 {
		p = append(append(p, a...), b...)
	} else {
		p = append(append(p, b...), a...)
	}
	out, err := scrypt.Key(p, scryptSalt, 16384, 8, 2, FingerprintLen)
	for i := range p {
		p[i] = 0
	}
	for i := range a {
		a[i] = 0
	}
	for i := range b {
		b[i] = 0
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}

func FingerprintCode(fp []byte) (string, error) {
	return DisplayableCode(fp, 45, 5)
}

// selfSignableData builds signable = 0x1c + "MLS 1.0 DiscordSelfSignature"
// + QUICvarint(len(ctx)) + ctx, ctx = sessionID + ":" + pub.
// 0x1c is the MLS varint length of the 28-byte label, per the DAVE
// protocol spec (Persistent Public Key Upload).
const maxSessionIDLen = 256

func selfSignableData(sessionID string, pub []byte) ([]byte, error) {
	label := append([]byte{0x1c}, []byte("MLS 1.0 DiscordSelfSignature")...)
	ctx := append([]byte(sessionID+":"), pub...)
	out := append([]byte(nil), label...)
	var qerr error
	out, qerr = quicvarint.Append(out, uint64(len(ctx)))
	if qerr != nil {
		return nil, qerr
	}
	return append(out, ctx...), nil
}

func SelfSignature(priv *ecdsa.PrivateKey, sessionID string, pub []byte) ([]byte, error) {
	if priv == nil || priv.Curve != elliptic.P256() || priv.X == nil || priv.Y == nil {
		return nil, errors.New("godave/identity: invalid p256 private key")
	}
	own := pub
	_ = own
	if len(sessionID) == 0 || len(sessionID) > maxSessionIDLen || len(pub) == 0 {
		return nil, errors.New("godave/identity: invalid self-signature input")
	}
	signable, err := selfSignableData(sessionID, pub)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(signable)
	r, s, err := ecdsa.Sign(rand.Reader, priv, h[:])
	if err != nil {
		return nil, err
	}
	orderBytes := (priv.Curve.Params().BitSize + 7) / 8
	sig := make([]byte, 2*orderBytes)
	rb := r.Bytes()
	sb := s.Bytes()
	copy(sig[orderBytes-len(rb):orderBytes], rb)
	copy(sig[2*orderBytes-len(sb):], sb)
	return sig, nil
}

func VerifySelfSignature(pub *ecdsa.PublicKey, sessionID string, pubBytes, sig []byte) bool {
	if pub == nil || len(sessionID) == 0 || len(sessionID) > maxSessionIDLen || len(pubBytes) == 0 {
		return false
	}
	if pub.Curve != elliptic.P256() || pub.X == nil || pub.Y == nil {
		return false
	}
	fromBytes, err := UnmarshalUncompressed(pubBytes)
	if err != nil || fromBytes.X.Cmp(pub.X) != 0 || fromBytes.Y.Cmp(pub.Y) != 0 {
		return false
	}
	orderBytes := (pub.Curve.Params().BitSize + 7) / 8
	if len(sig) != 2*orderBytes {
		return false
	}
	signable, err := selfSignableData(sessionID, pubBytes)
	if err != nil {
		return false
	}
	h := sha256.Sum256(signable)
	r := new(big.Int).SetBytes(sig[:orderBytes])
	s := new(big.Int).SetBytes(sig[orderBytes:])
	return ecdsa.Verify(pub, h[:], r, s)
}
