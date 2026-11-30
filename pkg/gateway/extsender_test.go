package gateway

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
)

func testValidSigKey(t *testing.T) []byte {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return elliptic.Marshal(elliptic.P256(), priv.X, priv.Y)
}

func TestExternalSenderCodec(t *testing.T) {
	es := ExternalSender{CredentialType: 1, Identity: []byte{0, 0, 0, 0, 1, 2, 3, 4}, SignatureKey: testValidSigKey(t)}
	enc, err := EncodeExternalSender(es)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := DecodeExternalSender(enc)
	if err != nil {
		t.Fatal(err)
	}
	if dec.CredentialType != 1 || !bytes.Equal(dec.Identity, es.Identity) || !bytes.Equal(dec.SignatureKey, es.SignatureKey) {
		t.Fatalf("%+v", dec)
	}
	if _, err := DecodeExternalSender(enc[:3]); err == nil {
		t.Fatal("expected truncation error")
	}
}

func TestExternalSenderCodecRejectsInvalidPoint(t *testing.T) {
	es := ExternalSender{CredentialType: 1, Identity: []byte{0, 0, 0, 0, 1, 2, 3, 4}, SignatureKey: []byte{9, 9, 9}}
	enc, err := EncodeExternalSender(es)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeExternalSender(enc); err == nil {
		t.Fatal("invalid P-256 point must fail decode")
	}
}
