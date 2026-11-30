package gateway

import (
	"errors"
	"testing"
)

func TestSentinelWiring(t *testing.T) {
	es := ExternalSender{CredentialType: 1, Identity: []byte{1}, SignatureKey: testValidSigKey(t)}
	enc, err := EncodeExternalSenderPackage(ExternalSenderPackage{SequenceNumber: 1, ExternalSender: es})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeExternalSenderPackage(append(enc, 0xFF)); !errors.Is(err, ErrWireMalformed) {
		t.Fatalf("trailing must be Malformed, got %v", err)
	}
	if _, err := DecodeExternalSenderPackage(enc[:2]); !errors.Is(err, ErrWireTruncated) {
		t.Fatalf("short must be Truncated, got %v", err)
	}
}
