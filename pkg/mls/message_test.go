package mls

import (
	"bytes"
	"testing"
)

func TestBlobRoundtrip(t *testing.T) {
	enc, err := EncodeBlob([]byte("mls-bytes"))
	if err != nil {
		t.Fatal(err)
	}
	dec, n, err := DecodeBlob(enc)
	if err != nil || n != len(enc) || !bytes.Equal(dec, []byte("mls-bytes")) {
		t.Fatalf("%q %d %v", dec, n, err)
	}
	if _, _, err := DecodeBlob(enc[:2]); err != ErrTruncated {
		t.Fatalf("got %v", err)
	}
}
