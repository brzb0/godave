package godave

import gdcrypto "github.com/brzb0/godave/pkg/crypto"

func senderBase(exporter [32]byte, userID uint64) ([16]byte, error) {
	return gdcrypto.SenderBaseSecret(exporter[:], userID)
}
