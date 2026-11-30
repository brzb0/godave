package main

import (
	"context"
	"fmt"
	"log"

	godave "github.com/brzb0/godave"
)

func main() {
	ctx := context.Background()
	alice, err := godave.New(godave.WithGroupID("demo-voice"), godave.WithUserID(1090123456789012345))
	if err != nil {
		log.Fatal(err)
	}
	if err := alice.Join(ctx); err != nil {
		log.Fatal(err)
	}
	bob, err := godave.New(godave.WithGroupID("demo-voice"), godave.WithUserID(2090123456789012345))
	if err != nil {
		log.Fatal(err)
	}
	if err := bob.AdoptBlobAndJoin(alice.ExportJoinBlob()); err != nil {
		log.Fatal(err)
	}
	frame, err := alice.ProtectVoice([]byte("opus-payload-20ms"))
	if err != nil {
		log.Fatal(err)
	}
	plain, err := bob.Unprotect(frame)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("voice ok: %q epoch=%d nonce=%d wire=%dB\n", plain, frame.Epoch, frame.Nonce, len(frame.Wire))
}
