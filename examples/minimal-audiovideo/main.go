package main

import (
	"context"
	"fmt"
	"log"

	godave "github.com/brzb0/godave"
	"github.com/brzb0/godave/pkg/codec"
)

func main() {
	ctx := context.Background()
	alice, err := godave.New(godave.WithGroupID("demo-av"), godave.WithUserID(1090123456789012345), godave.WithVideoCodec(codec.VP8))
	if err != nil {
		log.Fatal(err)
	}
	if err := alice.Join(ctx); err != nil {
		log.Fatal(err)
	}
	bob, err := godave.New(godave.WithGroupID("demo-av"), godave.WithUserID(2090123456789012345))
	if err != nil {
		log.Fatal(err)
	}
	if err := bob.AdoptBlobAndJoin(alice.ExportJoinBlob()); err != nil {
		log.Fatal(err)
	}
	vf, err := alice.ProtectVideo([]byte{0x10, 0x00, 0x01, 0x02})
	if err != nil {
		log.Fatal(err)
	}
	vp, err := bob.Unprotect(vf)
	if err != nil {
		log.Fatal(err)
	}
	af, err := alice.ProtectVoice([]byte("opus-20ms"))
	if err != nil {
		log.Fatal(err)
	}
	ap, err := bob.Unprotect(af)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("video ok: %dB->%dB audio ok: %q\n", 4, len(vp), ap)
}
