package main

import (
	"context"
	"fmt"
	"log"

	godave "github.com/brzb0/godave"
	"github.com/brzb0/godave/pkg/signal"
)

func main() {
	ctx := context.Background()
	ta, tb := signal.NewInMemoryPair(16)
	defer ta.Close()
	defer tb.Close()
	alice, err := godave.New(godave.WithGroupID("demo-t"), godave.WithUserID(1), godave.WithTransport(ta))
	if err != nil {
		log.Fatal(err)
	}
	if err := alice.Join(ctx); err != nil {
		log.Fatal(err)
	}
	env, err := tb.Recv(ctx)
	if err != nil {
		log.Fatal(err)
	}
	bob, err := godave.New(godave.WithGroupID("demo-t"), godave.WithUserID(2), godave.WithTransport(tb))
	if err != nil {
		log.Fatal(err)
	}
	if err := bob.AdoptBlobAndJoin(env.Blob); err != nil {
		log.Fatal(err)
	}
	f, err := alice.ProtectVoice([]byte("via-transport"))
	if err != nil {
		log.Fatal(err)
	}
	p, err := bob.Unprotect(f)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("transport ok: %q\n", p)
}
