# Getting started

## Install

```bash
go get github.com/brzb0/godave@v0.0.0
```

Requires Go 1.23+.

## Voice

```go
package main

import (
	"context"
	"fmt"

	godave "github.com/brzb0/godave"
)

func main() {
	ctx := context.Background()
	alice, _ := godave.New(godave.WithGroupID("voice-123"), godave.WithUserID(1090123456789012345))
	_ = alice.Join(ctx)
	bob, _ := godave.New(godave.WithGroupID("voice-123"), godave.WithUserID(2090123456789012345))
	_ = bob.AdoptBlobAndJoin(alice.ExportJoinBlob())
	frame, _ := alice.ProtectVoice([]byte("opus-20ms"))
	plain, _ := bob.Unprotect(frame)
	fmt.Println(string(plain))
}
```

## Video

```go
frame, _ := alice.ProtectVideo(opusOrVP8Bytes)
plain, _ := bob.Unprotect(frame)
```

Use `ProtectVideoWithCodec` for VP8, VP9, H264, H265, AV1.

## Your own transport

GoDave never opens websockets. Implement `signal.Transport` with your
Discord library and pass it via `WithTransport`. See
`examples/custom-transport`. In v0.0.0 the MLS handshake travels as
`signal.Envelope` blobs; full gateway opcode wiring lands in v0.1.
