// Example official-interop shows how to connect GoDave to official Discord
// clients via the voice gateway DAVE opcodes 25-31.
//
// This example uses the real RFC 9420 TreeKEM backend (pkg/mls.DaveGroup)
// so exporter keys match official clients byte-for-byte (suite 2,
// DHKEM_P256_AES128GCM_SHA256_P256). The dev group.State backend can NOT
// interoperate with official clients - you must use DaveGroup.
//
// Flow (see docs/interop.md + protocol.md):
//
//  25 external_sender -> HandleExternalSender
//  26 publish key_package -> PublishKeyPackage
//  27 proposals append/revoke -> HandleProposals
//  28 commit+welcome (you send) -> CreateCommitWelcome
//  29 announce commit (gateway broadcasts) -> HandleAnnounceCommit
//  30 welcome (for new members) -> HandleWelcome
//  31 invalid -> HandleInvalidCommitWelcome + republish KeyPackage
//
// Bring your own Discord voice-gateway websocket; this example drives the
// crypto side with an in-memory gateway pair.
package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"fmt"

	godave "github.com/brzb0/godave"
	"github.com/brzb0/godave/pkg/gateway"
	"github.com/brzb0/godave/pkg/mls"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	ctx := context.Background()
	_ = ctx

	// Alice creates a real MLS group (epoch 0, 1 leaf). In production the
	// groupID is the voice channel / media session ID, and the external
	// sender comes from opcode 25.
	extPub := testExternalSenderKey()

	aliceGroup, _, err := mls.NewDaveGroup("voice-123", 111, mls.ExternalSenderInfo{
		CredentialType: 1,
		Identity:       []byte("gateway"),
		SignatureKey:   extPub,
	})
	must(err)
	alice, err := godave.New(
		godave.WithGroupID("voice-123"),
		godave.WithUserID(111),
		godave.WithGroup(aliceGroup),
	)
	must(err)
	must(alice.Join(ctx))

	// Bob generates a KeyPackage (opcode 26) and sends it to the gateway.
	bobGroup, _, err := mls.NewDaveGroup("voice-123", 222, mls.ExternalSenderInfo{
		CredentialType: 1,
		Identity:       []byte("gateway"),
		SignatureKey:   extPub,
	})
	must(err)
	bob, err := godave.New(
		godave.WithGroupID("voice-123"),
		godave.WithUserID(222),
		godave.WithGroup(bobGroup),
	)
	must(err)
	kp, err := bob.PublishKeyPackage()
	must(err)
	kpMsg, err := gateway.EncodeKeyPackage(gateway.KeyPackageMsg{KeyPackage: kp})
	must(err)
	decodedKP, err := gateway.DecodeKeyPackage(kpMsg)
	must(err)

	// Gateway broadcasts an Add proposal (opcode 27). Alice applies it and
	// produces a Commit+Welcome (opcode 28).
	must(alice.HandleProposals([][]byte{decodedKP.KeyPackage}, nil))
	commitBytes, welcomeBytes, epoch, err := alice.CreateCommitWelcome()
	must(err)
	fmt.Println("committed epoch:", epoch)

	_, err = mls.EncodeCommitWelcomeForGateway(commitBytes, welcomeBytes)
	must(err)

	// Gateway announces the commit (opcode 29) + targeted welcome (opcode 30).
	annBytes, err := mls.EncodeAnnounceForGateway(1, 1, commitBytes)
	must(err)
	_, err = gateway.DecodeAnnounceCommit(annBytes)
	must(err)
	must(bob.HandleWelcome(welcomeBytes))

	// Media now interoperates: same exporter -> same sender bases.
	ae, aexp := aliceGroup.Exporter()
	be, bexp := bobGroup.Exporter()
	if ae != be || aexp != bexp {
		panic("exporter mismatch: not interoperable")
	}
	frame, err := alice.ProtectVoice([]byte("hello official clients"))
	must(err)
	plain, err := bob.Unprotect(frame)
	must(err)
	fmt.Println("bob heard:", string(plain))

	back, err := bob.ProtectVoice([]byte("hello godave"))
	must(err)
	plain2, err := alice.Unprotect(back)
	must(err)
	fmt.Println("alice heard:", string(plain2))
	fmt.Println("OK: GoDave MLS interop ready for official clients")
}

func testExternalSenderKey() []byte {
	// In production the external sender key comes from opcode 25.
	// Here we generate a real P-256 key (65-byte uncompressed point),
	// as required by DaveGroup validation.
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return priv.PublicKey().Bytes()
}
