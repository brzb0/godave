# GoDave

Pure-Go Discord DAVE-style end-to-end encryption for voice and video frames.

Protocol: [discord/dave-protocol](https://github.com/discord/dave-protocol) v1.1 (DAVE v1).
MLS: RFC 9420, ciphersuite `DHKEM_P256_AES128GCM_SHA256_P256` (suite 2).
Media: AES-128-GCM with 8-byte truncated tags, per-sender ratchets from
`MLS-Exporter("Discord Secure Frames v0", LE64(userID), 16)`.

## Install

```bash
go get github.com/brzb0/godave
```

## Voice in 20 lines

```go
ctx := context.Background()
alice, _ := godave.New(godave.WithGroupID("voice-123"), godave.WithUserID(1090123456789012345))
_ = alice.Join(ctx)

bob, _ := godave.New(godave.WithGroupID("voice-123"), godave.WithUserID(2090123456789012345))
_ = bob.AdoptBlobAndJoin(alice.ExportJoinBlob()) // Welcome path in v0.1.0 demo

frame, _ := alice.ProtectVoice([]byte("opus-20ms"))
plain, _ := bob.Unprotect(frame)
```

Video works the same: `ProtectVideo` / `ProtectVideoWithCodec` (VP8, VP9,
H264, H265, AV1) + `Unprotect`. See `examples/` (including `examples/official-interop` for the Discord gateway flow). HPKE (RFC 9180, DHKEM P-256) lives in `pkg/hpke` for KeyPackage/Welcome decryption; the full TreeKEM backend for official clients is `pkg/mls.DaveGroup` (use `WithGroup`, not the dev backend).

## Layout

- `client.go` — high-level API (`New`, `Join`, `AdoptBlobAndJoin`, `ProtectVoice/Video`, `Unprotect`, `Rotate`, `AddMember/RemoveMember`)
- `pkg/crypto` — HKDF-SHA256, MLS `ExpandWithLabel`/`Exporter`, AES-128-GCM with truncated 8-byte tags
- `pkg/ratchet` — DAVE sender key ratchet (generation = MSB of 32-bit nonce, 10s retention)
- `pkg/sframe` — DAVE payload: interleaved frame + 8B tag + ULEB128 nonce + ULEB128 ranges + size + `0xFAFA`
- `pkg/codec` — OPUS/VP8/VP9/H264/H265/AV1 unencrypted ranges + H26x start-code avoidance
- `pkg/media` — `Protect`/`Unprotect`, replay protection, `0xF8FFFE` silence passthrough
- `pkg/group` — dev group + epoch + exporter + join blobs (same shape as MLS Welcome)
- `pkg/signal` — `Transport` interface + in-memory pair (bring your own Discord gateway)
- `pkg/gateway` — DAVE voice-gateway opcodes 0/4/11/13/21-31 + MLS suite constants
- `pkg/identity` — snowflake BE/LE helpers, P-256 keypairs, scrypt fingerprints + codes, self-signature codec
- `pkg/mls` — `Provider` interface + length-delimited MLS blob framing; `pkg/mls/cisco` documents the `cisco/go-mls` mapping
- `pkg/dave` — epoch transition manager (prepare/announce/ready/execute with quorum)

## Spec compliance (v0.2.0: crypto for official clients)

- Media ciphersuite AES-128-GCM, 8-byte tags, 32-bit truncated ULEB128 nonces expanded to 12 bytes (`00*8 || nonce_BE`).
- Sender base via MLS-Exporter label `"Discord Secure Frames v0"`, LE64 user ID, 16 bytes.
- Codec handling: OPUS/VP9 fully encrypted; VP8 1/10 bytes; H264/H265 NAL ranges and AV1 OBU ranges with same-generation nonce retries — see `docs/interop.md`.
- Control plane is a dev provider with the same interface as RFC 9420 (`epoch`, `exporter`, KeyPackage/Welcome-shaped blobs). Full TreeKEM wiring against Discord is the v0.1 goal.

## Docs

- `docs/getting-started.md`, `docs/architecture.md`, `docs/interop.md`, `docs/performance.md`

## Status

`v0.2.0` — usable GoDave-to-GoDave voice+video E2EE with transition manager, sliding-window replay, and epoch grace. See `CHANGELOG.md`.
