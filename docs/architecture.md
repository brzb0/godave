# Architecture

## Control plane (dev provider + transition manager, MLS-shaped)

`pkg/group` + `pkg/mls.Provider` mirror the DAVE control plane:

- `GroupID`, `Epoch`, `Exporter()` (32B per epoch).
- `AddMember` / `RemoveMember` / `Rotate` advance the epoch and re-derive the exporter (idempotent, rejects user 0, rejects rollback/group-mismatch blobs).
- `ExportJoinBlob` / `AdoptBlobAndJoin` carry `(groupID, epoch, exporter)` like a Welcome.
- `pkg/signal.Envelope` types (`commit`, `welcome`, `key-package`, `leave`) map to gateway opcodes 26-30.
- `pkg/gateway` holds opcodes 0/4/11/13/21-31, MLS suite constants, and the external sender codec.
- `pkg/mls/message.go` frames opaque MLS blobs length-delimited; `pkg/dave.Manager` drives prepare/announce/ready/execute transitions with member readiness and epoch ordering.

The v0.2.0 goal replaces the dev provider with RFC 9420 TreeKEM HPKE agreement. The media path only consumes `(exporter, epoch)` and does not change.

## Data plane (DAVE v1)

Per sender and epoch:

1. `sender_base = MLS-Exporter("Discord Secure Frames v0", LE64(userID), 16)`.
2. One `ratchet = KeyRatchet(sender_base)` shared by voice+video; `key = ratchet.get(generation)` where `generation = nonce >> 24`; forward jumps capped.
3. Single `nonce32` counter per sender shared by voice+video, reset to 0 on each epoch; expanded to `00*8 || nonce_BE`; H264 retries stay inside the generation.
4. Codec ranges split the frame: encrypted ranges joined as GCM plaintext, unencrypted ranges joined as GCM AAD (NLA/OBU aware for H264/H265/AV1).
5. AES-128-GCM encrypts; the 16B tag is truncated to 8B on the wire and verified in constant time via recompute.
6. Wire = `interleaved || tag8 || ULEB128(nonce) || ULEB128(ranges...) || supplSize || 0xFAFA`; entry size caps enforced on parse.
7. Receivers keep previous epoch ratchets ~10s (grace decrypt, no new sends) and reject key/nonce reuse; failures counted via `Client.Failures()`.

See `pkg/sframe`, `pkg/ratchet`, `pkg/codec`, `pkg/media`.
