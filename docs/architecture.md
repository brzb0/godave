# Architecture

## Control plane (dev provider, MLS-shaped)

`pkg/group` + `pkg/mls.Provider` mirror the DAVE control plane:

- `GroupID`, `Epoch`, `Exporter()` (32B per epoch).
- `AddMember` / `RemoveMember` / `Rotate` advance the epoch and re-derive the exporter.
- `ExportJoinBlob` / `AdoptBlobAndJoin` carry `(groupID, epoch, exporter)` like a Welcome.
- `pkg/signal.Envelope` types (`commit`, `welcome`, `key-package`, `leave`) map to gateway opcodes 26-30.
- `pkg/gateway` holds opcodes 0/4/11/13/21-31 and MLS constants (suite 2, basic credentials).

The v0.1 goal replaces this dev provider with RFC 9420 TreeKEM
(`cisco/go-mls` tracks a 2021 draft, so it is documented in
`pkg/mls/cisco` but not a default dependency). The media path does not
change because it only consumes `(exporter, epoch)`.

## Data plane (DAVE v1)

Per sender and epoch:

1. `sender_base = MLS-Exporter("Discord Secure Frames v0", LE64(userID), 16)`.
2. `ratchet = KeyRatchet(sender_base)`; `key = ratchet.get(generation)` where `generation = nonce >> 24`.
3. `nonce32` is a per-sender counter reset to 0 on each epoch; expanded to `00*8 || nonce_BE`.
4. Codec ranges split the frame: encrypted ranges joined as GCM plaintext, unencrypted ranges joined as GCM AAD.
5. AES-128-GCM encrypts; the 16B tag is truncated to 8B on the wire and verified in constant time.
6. Wire = `interleaved || tag8 || ULEB128(nonce) || ULEB128(ranges...) || supplSize || 0xFAFA`.
7. Receivers keep the previous epoch ratchet ~10s and reject key/nonce reuse.

See `pkg/sframe`, `pkg/ratchet`, `pkg/codec`, `pkg/media`.
