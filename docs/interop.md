# Interop

Target: official Discord clients speaking DAVE v1.1 over the voice gateway.

## What v0.0.0 guarantees

- GoDave to GoDave voice and video round-trips, tamper rejection, replay rejection, epoch rotation, silence passthrough.
- Byte-level payload shape: truncated 8B tags, ULEB128 nonces, `0xFAFA` footer, VP8 1/10-byte ranges, H26x start-code scan with up to 10 nonce retries.
- Key derivation labels and sizes per spec: `Discord Secure Frames v0`, LE64 context, 16B base; generation is the MSB of the 32-bit nonce.

## Gaps before Discord interop

- Full RFC 9420 TreeKEM (KeyPackage, Proposal, Commit, Welcome) is not yet wired to opcodes 25-31; v0.0.0 uses dev join blobs with the same `(groupID, epoch, exporter)` shape.
- H264/H265 NAL-level range selection and AV1 OBU handling are simplified to full-encrypt plus start-code avoidance. OPUS, VP9, and VP8 key/non-key handling match the spec.
- No SFU packetization tests yet; video spanning multiple RTP packets needs integration testing against a real media session.
- Identity: basic credential is BE64 snowflake; persistent/ephemeral key verification UI (fingerprints, epoch authenticator codes) is limited to `pkg/identity` helpers.

## How to test against Discord (v0.1 path)

1. Capture `select_protocol_ack` (op 4) to confirm `dave_protocol_version`.
2. Exchange `dave_mls_external_sender_package` (25) and verify exactly one external sender.
3. Publish `dave_mls_key_package` (26), apply `dave_mls_proposals` (27), commit via `dave_mls_commit_welcome` (28).
4. On `dave_mls_announce_commit_transition` (29) + `dave_protocol_execute_transition` (22), rotate to the new epoch and derive fresh sender ratchets.
5. Compare a known OPUS frame against an official client; both sides must decrypt.
