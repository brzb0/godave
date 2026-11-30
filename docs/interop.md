# Interop

Target: official Discord clients speaking DAVE v1.1 over the voice gateway.

## What v0.2.0 guarantees

- GoDave to GoDave voice and video round-trips, tamper rejection, replay rejection, epoch rotation with 10s grace, silence passthrough.
- Byte-level payload shape: truncated 8B tags, ULEB128 nonces, `0xFAFA` footer, VP8 1/10-byte ranges, H264/H265 NAL ranges, AV1 OBU ranges with container-type drops, start-code scan with same-generation nonce retries.
- Key derivation labels and sizes per spec: `Discord Secure Frames v0`, LE64 context, 16B base; pinned KATs in `pkg/crypto/kat_test.go`.
- Control plane helpers: MLS blob framing (`pkg/mls`), external sender codec (`pkg/gateway`), epoch transition manager (`pkg/dave`) covering prepare/announce/ready/execute.

## Official-client interop (Unreleased: TreeKEM backend)

- `pkg/mls.DaveGroup` implements the full RFC 9420 TreeKEM backend for ciphersuite 2 (DHKEM_P256_AES128GCM_SHA256_P256, P-256 ECDSA, SHA-256), 100% Go: TLS codec, basic credentials (BE64 snowflake), LeafNode/KeyPackage sign/verify, ratchet tree + HPKE path secrets, Section 8 key schedule (joiner/epoch with GroupContext, welcome/init/sender-data/encryption/exporter/external/confirm/membership/resumption/authentication), Add/Remove proposals, Commit + Welcome + GroupInfo with confirmation tags and RFC transcript hashes, gateway helpers for opcodes 25-30, and `Client` integration (`PublishKeyPackage`, `HandleProposals`, `CreateCommitWelcome`, `HandleAnnounceCommit`, `HandleWelcome`, `HandleInvalidCommitWelcome`). Verified against OpenMLS suite-2 vectors + RFC 9180 KATs + `examples/official-interop` (two DaveGroups: commit epoch 1, identical exporter, bidirectional voice). Use `WithGroup(DaveGroup)` — the dev `group.State` backend can NOT interoperate with official clients.
- DAVE profile enforced: max 256 members / 511 tree nodes, P-256 point validation at every trust boundary, gateway-moderated removes only (72-byte signed envelopes, epoch-bound), lifetimes enforced (5min skew), welcome signatures + roster/tree/confirmed binding, transcript convergence committer/processor/joiner, atomic commit application.
- Live validation against official Discord clients still requires YOUR gateway credentials + an official client on the other side (cannot be done from CI here). Steps: capture `select_protocol_ack`, install opcode 25 via `HandleExternalSender`, publish opcode 26 via `PublishKeyPackage`, apply opcode 27 via `HandleProposals`, send opcode 28 via `CreateCommitWelcome`, drive `dave.Manager` announce(29)/ready(23)/execute(22), compare an OPUS frame both directions.

## Remaining gaps

- HPKE is implemented and verified (pkg/hpke): RFC 9180 DHKEM(P-256, HKDF-SHA256) + HKDF-SHA256 + AES-128-GCM, base mode, 100% Go, byte-exact against official cfrg vectors.
- No SFU packetization tests yet; video spanning multiple RTP packets needs integration testing against a real media session.
- Identity: basic credential is BE64 snowflake; P-256 keygen, pairwise scrypt fingerprints with 45-digit codes, and MLS-style self-signatures implemented in `pkg/identity` per spec.
- Trust: JoinBlob carries the epoch exporter as a bearer secret; the transport moving blobs MUST provide confidentiality and authenticity. Blobs reject group mismatch, rollback, same-epoch exporter swap, and SyncFromBlob rejects jumps beyond local+1. Each epoch uses a fresh random group secret, so removal genuinely revokes (ex-members cannot derive forward); only the committer may rotate next, others resync via blob.
- Membership gating: adopted clients start with an empty roster and accept any sender until members are learned (bounded by per-epoch 256-sender and replay-stream caps); use WithStrictSenders(true) to fail closed instead. Forged frames still cost HKDF+AES CPU each — rate-limit at the transport.
- Silence 0xF8FFFE passes through in clear per spec (SFU comfort noise): epoch-gated but unauthenticated and replayable by design.
- Roster: JoinBlob carries group membership with the epoch (cap 4096, zero-ID filtered); custom Provider backends must enforce the documented contract in pkg/mls (goroutine-safe, monotonic epochs, same invariants as group.State). Clients joined by Welcome start with an empty roster and accept any sender until members are learned via AddMember; per-epoch sender and replay-stream caps (256) bound this fail-open window.
- Forgery budget: 64-bit truncated tags (2^-64 per forgery); Client.Failures exposes consecutive auth failures as telemetry only.

## How to test against Discord (v0.2.0 path)

1. Capture `select_protocol_ack` (op 4) to confirm `dave_protocol_version`.
2. Exchange `dave_mls_external_sender_package` (25), decode with `gateway.DecodeExternalSender`, verify exactly one external sender.
3. Publish `dave_mls_key_package` (26), apply `dave_mls_proposals` (27), commit via `dave_mls_commit_welcome` (28) framed with `mls.EncodeBlob`.
4. Drive `dave.Manager` through announce (29) + ready (23) + execute (22); on execute, rotate and derive fresh sender ratchets.
5. Compare a known OPUS frame against an official client; both sides must decrypt.
