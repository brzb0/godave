# Changelog

## [v0.3.0] - 2026-11-30
### Added
- RFC 9420 MLS TreeKEM for official-client interop (ciphersuite 2 only, 100% Go, no cgo): TLS codec, basic credentials (BE64 snowflake), P-256 LeafNode/KeyPackage sign/verify, ratchet tree with resolution/copath/tree-hash/parent-hash, HPKE path-secret encryption, full Section 8 key schedule (joiner/epoch with GroupContext, welcome/init/sender-data/encryption/exporter/external/confirm/membership/resumption/authentication), Proposals (Add/Remove) + Commit + Welcome + GroupInfo with confirmation tags, DaveGroup implementing mls.Provider, gateway helpers for opcodes 25-30, Client integration (PublishKeyPackage/HandleProposals/CreateCommitWelcome/HandleAnnounceCommit/HandleWelcome) + examples/official-interop. Verified against OpenMLS suite-2 key-schedule vectors and RFC 9180 KATs; `go test -race` green on Linux.

## [v0.2.0] - 2026-11-30
### Fixed
- Seam hardening round 11 (final review): no-callbacks-under-lock with serialized membership ops, Adopt GroupID pre-check (deadlock fix), same-epoch roster equality, empty-roster rejection, RemoveMember(0) rejected, Unprotect requires joined, ErrTooManySenders on stream-cap exhaustion, sendNonce reset per epoch.
- Seam hardening (rounds 9-10): provider contract with jump semantics (+32 join, +1 sync), GroupID/typed-nil validation, Adopt Join-guard + roster-delta callbacks, same-epoch roster equality, RemoveMember(0) rejection, Unprotect requires joined state.
### Added
- Interop seam: mls.Provider is the full control-plane contract (group.State stays the default dev backend); JoinBlob carries the member roster (cap 4096, zero-ID filtered) so both directions validate; full-stack signaling interop test over binary opcodes 25-30 with quorum, epoch activation and bidirectional media.
- RFC 9420 conformance: MLS-Exporter verified byte-exact against official OpenMLS suite-2 vectors (two-step DeriveSecret + Expand with QUIC-varint framing).
- Full DAVE voice-gateway binary wire codec (opcodes 25-30): external sender package, key package, proposals append/revoke, commit+welcome, announce-commit transition, welcome — with roundtrip and truncation tests.
- Identity verification crypto per spec: P-256 keygen (X9.62), pairwise scrypt fingerprints (N=16384,r=8,p=2,64B) with 45-digit displayable codes, MLS-style self-signature with QUIC-varint framing plus verify.
- DAVE frame byte-shape KAT pinning wire layout (tag truncation, ULEB128 nonce, 0xFAFA footer).
### Fixed
- Seam hardening (rounds 6-8): roster validation on all import paths (4096 cap, zero/empty rejection, same-epoch roster equality), validated-before-mutate ordering, diverged-state guard with heal-on-sequential, ImportSyncBlob +1 pin, typed-nil/new-group validation, OnPeer/OnEpoch only on real change, Unprotect requires joined state.
- MLS-Exporter used single-step HKDF-Expand; now matches RFC 9420 two-step construction (sender-base keys change accordingly).

## [v0.1.0] - 2026-11-30
### Fixed (review round 5: interop crypto)
- RFC 9420 conformance: MLS-Exporter fixed to two-step construction and verified byte-exact against official OpenMLS suite-2 vectors (single-step Expand was wrong for all derived keys).
- Full DAVE binary wire codec (opcodes 25-30) with roundtrip, truncation, trailing-byte and empty-payload tests.
- Identity verification per spec: P-256 keypairs, scrypt pairwise fingerprints with 45-digit codes and KAT pins, MLS-style self-signature with verified 0x1c label framing.
- DAVE frame byte-shape KAT pinning wire layout; shared internal QUIC-varint with range/minimal checks and boundary tests.
- Gateway hardening: 256-proposal cap, strict append/revoke separation, empty payload rejection, shared truncation sentinel, sequencing documentation.
### Fixed (review round 7: final lows)
- Removed duplicate epoch-jump check; empty proposal/ref elements rejected both directions; malformed wire errors wrapped with ErrWireMalformed sentinel.
- Identity: P-256 point validation in SelfSignature, KAT provenance notes, pinned signable bytes.
- BenchmarkParse uses non-zero key again (0 allocs); KAT provenance headers on local pins.
### Added (interop milestone)
- MLS provider seam: Client now depends on the mls.Provider interface; group.State stays the default dev backend; TreeKEM backends can plug in without touching the media path.
- Roster travels with the epoch in JoinBlob; adopted/synced members share membership, enabling bidirectional strict-sender checks.
- Full-stack signaling interop test: fake gateway speaking binary opcodes 25-30 + transition manager with quorum + epoch activation + bidirectional voice/video.
### Fixed (review round 8: final review lows)
- extsender trailing bytes now wrapped with ErrWireMalformed (was Truncated); sentinel wiring test added.
- Full review sweep CLEAR across security, quality and efficiency with -race green on Linux.
### Fixed (review round 8: provider seam + roster)
- Client depends on the mls.Provider interface (full contract documented); group.State stays the default backend.
- JoinBlob carries the member roster with the epoch (4096 cap, zero-ID rejection, empty-roster rejection, same-epoch re-affirm is a no-op); ImportSyncBlob pins sync to +1.
- AdoptBlobAndJoin rejects when already joined and emits OnPeer/OnEpoch; SyncFromBlob/Adopt validate GroupID up front and emit roster-delta OnPeer events.
- New validates provider GroupID match and typed-nil providers; RemoveMember(0) rejected; validated-before-mutate ordering everywhere.
- Full-stack interop test: binary opcodes 25-30 + transition manager with quorum + epoch activation + bidirectional media (caught the missing roster propagation).
### Fixed (review round 6: quality hardening)
- Shared internal QUIC-varint (2^62 cap, minimal encoding, boundary tests); all KDF/wire/identity paths migrated.
- Gateway: ErrWireTruncated vs ErrWireMalformed split, 16MB encode cap, 256-proposal and non-empty element/payload enforcement, mixed append/revoke rejection.
- Identity: P-256 point validation, nil guards, sessionID cap, pinned signable bytes; KAT provenance notes.
- Ratchet: no-defer-in-loop zeroing; group jump cap (>+32) and empty-roster MarkReady guard; KDF label/context bounds.
### Fixed (review round 5: interop hardening)
- Shared internal QUIC-varint package with 2^62 cap and minimal-encoding checks; all KDF/wire/identity paths migrated.
- Gateway codec: ErrWireTruncated vs ErrWireMalformed split, 16MB opaque cap on encode, 256-proposal and non-empty element enforcement, empty key-package/commit/welcome rejection, mixed append/revoke rejection.
- Identity: P-256 point validation, nil-guard hardening, self-signature input caps, verified 0x1c label framing, pinned signable bytes.
- KDF: PRK length and label/context bounds; AEAD decrypt size cap; zero-key Seal/Open rejection; pooled scratch zeroed on all paths.
- Docs: KAT provenance notes (official vs locally-pinned vectors), v0.2.0 headers, silence/trust caveats.
### Fixed (review round 4: final security)
- Epoch chain uses fresh randomness per advance: ex-members cannot derive future keys (real revocation on RemoveMember).
- Decrypt-side growth closed: sender allowlist gate with StrictSenders opt-in, ephemeral ratchets destroyed on failure, per-epoch 256-sender and stream caps, bounded AEAD cache (1024) with purge on destroy.
- Group mutation ordered before advance (no diverged pollution); ImportSyncBlob pins sync jumps; blob length capped; zero-value Epoch/Exporter after destroy.
- Join commit on detached 5s context; silence documented as spec-mandated cleartext; JoinBlob trust and telemetry-only Failures documented.
### Fixed (review round 3)
- Ephemeral decrypt ratchets promoted only after successful auth; unknown senders never grow state.
- Diverged groups refuse advancement until sequential resync heals; same-epoch re-affirm preserves diverged; ErrEpochJump on sync jumps.
- Group/manager/signal hardening: sentinels, Abort, epoch bound, empty-member quorum guard, trailing-byte and minimal-ULEB128 strictness, shared close with drain.
- Hot path: IsMember map lookup (no Members sort), RLock fast path for ratchets, replay too-old rejection, ratchet generation cap, unified bounded AEAD cache.
### Fixed (review round 2)
- Efficiency pass: pooled tag scratch kept small-only with zeroing, transition IDs skip live entries, lazy Ready maps, RLock epoch reads.
- Ratchet decrypt path no longer mutates state pre-auth (Peek derive + Confirm after decrypt).
- Transition manager enforces announce-before-ready/execute with quorum, prunes executed IDs, returns copies.
- Group blobs reject same-epoch exporter swap; SyncFromBlob pins jumps to local+1; destroyed groups refuse mutation.
- Shared transport close wakes both ends; AEAD cache skips zero keys; tag scratch zeroed before pool return.
- SFrame range overflow checks before int casts; VP8 short keyframes fully encrypt; AV1/H264 fail closed.
- Security round 3: decrypt-side ratchet creation gated by membership plus per-epoch sender cap; diverged-state guard with heal-on-sequential-resync; pooled AEAD scratch size-guarded and zeroed; transition ID collision skip; silence documented as spec-mandated cleartext with epoch gating.
### Added
- Codec-aware ranges: H264/H265 Annex-B NAL iteration (VCL header-only clear), AV1 OBU parsing with container-type drops, VP8 key/non-key handling; stack-buffer range path.
- Control plane: MLS blob framing (`pkg/mls`), external sender codec (`pkg/gateway`), epoch transition manager (`pkg/dave`) with prepare/announce/ready/execute and ordering guards.
- Robustness: sliding-window replay with epoch prune, wire/parse size caps, nonce-exhaustion error, `Close` wakes `Recv`, `Destroy()` zeroization for Client/Group/Ratchet, auth-failure counter (`Failures()`), epoch grace decrypt.
- Performance: split locks (state/send/ratchets), HKDF outside ratchet lock, pooled tag-recompute scratch, new benchmarks (roundtrip, VP8, parse, ratchet hit).
- Spec KATs (`pkg/crypto/kat_test.go`), concurrency + rollback + grace tests, CI workflow.
### Fixed
- Same-generation H264 nonce retries; Parse range-count cap; use-after-put race in tag-recompute pool.

## [v0.0.0] - 2026-11-30
### Added
- DAVE v1 data plane per discord/dave-protocol v1.1: AES-128-GCM with truncated 8-byte tags, ULEB128 nonces, interleaved frames, 0xFAFA magic, 0xF8FFFE silence passthrough.
- Sender keys via MLS-Exporter (label Discord Secure Frames v0, LE64 user ID, 16B) plus single per-sender ratchet shared by voice+video with one 32-bit nonce counter and 10s retention.
- Voice and video protect/unprotect with VP8 1/10-byte ranges and H264/H265 start-code avoidance.
- High-level Client, dev group/epoch control plane, Transport abstraction, gateway opcodes 0/4/11/13/21-31, identity helpers.
- Examples minimal-voice, minimal-audiovideo, custom-transport; docs getting-started, architecture, interop, performance.
### Fixed (review findings)
- Voice/video nonce-reuse across shared keys: one per-sender counter and ratchet for all media.
- H264 retry nonce now propagated; retries never cross generation boundaries.
- Replay keyed on authenticated inner nonce and marked only after successful decrypt; outer/inner mismatch rejected.
- Ratchet forward jumps capped; join blobs reject group mismatch and epoch rollback; silence documented as unauthenticated per spec.
