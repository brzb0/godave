# Changelog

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
