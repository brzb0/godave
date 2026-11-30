# Performance

Measured on AMD Ryzen 5 5600G (Windows): `BenchmarkProtectVoice` (Opus 120B) ~300 ns/op, 4 allocs/op.

## Techniques

- AES-128-GCM handles cached per key (`sync.Map`); CTR fallback uses a hand-rolled 32-bit counter matching GCM.
- Keys cached per `(sender, epoch, generation)`; ratchet sweep throttled to 1/s; single per-sender nonce counter shared by voice+video.
- `sframe` supplemental area built on a stack buffer; Opus/VP9 zero-copy fast path.
- Replay filter uses struct keys; epoch prune on sync.

## Known costs (v0.0.1 roadmap)

- `OpenAES128GCM` verifies by CTR-decrypt + recompute (Go stdlib has no 8-byte-tag GCM); ~2x AES passes per decrypt.
- `splitRanges`/`interleave` copy for frames with unencrypted ranges (VP8/H264); VP8 range descriptor allocs per frame.
- `Client.mu` serializes send/recv; per-sender lock splitting pending.

## Measure

```bash
go test ./pkg/media -bench . -benchmem
go test ./pkg/sframe -bench . -benchmem
```
