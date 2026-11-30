# Performance

Measured on AMD Ryzen 5 5600G (Windows).

```
BenchmarkProtectVoice-12   ~300 ns/op   4 allocs/op
```

## Techniques

- AES-128-GCM handles cached per key (`sync.Map`); pooled scratch for tag recompute; hand-rolled 32-bit CTR matching GCM.
- Keys cached per `(sender, epoch, generation)`; ratchet sweep throttled to 1s; single per-sender nonce counter shared by voice+video.
- Locks split: state / send counter / ratchets; HKDF derivation outside the ratchet lock.
- `sframe` supplemental area built on a stack buffer; Opus/VP9 zero-copy fast path; VP8 ranges on stack buffer; replay uses struct keys with sliding window.

## Known costs (v0.2.0 roadmap: handle-carrying AEAD per ratchet entry, fused in-place decrypt, parallel throughput benches)

- `OpenAES128GCM` verifies by CTR-decrypt + recompute (Go stdlib has no 8-byte-tag GCM); ~2x AES passes per decrypt.
- `splitRanges`/`interleave` copy for frames with unencrypted ranges (VP8/H264); large-frame decrypt allocates plaintext + copy into caller buffer.
- Replay window is a bounded map with periodic purge; bitmap optimization pending.

## Measure

```bash
go test ./pkg/media -bench . -benchmem
go test ./pkg/sframe -bench . -benchmem
go test ./pkg/ratchet -bench . -benchmem
go test ./pkg/crypto -bench . -benchmem
```
