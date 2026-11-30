package godave

// GoDave implements Discord DAVE-style end-to-end encryption for voice
// and video frames in pure Go.
//
// The v0.2.0 data plane is usable today between GoDave peers: MLS-style
// epoch + exporter secret derives per-sender media keys, and every voice
// or video frame is protected with AES-128-GCM with truncated 8-byte tags.
//
// The crypto core is verified for official clients: MLS-Exporter matches RFC 9420
// (OpenMLS suite-2 vectors), the DAVE gateway binary opcodes 25-30 have a
// full wire codec, and identity verification (P-256, scrypt fingerprints,
// self-signatures) follows the DAVE spec.
//
// The control plane ships with a dependency-free local group provider that
// mirrors the cisco/go-mls concepts (epoch, exporter, KeyPackage/Welcome
// style join blobs). A full RFC 9420 TreeKEM handshake is the v0.3 goal for
// interop with official Discord clients.
//
// Start with New, Join, ProtectVoice/UnprotectVoice and
// ProtectVideo/UnprotectVideo. See docs/getting-started.md and examples/.
