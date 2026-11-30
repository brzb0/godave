package godave

// GoDave implements Discord DAVE-style end-to-end encryption for voice
// and video frames in pure Go.
//
// The v0.0.0 data plane is usable today between GoDave peers: MLS-style
// epoch + exporter secret derives per-sender media keys, and every voice
// or video frame is protected with XChaCha20-Poly1305.
//
// The control plane ships with a dependency-free local group provider that
// mirrors the cisco/go-mls concepts (epoch, exporter, KeyPackage/Welcome
// style join blobs). A full RFC 9420 TreeKEM wiring is the v0.1 goal for
// interop with official Discord clients.
//
// Start with New, Join, ProtectVoice/UnprotectVoice and
// ProtectVideo/UnprotectVideo. See docs/getting-started.md and examples/.
