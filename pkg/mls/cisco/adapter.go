// Package cisco documents how GoDave maps to cisco/go-mls.
//
// The v0.0.0 core is dependency-free on purpose: cisco/go-mls tracks a
// 2021 MLS draft, pulls old crypto (go-hpke, circl, x448) and its State
// API is explicitly unstable. Depending on it by default would make GoDave
// heavier and break interop with current Discord DAVE (RFC 9420).
//
// Mapping used for v0.1 full TreeKEM wiring:
//
//	cisco/go-mls State.GroupID      -> group.State.GroupID
//	cisco/go-mls State.Epoch        -> group.State.Epoch
//	cisco/go-mls keyScheduleEpoch   -> crypto.ExporterFromGroupSecret
//	cisco/go-mls Welcome/Secrets   -> signal.Envelope(MsgWelcome) + group.JoinBlob
//	cisco/go-mls Commit/Proposal    -> signal.Envelope(MsgCommit) + epoch advance
//
// To experiment with the draft implementation, add it explicitly:
//
//	go get github.com/cisco/go-mls@v0.0.0-20210331162924-158a3829b839
//
// and implement mls.Provider with NewEmptyState / NewJoinedState in your
// own package. The core Client only depends on the small Provider
// interface, so swapping the control plane does not change the media path.
package cisco
