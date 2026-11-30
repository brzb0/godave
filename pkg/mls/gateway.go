package mls

import (
	"fmt"

	"github.com/brzb0/godave/pkg/gateway"
)

// Discord voice-gateway wire bridging for DaveGroup (RFC 9420 DAVE).
//
// The gateway package owns the DATAGRAM wire framing (opcodes,
// sequence numbers, transition ids); this file owns the MLS payload
// mapping. KeyPackage, proposal, commit and welcome payloads pass
// through opaquely: no re-encoding, only framing.

// EncodeKeyPackageForGateway frames raw MLS KeyPackage bytes for the
// gateway OpKeyPackage datagram.
func EncodeKeyPackageForGateway(kpBytes []byte) ([]byte, error) {
	return gateway.EncodeKeyPackage(gateway.KeyPackageMsg{KeyPackage: kpBytes})
}

// DecodeKeyPackageFromGateway unwraps a gateway OpKeyPackage datagram,
// returning the raw MLS KeyPackage bytes.
func DecodeKeyPackageFromGateway(wire []byte) ([]byte, error) {
	m, err := gateway.DecodeKeyPackage(wire)
	if err != nil {
		return nil, err
	}
	return m.KeyPackage, nil
}

// EncodeProposalsForGateway frames proposal payloads for the gateway
// OpProposals datagram. When revoke is false msgs are appended MLS
// proposal messages; when revoke is true msgs are proposal refs to
// retract. Sequence numbers route gateway retries.
func EncodeProposalsForGateway(seq uint16, msgs [][]byte, revoke bool) ([]byte, error) {
	m := gateway.ProposalsMsg{SequenceNumber: seq}
	if revoke {
		m.Revoke = true
		m.Refs = msgs
	} else {
		m.Proposals = msgs
	}
	return gateway.EncodeProposals(m)
}

// EncodeProposalsAppendForGateway frames MLS proposal messages for append.
func EncodeProposalsAppendForGateway(seq uint16, proposals [][]byte) ([]byte, error) {
	return EncodeProposalsForGateway(seq, proposals, false)
}

// EncodeProposalsRevokeForGateway frames signed removes for revocation.
// DAVE profile: refs must be 72-byte gateway-signed remove envelopes
// (see EncodeSignedRemoveRef: user ID || external-sender signature), not
// 32-byte MLS proposal refs; HandleProposals verifies each envelope against
// the gateway key and never fabricates remove authorization.
func EncodeProposalsRevokeForGateway(seq uint16, refs [][]byte) ([]byte, error) {
	for i, r := range refs {
		if _, _, err := DecodeSignedRemoveRef(r); err != nil {
			return nil, fmt.Errorf("godave/mls: revoke ref %d: %w", i, err)
		}
	}
	return EncodeProposalsForGateway(seq, refs, true)
}

// DecodeProposalsFromGateway unwraps a gateway OpProposals datagram.
// Inspect ProposalsMsg.Revoke to tell append (Proposals) from revoke (Refs).
func DecodeProposalsFromGateway(wire []byte) (gateway.ProposalsMsg, error) {
	return gateway.DecodeProposals(wire)
}

// EncodeCommitWelcomeForGateway frames a commit with its optional welcome
// for the gateway OpCommitWelcome datagram. A nil or empty welcome sends
// commit-only.
func EncodeCommitWelcomeForGateway(commitBytes, welcomeBytes []byte) ([]byte, error) {
	return gateway.EncodeCommitWelcome(gateway.CommitWelcomeMsg{Commit: commitBytes, Welcome: welcomeBytes})
}

// DecodeCommitWelcomeFromGateway unwraps a gateway OpCommitWelcome datagram,
// returning the raw commit bytes and the welcome bytes (nil when absent).
func DecodeCommitWelcomeFromGateway(wire []byte) (commitBytes, welcomeBytes []byte, err error) {
	m, err := gateway.DecodeCommitWelcome(wire)
	if err != nil {
		return nil, nil, err
	}
	return m.Commit, m.Welcome, nil
}

// EncodeAnnounceForGateway frames a commit announcement for the gateway
// OpAnnounceCommitTransition datagram.
func EncodeAnnounceForGateway(seq, transition uint16, commitBytes []byte) ([]byte, error) {
	return gateway.EncodeAnnounceCommit(gateway.AnnounceCommitMsg{SequenceNumber: seq, TransitionID: transition, Commit: commitBytes})
}

// DecodeAnnounceFromGateway unwraps a gateway OpAnnounceCommitTransition
// datagram.
func DecodeAnnounceFromGateway(wire []byte) (gateway.AnnounceCommitMsg, error) {
	return gateway.DecodeAnnounceCommit(wire)
}

// EncodeWelcomeMsgForGateway frames a welcome for the gateway OpWelcome
// datagram.
func EncodeWelcomeMsgForGateway(seq, transition uint16, welcomeBytes []byte) ([]byte, error) {
	return gateway.EncodeWelcome(gateway.WelcomeMsg{SequenceNumber: seq, TransitionID: transition, Welcome: welcomeBytes})
}

// DecodeWelcomeMsgFromGateway unwraps a gateway OpWelcome datagram.
func DecodeWelcomeMsgFromGateway(wire []byte) (gateway.WelcomeMsg, error) {
	return gateway.DecodeWelcome(wire)
}

// ExternalSenderFromGateway maps a gateway external-sender package onto
// the DaveGroup ExternalSenderInfo. No private key travels the gateway,
// so Priv stays nil; callers needing ProposeRemove must install one. A
// non-empty SignatureKey must be a valid P-256 point; malformed keys are
// rejected fail-closed instead of installing a key that verification would
// silently skip.
func ExternalSenderFromGateway(p gateway.ExternalSenderPackage) (ExternalSenderInfo, error) {
	if len(p.ExternalSender.SignatureKey) > 0 {
		if err := leafValidateP256Point(p.ExternalSender.SignatureKey, "external sender key"); err != nil {
			return ExternalSenderInfo{}, err
		}
	}
	return ExternalSenderInfo{
		CredentialType: p.ExternalSender.CredentialType,
		Identity:       append([]byte(nil), p.ExternalSender.Identity...),
		SignatureKey:   append([]byte(nil), p.ExternalSender.SignatureKey...),
	}, nil
}

// ValidateCommitForDave enforces DAVE voice-gateway commit rules on an
// encoded ProposalCommit (see proposal.go: ProposalCommit.Encode).
//
// Rules:
//   - commit carries at least one proposal entry,
//   - every entry is a proposal ref (inline proposals are rejected;
//     Add KeyPackages travel via the proposals append path and are
//     referenced by ref, never inlined),
//   - the ref set equals exactly the unrevoked cached ref set:
//     unknown refs and missing cached refs are both rejected.
//
// Add/Remove-only typing is enforced at proposal admission
// (Proposal.Validate and DecodeProposal accept only Add and Remove),
// since 32-byte refs are opaque to type. Each cached ref must be 32
// bytes; commit decode failures and rule violations return descriptive
// errors.
func ValidateCommitForDave(commitBytes []byte, cachedRefs [][]byte) error {
	if len(commitBytes) == 0 {
		return fmt.Errorf("godave/mls: invalid commit: empty commit bytes (at least one proposal ref required)")
	}
	c, _, err := DecodeCommit(commitBytes)
	if err != nil {
		return fmt.Errorf("godave/mls: invalid commit: malformed commit: %w", err)
	}
	if len(c.Proposals) == 0 {
		return fmt.Errorf("godave/mls: invalid commit: no proposals (at least one proposal ref required)")
	}
	for i, e := range c.Proposals {
		if e.Type != ProposalOrRefReference {
			return fmt.Errorf("godave/mls: invalid commit: entry %d is inline, refs only (send Add KeyPackages via proposals append)", i)
		}
	}
	cached := make(map[string]struct{}, len(cachedRefs))
	for i, r := range cachedRefs {
		if len(r) != 32 {
			return fmt.Errorf("godave/mls: invalid cached refs: entry %d is %d bytes, want 32", i, len(r))
		}
		cached[string(r)] = struct{}{}
	}
	seen := make(map[string]struct{}, len(c.Proposals))
	for i, e := range c.Proposals {
		key := string(e.Ref[:])
		if _, dup := seen[key]; dup {
			return fmt.Errorf("godave/mls: invalid commit: duplicate proposal ref %x at entry %d", e.Ref, i)
		}
		seen[key] = struct{}{}
		if _, ok := cached[key]; !ok {
			return fmt.Errorf("godave/mls: invalid commit: unknown proposal ref %x at entry %d (not in cached set)", e.Ref, i)
		}
	}
	for _, r := range cachedRefs {
		if _, ok := seen[string(r)]; !ok {
			return fmt.Errorf("godave/mls: invalid commit: missing cached proposal ref %x (commit must include all unrevoked cached refs)", []byte(r))
		}
	}
	return nil
}
