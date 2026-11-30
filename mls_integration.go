package godave

import (
	"github.com/brzb0/godave/pkg/gateway"
	"github.com/brzb0/godave/pkg/mls"
)

// MLS gateway integration. All methods below require the Client to be backed
// by a *mls.DaveGroup (see pkg/mls/dave_group.go); with any other Provider
// (e.g. the default group.State) they return ErrNotSupported without mutating
// state. Epoch-advance side effects mirror AddMember/Rotate/SyncFromBlob:
// touchCurrentEpoch, replay.PruneBefore, send-nonce reset, then OnPeer/OnEpoch
// callbacks fired after internal locks are released.

// daveGroup returns the backing *mls.DaveGroup or ErrNotSupported.
func (c *Client) daveGroup() (*mls.DaveGroup, error) {
	d, ok := c.grp.(*mls.DaveGroup)
	if !ok || d == nil {
		return nil, ErrNotSupported
	}
	return d, nil
}

// PublishKeyPackage generates a fresh MLS KeyPackage binding the client's
// own UserID, for advertisement to an inviter. The private material is kept
// inside the DaveGroup (and a process-wide registry) so a later
// HandleWelcome on this client can decrypt and adopt the group.
func (c *Client) PublishKeyPackage() ([]byte, error) {
	d, err := c.daveGroup()
	if err != nil {
		return nil, err
	}
	return d.GenerateKeyPackage(c.opts.UserID)
}

// HandleExternalSender installs the voice gateway external sender advertised
// in a gateway ExternalSenderPackage. Stored for Remove-proposal verification
// on ProcessCommit (see DaveGroup.SetExternalSender).
func (c *Client) HandleExternalSender(pkg gateway.ExternalSenderPackage) error {
	d, err := c.daveGroup()
	if err != nil {
		return err
	}
	return d.SetExternalSender(mls.ExternalSenderInfo{
		CredentialType: pkg.ExternalSender.CredentialType,
		Identity:       append([]byte(nil), pkg.ExternalSender.Identity...),
		SignatureKey:   append([]byte(nil), pkg.ExternalSender.SignatureKey...),
	})
}

// HandleProposals queues gateway-distributed proposals for the next commit:
// each entry of proposals must be an encoded MLS KeyPackage (forwarded to
// ProposeAdd) and each entry of refs must be a 72-byte gateway-signed
// remove envelope (8-byte big-endian user ID followed by the 64-byte
// external-sender signature, see mls.EncodeSignedRemoveRef), forwarded to
// ProposeRemoveSigned for gateway-key verification.
//
// DAVE profile: removes are gateway-moderated only. Raw 8-byte user IDs
// and 32-byte MLS proposal refs are rejected here (fail closed): this path
// never fabricates remove authorization, and member-initiated removes are
// NOT permitted.
func (c *Client) HandleProposals(proposals [][]byte, refs [][]byte) error {
	d, err := c.daveGroup()
	if err != nil {
		return err
	}
	for _, p := range proposals {
		if err := d.ProposeAdd(p); err != nil {
			return err
		}
	}
	for _, r := range refs {
		uid, sig, err := mls.DecodeSignedRemoveRef(r)
		if err != nil {
			return err
		}
		if err := d.ProposeRemoveSigned(uid, sig); err != nil {
			return err
		}
	}
	return nil
}

// CreateCommitWelcome commits all cached proposals, advances the epoch and
// returns the commit and welcome bytes for distribution. The committer is
// marked joined.
func (c *Client) CreateCommitWelcome() (commitBytes, welcomeBytes []byte, epoch uint64, err error) {
	d, err := c.daveGroup()
	if err != nil {
		return nil, nil, 0, err
	}
	c.membershipMu.Lock()
	before := c.rosterSnapshot()
	commitBytes, welcomeBytes, epoch, err = d.CreateCommit()
	if err != nil {
		cur := c.grp.Epoch()
		c.membershipMu.Unlock()
		return nil, nil, cur, mapGroupErr(err)
	}
	c.touchCurrentEpoch()
	c.replay.PruneBefore(epoch)
	c.sendMu.Lock()
	c.sendNonce = 0
	c.sendMu.Unlock()
	after := c.rosterSnapshot()
	c.membershipMu.Unlock()
	c.stateMu.Lock()
	c.joined = true
	c.stateMu.Unlock()
	c.emitRosterDiff(before, after)
	if c.opts.OnEpoch != nil {
		c.opts.OnEpoch(epoch)
	}
	return commitBytes, welcomeBytes, epoch, nil
}

// HandleAnnounceCommit applies a gateway-announced commit from another
// committer and advances local epoch state. If the commit removes the local
// member (mls.ErrSelfRemoved, no state mutated), the client is marked not
// joined and the error is returned.
func (c *Client) HandleAnnounceCommit(commitBytes []byte) error {
	d, err := c.daveGroup()
	if err != nil {
		return err
	}
	c.membershipMu.Lock()
	before := c.rosterSnapshot()
	if err := d.ProcessCommit(commitBytes); err != nil {
		c.membershipMu.Unlock()
		if err == mls.ErrSelfRemoved {
			c.stateMu.Lock()
			c.joined = false
			c.stateMu.Unlock()
			c.ratchetMu.Lock()
			c.clearRatchetsLocked()
			c.ratchetMu.Unlock()
		}
		return err
	}
	epoch := d.Epoch()
	c.touchCurrentEpoch()
	c.replay.PruneBefore(epoch)
	c.sendMu.Lock()
	c.sendNonce = 0
	c.sendMu.Unlock()
	after := c.rosterSnapshot()
	c.membershipMu.Unlock()
	c.emitRosterDiff(before, after)
	if c.opts.OnEpoch != nil {
		c.opts.OnEpoch(epoch)
	}
	return nil
}

// HandleWelcome joins the group from a welcome (decrypted with a KeyPackage
// private from PublishKeyPackage), marks the client joined and fires roster
// callbacks for the adopted roster.
func (c *Client) HandleWelcome(welcomeBytes []byte) error {
	d, err := c.daveGroup()
	if err != nil {
		return err
	}
	c.stateMu.Lock()
	before := c.rosterSnapshot()
	if err := d.ProcessWelcome(welcomeBytes); err != nil {
		c.stateMu.Unlock()
		return err
	}
	c.joined = true
	c.ratchetMu.Lock()
	c.clearRatchetsLocked()
	c.ratchetMu.Unlock()
	epoch := d.Epoch()
	c.replay.PruneBefore(epoch)
	after := c.rosterSnapshot()
	c.stateMu.Unlock()
	c.emitRosterDiff(before, after)
	if c.opts.OnEpoch != nil {
		c.opts.OnEpoch(epoch)
	}
	return nil
}

// HandleInvalidCommitWelcome discards locally cached (not yet committed)
// proposals after the gateway reports an invalid commit/welcome for the
// pending epoch, and drops cached ratchets. Committed epoch state is kept.
// DaveGroup has no epoch rollback primitive, so this only clears pending
// state and always returns nil (ErrNotSupported for non-MLS backends).
func (c *Client) HandleInvalidCommitWelcome() error {
	d, err := c.daveGroup()
	if err != nil {
		return err
	}
	d.Reset()
	c.ratchetMu.Lock()
	c.clearRatchetsLocked()
	c.ratchetMu.Unlock()
	return nil
}
