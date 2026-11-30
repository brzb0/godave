package mls

import "errors"

// SetExternalSender installs or replaces the voice gateway external sender
// info used to verify gateway-moderated Remove proposals on ProcessCommit.
// DAVE profile: verification accepts signatures from the configured
// external-sender key ONLY (committer-key removes are rejected), and remove
// digests bind the next epoch plus the confirmed transcript hash. Priv is
// the gateway signing key: when present, locally generated ProposeRemove
// calls sign with it. A non-empty SignatureKey must be a valid P-256 point;
// malformed keys are rejected fail-closed and the previous configuration
// is kept.
func (d *DaveGroup) SetExternalSender(info ExternalSenderInfo) error {
	if len(info.SignatureKey) > 0 {
		if err := leafValidateP256Point(info.SignatureKey, "external sender key"); err != nil {
			return err
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.destroyed {
		return errors.New("godave/mls: group destroyed")
	}
	d.externalSender = info
	return nil
}

// Reset discards locally cached Add/Remove proposals that have not been
// committed yet (e.g. after the gateway reports an invalid commit/welcome
// for the pending epoch). Committed epoch state, roster, key material and
// queued KeyPackage privates (needed by a future ProcessWelcome) are kept.
func (d *DaveGroup) Reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.destroyed {
		return
	}
	d.pendingAdds = make(map[uint64][]byte)
	d.pendingRemoves = make(map[uint64][]byte)
}
