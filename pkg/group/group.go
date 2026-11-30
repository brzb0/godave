package group

import (
	"encoding/base64"
	"errors"
	"sort"
	"sync"

	gdcrypto "github.com/brzb0/godave/pkg/crypto"
)

var (
	ErrStaleBlob        = errors.New("godave/group: join blob epoch is older than local")
	ErrGroupMismatch    = errors.New("godave/group: join blob group mismatch")
	ErrDiverged         = errors.New("godave/group: state diverged, resync via blob required")
	ErrExporterMismatch = errors.New("godave/group: exporter mismatch for current epoch")
	ErrDestroyed        = errors.New("godave/group: destroyed")
	ErrJumpAhead        = errors.New("godave/group: blob too far ahead, full resync required")
	ErrZeroMember       = errors.New("godave/group: join blob has zero member id")
	ErrEmptyRoster      = errors.New("godave/group: join blob has empty roster")
	ErrRosterMismatch   = errors.New("godave/group: join blob roster does not match local state")
	ErrTooManyMembers   = errors.New("godave/group: too many members in join blob")
	ErrInvalidUserID    = errors.New("godave/group: invalid user id")
)

// State is the dev control-plane backend. One State serves exactly one
// Client: do not share it, since Destroy zeroes the secrets for everyone.
// All methods are goroutine-safe; custom Provider implementations must
// offer the same guarantees plus the documented Import/Sync semantics.
type State struct {
	mu          sync.RWMutex
	destroyed   bool
	diverged    bool
	groupID     string
	groupSecret [32]byte
	exporter    [32]byte
	epoch       uint64
	members     map[uint64]struct{}
}

func New(groupID string) (*State, error) {
	if groupID == "" {
		return nil, errors.New("godave/group: empty group id")
	}
	s, err := gdcrypto.NewGroupSecret()
	if err != nil {
		return nil, err
	}
	exp, err := gdcrypto.ExporterFromGroupSecret(s)
	if err != nil {
		return nil, err
	}
	return &State{groupID: groupID, groupSecret: s, exporter: exp, members: map[uint64]struct{}{}}, nil
}

func (s *State) GroupID() string { return s.groupID }

func (s *State) Epoch() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.destroyed {
		return 0
	}
	return s.epoch
}

func (s *State) Exporter() (uint64, [32]byte) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.destroyed {
		return 0, [32]byte{}
	}
	return s.epoch, s.exporter
}

func (s *State) HasMembers() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.members) > 0
}

func (s *State) IsMember(userID uint64) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.members[userID]
	return ok
}

func (s *State) KnownSender(userID uint64) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.members) == 0 {
		return true
	}
	_, ok := s.members[userID]
	return ok
}

func (s *State) Members() []uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]uint64, 0, len(s.members))
	for m := range s.members {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func (s *State) advanceLocked() error {
	if s.diverged {
		return ErrDiverged
	}
	next := s.epoch + 1
	ns, err := gdcrypto.AdvanceGroupSecret(s.groupSecret, next)
	if err != nil {
		return err
	}
	exp, err := gdcrypto.ExporterFromGroupSecret(ns)
	if err != nil {
		return err
	}
	s.groupSecret = ns
	s.exporter = exp
	s.epoch = next
	return nil
}

func (s *State) checkDestroyed() error {
	if s.destroyed {
		return ErrDestroyed
	}
	return nil
}

func (s *State) AddMember(userID uint64) (uint64, error) {
	if userID == 0 {
		return s.Epoch(), ErrInvalidUserID
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkDestroyed(); err != nil {
		return s.epoch, err
	}
	if _, ok := s.members[userID]; ok {
		return s.epoch, nil
	}
	if s.diverged {
		return s.epoch, ErrDiverged
	}
	s.members[userID] = struct{}{}
	if err := s.advanceLocked(); err != nil {
		return s.epoch, err
	}
	return s.epoch, nil
}

func (s *State) RemoveMember(userID uint64) (uint64, error) {
	if userID == 0 {
		return s.Epoch(), ErrInvalidUserID
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkDestroyed(); err != nil {
		return s.epoch, err
	}
	if _, ok := s.members[userID]; !ok {
		return s.epoch, nil
	}
	if s.diverged {
		return s.epoch, ErrDiverged
	}
	delete(s.members, userID)
	if err := s.advanceLocked(); err != nil {
		return s.epoch, err
	}
	return s.epoch, nil
}

func (s *State) Rotate() (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkDestroyed(); err != nil {
		return s.epoch, err
	}
	if err := s.advanceLocked(); err != nil {
		return s.epoch, err
	}
	return s.epoch, nil
}

const MaxMembers = 4096

type JoinBlob struct {
	GroupID  string   `json:"gid"`
	Epoch    uint64   `json:"epoch"`
	Exporter string   `json:"exp"`
	Members  []uint64 `json:"members,omitempty"`
}

func (s *State) ExportJoinBlob() JoinBlob {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.destroyed {
		return JoinBlob{}
	}
	ms := make([]uint64, 0, len(s.members))
	for m := range s.members {
		ms = append(ms, m)
	}
	sort.Slice(ms, func(i, j int) bool { return ms[i] < ms[j] })
	return JoinBlob{GroupID: s.groupID, Epoch: s.epoch, Exporter: base64.StdEncoding.EncodeToString(s.exporter[:]), Members: ms}
}

func (s *State) ImportJoinBlob(blob JoinBlob) error {
	if blob.GroupID == "" {
		return errors.New("godave/group: join blob has empty group")
	}
	if len(blob.Exporter) == 0 || len(blob.Exporter) > 64 {
		return errors.New("godave/group: invalid join blob")
	}
	raw, err := base64.StdEncoding.DecodeString(blob.Exporter)
	if err != nil || len(raw) != 32 {
		return errors.New("godave/group: invalid join blob")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkDestroyed(); err != nil {
		return err
	}
	if blob.GroupID != s.groupID {
		return ErrGroupMismatch
	}
	if blob.Epoch < s.epoch {
		return ErrStaleBlob
	}
	// Same-epoch re-affirm is a no-op by design: roster and exporter must
// already match (checked below), so there is nothing to apply.
	if blob.Epoch == s.epoch {
		if !equalBytes(s.exporter[:], raw) {
			return ErrExporterMismatch
		}
		ms, err := validateMembers(blob.Members, blob.Epoch)
		if err != nil {
			return err
		}
		if len(ms) != len(s.members) {
			return ErrRosterMismatch
		}
		for m := range ms {
			if _, ok := s.members[m]; !ok {
				return ErrRosterMismatch
			}
		}
		return nil
	}
	// Single-committer model: a member that imports foreign state must not
	// advance locally afterwards; only the committer that produced the new
	// epoch holds a convergent groupSecret. Followers keep calling Sync.
	ms, err := validateMembers(blob.Members, blob.Epoch)
	if err != nil {
		return err
	}
	if blob.Epoch > s.epoch+32 {
		return ErrJumpAhead
	}
	hadState := s.epoch > 0 || len(s.members) > 0
	s.diverged = hadState && blob.Epoch > s.epoch+1
	s.epoch = blob.Epoch
	copy(s.exporter[:], raw)
	s.members = ms
	return nil
}

func (s *State) ImportSyncBlob(blob JoinBlob) error {
	if blob.GroupID == "" {
		return errors.New("godave/group: join blob has empty group")
	}
	if len(blob.Exporter) == 0 || len(blob.Exporter) > 64 {
		return errors.New("godave/group: invalid join blob")
	}
	raw, err := base64.StdEncoding.DecodeString(blob.Exporter)
	if err != nil || len(raw) != 32 {
		return errors.New("godave/group: invalid join blob")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkDestroyed(); err != nil {
		return err
	}
	if blob.GroupID != s.groupID {
		return ErrGroupMismatch
	}
	if blob.Epoch < s.epoch {
		return ErrStaleBlob
	}
	// Same-epoch re-affirm is a no-op by design: roster and exporter must
// already match (checked below), so there is nothing to apply.
	if blob.Epoch == s.epoch {
		if !equalBytes(s.exporter[:], raw) {
			return ErrExporterMismatch
		}
		ms, err := validateMembers(blob.Members, blob.Epoch)
		if err != nil {
			return err
		}
		if len(ms) != len(s.members) {
			return ErrRosterMismatch
		}
		for m := range ms {
			if _, ok := s.members[m]; !ok {
				return ErrRosterMismatch
			}
		}
		return nil
	}
	// Single-committer model: a member that imports foreign state must not
	// advance locally afterwards; only the committer that produced the new
	// epoch holds a convergent groupSecret. Followers keep calling Sync.
	ms, err := validateMembers(blob.Members, blob.Epoch)
	if err != nil {
		return err
	}
	if blob.Epoch > s.epoch+1 {
		return ErrJumpAhead
	}
	s.diverged = false
	s.epoch = blob.Epoch
	copy(s.exporter[:], raw)
	s.members = ms
	return nil
}

func validateMembers(members []uint64, epoch uint64) (map[uint64]struct{}, error) {
	if len(members) > MaxMembers {
		return nil, ErrTooManyMembers
	}
	ms := make(map[uint64]struct{}, len(members))
	for _, m := range members {
		if m == 0 {
			return nil, ErrZeroMember
		}
		ms[m] = struct{}{}
	}
	if epoch > 0 && len(ms) == 0 {
		return nil, ErrEmptyRoster
	}
	return ms, nil
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var d byte
	for i := range a {
		d |= a[i] ^ b[i]
	}
	return d == 0
}

func (s *State) Destroy() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.destroyed = true
	s.members = nil
	for i := range s.groupSecret {
		s.groupSecret[i] = 0
	}
	for i := range s.exporter {
		s.exporter[i] = 0
	}
}

func (s *State) SenderBase(userID uint64) ([16]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.destroyed {
		return [16]byte{}, ErrDestroyed
	}
	return gdcrypto.SenderBaseSecret(s.exporter[:], userID)
}
