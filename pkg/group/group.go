package group

import (
	"encoding/base64"
	"errors"
	"sort"
	"sync"

	gdcrypto "github.com/brzb0/godave/pkg/crypto"
)

var (
	ErrStaleBlob   = errors.New("godave/group: join blob epoch is older than local")
	ErrGroupMismatch = errors.New("godave/group: join blob group mismatch")
)

type State struct {
	mu          sync.RWMutex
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
	return s.epoch
}

func (s *State) Exporter() (uint64, [32]byte) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.epoch, s.exporter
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

func (s *State) AddMember(userID uint64) (uint64, error) {
	if userID == 0 {
		return s.Epoch(), errors.New("godave/group: invalid user id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.members[userID]; ok {
		return s.epoch, nil
	}
	s.members[userID] = struct{}{}
	if err := s.advanceLocked(); err != nil {
		return s.epoch, err
	}
	return s.epoch, nil
}

func (s *State) RemoveMember(userID uint64) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.members[userID]; !ok {
		return s.epoch, nil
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
	if err := s.advanceLocked(); err != nil {
		return s.epoch, err
	}
	return s.epoch, nil
}

type JoinBlob struct {
	GroupID  string `json:"gid"`
	Epoch    uint64 `json:"epoch"`
	Exporter string `json:"exp"`
}

func (s *State) ExportJoinBlob() JoinBlob {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return JoinBlob{GroupID: s.groupID, Epoch: s.epoch, Exporter: base64.StdEncoding.EncodeToString(s.exporter[:])}
}

func (s *State) ImportJoinBlob(blob JoinBlob) error {
	if blob.GroupID == "" {
		return errors.New("godave/group: join blob has empty group")
	}
	raw, err := base64.StdEncoding.DecodeString(blob.Exporter)
	if err != nil || len(raw) != 32 {
		return errors.New("godave/group: invalid join blob")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if blob.GroupID != s.groupID {
		return ErrGroupMismatch
	}
	if blob.Epoch < s.epoch {
		return ErrStaleBlob
	}
	s.epoch = blob.Epoch
	copy(s.exporter[:], raw)
	if s.members == nil {
		s.members = map[uint64]struct{}{}
	}
	return nil
}

func (s *State) SenderBase(userID uint64) ([16]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return gdcrypto.SenderBaseSecret(s.exporter[:], userID)
}
