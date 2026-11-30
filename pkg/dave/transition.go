package dave

import (
	"errors"
	"sync"
)

var (
	ErrNoTransition    = errors.New("godave/dave: no such transition")
	ErrTransitionBusy  = errors.New("godave/dave: transition already in progress")
	ErrNotReady        = errors.New("godave/dave: members not ready")
	ErrStaleTransition = errors.New("godave/dave: stale transition")
	ErrUnknownMember   = errors.New("godave/dave: unknown member")
	ErrNotAnnounced    = errors.New("godave/dave: transition not announced")
	ErrEpochTooFar     = errors.New("godave/dave: epoch too far ahead")
	ErrInvalidTransition = errors.New("godave/dave: invalid transition payload")
)

type State int

const (
	Idle State = iota
	Prepared
	Announced
	Executed
)

type Transition struct {
	ID             uint16
	ProtocolVersion int
	Epoch          uint64
	Commit         []byte
	Ready          map[uint64]bool
	State          State
}

func copyTransition(t *Transition) *Transition {
	c := &Transition{ID: t.ID, ProtocolVersion: t.ProtocolVersion, Epoch: t.Epoch, State: t.State}
	c.Commit = append([]byte(nil), t.Commit...)
	c.Ready = make(map[uint64]bool, len(t.Ready))
	for k, v := range t.Ready {
		c.Ready[k] = v
	}
	return c
}

type Manager struct {
	mu          sync.RWMutex
	nextID      uint16
	current     *Transition
	byID        map[uint16]*Transition
	members     map[uint64]bool
	executedEpoch uint64
}

func NewManager(members []uint64, epoch uint64) *Manager {
	m := &Manager{nextID: 1, byID: map[uint16]*Transition{}, members: map[uint64]bool{}, executedEpoch: epoch}
	for _, u := range members {
		m.members[u] = true
	}
	return m
}

func (m *Manager) Prepare(protocolVersion int, epoch uint64) (*Transition, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.current != nil {
		return nil, ErrTransitionBusy
	}
	if protocolVersion <= 0 {
		return nil, ErrInvalidTransition
	}
	if epoch <= m.executedEpoch {
		return nil, ErrStaleTransition
	}
	if epoch > m.executedEpoch+32 {
		return nil, ErrEpochTooFar
	}
	id := m.nextID
	for {
		if _, taken := m.byID[id]; !taken {
			break
		}
		id++
		if id == 0 {
			id = 1
		}
	}
	m.nextID = id + 1
	if m.nextID == 0 {
		m.nextID = 1
	}
	t := &Transition{ID: id, ProtocolVersion: protocolVersion, Epoch: epoch, State: Prepared}
	m.current = t
	m.byID[id] = t
	return copyTransition(t), nil
}

func (m *Manager) Announce(id uint16, commit []byte) (*Transition, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.byID[id]
	if !ok || m.current != t {
		return nil, ErrNoTransition
	}
	if t.State != Prepared {
		return nil, ErrStaleTransition
	}
	if len(commit) == 0 || len(commit) > 64*1024 {
		return nil, ErrInvalidTransition
	}
	t.Commit = append([]byte(nil), commit...)
	t.State = Announced
	return copyTransition(t), nil
}

func (m *Manager) MarkReady(id uint16, member uint64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.byID[id]
	if !ok || m.current != t {
		return false, ErrNoTransition
	}
	if t.State != Announced {
		return false, ErrNotAnnounced
	}
	if len(m.members) == 0 {
		return false, ErrNotReady
	}
	if !m.members[member] {
		return false, ErrUnknownMember
	}
	if t.Ready == nil {
		t.Ready = map[uint64]bool{}
	}
	t.Ready[member] = true
	return len(t.Ready) >= len(m.members), nil
}

func (m *Manager) Execute(id uint16) (*Transition, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.byID[id]
	if !ok || m.current != t {
		return nil, ErrNoTransition
	}
	if t.State != Announced {
		return nil, ErrNotAnnounced
	}
	if len(m.members) == 0 || len(t.Ready) < len(m.members) {
		return nil, ErrNotReady
	}
	t.State = Executed
	m.executedEpoch = t.Epoch
	m.current = nil
	delete(m.byID, id)
	return copyTransition(t), nil
}

func (m *Manager) Abort(id uint16) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.byID[id]
	if !ok || m.current != t {
		return ErrNoTransition
	}
	delete(m.byID, id)
	if m.current == t {
		m.current = nil
	}
	return nil
}

// SyncMembers replaces the roster. Call only when no transition is in
// progress; updates made while busy are dropped.
func (m *Manager) SyncMembers(members []uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.current != nil {
		return
	}
	m.members = map[uint64]bool{}
	for _, u := range members {
		m.members[u] = true
	}
}

func (m *Manager) ExecutedEpoch() uint64 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.executedEpoch
}
