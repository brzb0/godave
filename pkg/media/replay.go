package media

import "sync"

type streamID struct {
	sender uint64
	epoch  uint64
}

type ReplayFilter struct {
	mu   sync.Mutex
	seen map[streamID]map[uint32]struct{}
}

func NewReplayFilter() *ReplayFilter {
	return &ReplayFilter{seen: map[streamID]map[uint32]struct{}{}}
}

func (f *ReplayFilter) IsSeen(sender uint64, epoch uint64, nonce uint32) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, ok := f.seen[streamID{sender, epoch}]
	if !ok {
		return false
	}
	_, dup := m[nonce]
	return dup
}

func (f *ReplayFilter) Mark(sender uint64, epoch uint64, nonce uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := streamID{sender, epoch}
	m, ok := f.seen[k]
	if !ok {
		m = map[uint32]struct{}{nonce: {}}
		f.seen[k] = m
		return
	}
	m[nonce] = struct{}{}
	if len(m) > 4096 {
		for n := range m {
			delete(m, n)
			break
		}
	}
}

func (f *ReplayFilter) PruneBefore(epoch uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for k := range f.seen {
		if k.epoch < epoch {
			delete(f.seen, k)
		}
	}
}
