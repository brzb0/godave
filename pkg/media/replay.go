package media

import "sync"

const replayWindow = 1024

const maxStreamsPerEpoch = 256

type streamID struct {
	sender uint64
	epoch  uint64
}

type streamWindow struct {
	max    uint32
	hasMax bool
	seen   map[uint32]struct{}
}

type ReplayFilter struct {
	mu   sync.RWMutex
	seen map[streamID]*streamWindow
}

func NewReplayFilter() *ReplayFilter {
	return &ReplayFilter{seen: map[streamID]*streamWindow{}}
}

func tooOld(w *streamWindow, nonce uint32) bool {
	return w.hasMax && uint64(nonce)+replayWindow < uint64(w.max)
}

func (f *ReplayFilter) IsSeen(sender uint64, epoch uint64, nonce uint32) bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	w, ok := f.seen[streamID{sender, epoch}]
	if !ok {
		return false
	}
	if tooOld(w, nonce) {
		return true
	}
	_, dup := w.seen[nonce]
	return dup
}

func (f *ReplayFilter) Claim(sender uint64, epoch uint64, nonce uint32) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := streamID{sender, epoch}
	w, ok := f.seen[k]
	if !ok {
		if f.streamsFor(epoch) >= maxStreamsPerEpoch {
			return false
		}
		w = &streamWindow{seen: map[uint32]struct{}{nonce: {}}, max: nonce, hasMax: true}
		f.seen[k] = w
		return true
	}
	if _, dup := w.seen[nonce]; dup {
		return false
	}
	if tooOld(w, nonce) {
		return false
	}
	f.markLocked(w, nonce)
	return true
}

func (f *ReplayFilter) markLocked(w *streamWindow, nonce uint32) {
	w.seen[nonce] = struct{}{}
	if !w.hasMax || nonce > w.max {
		w.max, w.hasMax = nonce, true
	}
	if len(w.seen) <= replayWindow*2 {
		return
	}
	cut := uint64(0)
	if uint64(w.max) > replayWindow {
		cut = uint64(w.max) - replayWindow
	}
	for n := range w.seen {
		if uint64(n) < cut {
			delete(w.seen, n)
		}
	}
}

func (f *ReplayFilter) streamsFor(epoch uint64) int {
	n := 0
	for k := range f.seen {
		if k.epoch == epoch {
			n++
		}
	}
	return n
}

func (f *ReplayFilter) AtCap(sender uint64, epoch uint64) bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if _, ok := f.seen[streamID{sender, epoch}]; ok {
		return false
	}
	n := 0
	for k := range f.seen {
		if k.epoch == epoch {
			n++
		}
	}
	return n >= maxStreamsPerEpoch
}

func (f *ReplayFilter) PruneBefore(epoch uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for k := range f.seen {
		if k.epoch+1 < epoch {
			delete(f.seen, k)
		}
	}
}
