package godave

import (
	"context"
	"encoding/base64"
	"fmt"
	"math"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"github.com/brzb0/godave/pkg/codec"
	gdcrypto "github.com/brzb0/godave/pkg/crypto"
	"github.com/brzb0/godave/pkg/group"
	"github.com/brzb0/godave/pkg/media"
	"github.com/brzb0/godave/pkg/mls"
	"github.com/brzb0/godave/pkg/ratchet"
	"github.com/brzb0/godave/pkg/sframe"
	"github.com/brzb0/godave/pkg/signal"
)

const MaxPlainBytes = media.MaxPlainBytes

const epochGrace = 10 * time.Second

type epochRatchets struct {
	expiresAt time.Time
	bySender  map[uint64]*ratchet.Ratchet
}

type Client struct {
	opts       Options
	grp        mls.Provider
	replay     *media.ReplayFilter
	videoCodec codec.Codec

	stateMu sync.RWMutex
	joined  bool

	sendMu    sync.Mutex
	membershipMu sync.Mutex
	sendNonce uint32

	ratchetMu sync.RWMutex
	ratchets  map[uint64]*epochRatchets

	failMu      sync.Mutex
	consecFails int

	destroyed atomic.Bool
}

func New(opts ...Option) (*Client, error) {
	var o Options
	for _, fn := range opts {
		fn(&o)
	}
	if o.GroupID == "" {
		return nil, ErrInvalidGroupID
	}
	if o.UserID == 0 {
		return nil, ErrInvalidUserID
	}
	g := o.Group
	if isNilProvider(g) {
		g = nil
	}
	if g != nil {
		if gid := safeGroupID(g); gid != o.GroupID {
			return nil, fmt.Errorf("%w: provider group %q != %q", ErrInvalidGroupID, gid, o.GroupID)
		}
	}
	if g == nil {
		var err error
		g, err = group.New(o.GroupID)
		if err != nil {
			return nil, err
		}
	}
	vc := o.VideoCodec
	if !codec.Valid(vc) {
		vc = codec.VP9
	}
	return &Client{opts: o, grp: g, replay: media.NewReplayFilter(), ratchets: map[uint64]*epochRatchets{}, videoCodec: vc}, nil
}

func isNilProvider(g mls.Provider) bool {
	if g == nil {
		return true
	}
	v := reflect.ValueOf(g)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Ptr, reflect.Slice:
		return v.IsNil()
	}
	return false
}

func safeGroupID(g mls.Provider) (id string) {
	defer func() {
		if recover() != nil {
			id = ""
		}
	}()
	return g.GroupID()
}

func (c *Client) GroupID() string { return c.opts.GroupID }
func (c *Client) UserID() uint64  { return c.opts.UserID }
func (c *Client) Epoch() uint64   { return c.grp.Epoch() }

// Failures reports consecutive authentication failures since the last
// success. Telemetry only: nothing locks out automatically, since the
// counter is attacker-influenced. Rotate on sustained failures.
func (c *Client) Failures() int {
	c.failMu.Lock()
	defer c.failMu.Unlock()
	return c.consecFails
}

func (c *Client) noteSuccess() {
	c.failMu.Lock()
	c.consecFails = 0
	c.failMu.Unlock()
}

func (c *Client) noteFailure() int {
	c.failMu.Lock()
	defer c.failMu.Unlock()
	c.consecFails++
	return c.consecFails
}

func (c *Client) Destroy() {
	if c.destroyed.Swap(true) {
		return
	}
	c.stateMu.Lock()
	c.joined = false
	c.stateMu.Unlock()
	c.ratchetMu.Lock()
	for _, er := range c.ratchets {
		for _, r := range er.bySender {
			r.Destroy()
		}
	}
	c.ratchets = map[uint64]*epochRatchets{}
	c.ratchetMu.Unlock()
	c.grp.Destroy()
	gdcrypto.PurgeAEADCache()
}

func (c *Client) lookupRatchet(sender, epoch uint64) (*ratchet.Ratchet, uint64, bool) {
	if c.destroyed.Load() {
		return nil, 0, false
	}
	cur := c.grp.Epoch()
	c.ratchetMu.RLock()
	if er, ok := c.ratchets[epoch]; ok {
		if r, ok := er.bySender[sender]; ok && time.Now().Before(er.expiresAt) {
			c.ratchetMu.RUnlock()
			return r, cur, true
		}
	}
	c.ratchetMu.RUnlock()
	c.ratchetMu.Lock()
	defer c.ratchetMu.Unlock()
	now := time.Now()
	for e, er := range c.ratchets {
		if e != cur && now.After(er.expiresAt) {
			for _, r := range er.bySender {
				r.Destroy()
			}
			delete(c.ratchets, e)
		}
	}
	er, ok := c.ratchets[epoch]
	if !ok {
		return nil, cur, false
	}
	if now.After(er.expiresAt) {
		for _, r := range er.bySender {
			r.Destroy()
		}
		delete(c.ratchets, epoch)
		return nil, cur, false
	}
	r, ok := er.bySender[sender]
	return r, cur, ok
}

func (c *Client) ratchetFor(sender uint64, epoch uint64) (*ratchet.Ratchet, error) {
	if c.destroyed.Load() {
		return nil, ErrNotJoined
	}
	if sender == 0 {
		return nil, ErrDecryptFailed
	}
	if r, cur, ok := c.lookupRatchet(sender, epoch); ok {
		return r, nil
	} else if epoch != cur {
		return nil, ErrStaleEpoch
	}
	_, exp := c.grp.Exporter()
	base, err := senderBase(exp, sender)
	if err != nil {
		return nil, err
	}
	r := ratchet.New(base)
	c.ratchetMu.Lock()
	defer c.ratchetMu.Unlock()
	er2, ok := c.ratchets[epoch]
	if !ok {
		er2 = &epochRatchets{expiresAt: time.Now().Add(epochGrace), bySender: map[uint64]*ratchet.Ratchet{}}
		c.ratchets[epoch] = er2
	}
	if old, ok := er2.bySender[sender]; ok {
		r.Destroy()
		return old, nil
	}
	if len(er2.bySender) >= 256 {
		r.Destroy()
		return nil, ErrTooManySenders
	}
	er2.bySender[sender] = r
	return r, nil
}

func (c *Client) decryptRatchetFor(sender uint64, epoch uint64) (*ratchet.Ratchet, bool, error) {
	if c.destroyed.Load() {
		return nil, false, ErrNotJoined
	}
	if r, _, ok := c.lookupRatchet(sender, epoch); ok {
		return r, true, nil
	}
	cur := c.grp.Epoch()
	if epoch != cur {
		return nil, false, ErrStaleEpoch
	}
	_, exp := c.grp.Exporter()
	base, err := senderBase(exp, sender)
	if err != nil {
		return nil, false, err
	}
	return ratchet.New(base), false, nil
}

func (c *Client) cacheRatchet(sender uint64, epoch uint64, r *ratchet.Ratchet) {
	c.ratchetMu.Lock()
	defer c.ratchetMu.Unlock()
	er, ok := c.ratchets[epoch]
	if !ok {
		er = &epochRatchets{expiresAt: time.Now().Add(epochGrace), bySender: map[uint64]*ratchet.Ratchet{}}
		c.ratchets[epoch] = er
	}
	if old, ok := er.bySender[sender]; ok {
		r.Destroy()
		_ = old
		return
	}
	if len(er.bySender) >= 256 {
		r.Destroy()
		return
	}
	er.bySender[sender] = r
}

func (c *Client) isKnownSender(sender uint64) bool {
	if sender == 0 {
		return false
	}
	if sender == c.opts.UserID {
		return true
	}
	if c.opts.StrictSenders {
		return c.grp.IsMember(sender)
	}
	return c.grp.KnownSender(sender)
}

func (c *Client) clearRatchetsLocked() {
	for _, er := range c.ratchets {
		for _, r := range er.bySender {
			r.Destroy()
		}
	}
	c.ratchets = map[uint64]*epochRatchets{}
}

func (c *Client) touchCurrentEpoch() {
	cur := c.grp.Epoch()
	c.ratchetMu.Lock()
	defer c.ratchetMu.Unlock()
	if er, ok := c.ratchets[cur]; ok {
		er.expiresAt = time.Now().Add(epochGrace)
	}
}

func (c *Client) Join(ctx context.Context) error {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	if c.destroyed.Load() {
		return ErrNotJoined
	}
	if c.joined {
		return ErrAlreadyJoined
	}
	if _, err := c.grp.AddMember(c.opts.UserID); err != nil {
		return err
	}
	c.joined = true
	c.ratchetMu.Lock()
	c.clearRatchetsLocked()
	c.ratchetMu.Unlock()
	epoch := c.grp.Epoch()
	onEpoch := c.opts.OnEpoch
	t := c.opts.Transport
	blob := c.grp.ExportJoinBlob()
	from := c.opts.UserID
	gid := c.opts.GroupID
	go func() {
		if onEpoch != nil {
			onEpoch(epoch)
		}
		if t != nil {
			ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = t.Send(ctx, signal.Envelope{Type: signal.MsgCommit, From: from, GroupID: gid, Blob: blob})
		}
	}()
	return nil
}

func (c *Client) Leave() error {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	if !c.joined {
		return ErrNotJoined
	}
	_, _ = c.grp.RemoveMember(c.opts.UserID)
	c.joined = false
	c.ratchetMu.Lock()
	c.clearRatchetsLocked()
	c.ratchetMu.Unlock()
	return nil
}

func mapGroupErr(err error) error {
	if err == group.ErrDiverged {
		return ErrEpochJump
	}
	if err == group.ErrDestroyed {
		return ErrNotJoined
	}
	if err == group.ErrZeroMember {
		return ErrInvalidUserID
	}
	return err
}

func (c *Client) AddMember(userID uint64) (uint64, error) {
	if userID == 0 {
		return c.grp.Epoch(), ErrInvalidUserID
	}
	c.membershipMu.Lock()
	wasMember := c.grp.IsMember(userID)
	prevEpoch := c.grp.Epoch()
	epoch, err := c.grp.AddMember(userID)
	if err != nil {
		c.membershipMu.Unlock()
		return epoch, mapGroupErr(err)
	}
	if epoch == prevEpoch {
		c.membershipMu.Unlock()
		return epoch, nil
	}
	firePeer := !wasMember
	c.touchCurrentEpoch()
	c.replay.PruneBefore(epoch)
	c.sendMu.Lock()
	c.sendNonce = 0
	c.sendMu.Unlock()
	c.membershipMu.Unlock()
	if firePeer && c.opts.OnPeer != nil {
		c.opts.OnPeer(userID, true)
	}
	if c.opts.OnEpoch != nil {
		c.opts.OnEpoch(epoch)
	}
	return epoch, nil
}

func (c *Client) RemoveMember(userID uint64) (uint64, error) {
	if userID == 0 {
		return c.grp.Epoch(), ErrInvalidUserID
	}
	c.membershipMu.Lock()
	wasMember := c.grp.IsMember(userID)
	prevEpoch := c.grp.Epoch()
	epoch, err := c.grp.RemoveMember(userID)
	if err != nil {
		c.membershipMu.Unlock()
		return epoch, mapGroupErr(err)
	}
	if epoch == prevEpoch {
		c.membershipMu.Unlock()
		return epoch, nil
	}
	firePeer := wasMember
	c.touchCurrentEpoch()
	c.replay.PruneBefore(epoch)
	c.sendMu.Lock()
	c.sendNonce = 0
	c.sendMu.Unlock()
	c.membershipMu.Unlock()
	if firePeer && c.opts.OnPeer != nil {
		c.opts.OnPeer(userID, false)
	}
	if c.opts.OnEpoch != nil {
		c.opts.OnEpoch(epoch)
	}
	return epoch, nil
}

func (c *Client) Rotate() (uint64, error) {
	c.membershipMu.Lock()
	epoch, err := c.grp.Rotate()
	if err != nil {
		c.membershipMu.Unlock()
		return epoch, mapGroupErr(err)
	}
	c.touchCurrentEpoch()
	c.replay.PruneBefore(epoch)
	c.sendMu.Lock()
	c.sendNonce = 0
	c.sendMu.Unlock()
	c.membershipMu.Unlock()
	if c.opts.OnEpoch != nil {
		c.opts.OnEpoch(epoch)
	}
	return epoch, nil
}

func (c *Client) emitRosterDiff(before, after map[uint64]bool) {
	if c.opts.OnPeer == nil {
		return
	}
	for id := range after {
		if !before[id] {
			c.opts.OnPeer(id, true)
		}
	}
	for id := range before {
		if !after[id] {
			c.opts.OnPeer(id, false)
		}
	}
}

func (c *Client) rosterSnapshot() map[uint64]bool {
	ms := c.grp.Members()
	out := make(map[uint64]bool, len(ms))
	for _, id := range ms {
		out[id] = true
	}
	return out
}

func (c *Client) SyncFromBlob(blob group.JoinBlob) error {
	if blob.GroupID != c.opts.GroupID {
		return group.ErrGroupMismatch
	}
	curBefore := c.grp.Epoch()
	before := c.rosterSnapshot()
	if err := c.grp.ImportSyncBlob(blob); err != nil {
		if err == group.ErrJumpAhead {
			return ErrEpochJump
		}
		return mapGroupErr(err)
	}
	if blob.Epoch == curBefore {
		return nil
	}
	c.touchCurrentEpoch()
	c.replay.PruneBefore(blob.Epoch)
	c.emitRosterDiff(before, c.rosterSnapshot())
	if c.opts.OnEpoch != nil {
		c.opts.OnEpoch(blob.Epoch)
	}
	return nil
}

func (c *Client) AdoptBlobAndJoin(blob group.JoinBlob) error {
	if blob.GroupID != c.opts.GroupID {
		return group.ErrGroupMismatch
	}
	c.stateMu.Lock()
	if c.joined {
		c.stateMu.Unlock()
		return ErrAlreadyJoined
	}
	before := c.rosterSnapshot()
	if err := c.grp.ImportJoinBlob(blob); err != nil {
		c.stateMu.Unlock()
		if err == group.ErrJumpAhead {
			return ErrEpochJump
		}
		return err
	}
	c.joined = true
	c.ratchetMu.Lock()
	c.clearRatchetsLocked()
	c.ratchetMu.Unlock()
	after := c.rosterSnapshot()
	c.stateMu.Unlock()
	c.emitRosterDiff(before, after)
	if c.opts.OnEpoch != nil {
		c.opts.OnEpoch(blob.Epoch)
	}
	return nil
}

func (c *Client) ExportJoinBlob() group.JoinBlob { return c.grp.ExportJoinBlob() }

func (c *Client) ImportExporter(groupID string, epoch uint64, exporter []byte) error {
	if groupID == "" {
		return ErrInvalidGroupID
	}
	if len(exporter) != 32 {
		return ErrDecryptFailed
	}
	var raw [32]byte
	copy(raw[:], exporter)
	blob := group.JoinBlob{GroupID: groupID, Epoch: epoch, Exporter: base64.StdEncoding.EncodeToString(raw[:])}
	if c.joined {
		return c.SyncFromBlob(blob)
	}
	return c.AdoptBlobAndJoin(blob)
}

func (c *Client) reserveNonceLocked() (uint32, error) {
	if c.sendNonce == math.MaxUint32 {
		return 0, ErrNonceExhausted
	}
	c.sendNonce++
	if c.sendNonce == 0 {
		c.sendNonce = 1
	}
	if c.sendNonce&0x00FFFFFF == 0 {
		c.sendNonce |= 1
	}
	return c.sendNonce, nil
}

func (c *Client) confirmNonceLocked(used uint32) {
	if used > c.sendNonce {
		c.sendNonce = used
	}
}

func (c *Client) checkJoined() error {
	c.stateMu.RLock()
	defer c.stateMu.RUnlock()
	if c.destroyed.Load() || !c.joined {
		return ErrNotJoined
	}
	return nil
}

func (c *Client) protect(mediaByte byte, cdc codec.Codec, plain []byte) (media.CipherFrame, error) {
	if err := c.checkJoined(); err != nil {
		return media.CipherFrame{}, err
	}
	if len(plain) > MaxPlainBytes {
		return media.CipherFrame{}, ErrFrameTooLarge
	}
	if !codec.Valid(cdc) {
		return media.CipherFrame{}, ErrInvalidCodec
	}
	c.sendMu.Lock()
	nonce, err := c.reserveNonceLocked()
	if err != nil {
		c.sendMu.Unlock()
		return media.CipherFrame{}, err
	}
	epoch := c.grp.Epoch()
	rp := func(sender uint64, ep uint64) (*ratchet.Ratchet, error) {
		return c.ratchetFor(sender, ep)
	}
	wire, used, err := media.Protect(epoch, c.opts.UserID, plain, nonce, cdc, rp)
	if err != nil {
		c.sendMu.Unlock()
		return media.CipherFrame{}, err
	}
	c.confirmNonceLocked(used)
	c.sendMu.Unlock()
	return media.CipherFrame{GroupID: c.opts.GroupID, Epoch: epoch, Media: mediaByte, Sender: c.opts.UserID, Nonce: used, Codec: cdc, Wire: wire}, nil
}

func (c *Client) ProtectVoice(plain []byte) (media.CipherFrame, error) {
	return c.protect(media.MediaVoice, codec.Opus, plain)
}

func (c *Client) ProtectVideo(plain []byte) (media.CipherFrame, error) {
	return c.protect(media.MediaVideo, c.videoCodec, plain)
}

func (c *Client) ProtectVideoWithCodec(plain []byte, cdc codec.Codec) (media.CipherFrame, error) {
	return c.protect(media.MediaVideo, cdc, plain)
}

func (c *Client) Unprotect(frame media.CipherFrame) ([]byte, error) {
	if err := c.checkJoined(); err != nil {
		return nil, err
	}
	if frame.GroupID != c.opts.GroupID {
		c.noteFailure()
		return nil, ErrDecryptFailed
	}
	epochNow := c.grp.Epoch()
	if frame.Epoch > epochNow {
		return nil, ErrFutureEpoch
	}
	if !c.isKnownSender(frame.Sender) {
		c.noteFailure()
		return nil, fmt.Errorf("%w: %w", ErrDecryptFailed, ErrUnknownSender)
	}
	if sframe.LooksLikeProtocolFrame(frame.Wire) {
		if parsed, err := sframe.Parse(frame.Wire); err == nil {
			if c.replay.IsSeen(frame.Sender, frame.Epoch, parsed.Nonce) {
				return nil, ErrReplayedFrame
			}
		}
	}
	var usedR *ratchet.Ratchet
	var usedCached bool
	rp := func(sender uint64, ep uint64) (*ratchet.Ratchet, error) {
		r, cached, err := c.decryptRatchetFor(sender, ep)
		if err != nil {
			return nil, err
		}
		usedR, usedCached = r, cached
		return r, nil
	}
	out, inner, err := media.Unprotect(frame.Wire, frame.Sender, frame.Epoch, rp)
	if err != nil {
		if !usedCached && usedR != nil {
			usedR.Destroy()
			usedR = nil
		}
		if err == ratchet.ErrTooFar || err == ratchet.ErrErased {
			c.noteFailure()
			return nil, ErrDecryptFailed
		}
		if err == ErrStaleEpoch {
			c.noteFailure()
			return nil, ErrStaleEpoch
		}
		c.noteFailure()
		return nil, ErrDecryptFailed
	}
	if inner != frame.Nonce {
		c.noteFailure()
		return nil, ErrNonceMismatch
	}
	if !media.IsSilencePacket(frame.Wire) {
		if !c.replay.Claim(frame.Sender, frame.Epoch, inner) {
			if c.replay.AtCap(frame.Sender, frame.Epoch) {
				return nil, ErrTooManySenders
			}
			return nil, ErrReplayedFrame
		}
	}
	if !usedCached && usedR != nil {
		c.cacheRatchet(frame.Sender, frame.Epoch, usedR)
	}
	c.noteSuccess()
	return out, nil
}
