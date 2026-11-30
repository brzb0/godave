package godave

import (
	"context"
	"math"
	"sync"
	"time"

	"github.com/brzb0/godave/pkg/codec"
	"github.com/brzb0/godave/pkg/group"
	"github.com/brzb0/godave/pkg/media"
	"github.com/brzb0/godave/pkg/ratchet"
	"github.com/brzb0/godave/pkg/signal"
)

const MaxPlainBytes = media.MaxPlainBytes

type epochRatchets struct {
	expiresAt time.Time
	bySender map[uint64]*ratchet.Ratchet
}

type Client struct {
	mu         sync.Mutex
	opts       Options
	grp        *group.State
	replay     *media.ReplayFilter
	ratchets   map[uint64]*epochRatchets
	joined     bool
	sendNonce  uint32
	videoCodec codec.Codec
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

func (c *Client) GroupID() string { return c.opts.GroupID }
func (c *Client) UserID() uint64  { return c.opts.UserID }
func (c *Client) Epoch() uint64  { return c.grp.Epoch() }

func (c *Client) ratchetFor(sender uint64, epoch uint64) (*ratchet.Ratchet, error) {
	curEpoch, exp := c.grp.Exporter()
	if epoch != curEpoch {
		return nil, ErrStaleEpoch
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	for e, er := range c.ratchets {
		if e != curEpoch && now.After(er.expiresAt) {
			delete(c.ratchets, e)
		}
	}
	er, ok := c.ratchets[epoch]
	if !ok {
		er = &epochRatchets{expiresAt: now.Add(10 * time.Second), bySender: map[uint64]*ratchet.Ratchet{}}
		c.ratchets[epoch] = er
	}
	if r, ok := er.bySender[sender]; ok {
		return r, nil
	}
	base, err := senderBase(exp, sender)
	if err != nil {
		return nil, err
	}
	r := ratchet.New(base)
	er.bySender[sender] = r
	return r, nil
}

func (c *Client) retainEpochsLocked() {
	for _, er := range c.ratchets {
		er.expiresAt = time.Now().Add(10 * time.Second)
	}
}

func (c *Client) Join(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.joined {
		return ErrAlreadyJoined
	}
	if _, err := c.grp.AddMember(c.opts.UserID); err != nil {
		return err
	}
	c.joined = true
	c.ratchets = map[uint64]*epochRatchets{}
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
			_ = t.Send(ctx, signal.Envelope{Type: signal.MsgCommit, From: from, GroupID: gid, Blob: blob})
		}
	}()
	return nil
}

func (c *Client) Leave() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.joined {
		return ErrNotJoined
	}
	_, _ = c.grp.RemoveMember(c.opts.UserID)
	c.joined = false
	c.ratchets = map[uint64]*epochRatchets{}
	return nil
}

func (c *Client) AddMember(userID uint64) (uint64, error) {
	epoch, err := c.grp.AddMember(userID)
	if err != nil {
		return epoch, err
	}
	c.mu.Lock()
	c.retainEpochsLocked()
	c.mu.Unlock()
	if c.opts.OnPeer != nil {
		c.opts.OnPeer(userID, true)
	}
	if c.opts.OnEpoch != nil {
		c.opts.OnEpoch(epoch)
	}
	return epoch, nil
}

func (c *Client) RemoveMember(userID uint64) (uint64, error) {
	epoch, err := c.grp.RemoveMember(userID)
	if err != nil {
		return epoch, err
	}
	c.mu.Lock()
	c.retainEpochsLocked()
	c.mu.Unlock()
	if c.opts.OnPeer != nil {
		c.opts.OnPeer(userID, false)
	}
	if c.opts.OnEpoch != nil {
		c.opts.OnEpoch(epoch)
	}
	return epoch, nil
}

func (c *Client) Rotate() (uint64, error) {
	epoch, err := c.grp.Rotate()
	if err != nil {
		return epoch, err
	}
	c.mu.Lock()
	c.retainEpochsLocked()
	c.mu.Unlock()
	if c.opts.OnEpoch != nil {
		c.opts.OnEpoch(epoch)
	}
	return epoch, nil
}

func (c *Client) SyncFromBlob(blob group.JoinBlob) error {
	if err := c.grp.ImportJoinBlob(blob); err != nil {
		return err
	}
	c.mu.Lock()
	c.retainEpochsLocked()
	c.replay.PruneBefore(blob.Epoch)
	c.mu.Unlock()
	if c.opts.OnEpoch != nil {
		c.opts.OnEpoch(blob.Epoch)
	}
	return nil
}

func (c *Client) AdoptBlobAndJoin(blob group.JoinBlob) error {
	if err := c.grp.ImportJoinBlob(blob); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.joined = true
	c.ratchets = map[uint64]*epochRatchets{}
	return nil
}

func (c *Client) ExportJoinBlob() group.JoinBlob { return c.grp.ExportJoinBlob() }

func (c *Client) reserveNonce() (uint32, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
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

func (c *Client) confirmNonce(used uint32) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if used > c.sendNonce {
		c.sendNonce = used
	}
}

func (c *Client) checkJoined() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.joined {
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
	nonce, err := c.reserveNonce()
	if err != nil {
		return media.CipherFrame{}, err
	}
	epoch := c.grp.Epoch()
	rp := func(sender uint64, ep uint64) (*ratchet.Ratchet, error) {
		return c.ratchetFor(sender, ep)
	}
	wire, used, err := media.Protect(epoch, c.opts.UserID, plain, nonce, cdc, rp)
	if err != nil {
		return media.CipherFrame{}, err
	}
	c.confirmNonce(used)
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
	if frame.GroupID != c.opts.GroupID {
		return nil, ErrDecryptFailed
	}
	epochNow := c.grp.Epoch()
	if frame.Epoch != epochNow {
		if frame.Epoch < epochNow {
			return nil, ErrStaleEpoch
		}
		return nil, ErrFutureEpoch
	}
	rp := func(sender uint64, ep uint64) (*ratchet.Ratchet, error) {
		return c.ratchetFor(sender, ep)
	}
	out, inner, err := media.Unprotect(frame.Wire, frame.Sender, frame.Epoch, rp)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	if inner != frame.Nonce {
		return nil, ErrNonceMismatch
	}
	if !media.IsSilencePacket(frame.Wire) {
		if c.replay.IsSeen(frame.Sender, frame.Epoch, inner) {
			return nil, ErrReplayedFrame
		}
		c.replay.Mark(frame.Sender, frame.Epoch, inner)
	}
	return out, nil
}
