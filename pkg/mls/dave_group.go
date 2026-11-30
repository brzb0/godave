package mls

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sort"
	"sync"
	"time"

	"github.com/brzb0/godave/pkg/group"
	"github.com/brzb0/godave/pkg/hpke"
)

// DaveGroup is a pure-Go RFC 9420 TreeKEM group for Discord DAVE that also
// satisfies the Provider control-plane interface (see provider.go), so it can
// back godave.WithGroup without touching the media path.
//
// Wire messages use a small DAVE-local framing ("DGC2" commits, "DGW2"
// welcomes) over the Tree/LeafNode/schedule primitives in this package:
// commits carry full Add/Remove proposals, an UpdatePath, per-member HPKE
// seals of the joiner secret (delivery fallback next to TreeKEM path
// decryption), and a leaf snapshot; welcomes carry the roster, the leaf
// snapshot, parent public keys, the tree/confirmed hashes binding the RFC
// 9420 GroupContext, and per-joiner HPKE seals of the joiner secret. Every
// welcome carries the committer's P-256 signature over roster, tree and
// confirmed hashes, confirmation tag, and joiner seals, and the HPKE info
// of each seal binds the same values. Epoch
// secrets come from the RFC 9420 Section 8.1 schedule (KeyScheduleRFC for
// continuing members, KeyScheduleFromJoiner for joiners), so Exporter()
// matches MLS-Exporter output.
//
// DAVE profile rules enforced on ProcessCommit: every proposal is Add or
// Remove; duplicates, credential collisions, removal of unknown members,
// removal of the committer, and censorship of the receiver's cached pending
// proposals are rejected. Remove proposals are gateway-moderated only: they
// must carry an external-sender signature over (group, credential, identity,
// target, epoch, confirmed transcript hash) and member-initiated
// (committer-key) removes are NOT permitted. Snapshot leaves for unchanged
// members are pinned byte-equal to the pre-commit tree; new/changed leaves
// must carry valid P-256 signatures. Leaf lifetimes are enforced with 5
// minutes of clock skew.
//
// ImportJoinBlob/ImportSyncBlob only install (epoch, exporter, roster) from a
// group.JoinBlob without tree key material. Any epoch-advancing install over
// live state sets needResync (the blob carries exporter-only secrets without
// the init-secret chain, so the schedule is forked). While needResync is
// set, commits are refused with group.ErrDiverged; only a successful
// ProcessCommit or ProcessWelcome heals the flag. ExportJoinBlob emits the
// group.JoinBlob shape.
var _ Provider = (*DaveGroup)(nil)

// ErrSelfRemoved is returned by ProcessCommit when the commit removes the
// local member. No state is mutated; the caller should Destroy() the group.
var ErrSelfRemoved = errors.New("godave/mls: commit removes local member")

// daveUnknownLeaf marks roster entries whose tree position is unknown
// (installed via ImportJoinBlob/ImportSyncBlob without key material).
const daveUnknownLeaf = math.MaxUint32

const (
	daveCommitMagic    = "DGC2"
	daveWelcomeMagic   = "DGW2"
	daveCommitMagicV1  = "DGC1"
	daveWelcomeMagicV1 = "DGW1"
	davePathInfo       = "DG-PATH-v1"
	daveWelcomeInfo    = "DG-WELCOME-v1"
)

const (
	daveProposalAdd    = 1
	daveProposalRemove = 2
)

// DAVE profile bounds: groups are capped at 256 members/width (aligns with
// the voice gateway maxProposals 256). A left-balanced binary tree holding
// 256 leaves has 2*256-1 = 511 nodes, so every leaf/node index is at most
// 511 and every count (proposals, path nodes, seals, snapshot/parent
// entries, roster, welcome secrets) is at most 256. All DGC2/DGW2 decode
// paths enforce these caps so attacker-chosen u16 counts and u32 indices
// cannot drive unbounded allocation (16MB gateway frames bound input bytes,
// not interpreted tree size).
const (
	maxDaveMembers   = 256
	maxDaveNodeIndex = 511
	maxDaveTreeWidth = 511
)

// ExternalSenderInfo identifies the DAVE voice gateway external sender.
// DAVE profile: removes are gateway-moderated only. Priv is the gateway
// signing key: when present, ProposeRemove signs with it; verification on
// ProcessCommit accepts signatures from this key ONLY (committer-key
// fallbacks are rejected, so member-initiated removes are not permitted).
// Install the gateway key via SetExternalSender; gateway packages carry no
// private key, so members that must propose removes need Priv installed
// out of band (in production only the gateway holds it).
type ExternalSenderInfo struct {
	CredentialType uint16
	Identity       []byte
	SignatureKey   []byte
	Priv           *ecdsa.PrivateKey
}

// DaveGroup holds one member's view of a DAVE MLS group. All methods are
// goroutine-safe.
type DaveGroup struct {
	mu             sync.RWMutex
	destroyed      bool
	groupID        string
	epoch          uint64
	tree           *Tree
	secrets        *EpochSecrets
	signer         *ecdsa.PrivateKey
	selfUserID     uint64
	myLeaf         uint32
	members        map[uint64]uint32
	leaves         map[uint32]uint64
	transcriptHash []byte
	confirmedHash  []byte
	interimHash    []byte
	// initSecret is init_secret_[epoch] for the current epoch: chaining
	// input to the next epoch's RFC 9420 Section 8.1 key schedule
	// (KeyScheduleRFC). Updated on every epoch advance.
	initSecret     [32]byte
	externalSender ExternalSenderInfo
	pendingAdds    map[uint64][]byte
	pendingRemoves map[uint64][]byte
	pendingKP      map[string]*daveKPPending
	needResync     bool
}

// daveKPPending stores the private material for a generated KeyPackage so a
// later Welcome can be decrypted and adopted.
type daveKPPending struct {
	initPriv  *ecdh.PrivateKey
	sigPriv   *ecdsa.PrivateKey
	userID    uint64
	groupID   string
	createdAt time.Time
}

const (
	// daveKPRegMax caps the process-wide KeyPackage registry; the oldest
	// entry is evicted past the cap so the registry cannot grow forever.
	daveKPRegMax = 1024
	// daveKPTTL bounds how long a KeyPackage private stays usable.
	daveKPTTL = 24 * time.Hour
	// daveLifetimeSkew is the wall-clock tolerance for leaf lifetime
	// enforcement.
	daveLifetimeSkewSec = 300
)

var daveKPReg = struct {
	sync.Mutex
	m map[string]*daveKPPending
}{m: make(map[string]*daveKPPending)}

func daveRegStore(pub string, p *daveKPPending) {
	daveKPReg.Lock()
	defer daveKPReg.Unlock()
	if p.createdAt.IsZero() {
		p.createdAt = time.Now()
	}
	if _, ok := daveKPReg.m[pub]; !ok && len(daveKPReg.m) >= daveKPRegMax {
		oldest := ""
		var oldestAt time.Time
		first := true
		for k, v := range daveKPReg.m {
			if first || v.createdAt.Before(oldestAt) {
				oldest, oldestAt, first = k, v.createdAt, false
			}
		}
		delete(daveKPReg.m, oldest)
	}
	daveKPReg.m[pub] = p
}

func daveRegLoad(pub string) *daveKPPending {
	daveKPReg.Lock()
	defer daveKPReg.Unlock()
	p, ok := daveKPReg.m[pub]
	if !ok {
		return nil
	}
	if time.Since(p.createdAt) > daveKPTTL {
		delete(daveKPReg.m, pub)
		return nil
	}
	return p
}

// daveRegDelete drops one registry entry (after its Welcome is adopted).
func daveRegDelete(pub string) {
	daveKPReg.Lock()
	defer daveKPReg.Unlock()
	delete(daveKPReg.m, pub)
}

// daveRegPurgeGroup drops every registry entry minted for groupID (called
// on Destroy so dead groups stop pinning private material).
func daveRegPurgeGroup(groupID string) {
	daveKPReg.Lock()
	defer daveKPReg.Unlock()
	for k, v := range daveKPReg.m {
		if v.groupID == groupID {
			delete(daveKPReg.m, k)
		}
	}
}

// daveCheckLifetime enforces a leaf validity interval against wall-clock
// time with daveLifetimeSkewSec seconds of tolerance. Far-future sentinels
// (NotAfter == MaxUint64, minted by NewDaveGroup/GenerateKeyPackage) never
// expire.
func daveCheckLifetime(lt Lifetime) error {
	now := time.Now().Unix()
	if now < 0 {
		now = 0
	}
	const skew = int64(daveLifetimeSkewSec)
	if lt.NotBefore > 0 && int64(lt.NotBefore) > now+skew {
		return errors.New("godave/mls: leaf lifetime not yet valid")
	}
	if lt.NotAfter != math.MaxUint64 {
		if lt.NotAfter <= math.MaxInt64 && now-skew > int64(lt.NotAfter) {
			return errors.New("godave/mls: leaf lifetime expired")
		}
	}
	return nil
}

// NewDaveGroup creates a local 1-member group at epoch 0 (DAVE initial group
// creation: pending, no commit yet) and returns the self KeyPackage for
// advertisement.
func NewDaveGroup(groupID string, userID uint64, externalSender ExternalSenderInfo) (*DaveGroup, *KeyPackage, error) {
	if groupID == "" {
		return nil, nil, errors.New("godave/mls: empty group id")
	}
	if userID == 0 {
		return nil, nil, errors.New("godave/mls: invalid user id")
	}
	if len(externalSender.SignatureKey) > 0 {
		if err := leafValidateP256Point(externalSender.SignatureKey, "external sender key"); err != nil {
			return nil, nil, err
		}
	}
	sigPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	sigPub := elliptic.Marshal(elliptic.P256(), sigPriv.X, sigPriv.Y)
	initPriv, initPub, err := hpke.GenerateKeyPair()
	if err != nil {
		return nil, nil, err
	}
	leaf := NewLeafNode(sigPub, NewBasicCredential(userID), DefaultCapabilities(), Lifetime{NotBefore: 0, NotAfter: math.MaxUint64})
	leaf.Source = LeafNodeSourceKeyPackage
	if err := leaf.Sign(sigPriv); err != nil {
		return nil, nil, err
	}
	kp := NewKeyPackage(initPub, leaf, []byte(groupID))
	if err := kp.Sign(sigPriv); err != nil {
		return nil, nil, err
	}
	joiner := make([]byte, ScheduleHashLen)
	if _, err := rand.Read(joiner); err != nil {
		return nil, nil, err
	}
	secrets, err := KeySchedule(0, joiner, nil)
	if err != nil {
		return nil, nil, err
	}
	clearBytes(joiner)
	var initSecret [32]byte
	copy(initSecret[:], secrets.Init)
	tr := NewTree(1)
	if err := tr.SetLeaf(0, leaf, initPub, initPriv.Bytes()); err != nil {
		return nil, nil, err
	}
	// RFC 9420 12.2: confirmed_transcript_hash_[0] and interim_[0] are
	// empty; epoch-0 state carries no transcript.
	d := &DaveGroup{
		groupID:        groupID,
		epoch:          0,
		tree:           tr,
		secrets:        secrets,
		signer:         sigPriv,
		selfUserID:     userID,
		myLeaf:         0,
		members:        map[uint64]uint32{userID: 0},
		leaves:         map[uint32]uint64{0: userID},
		transcriptHash: nil,
		confirmedHash:  nil,
		interimHash:    nil,
		externalSender: externalSender,
		pendingAdds:    make(map[uint64][]byte),
		pendingRemoves: make(map[uint64][]byte),
		pendingKP:      make(map[string]*daveKPPending),
		initSecret:     initSecret,
	}
	kpc := kp
	return d, &kpc, nil
}

// GenerateKeyPackage builds a fresh KeyPackage for userID with ephemeral keys
// (usable by any party to invite that user) and stores the private material
// locally and in a process-wide registry so a later ProcessWelcome on any
// DaveGroup instance can decrypt and adopt it.
func (d *DaveGroup) GenerateKeyPackage(userID uint64) ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.generateKeyPackageLocked(userID)
}

func (d *DaveGroup) generateKeyPackageLocked(userID uint64) ([]byte, error) {
	if d.destroyed {
		return nil, group.ErrDestroyed
	}
	if userID == 0 {
		return nil, group.ErrInvalidUserID
	}
	sigPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	sigPub := elliptic.Marshal(elliptic.P256(), sigPriv.X, sigPriv.Y)
	initPriv, initPub, err := hpke.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	leaf := NewLeafNode(sigPub, NewBasicCredential(userID), DefaultCapabilities(), Lifetime{NotBefore: 0, NotAfter: math.MaxUint64})
	leaf.Source = LeafNodeSourceKeyPackage
	if err := leaf.Sign(sigPriv); err != nil {
		return nil, err
	}
	kp := NewKeyPackage(initPub, leaf, []byte(d.groupID))
	if err := kp.Sign(sigPriv); err != nil {
		return nil, err
	}
	enc, err := kp.Encode()
	if err != nil {
		return nil, err
	}
	p := &daveKPPending{initPriv: initPriv, sigPriv: sigPriv, userID: userID, groupID: d.groupID, createdAt: time.Now()}
	d.pendingKP[string(initPub)] = p
	daveRegStore(string(initPub), p)
	return enc, nil
}

// ProposeAdd caches a KeyPackage (encoded bytes) for the next commit.
func (d *DaveGroup) ProposeAdd(kpBytes []byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.proposeAddLocked(kpBytes)
}

func (d *DaveGroup) proposeAddLocked(kpBytes []byte) error {
	if d.destroyed {
		return group.ErrDestroyed
	}
	kp, _, err := DecodeKeyPackage(kpBytes)
	if err != nil {
		return err
	}
	if err := kp.Verify(); err != nil {
		return err
	}
	if err := kp.LeafNode.Verify(); err != nil {
		return err
	}
	if err := daveCheckLifetime(kp.LeafNode.Lifetime); err != nil {
		return err
	}
	uid, err := kp.LeafNode.Credential.Snowflake()
	if err != nil {
		return err
	}
	if _, ok := d.members[uid]; ok {
		return nil
	}
	if _, ok := d.pendingAdds[uid]; ok {
		return nil
	}
	d.pendingAdds[uid] = append([]byte(nil), kpBytes...)
	return nil
}

// ProposeRemove signs a remove with the installed external-sender key and
// caches it for the next commit. DAVE profile: removes are gateway-moderated
// only, so this fails without the gateway private key (member-initiated
// removes are NOT permitted); ingest gateway-issued removes with
// ProposeRemoveSigned instead.
func (d *DaveGroup) ProposeRemove(userID uint64) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.proposeRemoveLocked(userID)
}

func (d *DaveGroup) proposeRemoveLocked(userID uint64) error {
	if d.destroyed {
		return group.ErrDestroyed
	}
	if userID == 0 {
		return group.ErrInvalidUserID
	}
	if _, ok := d.members[userID]; !ok {
		return nil
	}
	if userID == d.selfUserID {
		return errors.New("godave/mls: cannot remove self via proposal")
	}
	if _, ok := d.pendingRemoves[userID]; ok {
		return nil
	}
	if d.externalSender.Priv == nil {
		return errors.New("godave/mls: removes require the gateway external-sender key; member-initiated removes are not permitted")
	}
	sig, err := d.buildRemoveAuthLocked(userID)
	if err != nil {
		return err
	}
	d.pendingRemoves[userID] = sig
	return nil
}

// buildRemoveAuthLocked signs the epoch-bound remove digest with the
// installed external-sender private key. Caller holds d.mu.
func (d *DaveGroup) buildRemoveAuthLocked(userID uint64) ([]byte, error) {
	if d.externalSender.Priv == nil {
		return nil, errors.New("godave/mls: no external-sender private key")
	}
	digest := daveRemoveDigest(d.groupID, d.externalSender.CredentialType, d.externalSender.Identity, userID, d.epoch+1, d.daveRemoveConfirmedLocked())
	return leafSignRaw(d.externalSender.Priv, digest[:])
}

// BuildRemoveAuth signs a remove authorization for userID with the installed
// external-sender key. Gateways (or tests holding the gateway key) distribute
// the returned 64-byte signature; members ingest it via ProposeRemoveSigned
// or HandleProposals (72-byte uid||sig envelope). The signature binds the
// next epoch and the current confirmed transcript hash, so it cannot be
// replayed into a later epoch or a forked transcript.
func (d *DaveGroup) BuildRemoveAuth(userID uint64) ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.destroyed {
		return nil, group.ErrDestroyed
	}
	if _, ok := d.members[userID]; !ok {
		return nil, errors.New("godave/mls: remove of unknown member")
	}
	return d.buildRemoveAuthLocked(userID)
}

// ProposeRemoveSigned caches a gateway-issued, external-sender-signed remove
// for the next commit after verifying it against the gateway key with the
// expected next-epoch binding. This is the only member-side remove ingestion
// path in the DAVE profile: HandleProposals forwards 72-byte signed-remove
// envelopes here and never fabricates authorization.
func (d *DaveGroup) ProposeRemoveSigned(userID uint64, sig []byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.destroyed {
		return group.ErrDestroyed
	}
	if userID == 0 {
		return group.ErrInvalidUserID
	}
	if _, ok := d.members[userID]; !ok {
		return nil
	}
	if userID == d.selfUserID {
		return errors.New("godave/mls: cannot remove self via proposal")
	}
	if _, ok := d.pendingRemoves[userID]; ok {
		return nil
	}
	if err := d.verifyRemoveSigLocked(userID, sig); err != nil {
		return err
	}
	d.pendingRemoves[userID] = append([]byte(nil), sig...)
	return nil
}

// EncodeSignedRemoveRef packs a gateway-signed remove (8-byte big-endian
// user ID followed by the 64-byte external-sender signature) for the gateway
// OpProposals revoke path. DAVE carries removes as these 72-byte envelopes,
// not as 32-byte MLS proposal refs.
func EncodeSignedRemoveRef(userID uint64, sig []byte) ([]byte, error) {
	if userID == 0 {
		return nil, group.ErrInvalidUserID
	}
	if len(sig) != SignatureSize {
		return nil, errors.New("godave/mls: signed remove signature must be 64 bytes")
	}
	out := make([]byte, 0, 72)
	out = binary.BigEndian.AppendUint64(out, userID)
	return append(out, sig...), nil
}

// DecodeSignedRemoveRef unpacks a 72-byte gateway-signed remove envelope.
func DecodeSignedRemoveRef(ref []byte) (uint64, []byte, error) {
	if len(ref) != 8+SignatureSize {
		return 0, nil, fmt.Errorf("godave/mls: signed remove ref is %d bytes, want 72 (uid||sig)", len(ref))
	}
	uid := binary.BigEndian.Uint64(ref[:8])
	if uid == 0 {
		return 0, nil, group.ErrInvalidUserID
	}
	return uid, append([]byte(nil), ref[8:]...), nil
}

// CreateCommit applies all cached proposals, generates a fresh UpdatePath,
// advances the epoch, and returns the commit message, the welcome message
// (empty roster when no adds), and the new epoch.
func (d *DaveGroup) CreateCommit() (commit []byte, welcome []byte, epoch uint64, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.createCommitLocked()
}

func (d *DaveGroup) createCommitLocked() ([]byte, []byte, uint64, error) {
	if d.destroyed {
		return nil, nil, 0, group.ErrDestroyed
	}
	if d.needResync {
		return nil, nil, 0, group.ErrDiverged
	}
	addIDs := daveSortedKeys(d.pendingAdds)
	remIDs := daveSortedKeys(d.pendingRemoves)
	if len(d.members)-len(remIDs)+len(addIDs) > maxDaveMembers {
		return nil, nil, 0, errors.New("godave/mls: too many members")
	}
	kps := make(map[uint64]KeyPackage, len(addIDs))
	for _, uid := range addIDs {
		kp, _, err := DecodeKeyPackage(d.pendingAdds[uid])
		if err != nil {
			return nil, nil, 0, err
		}
		if err := kp.Verify(); err != nil {
			return nil, nil, 0, err
		}
		if err := kp.LeafNode.Verify(); err != nil {
			return nil, nil, 0, err
		}
		if err := daveCheckLifetime(kp.LeafNode.Lifetime); err != nil {
			return nil, nil, 0, err
		}
		snow, err := kp.LeafNode.Credential.Snowflake()
		if err != nil || snow != uid {
			return nil, nil, 0, errors.New("godave/mls: key package identity mismatch")
		}
		if _, ok := d.members[uid]; ok {
			return nil, nil, 0, errors.New("godave/mls: duplicate credential on add")
		}
		kps[uid] = kp
	}
	seen := make(map[uint64]bool, len(addIDs))
	for _, uid := range addIDs {
		if seen[uid] {
			return nil, nil, 0, errors.New("godave/mls: duplicate add proposal")
		}
		seen[uid] = true
	}
	for _, uid := range remIDs {
		if _, ok := d.members[uid]; !ok {
			return nil, nil, 0, errors.New("godave/mls: remove of unknown member")
		}
		if uid == d.selfUserID {
			return nil, nil, 0, errors.New("godave/mls: cannot remove committer")
		}
		if seen[uid] {
			return nil, nil, 0, errors.New("godave/mls: member both added and removed")
		}
		seen[uid] = true
		if err := d.verifyRemoveSigLocked(uid, d.pendingRemoves[uid]); err != nil {
			return nil, nil, 0, err
		}
	}
	selfNode, err := d.tree.NodeAt(2 * d.myLeaf)
	if err != nil {
		return nil, nil, 0, err
	}
	if selfNode.Type != NodeLeaf || selfNode.Leaf == nil {
		return nil, nil, 0, errors.New("godave/mls: own leaf missing")
	}
	committerSigKey := append([]byte(nil), selfNode.Leaf.Node.SignatureKey...)
	committerIdentity := append([]byte(nil), selfNode.Leaf.Node.Credential.Identity...)
	for _, uid := range remIDs {
		leaf := d.members[uid]
		if err := d.tree.BlankLeaf(leaf); err != nil {
			return nil, nil, 0, err
		}
		delete(d.members, uid)
		delete(d.leaves, leaf)
	}
	for _, uid := range addIDs {
		kp := kps[uid]
		idx := daveFreeLeaf(d.tree)
		d.tree.ensureWidth(idx + 1)
		if err := d.tree.SetLeaf(idx, kp.LeafNode, kp.InitKey, nil); err != nil {
			return nil, nil, 0, err
		}
		d.members[uid] = idx
		d.leaves[idx] = uid
	}
	newEpoch := d.epoch + 1
	hpkeCtx := daveGroupCtx(davePathInfo, d.groupID, newEpoch)
	dp := d.tree.DirectPath(d.myLeaf)
	// commit_secret is the root path secret when the commit carries an
	// UpdatePath, else 32 zero bytes (RFC 9420 8.1: no path, no secret).
	commitSecret := make([]byte, ScheduleHashLen)
	var path []UpdatePathNode
	if len(dp) > 0 {
		first, err := GeneratePathSecret()
		if err != nil {
			return nil, nil, 0, err
		}
		pathSecrets, _, err := DerivePathSecrets(first, len(dp))
		if err != nil {
			return nil, nil, 0, err
		}
		encPath, err := d.tree.EncryptPath(d.myLeaf, pathSecrets, hpkeCtx)
		if err != nil {
			return nil, nil, 0, err
		}
		if len(encPath) > 0 {
			if err := d.tree.ApplyUpdatePath(encPath); err != nil {
				return nil, nil, 0, err
			}
			path = encPath
			copy(commitSecret, pathSecrets[len(pathSecrets)-1])
		}
		clearPathSecrets(pathSecrets)
	}
	// Commit seals carry the commit secret (path-independent fallback for
	// existing members, who chain it with their init_secret_[n-1]).
	seals, err := d.sealJoinerLocked(commitSecret, hpkeCtx, nil)
	if err != nil {
		return nil, nil, 0, err
	}
	snap := d.buildSnapshotLocked()
	parents := d.buildParentsLocked()
	body, err := d.encodeCommitBodyLocked(newEpoch, committerSigKey, committerIdentity, addIDs, remIDs, path, seals, snap, parents)
	if err != nil {
		return nil, nil, 0, err
	}
	digest := leafDigest("DaveCommit", body)
	sig, err := leafSignRaw(d.signer, digest[:])
	if err != nil {
		return nil, nil, 0, err
	}
	// RFC 9420 8.5/12: confirmed input is the canonical commit bytes
	// (DGC2 body framing without tag) concatenated with the committer
	// signature; DGC2 carries no separate FramedContent struct so the
	// body+signature pair is the documented canonical input.
	confirmedInput := daveConfirmedInput(body, sig)
	newConfirmed := daveConfirmedHash(d.interimHash, confirmedInput)
	// RFC 9420 GroupContext for the new epoch binds tree and transcript.
	treeHash, err := d.tree.TreeHash()
	if err != nil {
		return nil, nil, 0, err
	}
	gcBytes, err := daveRFCGroupContext(d.groupID, newEpoch, treeHash, newConfirmed)
	if err != nil {
		return nil, nil, 0, err
	}
	secrets, err := KeyScheduleRFC(gcBytes, d.initSecret[:], commitSecret, nil, newEpoch)
	if err != nil {
		return nil, nil, 0, err
	}
	clearBytes(commitSecret)
	tag, err := ComputeConfirmationTag(secrets.Confirmation, newConfirmed[:])
	if err != nil {
		return nil, nil, 0, err
	}
	newInterim := daveInterimHash(newConfirmed[:], tag)
	commitMsg, err := dgAppendOpaque16(body, sig)
	if err != nil {
		return nil, nil, 0, err
	}
	commitMsg, err = dgAppendOpaque16(commitMsg, tag)
	if err != nil {
		return nil, nil, 0, err
	}
	// Welcome seals carry the derived joiner: new members skip the
	// init/commit half of the schedule (KeyScheduleFromJoiner). The HPKE
	// info binds roster, tree hash, and confirmed hash (DGW2 welcome auth,
	// part B), so tampering any of them breaks the seal open for every
	// recipient.
	welcomeInfo := daveWelcomeSealInfo(d.groupID, newEpoch, d.members, treeHash, newConfirmed)
	wsec, err := d.sealJoinerForAdds(kps, addIDs, secrets.Joiner, welcomeInfo)
	if err != nil {
		return nil, nil, 0, err
	}
	welcomeMsg, err := d.encodeWelcomeLocked(newEpoch, wsec, snap, parents, d.tree.Width(), treeHash, newConfirmed, tag, d.myLeaf, d.signer)
	if err != nil {
		return nil, nil, 0, err
	}
	d.transcriptHash = append([]byte(nil), newConfirmed[:]...)
	d.confirmedHash = append([]byte(nil), newConfirmed[:]...)
	d.interimHash = append([]byte(nil), newInterim[:]...)
	d.epoch = newEpoch
	d.secrets = secrets
	copy(d.initSecret[:], secrets.Init)
	d.pendingAdds = make(map[uint64][]byte)
	d.pendingRemoves = make(map[uint64][]byte)
	return commitMsg, welcomeMsg, newEpoch, nil
}

// ProcessCommit validates DAVE rules, applies the commit, and advances the
// epoch. Commits from stale or future epochs are rejected, as is a commit
// that removes the local member (ErrSelfRemoved, without mutation).
func (d *DaveGroup) ProcessCommit(commitBytes []byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.destroyed {
		return group.ErrDestroyed
	}
	c, err := daveDecodeCommit(commitBytes)
	if err != nil {
		return err
	}
	if c.groupID != d.groupID {
		return group.ErrGroupMismatch
	}
	if c.epoch <= d.epoch {
		return errors.New("godave/mls: stale commit")
	}
	if c.epoch != d.epoch+1 {
		return errors.New("godave/mls: commit too far ahead")
	}
	committerUID, ok := d.leaves[c.committerLeaf]
	if !ok {
		return errors.New("godave/mls: unknown committer leaf")
	}
	if _, ok := d.members[committerUID]; !ok {
		return errors.New("godave/mls: unknown committer")
	}
	comNode, err := d.tree.NodeAt(2 * c.committerLeaf)
	if err != nil {
		return err
	}
	if comNode.Type != NodeLeaf || comNode.Leaf == nil {
		return errors.New("godave/mls: committer leaf blank")
	}
	if string(comNode.Leaf.Node.SignatureKey) != string(c.committerSigKey) {
		return errors.New("godave/mls: committer credential changed")
	}
	if string(comNode.Leaf.Node.Credential.Identity) != string(c.committerIdentity) {
		return errors.New("godave/mls: committer credential changed")
	}
	comPub, err := leafParseP256Pub(c.committerSigKey)
	if err != nil {
		return err
	}
	cdigest := leafDigest("DaveCommit", c.body)
	if err := leafVerifyRaw(comPub, cdigest[:], c.signature); err != nil {
		return err
	}
	addKPs := make(map[uint64]KeyPackage, len(c.adds))
	for _, a := range c.adds {
		kp, _, err := DecodeKeyPackage(a.kpBytes)
		if err != nil {
			return err
		}
		if err := kp.Verify(); err != nil {
			return err
		}
		if err := kp.LeafNode.Verify(); err != nil {
			return err
		}
		if err := daveCheckLifetime(kp.LeafNode.Lifetime); err != nil {
			return err
		}
		uid, err := kp.LeafNode.Credential.Snowflake()
		if err != nil {
			return err
		}
		if _, ok := d.members[uid]; ok {
			return errors.New("godave/mls: duplicate credential on add")
		}
		if _, dup := addKPs[uid]; dup {
			return errors.New("godave/mls: duplicate add proposal")
		}
		addKPs[uid] = kp
	}
	seen := make(map[uint64]bool, len(addKPs)+len(c.removes))
	for uid := range addKPs {
		seen[uid] = true
	}
	for _, r := range c.removes {
		if _, ok := d.members[r.userID]; !ok {
			return errors.New("godave/mls: remove of unknown member")
		}
		if r.userID == committerUID {
			return errors.New("godave/mls: cannot remove committer")
		}
		if seen[r.userID] {
			return errors.New("godave/mls: member both added and removed")
		}
		seen[r.userID] = true
		if r.userID == d.selfUserID {
			return ErrSelfRemoved
		}
		if err := d.verifyRemoveSigWithCommitterLocked(r.userID, r.sig); err != nil {
			return err
		}
	}
	// No-censorship rule (DGC2 carries inline proposals, so receivers see
	// the full list): a commit must include every locally cached pending
	// proposal. A committer that drops a pending add/remove is rejected.
	for uid := range d.pendingAdds {
		if !seen[uid] {
			return errors.New("godave/mls: commit censors cached add proposal")
		}
	}
	for uid := range d.pendingRemoves {
		if !seen[uid] {
			return errors.New("godave/mls: commit censors cached remove proposal")
		}
	}
	if err := d.verifySnapshotLocked(c.snapshot, addKPs); err != nil {
		return err
	}
	if c.treeWidth > maxDaveTreeWidth || c.treeWidth == 0 {
		return errors.New("godave/mls: bad commit tree width")
	}
	if len(c.snapshot) > maxDaveMembers || len(c.parents) > maxDaveMembers || len(c.path) > maxDaveMembers || len(c.seals) > maxDaveMembers {
		return errors.New("godave/mls: commit section too large")
	}
	if len(d.members)-len(c.removes)+len(addKPs) > maxDaveMembers {
		return errors.New("godave/mls: too many members")
	}
	maxNode := uint32(0)
	for _, p := range c.path {
		if p.NodeIndex > maxNode {
			maxNode = p.NodeIndex
		}
		if p.NodeIndex > maxDaveNodeIndex {
			return errors.New("godave/mls: path node out of range")
		}
		if err := leafValidateP256Point(p.PublicKey, "update path public key"); err != nil {
			return err
		}
	}
	for _, s := range c.seals {
		if s.leaf > maxDaveNodeIndex {
			return errors.New("godave/mls: seal leaf out of range")
		}
	}
	for _, e := range c.snapshot {
		if e.leaf > maxDaveNodeIndex {
			return errors.New("godave/mls: snapshot leaf out of range")
		}
	}
	for _, p := range c.parents {
		if p.node > maxDaveNodeIndex {
			return errors.New("godave/mls: parent node out of range")
		}
	}
	// Stage the next epoch on a scratch tree: a rejected commit (bad
	// confirmation tag) must not mutate live state. Sync the width to
	// the committer's first so TreeHash and path-secret recovery use
	// identical topology (width determines the hashed structure).
	scratch := d.tree.cloneTree()
	for scratch.Width() < c.treeWidth {
		if scratch.Width() >= maxDaveTreeWidth {
			return errors.New("godave/mls: bad commit tree width")
		}
		scratch.ensureWidth(scratch.Width() + 1)
	}
	if maxNode > maxDaveNodeIndex {
		return errors.New("godave/mls: path node out of range")
	}
	scratch.ensureWidthForNode(maxNode)
	newMembers := make(map[uint64]uint32, len(d.members)+len(addKPs))
	for uid, leaf := range d.members {
		newMembers[uid] = leaf
	}
	newLeaves := make(map[uint32]uint64, len(d.leaves)+len(addKPs))
	for leaf, uid := range d.leaves {
		newLeaves[leaf] = uid
	}
	for _, r := range c.removes {
		leaf := newMembers[r.userID]
		if err := scratch.BlankLeaf(leaf); err != nil {
			return err
		}
		delete(newMembers, r.userID)
		delete(newLeaves, leaf)
	}
	for uid, kp := range addKPs {
		idx, ok := daveSnapshotLeafFor(c.snapshot, kp.LeafNode.Credential.Identity)
		if !ok {
			return errors.New("godave/mls: add missing from snapshot")
		}
		if idx >= maxDaveMembers {
			return errors.New("godave/mls: snapshot leaf out of range")
		}
		scratch.ensureWidth(idx + 1)
		if err := scratch.SetLeaf(idx, kp.LeafNode, kp.InitKey, nil); err != nil {
			return err
		}
		newMembers[uid] = idx
		newLeaves[idx] = uid
	}
	if err := scratch.ApplyUpdatePath(c.path); err != nil {
		return err
	}
	if err := d.applySnapshotToLocked(scratch, c.snapshot); err != nil {
		return err
	}
	// Sync non-path parent public keys so TreeHash() matches the
	// committer's tree exactly (parent hashes are not hashed, but public
	// keys and blank/parent structure are).
	if err := d.applyParentsToLocked(scratch, c.parents); err != nil {
		return err
	}
	scratch.RecomputeParentHashes()
	hpkeCtx := daveGroupCtx(davePathInfo, d.groupID, c.epoch)
	commitSecret, err := d.recoverCommitSecretOnto(scratch, c, hpkeCtx)
	if err != nil {
		return err
	}
	treeHash, err := scratch.TreeHash()
	if err != nil {
		return err
	}
	newConfirmed := daveConfirmedHash(d.interimHash, daveConfirmedInput(c.body, c.signature))
	gcBytes, err := daveRFCGroupContext(d.groupID, c.epoch, treeHash, newConfirmed)
	if err != nil {
		return err
	}
	secrets, err := KeyScheduleRFC(gcBytes, d.initSecret[:], commitSecret, nil, c.epoch)
	if err != nil {
		return err
	}
	clearBytes(commitSecret)
	if err := VerifyConfirmationTag(secrets.Confirmation, newConfirmed[:], c.confirmationTag); err != nil {
		return err
	}
	newInterim := daveInterimHash(newConfirmed[:], c.confirmationTag)
	d.tree = scratch
	d.members = newMembers
	d.leaves = newLeaves
	d.transcriptHash = append([]byte(nil), newConfirmed[:]...)
	d.confirmedHash = append([]byte(nil), newConfirmed[:]...)
	d.interimHash = append([]byte(nil), newInterim[:]...)
	d.epoch = c.epoch
	d.secrets = secrets
	copy(d.initSecret[:], secrets.Init)
	d.needResync = false
	for uid := range addKPs {
		delete(d.pendingAdds, uid)
	}
	for _, r := range c.removes {
		delete(d.pendingRemoves, r.userID)
	}
	return nil
}

// ProcessWelcome verifies the committer signature and tree binding of a
// DGW2 Welcome, decrypts it with a KeyPackage private from
// GenerateKeyPackage, joins the group, and adopts the epoch secrets.
func (d *DaveGroup) ProcessWelcome(welcomeBytes []byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.destroyed {
		return group.ErrDestroyed
	}
	w, err := daveDecodeWelcome(welcomeBytes)
	if err != nil {
		return err
	}
	if w.groupID != d.groupID {
		return group.ErrGroupMismatch
	}
	if w.epoch <= d.epoch {
		return errors.New("godave/mls: stale welcome")
	}
	// Authenticate the welcome before touching any key material (DGW2
	// welcome auth, part A): the committer's leaf key signs roster,
	// tree/confirmed hashes, confirmation tag, and joiner seals.
	if err := daveVerifyWelcomeSignature(w); err != nil {
		return err
	}
	// The HPKE info binds roster, tree hash, and confirmed hash (part B):
	// tampering breaks the seal open for every recipient.
	info := daveWelcomeSealInfo(w.groupID, w.epoch, w.roster, w.treeHash, w.confirmedHash)
	var joiner []byte
	var pend *daveKPPending
	regKey := ""
	for _, s := range w.secrets {
		if p, ok := d.pendingKP[string(s.initPub)]; ok && p.userID == d.selfUserID {
			if j, err := daveOpenSeal(s.enc, s.ct, p.initPriv, info); err == nil {
				joiner = j
				pend = p
				regKey = string(s.initPub)
				break
			}
		}
		if p := daveRegLoad(string(s.initPub)); p != nil && p.userID == d.selfUserID {
			if j, err := daveOpenSeal(s.enc, s.ct, p.initPriv, info); err == nil {
				joiner = j
				pend = p
				regKey = string(s.initPub)
				break
			}
		}
	}
	if len(joiner) != ScheduleHashLen || pend == nil {
		return errors.New("godave/mls: welcome decrypts to no known key package")
	}
	if _, ok := w.roster[pend.userID]; !ok {
		return errors.New("godave/mls: welcome roster omits local member")
	}
	if pend.userID != d.selfUserID {
		return errors.New("godave/mls: welcome is for a different user")
	}
	if len(w.roster) > maxDaveMembers || len(w.leaves) > maxDaveMembers || len(w.parents) > maxDaveMembers || len(w.secrets) > maxDaveMembers {
		return errors.New("godave/mls: welcome section too large")
	}
	if w.treeWidth == 0 || w.treeWidth > maxDaveTreeWidth {
		return errors.New("godave/mls: bad welcome tree width")
	}
	myLeaf := w.roster[pend.userID]
	if myLeaf >= maxDaveMembers {
		return errors.New("godave/mls: welcome leaf out of range")
	}
	maxLeaf := uint32(0)
	for _, l := range w.roster {
		if l > maxLeaf {
			maxLeaf = l
		}
		if l >= maxDaveMembers {
			return errors.New("godave/mls: welcome leaf out of range")
		}
	}
	tr := NewTree(maxLeaf + 1)
	// Match the committer's tree width so future TreeHash() computations
	// agree (width determines the hashed structure).
	for tr.Width() < w.treeWidth {
		if tr.Width() >= maxDaveTreeWidth {
			return errors.New("godave/mls: bad welcome tree width")
		}
		tr.ensureWidth(tr.Width() * 2)
	}
	for _, e := range w.leaves {
		if e.leaf >= maxDaveMembers {
			return errors.New("godave/mls: welcome leaf out of range")
		}
		ln, _, err := DecodeLeafNode(e.node)
		if err != nil {
			return err
		}
		if err := leafValidateP256Point(e.encPub, "snapshot encryption key"); err != nil {
			return err
		}
		if err := leafValidateP256Point(ln.SignatureKey, "snapshot signature key"); err != nil {
			return err
		}
		var priv []byte
		if e.leaf == myLeaf {
			priv = pend.initPriv.Bytes()
		}
		tr.ensureWidth(e.leaf + 1)
		if err := tr.SetLeaf(e.leaf, ln, e.encPub, priv); err != nil {
			return err
		}
	}
	// Adopt the committer's parent public keys so the local tree converges
	// with the rest of the group.
	for _, p := range w.parents {
		if p.node > maxDaveNodeIndex {
			return errors.New("godave/mls: parent node out of range")
		}
		if err := leafValidateP256Point(p.pub, "parent public key"); err != nil {
			return err
		}
		tr.ensureWidthForNode(p.node)
		if err := tr.SetParentPublicKey(p.node, p.pub); err != nil {
			return err
		}
	}
	tr.RecomputeParentHashes()
	// Bind the snapshot to the signed tree hash: a welcome whose leaves or
	// parent keys do not reproduce the committer's tree is rejected.
	actualTreeHash, err := tr.TreeHash()
	if err != nil {
		return err
	}
	if actualTreeHash != w.treeHash {
		return errors.New("godave/mls: welcome tree hash mismatch")
	}
	// Bind the roster to the snapshot: every snapshot leaf credential must
	// match the roster entry at the same index, and counts must agree.
	if err := daveCheckWelcomeRoster(w); err != nil {
		return err
	}
	// Every snapshot leaf must carry a valid P-256 signature over its
	// contents and a live lifetime; the welcome signature plus the tree
	// hash check above bind the snapshot to the committer.
	for _, e := range w.leaves {
		ln, _, err := DecodeLeafNode(e.node)
		if err != nil {
			return err
		}
		if err := leafValidateP256Point(e.encPub, "welcome encryption key"); err != nil {
			return err
		}
		if err := daveCheckLifetime(ln.Lifetime); err != nil {
			return err
		}
		if err := ln.Verify(); err != nil {
			return err
		}
	}
	// New members learn the joiner from the Welcome and skip the
	// init/commit half of the schedule; the embedded tree/confirmed hashes
	// reproduce the committer's GroupContext exactly.
	gcBytes, err := daveRFCGroupContext(w.groupID, w.epoch, w.treeHash, w.confirmedHash)
	if err != nil {
		return err
	}
	secrets, err := KeyScheduleFromJoiner(gcBytes, joiner, nil, w.epoch)
	if err != nil {
		return err
	}
	clearBytes(joiner)
	if err := VerifyConfirmationTag(secrets.Confirmation, w.confirmedHash[:], w.confirmationTag); err != nil {
		return err
	}
	newInterim := daveInterimHash(w.confirmedHash[:], w.confirmationTag)
	members := make(map[uint64]uint32, len(w.roster))
	leaves := make(map[uint32]uint64, len(w.roster))
	for uid, leaf := range w.roster {
		members[uid] = leaf
		leaves[leaf] = uid
	}
	d.tree = tr
	d.epoch = w.epoch
	d.secrets = secrets
	d.signer = pend.sigPriv
	d.myLeaf = myLeaf
	d.members = members
	d.leaves = leaves
	// Track the committer's confirmed transcript hash (not a local
	// welcome hash) so the next epoch's GroupContext matches the group.
	// RFC 9420 8.5: interim = H(confirmed || confirmation_tag).
	d.transcriptHash = append([]byte(nil), w.confirmedHash[:]...)
	d.confirmedHash = append([]byte(nil), w.confirmedHash[:]...)
	d.interimHash = append([]byte(nil), newInterim[:]...)
	copy(d.initSecret[:], secrets.Init)
	d.pendingAdds = make(map[uint64][]byte)
	d.pendingRemoves = make(map[uint64][]byte)
	d.needResync = false
	for k, v := range d.pendingKP {
		if v == pend {
			delete(d.pendingKP, k)
		}
	}
	if regKey != "" {
		daveRegDelete(regKey)
	}
	return nil
}

// GroupID returns the group identifier.
func (d *DaveGroup) GroupID() string { return d.groupID }

// Epoch returns the current epoch.
func (d *DaveGroup) Epoch() uint64 {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.destroyed {
		return 0
	}
	return d.epoch
}

// Exporter returns the epoch and the raw 32-byte epoch exporter secret.
// Media derives per-sender keys via crypto.SenderBaseSecret.
func (d *DaveGroup) Exporter() (uint64, [32]byte) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.destroyed || d.secrets == nil || len(d.secrets.Exporter) != ScheduleHashLen {
		return 0, [32]byte{}
	}
	var out [32]byte
	copy(out[:], d.secrets.Exporter)
	return d.epoch, out
}

// AddMember invites userID and immediately commits (single-committer
// backward-compat path). Idempotent for existing members.
func (d *DaveGroup) AddMember(userID uint64) (uint64, error) {
	if userID == 0 {
		return d.Epoch(), group.ErrInvalidUserID
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.destroyed {
		return 0, group.ErrDestroyed
	}
	if d.needResync {
		return d.epoch, group.ErrDiverged
	}
	if _, ok := d.members[userID]; ok {
		return d.epoch, nil
	}
	kp, err := d.generateKeyPackageLocked(userID)
	if err != nil {
		return d.epoch, err
	}
	if err := d.proposeAddLocked(kp); err != nil {
		return d.epoch, err
	}
	_, _, epoch, err := d.createCommitLocked()
	if err != nil {
		return d.epoch, err
	}
	return epoch, nil
}

// RemoveMember evicts userID and immediately commits. Idempotent for
// non-members. DAVE profile: eviction needs the gateway external-sender
// private key, so this fails without it; member-initiated removes are NOT
// permitted (in production only the gateway holds the key).
func (d *DaveGroup) RemoveMember(userID uint64) (uint64, error) {
	if userID == 0 {
		return d.Epoch(), group.ErrInvalidUserID
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.destroyed {
		return 0, group.ErrDestroyed
	}
	if d.needResync {
		return d.epoch, group.ErrDiverged
	}
	if _, ok := d.members[userID]; !ok {
		return d.epoch, nil
	}
	if err := d.proposeRemoveLocked(userID); err != nil {
		return d.epoch, err
	}
	_, _, epoch, err := d.createCommitLocked()
	if err != nil {
		return d.epoch, err
	}
	return epoch, nil
}

// Rotate commits an empty proposal set with a fresh path secret.
func (d *DaveGroup) Rotate() (uint64, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.destroyed {
		return 0, group.ErrDestroyed
	}
	if d.needResync {
		return d.epoch, group.ErrDiverged
	}
	_, _, epoch, err := d.createCommitLocked()
	if err != nil {
		return d.epoch, err
	}
	return epoch, nil
}

// ExportJoinBlob emits the group.JoinBlob shape (gid, epoch, exporter,
// members).
func (d *DaveGroup) ExportJoinBlob() group.JoinBlob {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.destroyed {
		return group.JoinBlob{}
	}
	var exp [32]byte
	if d.secrets != nil && len(d.secrets.Exporter) == ScheduleHashLen {
		copy(exp[:], d.secrets.Exporter)
	}
	return group.JoinBlob{
		GroupID:  d.groupID,
		Epoch:    d.epoch,
		Exporter: base64.StdEncoding.EncodeToString(exp[:]),
		Members:  daveSortedMemberList(d.members),
	}
}

// ImportJoinBlob installs (epoch, exporter, roster) without tree key
// material, allowing jumps up to +32. Same-epoch re-affirm requires equal
// exporter and roster. Any epoch-advancing install over live state sets
// needResync: the blob carries exporter-only secrets without the
// init-secret chain, so the schedule is forked until a live commit or
// welcome heals it.
func (d *DaveGroup) ImportJoinBlob(blob group.JoinBlob) error {
	raw, err := daveDecodeBlobExporter(blob)
	if err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.destroyed {
		return group.ErrDestroyed
	}
	if blob.GroupID != d.groupID {
		return group.ErrGroupMismatch
	}
	if blob.Epoch < d.epoch {
		return group.ErrStaleBlob
	}
	if blob.Epoch == d.epoch {
		return d.reaffirmLocked(blob, raw)
	}
	ms, err := daveValidateMembers(blob.Members, blob.Epoch)
	if err != nil {
		return err
	}
	if blob.Epoch > d.epoch+32 {
		return group.ErrJumpAhead
	}
	hadState := d.epoch > 0 || len(d.members) > 0
	d.needResync = hadState
	d.epoch = blob.Epoch
	d.secrets = &EpochSecrets{Epoch: blob.Epoch, Exporter: append([]byte(nil), raw...)}
	d.members = make(map[uint64]uint32, len(ms))
	for m := range ms {
		d.members[m] = daveUnknownLeaf
	}
	d.leaves = make(map[uint32]uint64)
	return nil
}

// ImportSyncBlob installs the next epoch (+1). Like ImportJoinBlob, any
// epoch-advancing install over live state sets needResync (exporter-only
// secrets fork the schedule); only a successful ProcessCommit or
// ProcessWelcome heals it. Same-epoch re-affirm requires equal exporter
// and roster.
func (d *DaveGroup) ImportSyncBlob(blob group.JoinBlob) error {
	raw, err := daveDecodeBlobExporter(blob)
	if err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.destroyed {
		return group.ErrDestroyed
	}
	if blob.GroupID != d.groupID {
		return group.ErrGroupMismatch
	}
	if blob.Epoch < d.epoch {
		return group.ErrStaleBlob
	}
	if blob.Epoch == d.epoch {
		return d.reaffirmLocked(blob, raw)
	}
	ms, err := daveValidateMembers(blob.Members, blob.Epoch)
	if err != nil {
		return err
	}
	if blob.Epoch > d.epoch+1 {
		return group.ErrJumpAhead
	}
	hadState := d.epoch > 0 || len(d.members) > 0
	d.needResync = hadState
	d.epoch = blob.Epoch
	d.secrets = &EpochSecrets{Epoch: blob.Epoch, Exporter: append([]byte(nil), raw...)}
	d.members = make(map[uint64]uint32, len(ms))
	for m := range ms {
		d.members[m] = daveUnknownLeaf
	}
	d.leaves = make(map[uint32]uint64)
	return nil
}

// HasMembers reports whether the roster is non-empty.
func (d *DaveGroup) HasMembers() bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return len(d.members) > 0
}

// Members returns the sorted roster.
func (d *DaveGroup) Members() []uint64 {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return daveSortedMemberList(d.members)
}

// IsMember reports roster membership.
func (d *DaveGroup) IsMember(userID uint64) bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	_, ok := d.members[userID]
	return ok
}

// KnownSender mirrors group.State: with an empty roster every sender is
// known, otherwise the sender must be a member.
func (d *DaveGroup) KnownSender(userID uint64) bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if len(d.members) == 0 {
		return true
	}
	_, ok := d.members[userID]
	return ok
}

// Destroy zeroes key material, drops this group's KeyPackage registry
// entries, and disables the group.
func (d *DaveGroup) Destroy() {
	d.mu.Lock()
	defer d.mu.Unlock()
	daveRegPurgeGroup(d.groupID)
	d.destroyed = true
	d.members = nil
	d.leaves = nil
	d.pendingAdds = nil
	d.pendingRemoves = nil
	d.pendingKP = nil
	d.signer = nil
	d.secrets = nil
	d.transcriptHash = nil
	d.confirmedHash = nil
	d.interimHash = nil
	clearBytes(d.initSecret[:])
	d.initSecret = [32]byte{}
}

func (d *DaveGroup) reaffirmLocked(blob group.JoinBlob, raw []byte) error {
	if d.secrets == nil || len(d.secrets.Exporter) != ScheduleHashLen || !daveEqualBytes(d.secrets.Exporter, raw) {
		return group.ErrExporterMismatch
	}
	ms, err := daveValidateMembers(blob.Members, blob.Epoch)
	if err != nil {
		return err
	}
	if len(ms) != len(d.members) {
		return group.ErrRosterMismatch
	}
	for m := range ms {
		if _, ok := d.members[m]; !ok {
			return group.ErrRosterMismatch
		}
	}
	return nil
}

func daveDecodeBlobExporter(blob group.JoinBlob) ([]byte, error) {
	if blob.GroupID == "" {
		return nil, errors.New("godave/mls: join blob has empty group")
	}
	if len(blob.Exporter) == 0 || len(blob.Exporter) > 64 {
		return nil, errors.New("godave/mls: invalid join blob")
	}
	raw, err := base64.StdEncoding.DecodeString(blob.Exporter)
	if err != nil || len(raw) != ScheduleHashLen {
		return nil, errors.New("godave/mls: invalid join blob")
	}
	return raw, nil
}

func daveValidateMembers(members []uint64, epoch uint64) (map[uint64]struct{}, error) {
	if len(members) > group.MaxMembers {
		return nil, group.ErrTooManyMembers
	}
	ms := make(map[uint64]struct{}, len(members))
	for _, m := range members {
		if m == 0 {
			return nil, group.ErrZeroMember
		}
		ms[m] = struct{}{}
	}
	if epoch > 0 && len(ms) == 0 {
		return nil, group.ErrEmptyRoster
	}
	return ms, nil
}

// verifyRemoveSigLocked verifies a remove authorization against the voice
// gateway external-sender key ONLY (no committer-key fallback:
// member-initiated removes are not permitted). The digest binds the next
// epoch and the current confirmed transcript hash, so authorizations cannot
// be replayed into later epochs or forked transcripts. Caller holds d.mu.
func (d *DaveGroup) verifyRemoveSigLocked(userID uint64, sig []byte) error {
	if len(d.externalSender.SignatureKey) == 0 {
		return errors.New("godave/mls: no external-sender key; member-initiated removes are not permitted")
	}
	if err := leafValidateP256Point(d.externalSender.SignatureKey, "external sender key"); err != nil {
		return err
	}
	pub, err := leafParseP256Pub(d.externalSender.SignatureKey)
	if err != nil {
		return errors.New("godave/mls: invalid external sender key")
	}
	digest := daveRemoveDigest(d.groupID, d.externalSender.CredentialType, d.externalSender.Identity, userID, d.epoch+1, d.daveRemoveConfirmedLocked())
	if err := leafVerifyRaw(pub, digest[:], sig); err != nil {
		return errors.New("godave/mls: bad external-sender remove signature")
	}
	return nil
}

// verifyRemoveSigWithCommitterLocked is the receiver-side remove check: the
// same external-sender-only rule as verifyRemoveSigLocked, evaluated against
// the receiver's next epoch and confirmed transcript hash. The committer's
// leaf key never authorizes removes. Caller holds d.mu.
func (d *DaveGroup) verifyRemoveSigWithCommitterLocked(userID uint64, sig []byte) error {
	return d.verifyRemoveSigLocked(userID, sig)
}

// daveRemoveConfirmedLocked returns the current confirmed transcript hash
// (zeros when the group has no transcript yet, e.g. epoch 0) for the
// epoch-bound remove digest. Caller holds d.mu.
func (d *DaveGroup) daveRemoveConfirmedLocked() [32]byte {
	var out [32]byte
	if len(d.confirmedHash) == 32 {
		copy(out[:], d.confirmedHash)
	}
	return out
}

// verifySnapshotLocked enforces snapshot authenticity: every entry must
// decode, carry valid P-256 points, and satisfy its lifetime; slots for
// unchanged members (same user ID at the same leaf index as the pre-commit
// tree) are pinned byte-equal to the pre-commit leaf, including the
// encryption key, so a committer cannot substitute keys for existing
// members; new/changed slots must be genuine adds whose leaf signature
// Verifies and whose bytes exactly match the admitted KeyPackage. Caller
// holds d.mu.
func (d *DaveGroup) verifySnapshotLocked(snap []daveLeafEntry, adds map[uint64]KeyPackage) error {
	if len(snap) > maxDaveMembers {
		return errors.New("godave/mls: too many snapshot entries")
	}
	seen := make(map[string]bool, len(snap))
	addLeafBytes := make(map[uint64][]byte, len(adds))
	addEncKey := make(map[uint64][]byte, len(adds))
	for uid, kp := range adds {
		lb, err := kp.LeafNode.Encode()
		if err != nil {
			return err
		}
		addLeafBytes[uid] = lb
		addEncKey[uid] = kp.InitKey
	}
	for _, e := range snap {
		ln, _, err := DecodeLeafNode(e.node)
		if err != nil {
			return err
		}
		if err := leafValidateP256Point(e.encPub, "snapshot encryption key"); err != nil {
			return err
		}
		if err := daveCheckLifetime(ln.Lifetime); err != nil {
			return err
		}
		id := string(ln.Credential.Identity)
		if seen[id] {
			return errors.New("godave/mls: duplicate credential in snapshot")
		}
		seen[id] = true
		uid, err := ln.Credential.Snowflake()
		if err != nil {
			return err
		}
		if preUID, ok := d.leaves[e.leaf]; ok && preUID == uid {
			curNode, err := d.tree.NodeAt(2 * e.leaf)
			if err != nil || curNode.Type != NodeLeaf || curNode.Leaf == nil {
				return errors.New("godave/mls: snapshot references blank local leaf")
			}
			curBytes, err := curNode.Leaf.Node.Encode()
			if err != nil {
				return err
			}
			if !daveEqualBytes(e.node, curBytes) || !daveEqualBytes(e.encPub, curNode.Leaf.EncryptionKey) {
				return errors.New("godave/mls: snapshot substitutes key for unchanged member")
			}
			continue
		}
		want, ok := addLeafBytes[uid]
		if !ok {
			return errors.New("godave/mls: snapshot leaf for unknown member")
		}
		if err := ln.Verify(); err != nil {
			return err
		}
		if !daveEqualBytes(e.node, want) || !daveEqualBytes(e.encPub, addEncKey[uid]) {
			return errors.New("godave/mls: snapshot add does not match key package")
		}
	}
	for uid, kp := range adds {
		found := false
		for _, e := range snap {
			ln, _, err := DecodeLeafNode(e.node)
			if err != nil {
				return err
			}
			if string(ln.Credential.Identity) == string(kp.LeafNode.Credential.Identity) {
				found = true
				break
			}
		}
		if !found {
			return errors.New("godave/mls: add missing from snapshot")
		}
		_ = uid
	}
	return nil
}

func (d *DaveGroup) buildSnapshotLocked() []daveLeafEntry {
	var out []daveLeafEntry
	for leaf := uint32(0); leaf < d.tree.leaves; leaf++ {
		n, err := d.tree.NodeAt(2 * leaf)
		if err != nil || n.Type != NodeLeaf || n.Leaf == nil {
			continue
		}
		nb, err := n.Leaf.Node.Encode()
		if err != nil {
			continue
		}
		out = append(out, daveLeafEntry{
			leaf:   leaf,
			encPub: append([]byte(nil), n.Leaf.EncryptionKey...),
			node:   nb,
		})
	}
	return out
}

func (d *DaveGroup) applySnapshotToLocked(tr *Tree, snap []daveLeafEntry) error {
	if len(snap) > maxDaveMembers {
		return errors.New("godave/mls: too many snapshot entries")
	}
	var ownPriv []byte
	if n, err := d.tree.NodeAt(2 * d.myLeaf); err == nil && n.Type == NodeLeaf && n.Leaf != nil {
		ownPriv = append([]byte(nil), n.PrivateKey...)
	}
	for _, e := range snap {
		if e.leaf > maxDaveNodeIndex {
			return errors.New("godave/mls: snapshot leaf out of range")
		}
		if e.leaf >= maxDaveMembers {
			return errors.New("godave/mls: snapshot leaf out of range")
		}
		ln, _, err := DecodeLeafNode(e.node)
		if err != nil {
			return err
		}
		if err := leafValidateP256Point(e.encPub, "snapshot encryption key"); err != nil {
			return err
		}
		if err := leafValidateP256Point(ln.SignatureKey, "snapshot signature key"); err != nil {
			return err
		}
		tr.ensureWidth(e.leaf + 1)
		var priv []byte
		if e.leaf == d.myLeaf {
			priv = ownPriv
		}
		if err := tr.SetLeaf(e.leaf, ln, e.encPub, priv); err != nil {
			return err
		}
	}
	return nil
}

// sealJoinerLocked seals the joiner/commit secret to every roster member
// except self. A member without a seal cannot recover the epoch secret, so
// any HPKE failure or missing leaf key fails the commit instead of silently
// shipping a commit with zero seals. Caller holds d.mu.
func (d *DaveGroup) sealJoinerLocked(joiner, ctx []byte, only map[uint64]bool) ([]daveSeal, error) {
	var out []daveSeal
	var missing []uint64
	for _, uid := range daveSortedMemberList(d.members) {
		if uid == d.selfUserID {
			continue
		}
		if only != nil && !only[uid] {
			continue
		}
		leaf := d.members[uid]
		n, err := d.tree.NodeAt(2 * leaf)
		if err != nil || n.Type != NodeLeaf || n.Leaf == nil || len(n.Leaf.EncryptionKey) == 0 {
			missing = append(missing, uid)
			continue
		}
		enc, sc, err := hpke.SetupBaseS(n.Leaf.EncryptionKey, ctx)
		if err != nil {
			missing = append(missing, uid)
			continue
		}
		ct, err := sc.Seal(ctx, joiner)
		if err != nil {
			missing = append(missing, uid)
			continue
		}
		out = append(out, daveSeal{leaf: leaf, enc: enc, ct: ct})
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("godave/mls: no seal for member(s) %v", missing)
	}
	return out, nil
}

func (d *DaveGroup) sealJoinerForAdds(kps map[uint64]KeyPackage, addIDs []uint64, joiner, info []byte) ([]daveWelcomeSecret, error) {
	var out []daveWelcomeSecret
	for _, uid := range addIDs {
		kp := kps[uid]
		enc, sc, err := hpke.SetupBaseS(kp.InitKey, info)
		if err != nil {
			return nil, err
		}
		ct, err := sc.Seal(info, joiner)
		if err != nil {
			return nil, err
		}
		out = append(out, daveWelcomeSecret{initPub: append([]byte(nil), kp.InitKey...), enc: enc, ct: ct})
	}
	return out, nil
}

// recoverCommitSecretLocked returns the commit's commit_secret: the root
// path secret ratcheted up from a decrypted UpdatePath node, or the sealed
// commit secret fallback when the path is absent or undecryptable. An empty
// commit path means a zero commit_secret (RFC 9420 8.1).
func (d *DaveGroup) recoverCommitSecretOnto(tr *Tree, c *daveCommit, hpkeCtx []byte) ([]byte, error) {
	if n, err := tr.NodeAt(2 * d.myLeaf); err == nil && n.Type == NodeLeaf && len(n.PrivateKey) > 0 {
		if priv, err := ecdh.P256().NewPrivateKey(n.PrivateKey); err == nil {
			if len(c.path) > 0 {
				if pt, nodeIdx, err := tr.DecryptPath(c.committerLeaf, d.myLeaf, c.path, hpkeCtx, priv); err == nil {
					if s, ok := daveForwardToRootOnto(tr, c.committerLeaf, nodeIdx, pt); ok {
						return s, nil
					}
				}
			}
			for _, s := range c.seals {
				if s.leaf != d.myLeaf {
					continue
				}
				if pt, err := daveOpenSeal(s.enc, s.ct, priv, hpkeCtx); err == nil && len(pt) == ScheduleHashLen {
					return pt, nil
				}
			}
		}
	}
	return nil, errors.New("godave/mls: no decryptable path secret")
}

// daveConfirmedInput is the RFC 9420 confirmed_transcript_hash input for
// DGC2: the commit body framing (without tag) concatenated with the
// committer's raw 64-byte signature. DGC2 carries no separate
// FramedContent struct, so the body+signature pair is the documented
// canonical commit authentication input.
func daveConfirmedInput(body, sig []byte) []byte {
	out := make([]byte, 0, len(body)+len(sig))
	out = append(out, body...)
	out = append(out, sig...)
	return out
}

// daveConfirmedHash is RFC 9420 12.2 confirmed_n =
// SHA256(interim_{n-1} || confirmedInput_n); an empty prevInterim selects
// the epoch-1 case (interim_[0] is empty).
func daveConfirmedHash(prevInterim, input []byte) [32]byte {
	h := sha256.New()
	h.Write(prevInterim)
	h.Write(input)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// daveInterimHash is RFC 9420 12.2 interim_n =
// SHA256(confirmed_n || confirmation_tag).
func daveInterimHash(confirmed, tag []byte) [32]byte {
	h := sha256.New()
	h.Write(confirmed)
	h.Write(tag)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// daveRFCGroupContext encodes the RFC 9420 GroupContext for an epoch:
// protocol version 1, ciphersuite 2, group ID, epoch, tree hash,
// confirmed transcript hash, and no extensions.
func daveRFCGroupContext(groupID string, epoch uint64, treeHash, confirmedHash [32]byte) ([]byte, error) {
	return (&GroupContext{
		Version:                 ProtocolVersion,
		CipherSuite:             Ciphersuite,
		GroupID:                 []byte(groupID),
		Epoch:                   epoch,
		TreeHash:                treeHash,
		ConfirmedTranscriptHash: confirmedHash,
	}).Encode()
}

// buildParentsLocked lists every non-blank parent node public key so commit
// and welcome receivers can converge their trees with the committer's.
func (d *DaveGroup) buildParentsLocked() []daveParentEntry {
	var out []daveParentEntry
	for x := uint32(0); x < uint32(d.tree.NumNodes()); x++ {
		n, err := d.tree.NodeAt(x)
		if err != nil || n.Type != NodeParent || n.Parent == nil {
			continue
		}
		out = append(out, daveParentEntry{node: x, pub: append([]byte(nil), n.Parent.PublicKey...)})
	}
	return out
}

func (d *DaveGroup) applyParentsToLocked(tr *Tree, parents []daveParentEntry) error {
	if len(parents) > maxDaveMembers {
		return errors.New("godave/mls: too many parents")
	}
	for _, p := range parents {
		if p.node > maxDaveNodeIndex {
			return errors.New("godave/mls: parent node out of range")
		}
		if err := leafValidateP256Point(p.pub, "parent public key"); err != nil {
			return err
		}
		tr.ensureWidthForNode(p.node)
		if err := tr.SetParentPublicKey(p.node, p.pub); err != nil {
			return err
		}
	}
	return nil
}

func clearPathSecrets(secrets [][]byte) {
	for _, s := range secrets {
		clearBytes(s)
	}
}

func daveForwardToRootOnto(tr *Tree, committerLeaf, nodeIdx uint32, pt []byte) ([]byte, bool) {
	if len(pt) != ScheduleHashLen {
		return nil, false
	}
	dp := tr.DirectPath(committerLeaf)
	pos := -1
	for i, x := range dp {
		if x == nodeIdx {
			pos = i
			break
		}
	}
	if pos < 0 {
		return nil, false
	}
	s := append([]byte(nil), pt...)
	for i := pos + 1; i < len(dp); i++ {
		ns, err := ExpandWithLabel(s, "path", nil, PathSecretSize)
		if err != nil {
			return nil, false
		}
		s = ns
	}
	return s, true
}

func daveOpenSeal(enc, ct []byte, priv *ecdh.PrivateKey, info []byte) ([]byte, error) {
	sc, err := hpke.SetupBaseR(enc, priv, info)
	if err != nil {
		return nil, err
	}
	return sc.Open(info, ct)
}

func daveRemoveDigest(groupID string, credType uint16, identity []byte, target uint64, epoch uint64, confirmed [32]byte) [32]byte {
	buf := make([]byte, 0, len(groupID)+len(identity)+12+8+32)
	buf = append(buf, groupID...)
	buf = binary.BigEndian.AppendUint16(buf, credType)
	buf = append(buf, identity...)
	buf = binary.BigEndian.AppendUint64(buf, target)
	buf = binary.BigEndian.AppendUint64(buf, epoch)
	buf = append(buf, confirmed[:]...)
	return leafDigest("DaveRemoveProposal", buf)
}

func daveGroupCtx(label, groupID string, epoch uint64) []byte {
	out := make([]byte, 0, len(label)+len(groupID)+10)
	out = append(out, label...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(groupID)))
	out = append(out, groupID...)
	out = binary.BigEndian.AppendUint64(out, epoch)
	return out
}

// daveWelcomeRosterBytes is the canonical roster encoding shared by the
// welcome HPKE info and the welcome signature: uids sorted ascending,
// each as u64 user id || u32 leaf index.
func daveWelcomeRosterBytes(roster map[uint64]uint32) []byte {
	ids := make([]uint64, 0, len(roster))
	for uid := range roster {
		ids = append(ids, uid)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	out := make([]byte, 0, len(ids)*12)
	for _, uid := range ids {
		out = binary.BigEndian.AppendUint64(out, uid)
		out = binary.BigEndian.AppendUint32(out, roster[uid])
	}
	return out
}

// daveWelcomeSealInfo builds the HPKE info for welcome joiner seals. It
// extends the epoch info with a binding commitment to the roster, tree
// hash, and confirmed hash, so any tampering breaks the seal open for
// every recipient (DGW2 welcome auth, part B).
func daveWelcomeSealInfo(groupID string, epoch uint64, roster map[uint64]uint32, treeHash, confirmedHash [32]byte) []byte {
	info := daveGroupCtx(daveWelcomeInfo, groupID, epoch)
	h := sha256.New()
	h.Write(daveWelcomeRosterBytes(roster))
	h.Write(treeHash[:])
	h.Write(confirmedHash[:])
	return append(info, h.Sum(nil)...)
}

// daveWelcomeTBS builds the digest the committer signs (DGW2 welcome auth,
// part A, RFC 9420-aligned): domain "DGW2-welcome" over group ID, epoch,
// signer leaf, roster, tree/confirmed hashes, confirmation tag, and the
// joiner seals covered as initPub || enc || ct triples.
func daveWelcomeTBS(groupID string, epoch uint64, signerLeaf uint32, roster map[uint64]uint32, treeHash, confirmedHash [32]byte, confirmationTag []byte, secrets []daveWelcomeSecret) ([32]byte, error) {
	content := make([]byte, 0, 256)
	var err error
	if content, err = dgAppendOpaque16(content, []byte(groupID)); err != nil {
		return [32]byte{}, err
	}
	content = binary.BigEndian.AppendUint64(content, epoch)
	content = binary.BigEndian.AppendUint32(content, signerLeaf)
	rb := daveWelcomeRosterBytes(roster)
	if len(rb) > 0xffff {
		return [32]byte{}, errors.New("godave/mls: roster too large")
	}
	content = binary.BigEndian.AppendUint16(content, uint16(len(roster)))
	content = append(content, rb...)
	content = append(content, treeHash[:]...)
	content = append(content, confirmedHash[:]...)
	if content, err = dgAppendOpaque16(content, confirmationTag); err != nil {
		return [32]byte{}, err
	}
	if len(secrets) > 0xffff {
		return [32]byte{}, errors.New("godave/mls: too many welcome secrets")
	}
	content = binary.BigEndian.AppendUint16(content, uint16(len(secrets)))
	for _, s := range secrets {
		if content, err = dgAppendOpaque16(content, s.initPub); err != nil {
			return [32]byte{}, err
		}
		if content, err = dgAppendOpaque16(content, s.enc); err != nil {
			return [32]byte{}, err
		}
		if content, err = dgAppendOpaque16(content, s.ct); err != nil {
			return [32]byte{}, err
		}
	}
	return leafDigest("DGW2-welcome", content), nil
}

// daveVerifyWelcomeSignature checks the committer's P-256 signature over
// daveWelcomeTBS. The verification key is the committer's leaf signature
// key from the welcome snapshot (leaf == signerLeaf); the signer must be a
// roster member so a stranger's key cannot anchor a welcome.
func daveVerifyWelcomeSignature(w *daveWelcome) error {
	if w == nil {
		return errors.New("godave/mls: nil welcome")
	}
	member := false
	for _, leaf := range w.roster {
		if leaf == w.signerLeaf {
			member = true
			break
		}
	}
	if !member {
		return errors.New("godave/mls: welcome signer is not a group member")
	}
	var sigKey []byte
	for _, e := range w.leaves {
		if e.leaf != w.signerLeaf {
			continue
		}
		ln, _, err := DecodeLeafNode(e.node)
		if err != nil {
			return err
		}
		sigKey = ln.SignatureKey
		break
	}
	if len(sigKey) == 0 {
		return errors.New("godave/mls: welcome signer leaf missing from snapshot")
	}
	pub, err := leafParseP256Pub(sigKey)
	if err != nil {
		return err
	}
	tbs, err := daveWelcomeTBS(w.groupID, w.epoch, w.signerLeaf, w.roster, w.treeHash, w.confirmedHash, w.confirmationTag, w.secrets)
	if err != nil {
		return err
	}
	if err := leafVerifyRaw(pub, tbs[:], w.signature); err != nil {
		return errors.New("godave/mls: bad welcome signature")
	}
	return nil
}

// daveCheckWelcomeRoster requires the snapshot and roster to describe the
// same membership: equal size, and every snapshot leaf credential matching
// the roster entry at the same leaf index.
func daveCheckWelcomeRoster(w *daveWelcome) error {
	if len(w.leaves) != len(w.roster) {
		return errors.New("godave/mls: welcome roster/snapshot size mismatch")
	}
	for _, e := range w.leaves {
		ln, _, err := DecodeLeafNode(e.node)
		if err != nil {
			return err
		}
		uid, err := ln.Credential.Snowflake()
		if err != nil {
			return err
		}
		leaf, ok := w.roster[uid]
		if !ok || leaf != e.leaf {
			return errors.New("godave/mls: welcome roster/snapshot mismatch")
		}
	}
	return nil
}

func daveSortedKeys[V any](m map[uint64]V) []uint64 {
	out := make([]uint64, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func daveSortedMemberList(m map[uint64]uint32) []uint64 {
	out := make([]uint64, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func daveEqualBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

func (t *Tree) ensureWidth(needLeaves uint32) {
	if needLeaves <= t.width {
		if needLeaves > t.leaves {
			t.leaves = needLeaves
		}
		return
	}
	w := t.width
	if w == 0 {
		w = 1
	}
	for w < needLeaves {
		w *= 2
	}
	nn := make([]Node, 2*w-1)
	copy(nn, t.nodes)
	t.nodes = nn
	t.width = w
	if needLeaves > t.leaves {
		t.leaves = needLeaves
	}
}

func (t *Tree) ensureWidthForNode(idx uint32) {
	for int(idx) >= len(t.nodes) {
		t.ensureWidth(t.width + 1)
	}
}

// cloneTree deep-copies a ratchet tree so commit processing can stage the
// next epoch on a scratch copy: a rejected commit (bad confirmation tag)
// leaves the live tree untouched.
func (t *Tree) cloneTree() *Tree {
	if t == nil {
		return nil
	}
	out := &Tree{leaves: t.leaves, width: t.width, nodes: make([]Node, len(t.nodes))}
	for i, n := range t.nodes {
		c := Node{Type: n.Type, PrivateKey: append([]byte(nil), n.PrivateKey...)}
		if n.Leaf != nil {
			c.Leaf = &RatchetLeaf{
				Node:          cloneLeafNode(n.Leaf.Node),
				EncryptionKey: append([]byte(nil), n.Leaf.EncryptionKey...),
			}
		}
		if n.Parent != nil {
			c.Parent = &ParentNode{
				PublicKey:      append([]byte(nil), n.Parent.PublicKey...),
				ParentHash:     n.Parent.ParentHash,
				UnmergedLeaves: append([]uint32(nil), n.Parent.UnmergedLeaves...),
			}
		}
		out.nodes[i] = c
	}
	return out
}

func cloneLeafNode(ln LeafNode) LeafNode {
	out := ln
	out.SignatureKey = append([]byte(nil), ln.SignatureKey...)
	out.Credential = Credential{Type: ln.Credential.Type, Identity: append([]byte(nil), ln.Credential.Identity...)}
	out.Capabilities = Capabilities{
		Ciphersuites: append([]uint16(nil), ln.Capabilities.Ciphersuites...),
		Extensions:   append([]uint16(nil), ln.Capabilities.Extensions...),
		Proposals:    append([]uint16(nil), ln.Capabilities.Proposals...),
		Credentials:  append([]uint16(nil), ln.Capabilities.Credentials...),
	}
	if ln.Extensions != nil {
		out.Extensions = make([]Extension, len(ln.Extensions))
		for i, e := range ln.Extensions {
			out.Extensions[i] = Extension{Type: e.Type, Data: append([]byte(nil), e.Data...)}
		}
	}
	out.Signature = append([]byte(nil), ln.Signature...)
	return out
}

func daveFreeLeaf(t *Tree) uint32 {
	for leaf := uint32(0); leaf < t.leaves; leaf++ {
		n, err := t.NodeAt(2 * leaf)
		if err != nil || n.Type == NodeBlank {
			return leaf
		}
	}
	return t.leaves
}

type daveAddProposal struct {
	kpBytes []byte
}

type daveRemoveProposal struct {
	userID uint64
	sig    []byte
}

type daveLeafEntry struct {
	leaf   uint32
	encPub []byte
	node   []byte
}

// daveParentEntry carries one non-blank parent node public key so that
// receivers converge their ratchet trees (and TreeHash) with the
// committer's. Parent hashes and unmerged leaves are recomputed locally
// and are not transmitted.
type daveParentEntry struct {
	node uint32
	pub  []byte
}

type daveSeal struct {
	leaf uint32
	enc  []byte
	ct   []byte
}

type daveWelcomeSecret struct {
	initPub []byte
	enc     []byte
	ct      []byte
}

type daveCommit struct {
	body              []byte
	groupID           string
	epoch             uint64
	treeWidth         uint32
	committerLeaf     uint32
	committerSigKey   []byte
	committerIdentity []byte
	adds              []daveAddProposal
	removes           []daveRemoveProposal
	path              []UpdatePathNode
	seals             []daveSeal
	snapshot          []daveLeafEntry
	parents           []daveParentEntry
	signature         []byte
	confirmationTag   []byte
}

type daveWelcome struct {
	groupID         string
	epoch           uint64
	roster          map[uint64]uint32
	leaves          []daveLeafEntry
	parents         []daveParentEntry
	treeWidth       uint32
	treeHash        [32]byte
	confirmedHash   [32]byte
	confirmationTag []byte
	secrets         []daveWelcomeSecret
	// signerLeaf is the committer's leaf index. signature is the
	// committer's P-256 raw R||S signature over daveWelcomeTBS; it
	// authenticates roster, tree/confirmed hashes, confirmation tag,
	// and joiner seals (DGW2 welcome auth).
	signerLeaf uint32
	signature  []byte
}

func (d *DaveGroup) encodeCommitBodyLocked(newEpoch uint64, committerSigKey, committerIdentity []byte, addIDs, remIDs []uint64, path []UpdatePathNode, seals []daveSeal, snap []daveLeafEntry, parents []daveParentEntry) ([]byte, error) {
	if len(addIDs)+len(remIDs) > maxDaveMembers {
		return nil, errors.New("godave/mls: too many proposals")
	}
	if len(path) > maxDaveMembers || len(seals) > maxDaveMembers || len(snap) > maxDaveMembers || len(parents) > maxDaveMembers {
		return nil, errors.New("godave/mls: commit section too large")
	}
	body := []byte(daveCommitMagic)
	var err error
	if body, err = dgAppendOpaque16(body, []byte(d.groupID)); err != nil {
		return nil, err
	}
	body = binary.BigEndian.AppendUint64(body, newEpoch)
	body = binary.BigEndian.AppendUint32(body, d.tree.Width())
	body = binary.BigEndian.AppendUint32(body, d.myLeaf)
	if body, err = dgAppendOpaque16(body, committerSigKey); err != nil {
		return nil, err
	}
	if body, err = dgAppendOpaque16(body, committerIdentity); err != nil {
		return nil, err
	}
	body = binary.BigEndian.AppendUint16(body, uint16(len(addIDs)+len(remIDs)))
	for _, uid := range addIDs {
		body = append(body, daveProposalAdd)
		kpBytes := d.pendingAdds[uid]
		if len(kpBytes) > 1<<24 {
			return nil, errors.New("godave/mls: key package too large")
		}
		body = binary.BigEndian.AppendUint32(body, uint32(len(kpBytes)))
		body = append(body, kpBytes...)
	}
	for _, uid := range remIDs {
		body = append(body, daveProposalRemove)
		body = binary.BigEndian.AppendUint64(body, uid)
		if body, err = dgAppendOpaque16(body, d.pendingRemoves[uid]); err != nil {
			return nil, err
		}
	}
	body = binary.BigEndian.AppendUint16(body, uint16(len(path)))
	for _, p := range path {
		body = binary.BigEndian.AppendUint32(body, p.NodeIndex)
		if body, err = dgAppendOpaque16(body, p.PublicKey); err != nil {
			return nil, err
		}
		body = binary.BigEndian.AppendUint16(body, uint16(len(p.EncryptedPathSecrets)))
		for _, es := range p.EncryptedPathSecrets {
			if body, err = dgAppendOpaque16(body, es.KemOutput); err != nil {
				return nil, err
			}
			if body, err = dgAppendOpaque16(body, es.Ciphertext); err != nil {
				return nil, err
			}
		}
	}
	body = binary.BigEndian.AppendUint16(body, uint16(len(seals)))
	for _, s := range seals {
		body = binary.BigEndian.AppendUint32(body, s.leaf)
		if body, err = dgAppendOpaque16(body, s.enc); err != nil {
			return nil, err
		}
		if body, err = dgAppendOpaque16(body, s.ct); err != nil {
			return nil, err
		}
	}
	if body, err = daveAppendSnapshot(body, snap); err != nil {
		return nil, err
	}
	if body, err = daveAppendParents(body, parents); err != nil {
		return nil, err
	}
	return body, nil
}

func daveAppendSnapshot(body []byte, snap []daveLeafEntry) ([]byte, error) {
	if len(snap) > maxDaveMembers {
		return nil, errors.New("godave/mls: too many snapshot entries")
	}
	body = binary.BigEndian.AppendUint16(body, uint16(len(snap)))
	var err error
	for _, e := range snap {
		body = binary.BigEndian.AppendUint32(body, e.leaf)
		if body, err = dgAppendOpaque16(body, e.encPub); err != nil {
			return nil, err
		}
		if len(e.node) > 1<<24 {
			return nil, errors.New("godave/mls: leaf node too large")
		}
		body = binary.BigEndian.AppendUint32(body, uint32(len(e.node)))
		body = append(body, e.node...)
	}
	return body, nil
}

func (d *DaveGroup) encodeWelcomeLocked(newEpoch uint64, wsec []daveWelcomeSecret, snap []daveLeafEntry, parents []daveParentEntry, treeWidth uint32, treeHash, confirmedHash [32]byte, confirmationTag []byte, signerLeaf uint32, signer *ecdsa.PrivateKey) ([]byte, error) {
	if len(confirmationTag) != confirmationTagLen {
		return nil, errors.New("godave/mls: bad confirmation tag length")
	}
	if signer == nil {
		return nil, errors.New("godave/mls: nil welcome signer")
	}
	out := []byte(daveWelcomeMagic)
	var err error
	if out, err = dgAppendOpaque16(out, []byte(d.groupID)); err != nil {
		return nil, err
	}
	out = binary.BigEndian.AppendUint64(out, newEpoch)
	out = binary.BigEndian.AppendUint32(out, treeWidth)
	out = append(out, treeHash[:]...)
	out = append(out, confirmedHash[:]...)
	if out, err = dgAppendOpaque16(out, confirmationTag); err != nil {
		return nil, err
	}
	ids := daveSortedMemberList(d.members)
	if len(ids) > maxDaveMembers {
		return nil, errors.New("godave/mls: too many roster entries")
	}
	if len(wsec) > maxDaveMembers || len(snap) > maxDaveMembers || len(parents) > maxDaveMembers {
		return nil, errors.New("godave/mls: welcome section too large")
	}
	out = binary.BigEndian.AppendUint16(out, uint16(len(ids)))
	for _, uid := range ids {
		out = binary.BigEndian.AppendUint64(out, uid)
		out = binary.BigEndian.AppendUint32(out, d.members[uid])
	}
	if out, err = daveAppendSnapshot(out, snap); err != nil {
		return nil, err
	}
	if out, err = daveAppendParents(out, parents); err != nil {
		return nil, err
	}
	out = binary.BigEndian.AppendUint16(out, uint16(len(wsec)))
	for _, s := range wsec {
		if out, err = dgAppendOpaque16(out, s.initPub); err != nil {
			return nil, err
		}
		if out, err = dgAppendOpaque16(out, s.enc); err != nil {
			return nil, err
		}
		if out, err = dgAppendOpaque16(out, s.ct); err != nil {
			return nil, err
		}
	}
	// Authenticate the welcome (DGW2 welcome auth, part A, RFC 9420-aligned):
	// the committer signs roster, tree/confirmed hashes, confirmation tag,
	// and joiner seals with its leaf P-256 key.
	tbs, err := daveWelcomeTBS(d.groupID, newEpoch, signerLeaf, d.members, treeHash, confirmedHash, confirmationTag, wsec)
	if err != nil {
		return nil, err
	}
	sig, err := leafSignRaw(signer, tbs[:])
	if err != nil {
		return nil, err
	}
	out = binary.BigEndian.AppendUint32(out, signerLeaf)
	if out, err = dgAppendOpaque16(out, sig); err != nil {
		return nil, err
	}
	return out, nil
}

func daveDecodeCommit(buf []byte) (*daveCommit, error) {
	if len(buf) >= 4 && string(buf[:4]) == daveCommitMagicV1 {
		return nil, errors.New("godave/mls: DGC1 commit framing no longer supported; require DGC2")
	}
	if len(buf) < 4 || string(buf[:4]) != daveCommitMagic {
		return nil, errors.New("godave/mls: bad commit magic")
	}
	c := &daveCommit{}
	off := 4
	gid, next, err := dgReadOpaque16(buf, off)
	if err != nil {
		return nil, err
	}
	c.groupID = string(gid)
	off = next
	if c.epoch, off, err = dgReadU64(buf, off); err != nil {
		return nil, err
	}
	if c.treeWidth, off, err = dgReadU32(buf, off); err != nil {
		return nil, err
	}
	if c.treeWidth == 0 || c.treeWidth > maxDaveTreeWidth {
		return nil, errors.New("godave/mls: bad commit tree width")
	}
	if c.committerLeaf, off, err = dgReadU32(buf, off); err != nil {
		return nil, err
	}
	if c.committerLeaf > maxDaveNodeIndex {
		return nil, errors.New("godave/mls: committer leaf out of range")
	}
	if c.committerSigKey, off, err = dgReadOpaque16(buf, off); err != nil {
		return nil, err
	}
	c.committerSigKey = append([]byte(nil), c.committerSigKey...)
	if err := leafValidateP256Point(c.committerSigKey, "committer signature key"); err != nil {
		return nil, err
	}
	if c.committerIdentity, off, err = dgReadOpaque16(buf, off); err != nil {
		return nil, err
	}
	c.committerIdentity = append([]byte(nil), c.committerIdentity...)
	var nProp uint16
	if nProp, off, err = dgReadU16(buf, off); err != nil {
		return nil, err
	}
	if nProp > maxDaveMembers {
		return nil, errors.New("godave/mls: too many proposals")
	}
	for i := 0; i < int(nProp); i++ {
		if off >= len(buf) {
			return nil, ErrTruncated
		}
		typ := buf[off]
		off++
		switch typ {
		case daveProposalAdd:
			var n uint32
			if n, off, err = dgReadU32(buf, off); err != nil {
				return nil, err
			}
			if uint64(len(buf)-off) < uint64(n) {
				return nil, ErrTruncated
			}
			c.adds = append(c.adds, daveAddProposal{kpBytes: append([]byte(nil), buf[off:off+int(n)]...)})
			off += int(n)
		case daveProposalRemove:
			var uid uint64
			if uid, off, err = dgReadU64(buf, off); err != nil {
				return nil, err
			}
			var sig []byte
			if sig, off, err = dgReadOpaque16(buf, off); err != nil {
				return nil, err
			}
			c.removes = append(c.removes, daveRemoveProposal{userID: uid, sig: append([]byte(nil), sig...)})
		default:
			return nil, errors.New("godave/mls: unknown proposal type")
		}
	}
	var nPath uint16
	if nPath, off, err = dgReadU16(buf, off); err != nil {
		return nil, err
	}
	if nPath > maxDaveMembers {
		return nil, errors.New("godave/mls: too many path nodes")
	}
	for i := 0; i < int(nPath); i++ {
		var upn UpdatePathNode
		if upn.NodeIndex, off, err = dgReadU32(buf, off); err != nil {
			return nil, err
		}
		if upn.NodeIndex > maxDaveNodeIndex {
			return nil, errors.New("godave/mls: path node out of range")
		}
		var pub []byte
		if pub, off, err = dgReadOpaque16(buf, off); err != nil {
			return nil, err
		}
		upn.PublicKey = append([]byte(nil), pub...)
		if err := leafValidateP256Point(upn.PublicKey, "update path public key"); err != nil {
			return nil, err
		}
		var nSec uint16
		if nSec, off, err = dgReadU16(buf, off); err != nil {
			return nil, err
		}
		if nSec > maxDaveMembers {
			return nil, errors.New("godave/mls: too many path secrets")
		}
		for j := 0; j < int(nSec); j++ {
			var kemOut, ct []byte
			if kemOut, off, err = dgReadOpaque16(buf, off); err != nil {
				return nil, err
			}
			if ct, off, err = dgReadOpaque16(buf, off); err != nil {
				return nil, err
			}
			upn.EncryptedPathSecrets = append(upn.EncryptedPathSecrets, EncryptedPathSecret{
				KemOutput:  append([]byte(nil), kemOut...),
				Ciphertext: append([]byte(nil), ct...),
			})
		}
		c.path = append(c.path, upn)
	}
	var nSeal uint16
	if nSeal, off, err = dgReadU16(buf, off); err != nil {
		return nil, err
	}
	if nSeal > maxDaveMembers {
		return nil, errors.New("godave/mls: too many seals")
	}
	for i := 0; i < int(nSeal); i++ {
		var s daveSeal
		if s.leaf, off, err = dgReadU32(buf, off); err != nil {
			return nil, err
		}
		if s.leaf > maxDaveNodeIndex {
			return nil, errors.New("godave/mls: seal leaf out of range")
		}
		if s.enc, off, err = dgReadOpaque16(buf, off); err != nil {
			return nil, err
		}
		s.enc = append([]byte(nil), s.enc...)
		if s.ct, off, err = dgReadOpaque16(buf, off); err != nil {
			return nil, err
		}
		s.ct = append([]byte(nil), s.ct...)
		c.seals = append(c.seals, s)
	}
	if c.snapshot, off, err = daveReadSnapshot(buf, off); err != nil {
		return nil, err
	}
	if c.parents, off, err = daveReadParents(buf, off); err != nil {
		return nil, err
	}
	c.body = append([]byte(nil), buf[:off]...)
	var sig []byte
	if sig, off, err = dgReadOpaque16(buf, off); err != nil {
		return nil, err
	}
	c.signature = append([]byte(nil), sig...)
	var tag []byte
	if tag, off, err = dgReadOpaque16(buf, off); err != nil {
		return nil, err
	}
	c.confirmationTag = append([]byte(nil), tag...)
	if off != len(buf) {
		return nil, errors.New("godave/mls: trailing bytes in commit")
	}
	if len(c.signature) != SignatureSize {
		return nil, errors.New("godave/mls: bad commit signature length")
	}
	if len(c.confirmationTag) != confirmationTagLen {
		return nil, errors.New("godave/mls: bad confirmation tag length")
	}
	return c, nil
}

func daveDecodeWelcome(buf []byte) (*daveWelcome, error) {
	if len(buf) >= 4 && string(buf[:4]) == daveWelcomeMagicV1 {
		return nil, errors.New("godave/mls: DGW1 welcome framing no longer supported; require DGW2")
	}
	if len(buf) < 4 || string(buf[:4]) != daveWelcomeMagic {
		return nil, errors.New("godave/mls: bad welcome magic")
	}
	w := &daveWelcome{roster: make(map[uint64]uint32)}
	off := 4
	var err error
	var gid []byte
	if gid, off, err = dgReadOpaque16(buf, off); err != nil {
		return nil, err
	}
	w.groupID = string(gid)
	if w.epoch, off, err = dgReadU64(buf, off); err != nil {
		return nil, err
	}
	if w.treeWidth, off, err = dgReadU32(buf, off); err != nil {
		return nil, err
	}
	if w.treeWidth == 0 || w.treeWidth > maxDaveTreeWidth {
		return nil, errors.New("godave/mls: bad welcome tree width")
	}
	if len(buf)-off < 64 {
		return nil, ErrTruncated
	}
	copy(w.treeHash[:], buf[off:off+32])
	off += 32
	copy(w.confirmedHash[:], buf[off:off+32])
	off += 32
	var wtag []byte
	if wtag, off, err = dgReadOpaque16(buf, off); err != nil {
		return nil, err
	}
	w.confirmationTag = append([]byte(nil), wtag...)
	if len(w.confirmationTag) != confirmationTagLen {
		return nil, errors.New("godave/mls: bad confirmation tag length")
	}
	var nRoster uint16
	if nRoster, off, err = dgReadU16(buf, off); err != nil {
		return nil, err
	}
	if nRoster > maxDaveMembers {
		return nil, errors.New("godave/mls: too many roster entries")
	}
	for i := 0; i < int(nRoster); i++ {
		var uid uint64
		var leaf uint32
		if uid, off, err = dgReadU64(buf, off); err != nil {
			return nil, err
		}
		if leaf, off, err = dgReadU32(buf, off); err != nil {
			return nil, err
		}
		if leaf > maxDaveNodeIndex {
			return nil, errors.New("godave/mls: roster leaf out of range")
		}
		if _, dup := w.roster[uid]; dup {
			return nil, errors.New("godave/mls: duplicate roster entry")
		}
		w.roster[uid] = leaf
	}
	if w.leaves, off, err = daveReadSnapshot(buf, off); err != nil {
		return nil, err
	}
	if w.parents, off, err = daveReadParents(buf, off); err != nil {
		return nil, err
	}
	var nSec uint16
	if nSec, off, err = dgReadU16(buf, off); err != nil {
		return nil, err
	}
	if nSec > maxDaveMembers {
		return nil, errors.New("godave/mls: too many welcome secrets")
	}
	for i := 0; i < int(nSec); i++ {
		var s daveWelcomeSecret
		if s.initPub, off, err = dgReadOpaque16(buf, off); err != nil {
			return nil, err
		}
		s.initPub = append([]byte(nil), s.initPub...)
		if s.enc, off, err = dgReadOpaque16(buf, off); err != nil {
			return nil, err
		}
		s.enc = append([]byte(nil), s.enc...)
		if s.ct, off, err = dgReadOpaque16(buf, off); err != nil {
			return nil, err
		}
		s.ct = append([]byte(nil), s.ct...)
		w.secrets = append(w.secrets, s)
	}
	// DGW2 welcome auth trailer: committer leaf plus P-256 signature. A DGW2
	// payload without this trailer predates welcome auth and is rejected.
	if off == len(buf) {
		return nil, errors.New("godave/mls: unsigned DGW2 welcome rejected; require committer signature")
	}
	if w.signerLeaf, off, err = dgReadU32(buf, off); err != nil {
		return nil, err
	}
	if w.signerLeaf > maxDaveNodeIndex {
		return nil, errors.New("godave/mls: welcome signer leaf out of range")
	}
	var wsig []byte
	if wsig, off, err = dgReadOpaque16(buf, off); err != nil {
		return nil, err
	}
	w.signature = append([]byte(nil), wsig...)
	if len(w.signature) != SignatureSize {
		return nil, errors.New("godave/mls: bad welcome signature length")
	}
	if off != len(buf) {
		return nil, errors.New("godave/mls: trailing bytes in welcome")
	}
	return w, nil
}

func daveReadSnapshot(buf []byte, off int) ([]daveLeafEntry, int, error) {
	var n uint16
	var err error
	if n, off, err = dgReadU16(buf, off); err != nil {
		return nil, 0, err
	}
	if n > maxDaveMembers {
		return nil, 0, errors.New("godave/mls: too many snapshot entries")
	}
	var out []daveLeafEntry
	for i := 0; i < int(n); i++ {
		var e daveLeafEntry
		if e.leaf, off, err = dgReadU32(buf, off); err != nil {
			return nil, 0, err
		}
		if e.leaf > maxDaveNodeIndex {
			return nil, 0, errors.New("godave/mls: snapshot leaf out of range")
		}
		if e.encPub, off, err = dgReadOpaque16(buf, off); err != nil {
			return nil, 0, err
		}
		e.encPub = append([]byte(nil), e.encPub...)
		if err := leafValidateP256Point(e.encPub, "snapshot encryption key"); err != nil {
			return nil, 0, err
		}
		var ln uint32
		if ln, off, err = dgReadU32(buf, off); err != nil {
			return nil, 0, err
		}
		if uint64(len(buf)-off) < uint64(ln) {
			return nil, 0, ErrTruncated
		}
		e.node = append([]byte(nil), buf[off:off+int(ln)]...)
		off += int(ln)
		out = append(out, e)
	}
	return out, off, nil
}

func daveAppendParents(body []byte, parents []daveParentEntry) ([]byte, error) {
	if len(parents) > maxDaveMembers {
		return nil, errors.New("godave/mls: too many parents")
	}
	body = binary.BigEndian.AppendUint16(body, uint16(len(parents)))
	var err error
	for _, p := range parents {
		body = binary.BigEndian.AppendUint32(body, p.node)
		if body, err = dgAppendOpaque16(body, p.pub); err != nil {
			return nil, err
		}
	}
	return body, nil
}

func daveReadParents(buf []byte, off int) ([]daveParentEntry, int, error) {
	var n uint16
	var err error
	if n, off, err = dgReadU16(buf, off); err != nil {
		return nil, 0, err
	}
	if n > maxDaveMembers {
		return nil, 0, errors.New("godave/mls: too many parents")
	}
	var out []daveParentEntry
	for i := 0; i < int(n); i++ {
		var e daveParentEntry
		if e.node, off, err = dgReadU32(buf, off); err != nil {
			return nil, 0, err
		}
		if e.node%2 == 0 {
			return nil, 0, errors.New("godave/mls: bad parent node index")
		}
		if e.node > maxDaveNodeIndex {
			return nil, 0, errors.New("godave/mls: parent node out of range")
		}
		var pub []byte
		if pub, off, err = dgReadOpaque16(buf, off); err != nil {
			return nil, 0, err
		}
		e.pub = append([]byte(nil), pub...)
		if err := leafValidateP256Point(e.pub, "parent public key"); err != nil {
			return nil, 0, err
		}
		out = append(out, e)
	}
	return out, off, nil
}

func daveSnapshotLeafFor(snap []daveLeafEntry, identity []byte) (uint32, bool) {
	for _, e := range snap {
		ln, _, err := DecodeLeafNode(e.node)
		if err != nil {
			continue
		}
		if string(ln.Credential.Identity) == string(identity) {
			return e.leaf, true
		}
	}
	return 0, false
}

func dgAppendOpaque16(dst, v []byte) ([]byte, error) {
	if len(v) > 0xffff {
		return nil, errors.New("godave/mls: value too large")
	}
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(v)))
	return append(dst, v...), nil
}

func dgReadOpaque16(buf []byte, off int) ([]byte, int, error) {
	if off < 0 || len(buf)-off < 2 {
		return nil, 0, ErrTruncated
	}
	n := int(binary.BigEndian.Uint16(buf[off:]))
	off += 2
	if len(buf)-off < n {
		return nil, 0, ErrTruncated
	}
	return buf[off : off+n], off + n, nil
}

func dgReadU16(buf []byte, off int) (uint16, int, error) {
	if off < 0 || len(buf)-off < 2 {
		return 0, 0, ErrTruncated
	}
	return binary.BigEndian.Uint16(buf[off:]), off + 2, nil
}

func dgReadU32(buf []byte, off int) (uint32, int, error) {
	if off < 0 || len(buf)-off < 4 {
		return 0, 0, ErrTruncated
	}
	return binary.BigEndian.Uint32(buf[off:]), off + 4, nil
}

func dgReadU64(buf []byte, off int) (uint64, int, error) {
	if off < 0 || len(buf)-off < 8 {
		return 0, 0, ErrTruncated
	}
	return binary.BigEndian.Uint64(buf[off:]), off + 8, nil
}
