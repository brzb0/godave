package mls

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"

	"github.com/brzb0/godave/pkg/hpke"
)

const PathSecretSize = 32

type NodeType uint8

const (
	NodeBlank NodeType = iota
	NodeLeaf
	NodeParent
)

type RatchetLeaf struct {
	Node          LeafNode
	EncryptionKey []byte
}

type ParentNode struct {
	PublicKey      []byte
	ParentHash     [32]byte
	UnmergedLeaves []uint32
}

type Node struct {
	Type       NodeType
	Leaf       *RatchetLeaf
	Parent     *ParentNode
	PrivateKey []byte
}

type Tree struct {
	leaves uint32
	width  uint32
	nodes  []Node
}

type EncryptedPathSecret struct {
	KemOutput  []byte
	Ciphertext []byte
}

type UpdatePathNode struct {
	NodeIndex            uint32
	PublicKey            []byte
	EncryptedPathSecrets []EncryptedPathSecret
}

func nextPow2(n uint32) uint32 {
	if n <= 1 {
		return 1
	}
	return uint32(1) << bits.Len32(n-1)
}

func NewTree(numLeaves uint32) *Tree {
	w := nextPow2(numLeaves)
	if w == 0 {
		w = 1
	}
	return &Tree{leaves: numLeaves, width: w, nodes: make([]Node, 2*w-1)}
}

func (t *Tree) NumLeaves() uint32 { return t.leaves }
func (t *Tree) Width() uint32     { return t.width }
func (t *Tree) NumNodes() int     { return len(t.nodes) }

func (t *Tree) NodeAt(x uint32) (Node, error) {
	if int(x) >= len(t.nodes) {
		return Node{}, fmt.Errorf("godave/mls: node %d out of range", x)
	}
	return t.nodes[x], nil
}

func (t *Tree) SetLeaf(leaf uint32, ln LeafNode, encryptionKey []byte, priv []byte) error {
	if leaf >= t.width || len(encryptionKey) == 0 {
		return fmt.Errorf("godave/mls: bad SetLeaf %d", leaf)
	}
	if err := leafValidateP256Point(encryptionKey, "encryption key"); err != nil {
		return err
	}
	if err := leafValidateP256Point(ln.SignatureKey, "signature key"); err != nil {
		return err
	}
	rl := &RatchetLeaf{Node: ln, EncryptionKey: append([]byte(nil), encryptionKey...)}
	t.nodes[2*leaf] = Node{Type: NodeLeaf, Leaf: rl, PrivateKey: append([]byte(nil), priv...)}
	if leaf >= t.leaves {
		t.leaves = leaf + 1
	}
	return nil
}

func (t *Tree) BlankLeaf(leaf uint32) error {
	if leaf >= t.width {
		return fmt.Errorf("godave/mls: bad BlankLeaf %d", leaf)
	}
	t.nodes[2*leaf] = Node{}
	return nil
}

func (t *Tree) SetParentPublicKey(x uint32, pub []byte) error {
	if int(x) >= len(t.nodes) || x%2 == 0 {
		return fmt.Errorf("godave/mls: bad parent node %d", x)
	}
	if err := leafValidateP256Point(pub, "parent public key"); err != nil {
		return err
	}
	n := &t.nodes[x]
	if n.Type != NodeParent || n.Parent == nil {
		n.Type = NodeParent
		n.Parent = &ParentNode{}
	}
	n.Parent.PublicKey = append([]byte(nil), pub...)
	return nil
}

func (t *Tree) BlankNode(x uint32) error {
	if int(x) >= len(t.nodes) {
		return fmt.Errorf("godave/mls: node %d out of range", x)
	}
	t.nodes[x] = Node{}
	return nil
}

func Level(x uint32) uint {
	k := uint(0)
	for x&1 == 1 {
		k++
		x >>= 1
	}
	return k
}

func children(x uint32) (uint32, uint32, bool) {
	k := Level(x)
	if k == 0 {
		return 0, 0, false
	}
	s := uint32(1) << (k - 1)
	return x - s, x + s, true
}

func (t *Tree) Root() uint32 {
	n := uint32(len(t.nodes))
	return (uint32(1) << (bits.Len32(n) - 1)) - 1
}

func (t *Tree) parentStep(x uint32) uint32 {
	k := Level(x)
	if k >= 30 {
		return x
	}
	s := uint32(1) << k
	m := uint32(1) << (k + 2)
	if x%m == s-1 {
		return x + s
	}
	return x - s
}

func (t *Tree) ParentOf(x uint32) uint32 {
	p := t.parentStep(x)
	if int(p) >= len(t.nodes) {
		return t.Root()
	}
	return p
}

func (t *Tree) Sibling(x uint32) (uint32, bool) {
	p := t.ParentOf(x)
	if p == x {
		return 0, false
	}
	return 2*p - x, true
}

func (t *Tree) DirectPath(leaf uint32) []uint32 {
	var out []uint32
	x := 2 * leaf
	for x != t.Root() {
		x = t.ParentOf(x)
		out = append(out, x)
	}
	return out
}

func (t *Tree) Copath(leaf uint32) []uint32 {
	dp := t.DirectPath(leaf)
	out := make([]uint32, 0, len(dp))
	x := 2 * leaf
	for _, p := range dp {
		out = append(out, 2*p-x)
		x = p
	}
	return out
}

func (t *Tree) Resolution(x uint32) []uint32 {
	n := &t.nodes[x]
	if n.Type == NodeLeaf || n.Type == NodeParent {
		return []uint32{x}
	}
	if Level(x) == 0 {
		return nil
	}
	l, r, _ := children(x)
	return append(t.Resolution(l), t.Resolution(r)...)
}

func (t *Tree) FilteredDirectPath(leaf uint32) []uint32 {
	dp := t.DirectPath(leaf)
	cp := t.Copath(leaf)
	var out []uint32
	for i, d := range dp {
		if len(t.Resolution(cp[i])) > 0 {
			out = append(out, d)
		}
	}
	return out
}

func (t *Tree) isInSubtree(node, sub uint32) bool {
	x := node
	for {
		if x == sub {
			return true
		}
		if x == t.Root() {
			return false
		}
		x = t.ParentOf(x)
	}
}

func appendU16Len(b []byte, v []byte) []byte {
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(v)))
	b = append(b, lb[:]...)
	return append(b, v...)
}

func encodeNodeForHash(n *Node) []byte {
	switch n.Type {
	case NodeLeaf:
		out := []byte{0x01}
		out = appendU16Len(out, n.Leaf.Node.SignatureKey)
		out = appendU16Len(out, n.Leaf.EncryptionKey)
		var cb [2]byte
		binary.BigEndian.PutUint16(cb[:], n.Leaf.Node.Credential.Type)
		out = append(out, cb[:]...)
		out = appendU16Len(out, n.Leaf.Node.Credential.Identity)
		return out
	case NodeParent:
		out := []byte{0x02}
		out = appendU16Len(out, n.Parent.PublicKey)
		var cb [4]byte
		binary.BigEndian.PutUint32(cb[:], uint32(len(n.Parent.UnmergedLeaves)))
		out = append(out, cb[:]...)
		for _, u := range n.Parent.UnmergedLeaves {
			binary.BigEndian.PutUint32(cb[:], u)
			out = append(out, cb[:]...)
		}
		return out
	default:
		return []byte{0x00}
	}
}

func (t *Tree) nodeHash(x uint32) [32]byte {
	n := &t.nodes[x]
	if Level(x) == 0 {
		h := sha256.New()
		h.Write([]byte("MLSLeafNodeTreeHash"))
		var ib [4]byte
		binary.BigEndian.PutUint32(ib[:], x/2)
		h.Write(ib[:])
		h.Write(encodeNodeForHash(n))
		var sum [32]byte
		copy(sum[:], h.Sum(nil))
		return sum
	}
	l, r, _ := children(x)
	lh := t.nodeHash(l)
	rh := t.nodeHash(r)
	h := sha256.New()
	h.Write([]byte("MLSParentNodeTreeHash"))
	h.Write(lh[:])
	h.Write(rh[:])
	h.Write(encodeNodeForHash(n))
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum
}

func (t *Tree) NodeHash(x uint32) ([32]byte, error) {
	if int(x) >= len(t.nodes) {
		return [32]byte{}, fmt.Errorf("godave/mls: node %d out of range", x)
	}
	return t.nodeHash(x), nil
}

func (t *Tree) TreeHash() ([32]byte, error) {
	if len(t.nodes) == 0 {
		return [32]byte{}, errors.New("godave/mls: empty tree")
	}
	return t.nodeHash(t.Root()), nil
}

func ComputeParentHash(parentPublicKey, parentParentHash, siblingTreeHash []byte) [32]byte {
	ph := make([]byte, 32)
	copy(ph, parentParentHash)
	sh := make([]byte, 32)
	copy(sh, siblingTreeHash)
	h := sha256.New()
	h.Write([]byte("MLSParentHash"))
	h.Write(appendU16Len(nil, parentPublicKey))
	h.Write(ph)
	h.Write(sh)
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum
}

func (t *Tree) RecomputeParentHashes() {
	if len(t.nodes) == 0 {
		return
	}
	t.recomputeFrom(t.Root(), [32]byte{})
}

func (t *Tree) recomputeFrom(x uint32, ph [32]byte) {
	n := &t.nodes[x]
	if n.Type == NodeParent && n.Parent != nil {
		n.Parent.ParentHash = ph
	}
	if Level(x) == 0 {
		return
	}
	l, r, _ := children(x)
	lh := t.nodeHash(l)
	rh := t.nodeHash(r)
	var pub []byte
	if n.Type == NodeParent && n.Parent != nil {
		pub = n.Parent.PublicKey
	}
	t.recomputeFrom(l, ComputeParentHash(pub, ph[:], rh[:]))
	t.recomputeFrom(r, ComputeParentHash(pub, ph[:], lh[:]))
}

func (t *Tree) VerifyParentHashes() error {
	if len(t.nodes) == 0 {
		return errors.New("godave/mls: empty tree")
	}
	return t.verifyFrom(t.Root(), [32]byte{})
}

func (t *Tree) verifyFrom(x uint32, want [32]byte) error {
	n := &t.nodes[x]
	if n.Type == NodeParent && n.Parent != nil {
		if n.Parent.ParentHash != want {
			return fmt.Errorf("godave/mls: parent hash mismatch at node %d", x)
		}
	}
	if Level(x) == 0 {
		return nil
	}
	l, r, _ := children(x)
	lh := t.nodeHash(l)
	rh := t.nodeHash(r)
	var pub []byte
	if n.Type == NodeParent && n.Parent != nil {
		pub = n.Parent.PublicKey
	}
	if err := t.verifyFrom(l, ComputeParentHash(pub, want[:], rh[:])); err != nil {
		return err
	}
	return t.verifyFrom(r, ComputeParentHash(pub, want[:], lh[:]))
}

func GeneratePathSecret() ([]byte, error) {
	s := make([]byte, PathSecretSize)
	if _, err := io.ReadFull(rand.Reader, s); err != nil {
		return nil, fmt.Errorf("godave/mls: rand: %w", err)
	}
	return s, nil
}

func DerivePathSecrets(firstSecret []byte, n int) (pathSecrets, nodeSecrets [][]byte, err error) {
	if n < 0 {
		return nil, nil, errors.New("godave/mls: negative path length")
	}
	if n == 0 {
		return nil, nil, nil
	}
	if len(firstSecret) != PathSecretSize {
		return nil, nil, fmt.Errorf("godave/mls: bad path secret length %d", len(firstSecret))
	}
	pathSecrets = make([][]byte, n)
	nodeSecrets = make([][]byte, n)
	pathSecrets[0] = append([]byte(nil), firstSecret...)
	for i := 0; i < n; i++ {
		if i > 0 {
			s, err := ExpandWithLabel(pathSecrets[i-1], "path", nil, PathSecretSize)
			if err != nil {
				return nil, nil, err
			}
			pathSecrets[i] = s
		}
		ns, err := ExpandWithLabel(pathSecrets[i], "node", nil, PathSecretSize)
		if err != nil {
			return nil, nil, err
		}
		nodeSecrets[i] = ns
	}
	return pathSecrets, nodeSecrets, nil
}

func NodeKeyPair(nodeSecret []byte) (*ecdh.PrivateKey, []byte, error) {
	priv, pub, err := hpke.DeriveKeyPair(nodeSecret)
	if err != nil {
		return nil, nil, err
	}
	return priv, pub.Bytes(), nil
}

func pubkeyOf(n *Node) []byte {
	switch n.Type {
	case NodeLeaf:
		if n.Leaf != nil {
			return n.Leaf.EncryptionKey
		}
	case NodeParent:
		if n.Parent != nil {
			return n.Parent.PublicKey
		}
	}
	return nil
}

func EncryptPathSecret(pubKey, pathSecret, groupCtx []byte) (EncryptedPathSecret, error) {
	enc, ctx, err := hpke.SetupBaseS(pubKey, groupCtx)
	if err != nil {
		return EncryptedPathSecret{}, err
	}
	ct, err := ctx.Seal(groupCtx, pathSecret)
	if err != nil {
		return EncryptedPathSecret{}, err
	}
	return EncryptedPathSecret{KemOutput: enc, Ciphertext: ct}, nil
}

func DecryptPathSecret(es EncryptedPathSecret, priv *ecdh.PrivateKey, groupCtx []byte) ([]byte, error) {
	ctx, err := hpke.SetupBaseR(es.KemOutput, priv, groupCtx)
	if err != nil {
		return nil, err
	}
	return ctx.Open(groupCtx, es.Ciphertext)
}

func (t *Tree) EncryptPath(committerLeaf uint32, pathSecrets [][]byte, groupCtx []byte) ([]UpdatePathNode, error) {
	dp := t.DirectPath(committerLeaf)
	if len(pathSecrets) != len(dp) {
		return nil, fmt.Errorf("godave/mls: %d path secrets for %d direct-path nodes", len(pathSecrets), len(dp))
	}
	cp := t.Copath(committerLeaf)
	keep := make(map[uint32]bool, len(dp))
	for _, d := range t.FilteredDirectPath(committerLeaf) {
		keep[d] = true
	}
	var out []UpdatePathNode
	for i, d := range dp {
		if !keep[d] {
			continue
		}
		nodeSecret, err := ExpandWithLabel(pathSecrets[i], "node", nil, PathSecretSize)
		if err != nil {
			return nil, err
		}
		_, pub, err := NodeKeyPair(nodeSecret)
		if err != nil {
			return nil, err
		}
		upn := UpdatePathNode{NodeIndex: d, PublicKey: pub}
		for _, r := range t.Resolution(cp[i]) {
			rpub := pubkeyOf(&t.nodes[r])
			if len(rpub) == 0 {
				continue
			}
			es, err := EncryptPathSecret(rpub, pathSecrets[i], groupCtx)
			if err != nil {
				return nil, err
			}
			upn.EncryptedPathSecrets = append(upn.EncryptedPathSecrets, es)
		}
		if len(upn.EncryptedPathSecrets) == 0 {
			return nil, fmt.Errorf("godave/mls: empty copath resolution at node %d", d)
		}
		out = append(out, upn)
	}
	return out, nil
}

func (t *Tree) DecryptPath(committerLeaf, recipientLeaf uint32, path []UpdatePathNode, groupCtx []byte, priv *ecdh.PrivateKey) ([]byte, uint32, error) {
	if priv == nil {
		return nil, 0, errors.New("godave/mls: nil private key")
	}
	dp := t.DirectPath(committerLeaf)
	cp := t.Copath(committerLeaf)
	r := 2 * recipientLeaf
	if int(r) >= len(t.nodes) {
		return nil, 0, fmt.Errorf("godave/mls: recipient leaf %d out of range", recipientLeaf)
	}
	at := make(map[uint32]uint32, len(dp))
	for i, d := range dp {
		at[d] = cp[i]
	}
	for _, e := range path {
		c, ok := at[e.NodeIndex]
		if !ok || !t.isInSubtree(r, c) {
			continue
		}
		for _, es := range e.EncryptedPathSecrets {
			if pt, err := DecryptPathSecret(es, priv, groupCtx); err == nil {
				return pt, e.NodeIndex, nil
			}
		}
	}
	return nil, 0, errors.New("godave/mls: no decryptable path secret")
}

func (t *Tree) ApplyUpdatePath(path []UpdatePathNode) error {
	if len(path) > maxDaveMembers {
		return fmt.Errorf("godave/mls: too many update path nodes %d", len(path))
	}
	for _, e := range path {
		if int(e.NodeIndex) >= len(t.nodes) || Level(e.NodeIndex) == 0 {
			return fmt.Errorf("godave/mls: bad update node %d", e.NodeIndex)
		}
		if e.NodeIndex > maxDaveNodeIndex {
			return fmt.Errorf("godave/mls: update node %d out of range", e.NodeIndex)
		}
		if err := leafValidateP256Point(e.PublicKey, "update path public key"); err != nil {
			return err
		}
		t.nodes[e.NodeIndex] = Node{Type: NodeParent, Parent: &ParentNode{PublicKey: append([]byte(nil), e.PublicKey...)}}
	}
	return nil
}
