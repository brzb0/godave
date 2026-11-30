package mls

import (
	"bytes"
	"testing"
)

func testLeafKeys(t *testing.T, seed byte) (nodeSecret, encPub, sigPub []byte) {
	t.Helper()
	secret := bytes.Repeat([]byte{seed}, PathSecretSize)
	ns, err := ExpandWithLabel(secret, "node", nil, PathSecretSize)
	if err != nil {
		t.Fatal(err)
	}
	_, enc, err := NodeKeyPair(ns)
	if err != nil {
		t.Fatal(err)
	}
	sigSecret, err := ExpandWithLabel(secret, "sig", nil, PathSecretSize)
	if err != nil {
		t.Fatal(err)
	}
	_, sig, err := NodeKeyPair(sigSecret)
	if err != nil {
		t.Fatal(err)
	}
	return ns, enc, sig
}

func testLeafNode(encPub, sigPub []byte, id uint64) LeafNode {
	return LeafNode{SignatureKey: sigPub, Credential: NewBasicCredential(id)}
}

func testTree4(t *testing.T) (*Tree, [][]byte) {
	t.Helper()
	tr := NewTree(4)
	privs := make([][]byte, 4)
	for i := uint32(0); i < 4; i++ {
		ns, enc, sig := testLeafKeys(t, byte(i+1))
		privs[i] = ns
		if err := tr.SetLeaf(i, testLeafNode(enc, sig, uint64(i+1)), enc, nil); err != nil {
			t.Fatal(err)
		}
	}
	return tr, privs
}

func eqU32(a, b []uint32) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestTreeSingleLeaf(t *testing.T) {
	tr := NewTree(1)
	if tr.NumNodes() != 1 || tr.Root() != 0 {
		t.Fatalf("bad 1-leaf geometry: nodes=%d root=%d", tr.NumNodes(), tr.Root())
	}
	if len(tr.DirectPath(0)) != 0 || len(tr.Copath(0)) != 0 {
		t.Fatal("single leaf must have empty direct/copath")
	}
	_, enc, sig := testLeafKeys(t, 0xAA)
	if err := tr.SetLeaf(0, testLeafNode(enc, sig, 1001), enc, nil); err != nil {
		t.Fatal(err)
	}
	if got := tr.Resolution(0); !eqU32(got, []uint32{0}) {
		t.Fatalf("resolution=%v", got)
	}
	h1, err := tr.TreeHash()
	if err != nil {
		t.Fatal(err)
	}
	tr2 := NewTree(1)
	if err := tr2.SetLeaf(0, testLeafNode(enc, sig, 1001), enc, nil); err != nil {
		t.Fatal(err)
	}
	h2, _ := tr2.TreeHash()
	if h1 != h2 {
		t.Fatal("tree hash not deterministic")
	}
	if err := tr2.BlankLeaf(0); err != nil {
		t.Fatal(err)
	}
	if len(tr2.Resolution(0)) != 0 {
		t.Fatal("blank leaf resolution must be empty")
	}
	h3, _ := tr2.TreeHash()
	if h3 == h1 {
		t.Fatal("blanking leaf must change tree hash")
	}
}

func TestTreeTwoLeaves(t *testing.T) {
	tr := NewTree(2)
	if tr.NumNodes() != 3 || tr.Root() != 1 {
		t.Fatalf("bad 2-leaf geometry: nodes=%d root=%d", tr.NumNodes(), tr.Root())
	}
	_, enc0, sig0 := testLeafKeys(t, 1)
	_, enc1, sig1 := testLeafKeys(t, 2)
	if err := tr.SetLeaf(0, testLeafNode(enc0, sig0, 1), enc0, nil); err != nil {
		t.Fatal(err)
	}
	if err := tr.SetLeaf(1, testLeafNode(enc1, sig1, 2), enc1, nil); err != nil {
		t.Fatal(err)
	}
	if got := tr.DirectPath(0); !eqU32(got, []uint32{1}) {
		t.Fatalf("dp(0)=%v", got)
	}
	if got := tr.Copath(0); !eqU32(got, []uint32{2}) {
		t.Fatalf("cp(0)=%v", got)
	}
	if got := tr.Copath(1); !eqU32(got, []uint32{0}) {
		t.Fatalf("cp(1)=%v", got)
	}
	if got := tr.Resolution(1); !eqU32(got, []uint32{0, 2}) {
		t.Fatalf("blank parent resolution=%v", got)
	}
	_, proot, _ := testLeafKeys(t, 9)
	if err := tr.SetParentPublicKey(1, proot); err != nil {
		t.Fatal(err)
	}
	if got := tr.Resolution(1); !eqU32(got, []uint32{1}) {
		t.Fatalf("filled parent resolution=%v", got)
	}
	if err := tr.BlankLeaf(1); err != nil {
		t.Fatal(err)
	}
	if err := tr.BlankNode(1); err != nil {
		t.Fatal(err)
	}
	if got := tr.Resolution(1); !eqU32(got, []uint32{0}) {
		t.Fatalf("resolution with blank leaf1=%v", got)
	}
}

func TestTreeFourLeavesPaths(t *testing.T) {
	tr, _ := testTree4(t)
	if tr.NumNodes() != 7 || tr.Root() != 3 {
		t.Fatalf("bad 4-leaf geometry: nodes=%d root=%d", tr.NumNodes(), tr.Root())
	}
	dps := map[uint32][]uint32{
		0: {1, 3}, 1: {1, 3}, 2: {5, 3}, 3: {5, 3},
	}
	cps := map[uint32][]uint32{
		0: {2, 5}, 1: {0, 5}, 2: {6, 1}, 3: {4, 1},
	}
	for leaf := uint32(0); leaf < 4; leaf++ {
		if got := tr.DirectPath(leaf); !eqU32(got, dps[leaf]) {
			t.Fatalf("dp(%d)=%v want %v", leaf, got, dps[leaf])
		}
		if got := tr.Copath(leaf); !eqU32(got, cps[leaf]) {
			t.Fatalf("cp(%d)=%v want %v", leaf, got, cps[leaf])
		}
	}
	if Level(0) != 0 || Level(1) != 1 || Level(3) != 2 || Level(5) != 1 {
		t.Fatal("bad levels")
	}
	if s, ok := tr.Sibling(0); !ok || s != 2 {
		t.Fatalf("sibling(0)=%d,%v", s, ok)
	}
	if s, ok := tr.Sibling(1); !ok || s != 5 {
		t.Fatalf("sibling(1)=%d,%v", s, ok)
	}
	if _, ok := tr.Sibling(tr.Root()); ok {
		t.Fatal("root must have no sibling")
	}
}

func TestTreeFilteredDirectPath(t *testing.T) {
	tr := NewTree(4)
	_, enc, sig := testLeafKeys(t, 7)
	if err := tr.SetLeaf(0, testLeafNode(enc, sig, 7), enc, nil); err != nil {
		t.Fatal(err)
	}
	if got := tr.FilteredDirectPath(0); len(got) != 0 {
		t.Fatalf("lone committer filtered path must be empty, got %v", got)
	}
	_, enc1, sig1 := testLeafKeys(t, 8)
	if err := tr.SetLeaf(1, testLeafNode(enc1, sig1, 8), enc1, nil); err != nil {
		t.Fatal(err)
	}
	if got := tr.FilteredDirectPath(0); !eqU32(got, []uint32{1}) {
		t.Fatalf("filtered=%v, want [1]", got)
	}
	_, enc2, sig2 := testLeafKeys(t, 9)
	if err := tr.SetLeaf(2, testLeafNode(enc2, sig2, 9), enc2, nil); err != nil {
		t.Fatal(err)
	}
	if got := tr.FilteredDirectPath(0); !eqU32(got, []uint32{1, 3}) {
		t.Fatalf("filtered=%v", got)
	}
}

func TestTreeHashDeterminism(t *testing.T) {
	a, _ := testTree4(t)
	b, _ := testTree4(t)
	ha, _ := a.TreeHash()
	hb, _ := b.TreeHash()
	if ha != hb {
		t.Fatal("identical trees must hash equally")
	}
	_, encX, sigX := testLeafKeys(t, 0xFF)
	if err := b.SetLeaf(3, testLeafNode(encX, sigX, 99), encX, nil); err != nil {
		t.Fatal(err)
	}
	hc, _ := b.TreeHash()
	if hc == ha {
		t.Fatal("key change must alter tree hash")
	}
	if err := b.BlankLeaf(3); err != nil {
		t.Fatal(err)
	}
	hd, _ := b.TreeHash()
	if hd == ha || hd == hc {
		t.Fatal("blank must alter tree hash")
	}
	single := NewTree(1)
	hs, _ := single.TreeHash()
	if hs == ha {
		t.Fatal("different sizes must hash differently")
	}
}

func TestTreeParentHashChain(t *testing.T) {
	tr, _ := testTree4(t)
	for _, x := range []uint32{1, 5, 3} {
		_, proot, _ := testLeafKeys(t, byte(10+x))
		if err := tr.SetParentPublicKey(x, proot); err != nil {
			t.Fatal(err)
		}
	}
	tr.RecomputeParentHashes()
	if err := tr.VerifyParentHashes(); err != nil {
		t.Fatal(err)
	}
	rn, _ := tr.NodeAt(3)
	if rn.Parent.ParentHash != [32]byte{} {
		t.Fatal("root parent hash must be zero")
	}
	_, bad, _ := testLeafKeys(t, 0xEE)
	if err := tr.SetParentPublicKey(1, bad); err != nil {
		t.Fatal(err)
	}
	if err := tr.VerifyParentHashes(); err == nil {
		t.Fatal("tampered parent key must fail verification")
	}
}

func TestTreePathSecretDerivation(t *testing.T) {
	first := bytes.Repeat([]byte{0x42}, PathSecretSize)
	p1, n1, err := DerivePathSecrets(first, 3)
	if err != nil {
		t.Fatal(err)
	}
	p2, n2, err := DerivePathSecrets(first, 3)
	if err != nil {
		t.Fatal(err)
	}
	for i := range p1 {
		if !bytes.Equal(p1[i], p2[i]) || !bytes.Equal(n1[i], n2[i]) {
			t.Fatal("derivation not deterministic")
		}
		if bytes.Equal(p1[i], n1[i]) {
			t.Fatal("path and node secrets must differ")
		}
	}
	if bytes.Equal(p1[0], p1[1]) || bytes.Equal(p1[1], p1[2]) {
		t.Fatal("path chain must advance")
	}
	if _, _, err := DerivePathSecrets([]byte{1, 2, 3}, 2); err == nil {
		t.Fatal("short seed must fail")
	}
	if _, _, err := DerivePathSecrets(first, -1); err == nil {
		t.Fatal("negative length must fail")
	}
	_, pubA, err := NodeKeyPair(n1[0])
	if err != nil {
		t.Fatal(err)
	}
	_, pubB, err := NodeKeyPair(n1[0])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pubA, pubB) {
		t.Fatal("keypair derivation not deterministic")
	}
	if len(pubA) != 65 {
		t.Fatalf("uncompressed P-256 key must be 65 bytes, got %d", len(pubA))
	}
}

func TestTreePathSecretRoundtrip(t *testing.T) {
	ns, enc, _ := testLeafKeys(t, 0x11)
	priv, _, err := NodeKeyPair(ns)
	if err != nil {
		t.Fatal(err)
	}
	secret := bytes.Repeat([]byte{0x77}, PathSecretSize)
	ctx := []byte("test-group-context")
	es, err := EncryptPathSecret(enc, secret, ctx)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := DecryptPathSecret(es, priv, ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pt, secret) {
		t.Fatal("roundtrip mismatch")
	}
	ns2, _, _ := testLeafKeys(t, 0x22)
	wrong, _, _ := NodeKeyPair(ns2)
	if _, err := DecryptPathSecret(es, wrong, ctx); err == nil {
		t.Fatal("wrong key must fail")
	}
	if _, err := DecryptPathSecret(es, priv, []byte("other-context")); err == nil {
		t.Fatal("wrong context must fail")
	}
}

func TestTreeCommitRoundtrip(t *testing.T) {
	tr := NewTree(4)
	type kp struct {
		ns  []byte
		pub []byte
	}
	keys := make([]kp, 4)
	for i := uint32(0); i < 4; i++ {
		ns, enc, sig := testLeafKeys(t, byte(i+1))
		keys[i] = kp{ns, enc}
		if err := tr.SetLeaf(i, testLeafNode(enc, sig, uint64(i+1)), enc, nil); err != nil {
			t.Fatal(err)
		}
	}
	first := bytes.Repeat([]byte{0x5A}, PathSecretSize)
	dp := tr.DirectPath(0)
	pathSecrets, _, err := DerivePathSecrets(first, len(dp))
	if err != nil {
		t.Fatal(err)
	}
	groupCtx := []byte("group-v1")
	path, err := tr.EncryptPath(0, pathSecrets, groupCtx)
	if err != nil {
		t.Fatal(err)
	}
	if len(path) != 2 || path[0].NodeIndex != 1 || path[1].NodeIndex != 3 {
		t.Fatalf("bad update path: %+v", path)
	}
	if len(path[0].EncryptedPathSecrets) != 1 || len(path[1].EncryptedPathSecrets) != 2 {
		t.Fatal("copath fan-out wrong")
	}
	priv1, _, _ := NodeKeyPair(keys[1].ns)
	got, idx, err := tr.DecryptPath(0, 1, path, groupCtx, priv1)
	if err != nil {
		t.Fatal(err)
	}
	if idx != 1 || !bytes.Equal(got, pathSecrets[0]) {
		t.Fatal("leaf1 must recover first path secret")
	}
	priv2, _, _ := NodeKeyPair(keys[2].ns)
	got2, idx2, err := tr.DecryptPath(0, 2, path, groupCtx, priv2)
	if err != nil {
		t.Fatal(err)
	}
	if idx2 != 3 || !bytes.Equal(got2, pathSecrets[1]) {
		t.Fatal("leaf2 must recover second path secret")
	}
	priv3, _, _ := NodeKeyPair(keys[3].ns)
	if _, _, err := tr.DecryptPath(0, 3, path[:1], groupCtx, priv3); err == nil {
		t.Fatal("leaf3 must not decrypt first entry")
	}
	before, _ := tr.TreeHash()
	if err := tr.ApplyUpdatePath(path); err != nil {
		t.Fatal(err)
	}
	tr.RecomputeParentHashes()
	if err := tr.VerifyParentHashes(); err != nil {
		t.Fatal(err)
	}
	after, _ := tr.TreeHash()
	if before == after {
		t.Fatal("commit must change tree hash")
	}
	if _, _, err := tr.DecryptPath(0, 1, path, groupCtx, priv1); err != nil {
		t.Fatal("decrypt must still work after apply (leaf keys unchanged)")
	}
}
