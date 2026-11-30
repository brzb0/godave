package mls

import (
	"bytes"
	"encoding/hex"
	"reflect"
	"testing"

	"github.com/brzb0/godave/pkg/hpke"
)

func confHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// OpenMLS key-schedule.json, cipher_suite 2, epochs[0], fetched live from
// https://raw.githubusercontent.com/openmls/openmls/main/openmls/test_vectors/key-schedule.json
// (HTTP 200). Values below are embedded so the test needs no network.
// The exporter label is a JSON string holding ASCII hex and is passed as
// a Go string directly (same convention as crypto.TestMLSExporterRFC9420Suite2).
func TestRFC9420ExporterSuite2(t *testing.T) {
	exporterSecret := confHex(t, "37b4777fbfa0bb7b83d5a4e52d1d249000564918b96436704595c36b57c1e366")
	label := "9ba13d54ecdec7cbefcb47b4268d7b1990fabc6d6e67681e167959389d84e4e4"
	ctx := confHex(t, "884f1af892ab002f5be4c5d5081ade9e0e6418c6ea7a9a92e90534f19dcef785")
	want := confHex(t, "fb21b093a965ca191ddc236dd38791d738d37818d8d3861020151dfdd8ee70b0")
	got, err := MLSExporter(exporterSecret, label, ctx, 32)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("MLS-Exporter mismatch:\ngot  %x\nwant %x", got, want)
	}
}

// RFC 9420 Section 8 key-schedule chain for suite 2, verified with this
// package's own primitives (Extract, ExpandWithLabel, DeriveSecret,
// ComputeEpochAuthenticator, MLSExporter) against the same OpenMLS
// suite-2 epochs[0] vector:
//
//	prk            = KDF.Extract(joiner_secret, psk_secret)
//	welcome_secret = DeriveSecret(prk, "welcome", nil)
//	epoch_secret   = ExpandWithLabel(prk, "epoch", group_context)
//	<secret>       = DeriveSecret(epoch_secret, <Table-4 label>)
//	epoch_authenticator = MAC(DeriveSecret(epoch, "authentication", nil),
//	                          confirmed_transcript_hash)
//
// Note: KeySchedule() itself implements DAVE's simplified legacy schedule
// (no GroupContext mixing; caller-supplied joiner used directly) and is
// therefore covered for determinism/label-separation below, not against
// this vector. KeyScheduleRFC/KeyScheduleFromJoiner implement the full
// Section 8.1 chain and ARE covered against this vector by
// TestRFC9420KeyScheduleRFCVectorSuite2 below.
func TestRFC9420KeyScheduleVectorSuite2(t *testing.T) {
	joiner := confHex(t, "b3e94856e4ac46ce5a92176b7a1d97e1b8c5e4d50aff1bb25c7387b756dafd52")
	psk := confHex(t, "e871b247379522395689182736cb3d1e7b108d6ae934b802223975de8dc3f80b")
	groupCtx := confHex(t, "0001000220a897b53575b4dd35fed4466e4e714bfa949eaa72e616a9c68a47b39cb7a60d2e0000000000000000209769e302a99c457350a8e636009b12a2fee068664004606d6318eb3a1977d818205e57c9364dc71f0f71b19ffe561ab77257c490708a47e29f8f73f2b318201d2f00")

	prk, err := Extract(joiner, psk)
	if err != nil {
		t.Fatal(err)
	}
	welcome, err := DeriveSecret(prk, "welcome", nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := confHex(t, "159dc69117edda2a8d7f01f7b3ee9252a576e38e3524ebf8dbd59efa39ef3332"); !bytes.Equal(welcome, want) {
		t.Fatalf("welcome mismatch:\ngot  %x\nwant %x", welcome, want)
	}
	epoch, err := ExpandWithLabel(prk, "epoch", groupCtx, ScheduleHashLen)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		label string
		want  string
	}{
		{"init", "8669c65d78b3f0ffea3d0e5d2205eb799ec39b97dada7624af0ccc3fa65bcd60"},
		{"sender data", "a19b19d68dd5b2744bdd38e9576d8b68e7592395dcd9a19f8853d831cbb783bd"},
		{"exporter", "37b4777fbfa0bb7b83d5a4e52d1d249000564918b96436704595c36b57c1e366"},
		{"external", "1f0124fdbb08c0d72123838e3731ab6953a53d565496f523bb3a4e539c949aac"},
		{"confirm", "9d8dd78766b9391995f0cd122bff536c01e056ae3c29fbd8dca3a128f1a097ba"},
		{"membership", "136eed7ac9f27002cbb4bc47d91676341df8c8eaa8349828dd51d22d5ffb3f43"},
		{"resumption", "99444cb54d7e6d7da939124f5a666bac5a878eb756405a437893914b33353504"},
	}
	secrets := map[string][]byte{}
	for _, tc := range cases {
		got, err := DeriveSecret(epoch, tc.label, nil)
		if err != nil {
			t.Fatal(err)
		}
		if want := confHex(t, tc.want); !bytes.Equal(got, want) {
			t.Fatalf("%s mismatch:\ngot  %x\nwant %x", tc.label, got, want)
		}
		secrets[tc.label] = got
	}
	auth, err := DeriveSecret(epoch, "authentication", nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := confHex(t, "6bb5c0d569550a2c7e1917b0ebeef193b703281fc5eaa3392b3125c8e394f69d"); !bytes.Equal(auth, want) {
		t.Fatalf("epoch_authenticator mismatch:\ngot  %x\nwant %x", auth, want)
	}
	exported, err := MLSExporter(secrets["exporter"], "9ba13d54ecdec7cbefcb47b4268d7b1990fabc6d6e67681e167959389d84e4e4", confHex(t, "884f1af892ab002f5be4c5d5081ade9e0e6418c6ea7a9a92e90534f19dcef785"), 32)
	if err != nil {
		t.Fatal(err)
	}
	if want := confHex(t, "fb21b093a965ca191ddc236dd38791d738d37818d8d3861020151dfdd8ee70b0"); !bytes.Equal(exported, want) {
		t.Fatalf("chained exporter mismatch:\ngot  %x\nwant %x", exported, want)
	}
}

func TestRFC9420KeyScheduleDeterminismAndLabels(t *testing.T) {
	joiner := confHex(t, "b3e94856e4ac46ce5a92176b7a1d97e1b8c5e4d50aff1bb25c7387b756dafd52")
	psk := confHex(t, "e871b247379522395689182736cb3d1e7b108d6ae934b802223975de8dc3f80b")
	a, err := KeySchedule(0, joiner, psk)
	if err != nil {
		t.Fatal(err)
	}
	b, err := KeySchedule(0, joiner, psk)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a, b) {
		t.Fatal("KeySchedule is not deterministic")
	}
	secrets := map[string][]byte{
		"welcome": a.Welcome, "init": a.Init, "sender data": a.SenderData,
		"exporter": a.Exporter, "authentication": a.EpochAuthenticator,
		"external": a.External, "confirm": a.Confirmation,
		"resumption": a.Resumption,
		"membership": a.Membership, "handshake": a.Handshake,
		"application": a.Application,
	}
	names := make([]string, 0, len(secrets))
	for n := range secrets {
		names = append(names, n)
	}
	for i := 0; i < len(names); i++ {
		for j := i + 1; j < len(names); j++ {
			if bytes.Equal(secrets[names[i]], secrets[names[j]]) {
				t.Fatalf("labels %q and %q produce identical secrets", names[i], names[j])
			}
		}
	}
	x, err := DeriveSecret(a.EpochSecret, "exporter", nil)
	if err != nil {
		t.Fatal(err)
	}
	y, err := DeriveSecret(a.EpochSecret, "exporter", []byte("ctx"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(x, y) {
		t.Fatal("different contexts produce identical secrets")
	}
}

// KeyScheduleFromJoiner against the same OpenMLS suite-2 epochs[0]
// vector: joiner/psk/group_context in, every Table 4 secret out.
func TestRFC9420KeyScheduleRFCVectorSuite2(t *testing.T) {
	joiner := confHex(t, "b3e94856e4ac46ce5a92176b7a1d97e1b8c5e4d50aff1bb25c7387b756dafd52")
	psk := confHex(t, "e871b247379522395689182736cb3d1e7b108d6ae934b802223975de8dc3f80b")
	groupCtx := confHex(t, "0001000220a897b53575b4dd35fed4466e4e714bfa949eaa72e616a9c68a47b39cb7a60d2e0000000000000000209769e302a99c457350a8e636009b12a2fee068664004606d6318eb3a1977d818205e57c9364dc71f0f71b19ffe561ab77257c490708a47e29f8f73f2b318201d2f00")
	es, err := KeyScheduleFromJoiner(groupCtx, joiner, psk, 1)
	if err != nil {
		t.Fatal(err)
	}
	if want := confHex(t, "159dc69117edda2a8d7f01f7b3ee9252a576e38e3524ebf8dbd59efa39ef3332"); !bytes.Equal(es.Welcome, want) {
		t.Fatalf("welcome mismatch:\ngot  %x\nwant %x", es.Welcome, want)
	}
	cases := []struct {
		label string
		got   []byte
		want  string
	}{
		{"init", es.Init, "8669c65d78b3f0ffea3d0e5d2205eb799ec39b97dada7624af0ccc3fa65bcd60"},
		{"sender data", es.SenderData, "a19b19d68dd5b2744bdd38e9576d8b68e7592395dcd9a19f8853d831cbb783bd"},
		{"exporter", es.Exporter, "37b4777fbfa0bb7b83d5a4e52d1d249000564918b96436704595c36b57c1e366"},
		{"external", es.External, "1f0124fdbb08c0d72123838e3731ab6953a53d565496f523bb3a4e539c949aac"},
		{"confirm", es.Confirmation, "9d8dd78766b9391995f0cd122bff536c01e056ae3c29fbd8dca3a128f1a097ba"},
		{"membership", es.Membership, "136eed7ac9f27002cbb4bc47d91676341df8c8eaa8349828dd51d22d5ffb3f43"},
		{"resumption", es.Resumption, "99444cb54d7e6d7da939124f5a666bac5a878eb756405a437893914b33353504"},
		{"authentication", es.EpochAuthenticator, "6bb5c0d569550a2c7e1917b0ebeef193b703281fc5eaa3392b3125c8e394f69d"},
	}
	for _, tc := range cases {
		if want := confHex(t, tc.want); !bytes.Equal(tc.got, want) {
			t.Fatalf("%s mismatch:\ngot  %x\nwant %x", tc.label, tc.got, want)
		}
	}
	if got, err := ConfirmationKey(es.EpochSecret); err != nil || !bytes.Equal(got, es.Confirmation) {
		t.Fatal("ConfirmationKey must equal the RFC confirm secret")
	}
	if got, err := EpochAuthenticator(es.EpochSecret); err != nil || !bytes.Equal(got, es.EpochAuthenticator) {
		t.Fatal("EpochAuthenticator must equal the authentication secret")
	}
	// Full chain equivalence: KeyScheduleRFC with a fixed init/commit pair
	// must equal KeyScheduleFromJoiner fed the derived joiner.
	initPrev := confHex(t, "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	commitSecret := confHex(t, "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f")
	intermediate, err := Extract(initPrev, commitSecret)
	if err != nil {
		t.Fatal(err)
	}
	derivedJoiner, err := ExpandWithLabel(intermediate, "joiner", groupCtx, ScheduleHashLen)
	if err != nil {
		t.Fatal(err)
	}
	full, err := KeyScheduleRFC(groupCtx, initPrev, commitSecret, psk, 1)
	if err != nil {
		t.Fatal(err)
	}
	fromJoiner, err := KeyScheduleFromJoiner(groupCtx, derivedJoiner, psk, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(full, fromJoiner) {
		t.Fatal("KeyScheduleRFC and KeyScheduleFromJoiner diverge on the same joiner")
	}
	if !bytes.Equal(full.Joiner, derivedJoiner) {
		t.Fatal("KeyScheduleRFC must expose the GroupContext-bound joiner")
	}
	// Nil/empty PSK selects the zero-PSK case in both entry points.
	a, err := KeyScheduleFromJoiner(groupCtx, joiner, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	b, err := KeyScheduleFromJoiner(groupCtx, joiner, make([]byte, ScheduleHashLen), 1)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a, b) {
		t.Fatal("nil and zero PSK must agree")
	}
	if _, err := KeyScheduleRFC(groupCtx, initPrev, commitSecret, []byte{1}, 1); err == nil {
		t.Fatal("short psk must fail")
	}
	if _, err := KeyScheduleFromJoiner(groupCtx, []byte{1, 2, 3}, nil, 1); err == nil {
		t.Fatal("short joiner must fail")
	}
}

// RFC 9180 known-answer reused exactly from hpke.TestRFC9180KAT:
// DeriveKeyPair(ikmE) must yield the uncompressed P-256 enc value.
func TestRFC9420HPKEDeriveKeyPairKAT(t *testing.T) {
	ikmE := confHex(t, "4270e54ffd08d79d5928020af4686d8f6b7d35dbe470265f1f5aa22816ce860e")
	wantEnc := confHex(t, "04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325ac98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4")
	_, pub, err := hpke.DeriveKeyPair(ikmE)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pub.Bytes(), wantEnc) {
		t.Fatalf("enc mismatch:\ngot  %x\nwant %x", pub.Bytes(), wantEnc)
	}
	if _, pub2, err := hpke.DeriveKeyPair(ikmE); err != nil || !bytes.Equal(pub2.Bytes(), wantEnc) {
		t.Fatal("DeriveKeyPair is not deterministic")
	}
}

// RFC 9420 tree math for 4 leaves (nodes 0..6, leaves at 0,2,4,6, root 3):
// direct path and copath of leaf 0 are [1,3] and [2,5]; leaf 3 mirrors them.
func TestRFC9420TreeMathFourLeaves(t *testing.T) {
	tr := NewTree(4)
	if got := tr.Root(); got != 3 {
		t.Fatalf("root = %d, want 3", got)
	}
	if got := tr.DirectPath(0); !reflect.DeepEqual(got, []uint32{1, 3}) {
		t.Fatalf("DirectPath(0) = %v, want [1 3]", got)
	}
	if got := tr.Copath(0); !reflect.DeepEqual(got, []uint32{2, 5}) {
		t.Fatalf("Copath(0) = %v, want [2 5]", got)
	}
	if got := tr.DirectPath(3); !reflect.DeepEqual(got, []uint32{5, 3}) {
		t.Fatalf("DirectPath(3) = %v, want [5 3]", got)
	}
	if got := tr.Copath(3); !reflect.DeepEqual(got, []uint32{4, 1}) {
		t.Fatalf("Copath(3) = %v, want [4 1]", got)
	}
}
