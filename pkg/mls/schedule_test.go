package mls

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"testing"

	godavecrypto "github.com/brzb0/godave/pkg/crypto"
)

func fixedJoiner(fill byte) []byte {
	b := make([]byte, ScheduleHashLen)
	for i := range b {
		b[i] = fill + byte(i)
	}
	return b
}

func allSecretFields(es *EpochSecrets) [][]byte {
	return [][]byte{
		es.EpochSecret, es.Joiner, es.Welcome, es.Init, es.SenderData,
		es.Handshake, es.Application, es.Exporter, es.EpochAuthenticator,
		es.External, es.Confirmation, es.Membership, es.Resumption,
	}
}

func TestScheduleDeterminism(t *testing.T) {
	a, err := KeySchedule(3, fixedJoiner(0x11), nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := KeySchedule(3, fixedJoiner(0x11), nil)
	if err != nil {
		t.Fatal(err)
	}
	for i, f := range allSecretFields(a) {
		if len(f) != ScheduleHashLen {
			t.Fatalf("field %d: len %d, want 32", i, len(f))
		}
		if !bytes.Equal(f, allSecretFields(b)[i]) {
			t.Fatalf("field %d not deterministic", i)
		}
	}
	seen := map[string]string{}
	add := func(name string, v []byte) {
		k := string(v)
		if prev, ok := seen[k]; ok {
			t.Fatalf("labels %q and %q derived equal secrets", prev, name)
		}
		seen[k] = name
	}
	add("welcome", a.Welcome)
	add("init", a.Init)
	add("senderdata", a.SenderData)
	add("handshake", a.Handshake)
	add("application", a.Application)
	add("exporter", a.Exporter)
	add("auth", a.EpochAuthenticator)
	add("external", a.External)
	add("confirm", a.Confirmation)
	add("resumption", a.Resumption)
	add("membership", a.Membership)
}

func TestScheduleLabelsMatchCrypto(t *testing.T) {
	es, err := KeySchedule(7, fixedJoiner(0xA0), nil)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]byte{
		"welcome":        es.Welcome,
		"init":           es.Init,
		"sender data":    es.SenderData,
		"encryption":     nil,
		"exporter":       es.Exporter,
		"authentication": es.EpochAuthenticator,
		"external":       es.External,
		"confirm":        es.Confirmation,
		"membership":     es.Membership,
		"resumption":     es.Resumption,
	}
	_ = want
	for label, got := range map[string][]byte{
		"welcome": es.Welcome, "init": es.Init, "sender data": es.SenderData,
		"exporter": es.Exporter, "authentication": es.EpochAuthenticator,
		"external": es.External, "confirm": es.Confirmation,
		"membership": es.Membership, "resumption": es.Resumption,
	} {
		ref, err := godavecrypto.DeriveSecret(es.EpochSecret, label, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, ref) {
			t.Fatalf("label %q: mls=%x crypto=%x", label, got, ref)
		}
	}
	encRef, err := godavecrypto.DeriveSecret(es.EpochSecret, "encryption", nil)
	if err != nil {
		t.Fatal(err)
	}
	hsRef, err := godavecrypto.DeriveSecret(encRef, "handshake", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(es.Handshake, hsRef) {
		t.Fatalf("handshake stub mismatch: %x vs %x", es.Handshake, hsRef)
	}
	appRef, err := godavecrypto.DeriveSecret(encRef, "application", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(es.Application, appRef) {
		t.Fatalf("application stub mismatch: %x vs %x", es.Application, appRef)
	}
}

func TestScheduleExpandMatchesCrypto(t *testing.T) {
	secret := fixedJoiner(0x5A)
	ctx := []byte("test-context")
	for _, n := range []int{16, 32, 64} {
		a, err := ExpandWithLabel(secret, "test label", ctx, n)
		if err != nil {
			t.Fatal(err)
		}
		b, err := godavecrypto.ExpandWithLabel(secret, "test label", ctx, n)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(a, b) {
			t.Fatalf("ExpandWithLabel len %d mismatch", n)
		}
	}
}

func TestScheduleExporterMatchesCrypto(t *testing.T) {
	es, err := KeySchedule(1, fixedJoiner(0x33), nil)
	if err != nil {
		t.Fatal(err)
	}
	label := "9ba13d54ecdec7cbefcb47b4268d7b1990fabc6d6e67681e167959389d84e4e4"
	ctx := bytes.Repeat([]byte{0xAB}, 32)
	a, err := MLSExporter(es.Exporter, label, ctx, 32)
	if err != nil {
		t.Fatal(err)
	}
	b, err := godavecrypto.MLSExporter(es.Exporter, label, ctx, 32)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatalf("exporter mismatch:\n%x\n%x", a, b)
	}
	c, err := es.Export(label, ctx, 32)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, c) {
		t.Fatal("EpochSecrets.Export differs from MLSExporter")
	}
}

func TestScheduleNoPSKIsZeroPSK(t *testing.T) {
	joiner := fixedJoiner(0x77)
	a, err := KeySchedule(2, joiner, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := KeySchedule(2, joiner, make([]byte, ScheduleHashLen))
	if err != nil {
		t.Fatal(err)
	}
	for i, f := range allSecretFields(a) {
		if !bytes.Equal(f, allSecretFields(b)[i]) {
			t.Fatalf("field %d differs between nil and zero PSK", i)
		}
	}
	c, err := KeySchedule(2, joiner, fixedJoiner(0x01))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a.EpochSecret, c.EpochSecret) {
		t.Fatal("nonzero PSK must change epoch_secret")
	}
}

func TestScheduleRejectsBadInput(t *testing.T) {
	if _, err := KeySchedule(0, []byte{1, 2, 3}, nil); err == nil {
		t.Fatal("short joiner must fail")
	}
	if _, err := KeySchedule(0, fixedJoiner(0), []byte{1}); err == nil {
		t.Fatal("short psk must fail")
	}
	if _, err := ExpandWithLabel(nil, "x", nil, 32); err == nil {
		t.Fatal("empty secret must fail")
	}
	if _, err := Extract(nil, nil); err == nil {
		t.Fatal("empty ikm must fail")
	}
	if _, err := MLSExporter(make([]byte, 16), "l", nil, 32); err == nil {
		t.Fatal("short exporter secret must fail")
	}
	var nilES *EpochSecrets
	if _, err := nilES.Export("l", nil, 32); err == nil {
		t.Fatal("nil EpochSecrets.Export must fail")
	}
}

func TestScheduleAuthenticatorAndKeys(t *testing.T) {
	es, err := KeySchedule(9, fixedJoiner(0xC0), nil)
	if err != nil {
		t.Fatal(err)
	}
	transcript := bytes.Repeat([]byte{0xEE}, 32)
	auth, err := ComputeEpochAuthenticator(es.Confirmation, transcript)
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, es.Confirmation)
	mac.Write(transcript)
	if !bytes.Equal(auth, mac.Sum(nil)) || len(auth) != 32 {
		t.Fatal("epoch authenticator must be HMAC-SHA256")
	}
	ck, err := ConfirmationKey(es.EpochSecret)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ck, es.Confirmation) {
		t.Fatal("ConfirmationKey must equal schedule confirmation secret")
	}
	mk, err := MembershipKey(es.EpochSecret)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(mk, es.Membership) {
		t.Fatal("MembershipKey must equal schedule membership secret")
	}
	k1, n1, err := SenderDataKeys(es.SenderData, []byte("ct"))
	if err != nil {
		t.Fatal(err)
	}
	k2, n2, err := SenderDataKeys(es.SenderData, []byte("ct"))
	if err != nil {
		t.Fatal(err)
	}
	if k1 != k2 || n1 != n2 {
		t.Fatal("SenderDataKeys not deterministic")
	}
	if len(k1) != ScheduleKeyLen || len(n1) != ScheduleNonceLen {
		t.Fatal("bad sender-data key/nonce sizes")
	}
	wk, wn, err := WelcomeKeys(es.Welcome, []byte("groupinfo"))
	if err != nil {
		t.Fatal(err)
	}
	if len(wk) != ScheduleKeyLen || len(wn) != ScheduleNonceLen {
		t.Fatal("bad welcome key/nonce sizes")
	}
	treeA, err := DeriveTreeSecret(es.Exporter, "handshake", 5, 32)
	if err != nil {
		t.Fatal(err)
	}
	treeB, err := DeriveTreeSecret(es.Exporter, "handshake", 6, 32)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(treeA, treeB) {
		t.Fatal("tree secret must vary by generation")
	}
}
