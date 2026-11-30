package hpke

import (
	"bytes"
	"crypto/ecdh"
		"encoding/hex"
	"testing"
)

func hx(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRFC9180KAT(t *testing.T) {
	info := hx(t, "4f6465206f6e2061204772656369616e2055726e")
	ikmE := hx(t, "4270e54ffd08d79d5928020af4686d8f6b7d35dbe470265f1f5aa22816ce860e")
	wantEnc := hx(t, "04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325ac98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4")
	wantShared := hx(t, "c0d26aeab536609a572b07695d933b589dcf363ff9d93c93adea537aeabb8cb8")
	wantSecret := hx(t, "2eb7b6bf138f6b5aff857414a058a3f1750054a9ba1f72c2cf0684a6f20b10e1")
	wantKey := hx(t, "868c066ef58aae6dc589b6cfdd18f97e")
	wantNonce := hx(t, "4e0bc5018beba4bf004cca59")
	wantExp := hx(t, "14ad94af484a7ad3ef40e9f3be99ecc6fa9036df9d4920548424df127ee0d99f")
	wantAAD := hx(t, "436f756e742d30")
	wantPT := hx(t, "4265617574792069732074727574682c20747275746820626561757479")
	wantCT := hx(t, "5ad590bb8baa577f8619db35a36311226a896e7342a6d836d8b7bcd2f20b6c7f9076ac232e3ab2523f39513434")
	pkRBytes := hx(t, "04fe8c19ce0905191ebc298a9245792531f26f0cece2460639e8bc39cb7f706a826a779b4cf969b8a0e539c7f62fb3d30ad6aa8f80e30f1d128aafd68a2ce72ea0")
	skRBytes := hx(t, "f3ce7fdae57e1a310d87f1ebbde6f328be0a99cdbcadf4d6589cf29de4b8ffd2")

	eph, ephPub, err := DeriveKeyPair(ikmE)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ephPub.Bytes(), wantEnc) {
		t.Fatalf("enc mismatch:\ngot  %x\nwant %x", ephPub.Bytes(), wantEnc)
	}
	pkR, err := ecdh.P256().NewPublicKey(pkRBytes)
	if err != nil {
		t.Fatal(err)
	}
	enc2, shared, err := encapKem(eph, pkR)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(enc2, wantEnc) {
		t.Fatalf("encap enc mismatch")
	}
	if !bytes.Equal(shared, wantShared) {
		t.Fatalf("shared mismatch")
	}
	sec, sender, err := keySchedule(shared, info)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sec, wantSecret) {
		t.Fatalf("secret mismatch:\ngot  %x\nwant %x", sec, wantSecret)
	}
	if got := sender.key[:]; !bytes.Equal(got, wantKey) {
		t.Fatal("key mismatch")
	}
	if got := sender.baseNonce[:]; !bytes.Equal(got, wantNonce) {
		t.Fatal("nonce mismatch")
	}
	if got := sender.exporterSecret; !bytes.Equal(got, wantExp) {
		t.Fatalf("exporter mismatch")
	}
	ct, err := sender.Seal(wantAAD, wantPT)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ct, wantCT) {
		t.Fatalf("ct mismatch:\ngot  %x\nwant %x", ct, wantCT)
	}
	skR, err := ecdh.P256().NewPrivateKey(skRBytes)
	if err != nil {
		t.Fatal(err)
	}
	recv, err := SetupBaseR(wantEnc, skR, info)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := recv.Open(wantAAD, ct)
	if err != nil || !bytes.Equal(pt, wantPT) {
		t.Fatalf("open failed: %v", err)
	}
}

func TestNegativePaths(t *testing.T) {
	skR, pkR, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SetupBaseR(make([]byte, 64), skR, nil); err == nil {
		t.Fatal("bad enc length must fail")
	}
	if _, err := SetupBaseR(make([]byte, 65), skR, nil); err == nil {
		t.Fatal("bad enc point must fail")
	}
	if _, err := SetupBaseR(make([]byte, 12), skR, nil); err == nil {
		t.Fatal("short enc must fail")
	}
	enc, sender, err := SetupBaseS(pkR, []byte("info"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sender.Seal(nil, make([]byte, (1<<20)+1)); err == nil {
		t.Fatal("oversize plaintext must fail")
	}
	ct, err := sender.Seal([]byte("aad"), []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	recv, err := SetupBaseR(enc, skR, []byte("info"))
	if err != nil {
		t.Fatal(err)
	}
	bad := append([]byte(nil), ct...)
	bad[0] ^= 0xFF
	if _, err := recv.Open([]byte("aad"), bad); err == nil {
		t.Fatal("tampered ct must fail")
	}
	if _, err := recv.Open([]byte("wrong"), ct); err == nil {
		t.Fatal("wrong aad must fail")
	}
	other, err := SetupBaseR(enc, skR, []byte("other-info"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Open([]byte("aad"), ct); err == nil {
		t.Fatal("info mismatch must fail")
	}
}

func TestMultiMessage(t *testing.T) {
	skR, pkR, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	enc, sender, err := SetupBaseS(pkR, []byte("ctx"))
	if err != nil {
		t.Fatal(err)
	}
	recv, err := SetupBaseR(enc, skR, []byte("ctx"))
	if err != nil {
		t.Fatal(err)
	}
	msgs := [][]byte{[]byte("one"), []byte("two-three"), bytes.Repeat([]byte{0xAB}, 300)}
	for i, m := range msgs {
		ct, err := sender.Seal(nil, m)
		if err != nil {
			t.Fatalf("seal %d: %v", i, err)
		}
		pt, err := recv.Open(nil, ct)
		if err != nil || !bytes.Equal(pt, m) {
			t.Fatalf("open %d: %q %v", i, pt, err)
		}
	}
}

func TestExportKAT(t *testing.T) {
	ikmE := hx(t, "4270e54ffd08d79d5928020af4686d8f6b7d35dbe470265f1f5aa22816ce860e")
	pkR, err := ecdh.P256().NewPublicKey(hx(t, "04fe8c19ce0905191ebc298a9245792531f26f0cece2460639e8bc39cb7f706a826a779b4cf969b8a0e539c7f62fb3d30ad6aa8f80e30f1d128aafd68a2ce72ea0"))
	if err != nil {
		t.Fatal(err)
	}
	eph, _, err := DeriveKeyPair(ikmE)
	if err != nil {
		t.Fatal(err)
	}
	_ = eph
	sender := mustSender(t, ikmE, pkR)
	cases := []struct {
		ctx  string
		want string
	}{
		{"", "5e9bc3d236e1911d95e65b576a8a86d478fb827e8bdfe77b741b289890490d4d"},
		{"00", "6cff87658931bda83dc857e6353efe4987a201b849658d9b047aab4cf216e796"},
		{"54657374436f6e74657874", "d8f1ea7942adbba7412c6d431c62d01371ea476b823eb697e1f6e6cae1dab85a"},
	}
	for _, tc := range cases {
		got, err := sender.Export(hx(t, tc.ctx), 32)
		if err != nil {
			t.Fatal(err)
		}
		if want := hx(t, tc.want); !bytes.Equal(got, want) {
			t.Fatalf("export mismatch ctx=%q", tc.ctx)
		}
	}
	if _, err := sender.Export(nil, 0); err == nil {
		t.Fatal("zero-length export must fail")
	}
	if _, err := sender.Export(nil, 255*Nh+1); err == nil {
		t.Fatal("oversize export must fail")
	}
	f1, err := sender.Export(nil, 16)
	if err != nil {
		t.Fatal(err)
	}
	f2, err := sender.Export(nil, 16)
	if err != nil || !bytes.Equal(f1, f2) {
		t.Fatal("export must be deterministic")
	}
}

func TestSeqOverflow(t *testing.T) {
	skR, pkR, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	enc, sender, err := SetupBaseS(pkR, nil)
	if err != nil {
		t.Fatal(err)
	}
	recv, err := SetupBaseR(enc, skR, nil)
	if err != nil {
		t.Fatal(err)
	}
	sender.seq = (uint64(1) << 48) - 1
	recv.seq = (uint64(1) << 48) - 1
	ct, err := sender.Seal(nil, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sender.Seal(nil, []byte("x")); err == nil {
		t.Fatal("wrapped sequence must fail")
	}
	if _, err := recv.Open(nil, ct); err != nil {
		t.Fatal(err)
	}
}

func mustSender(t *testing.T, ikmE []byte, pkR *ecdh.PublicKey) *Context {
	t.Helper()
	eph, _, err := DeriveKeyPair(ikmE)
	if err != nil {
		t.Fatal(err)
	}
	_, shared, err := encapKem(eph, pkR)
	if err != nil {
		t.Fatal(err)
	}
	info := hx(t, "4f6465206f6e2061204772656369616e2055726e")
	_, ctx, err := keySchedule(shared, info)
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}
func TestRoundtrip(t *testing.T) {
	skR, pkR, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	enc, sender, err := SetupBaseS(pkR, []byte("test-info"))
	if err != nil {
		t.Fatal(err)
	}
	recv, err := SetupBaseR(enc, skR, []byte("test-info"))
	if err != nil {
		t.Fatal(err)
	}
	ct, err := sender.Seal([]byte("aad"), []byte("hello hpke"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := recv.Open([]byte("aad"), ct)
	if err != nil || string(pt) != "hello hpke" {
		t.Fatalf("roundtrip failed: %q %v", pt, err)
	}
}
