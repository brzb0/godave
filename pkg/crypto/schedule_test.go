package crypto

import "testing"

func TestExporterDeterministic(t *testing.T) {
	var s [32]byte
	for i := range s {
		s[i] = byte(i)
	}
	e1, err := ExporterFromGroupSecret(s)
	if err != nil {
		t.Fatal(err)
	}
	e2, err := ExporterFromGroupSecret(s)
	if err != nil {
		t.Fatal(err)
	}
	if e1 != e2 {
		t.Fatal("not deterministic")
	}
}

func TestAdvanceChangesExporter(t *testing.T) {
	var s [32]byte
	for i := range s {
		s[i] = 7
	}
	e0, _ := ExporterFromGroupSecret(s)
	ns, err := AdvanceGroupSecret(s, 1)
	if err != nil {
		t.Fatal(err)
	}
	e1, _ := ExporterFromGroupSecret(ns)
	if e0 == e1 {
		t.Fatal("exporter did not change")
	}
}

func TestSenderBaseSpecVector(t *testing.T) {
	exp := make([]byte, 32)
	for i := range exp {
		exp[i] = byte(i)
	}
	b1, err := SenderBaseSecret(exp, 1090123456789012345)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := SenderBaseSecret(exp, 1090123456789012345)
	if err != nil {
		t.Fatal(err)
	}
	if b1 != b2 {
		t.Fatal("not deterministic")
	}
	b3, err := SenderBaseSecret(exp, 2090123456789012345)
	if err != nil {
		t.Fatal(err)
	}
	if b1 == b3 {
		t.Fatal("different users must differ")
	}
	if len(b1) != 16 {
		t.Fatal("sender base must be 16 bytes per DAVE v1")
	}
}

func TestSealOpenTruncatedTag(t *testing.T) {
	var k Key
	for i := range k {
		k[i] = byte(i)
	}
	n := ExpandFullNonce(0x01000001)
	if n[0] != 0 || n[8] != 0x01 {
		t.Fatalf("bad nonce expansion: %x", n)
	}
	ct := SealAES128GCM(k, n, nil, []byte("frame-bytes"), []byte("aad"))
	if len(ct) != len("frame-bytes")+8 {
		t.Fatalf("tag must be truncated to 8, got %d", len(ct))
	}
	pt, err := OpenAES128GCM(k, n, nil, ct, []byte("aad"))
	if err != nil {
		t.Fatal(err)
	}
	if string(pt) != "frame-bytes" {
		t.Fatal("roundtrip failed")
	}
	if _, err := OpenAES128GCM(k, n, nil, ct, []byte("other")); err == nil {
		t.Fatal("expected aad failure")
	}
}
