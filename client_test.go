package godave

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/brzb0/godave/pkg/codec"
	"github.com/brzb0/godave/pkg/media"
)

func twoClients(t *testing.T) (*Client, *Client) {
	t.Helper()
	a, err := New(WithGroupID("chan-1"), WithUserID(1090123456789012345))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Join(context.Background()); err != nil {
		t.Fatal(err)
	}
	b, err := New(WithGroupID("chan-1"), WithUserID(2090123456789012345))
	if err != nil {
		t.Fatal(err)
	}
	if err := b.AdoptBlobAndJoin(a.ExportJoinBlob()); err != nil {
		t.Fatal(err)
	}
	return a, b
}

func TestVoiceRoundtrip(t *testing.T) {
	a, b := twoClients(t)
	ct, err := a.ProtectVoice([]byte("hello-opus"))
	if err != nil {
		t.Fatal(err)
	}
	if len(ct.Wire) < 2 || ct.Wire[len(ct.Wire)-2] != 0xFA || ct.Wire[len(ct.Wire)-1] != 0xFA {
		t.Fatal("wire missing DAVE footer")
	}
	pt, err := b.Unprotect(ct)
	if err != nil {
		t.Fatal(err)
	}
	if string(pt) != "hello-opus" {
		t.Fatalf("got %q", pt)
	}
}

func TestVideoRoundtrip(t *testing.T) {
	a, b := twoClients(t)
	for _, c := range []codec.Codec{codec.VP8, codec.VP9, codec.H264, codec.AV1} {
		ct, err := a.ProtectVideoWithCodec([]byte{0x01, 0x02, 0x03, 0x04, 0x05}, c)
		if err != nil {
			t.Fatalf("%v: %v", c, err)
		}
		pt, err := b.Unprotect(ct)
		if err != nil {
			t.Fatalf("%v: %v", c, err)
		}
		if !bytes.Equal(pt, []byte{0x01, 0x02, 0x03, 0x04, 0x05}) {
			t.Fatalf("%v mismatch", c)
		}
	}
}

func TestVoiceVideoShareCounter(t *testing.T) {
	a, b := twoClients(t)
	v, err := a.ProtectVoice([]byte("audio"))
	if err != nil {
		t.Fatal(err)
	}
	d, err := a.ProtectVideo([]byte("video"))
	if err != nil {
		t.Fatal(err)
	}
	if v.Nonce == d.Nonce {
		t.Fatal("voice and video must never reuse a nonce")
	}
	if _, err := b.Unprotect(v); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Unprotect(d); err != nil {
		t.Fatal(err)
	}
}

func TestVP8KeyFrameRange(t *testing.T) {
	a, b := twoClients(t)
	keyframe := append([]byte{0x10}, bytes.Repeat([]byte{0xAB}, 64)...)
	keyframe[0] &= 0xFE
	ct, err := a.ProtectVideoWithCodec(keyframe, codec.VP8)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ct.Wire[:10], keyframe[:10]) {
		t.Fatal("VP8 keyframe first 10 bytes must stay unencrypted")
	}
	pt, err := b.Unprotect(ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pt, keyframe) {
		t.Fatal("VP8 roundtrip mismatch")
	}
}

func TestTamperFails(t *testing.T) {
	a, b := twoClients(t)
	ct, err := a.ProtectVoice([]byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	ct.Wire[0] ^= 0xFF
	if _, err := b.Unprotect(ct); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected decrypt failed, got %v", err)
	}
}

func TestTamperThenLegitimateSucceeds(t *testing.T) {
	a, b := twoClients(t)
	bad, err := a.ProtectVoice([]byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	bad.Wire[0] ^= 0xFF
	if _, err := b.Unprotect(bad); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("got %v", err)
	}
	good, err := a.ProtectVoice([]byte("y"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := b.Unprotect(good)
	if err != nil {
		t.Fatal(err)
	}
	if string(pt) != "y" {
		t.Fatalf("got %q", pt)
	}
}

func TestReplayRejected(t *testing.T) {
	a, b := twoClients(t)
	ct, err := a.ProtectVoice([]byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Unprotect(ct); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Unprotect(ct); !errors.Is(err, ErrReplayedFrame) {
		t.Fatalf("expected replay, got %v", err)
	}
}

func TestOuterInnerNonceMismatch(t *testing.T) {
	a, b := twoClients(t)
	ct, err := a.ProtectVoice([]byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	ct.Nonce++
	if _, err := b.Unprotect(ct); !errors.Is(err, ErrNonceMismatch) {
		t.Fatalf("expected mismatch, got %v", err)
	}
}

func TestRotateInvalidatesOld(t *testing.T) {
	a, b := twoClients(t)
	ct, err := a.ProtectVoice([]byte("old"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Rotate(); err != nil {
		t.Fatal(err)
	}
	if err := b.SyncFromBlob(a.ExportJoinBlob()); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Unprotect(ct); !errors.Is(err, ErrStaleEpoch) {
		t.Fatalf("expected stale, got %v", err)
	}
	ct2, err := a.ProtectVoice([]byte("new"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := b.Unprotect(ct2)
	if err != nil {
		t.Fatal(err)
	}
	if string(pt) != "new" {
		t.Fatalf("got %q", pt)
	}
}

func TestSilencePassthrough(t *testing.T) {
	a, b := twoClients(t)
	sil := []byte{0xF8, 0xFF, 0xFE}
	ct, err := a.ProtectVoice(sil)
	if err != nil {
		t.Fatal(err)
	}
	if !media.IsSilencePacket(ct.Wire) {
		t.Fatal("silence must passthrough")
	}
	pt, err := b.Unprotect(ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pt, sil) {
		t.Fatal("silence mismatch")
	}
}

func TestNotJoinedFails(t *testing.T) {
	c, err := New(WithGroupID("g"), WithUserID(1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ProtectVoice([]byte("x")); !errors.Is(err, ErrNotJoined) {
		t.Fatalf("got %v", err)
	}
}

func TestInvalidCodec(t *testing.T) {
	a, _ := twoClients(t)
	if _, err := a.ProtectVideoWithCodec([]byte("x"), codec.Codec(99)); !errors.Is(err, ErrInvalidCodec) {
		t.Fatalf("got %v", err)
	}
}

func TestRollbackRejected(t *testing.T) {
	a, b := twoClients(t)
	old := a.ExportJoinBlob()
	if _, err := a.Rotate(); err != nil {
		t.Fatal(err)
	}
	if err := b.SyncFromBlob(a.ExportJoinBlob()); err != nil {
		t.Fatal(err)
	}
	if err := b.SyncFromBlob(old); err == nil {
		t.Fatal("expected rollback rejection")
	}
}
