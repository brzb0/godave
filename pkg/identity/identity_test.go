package identity

import "testing"

func TestCredentialVectors(t *testing.T) {
	be := CredentialIdentityBE(1090123456789012345)
	if len(be) != 8 {
		t.Fatal("be len")
	}
	le := ExporterContextLE(1090123456789012345)
	if len(le) != 8 || le == be {
		t.Fatal("le must differ in byte order")
	}
	c, err := DisplayableCode(make([]byte, 32), 30, 5)
	if err != nil || len(c) == 0 {
		t.Fatalf("code %v %q", err, c)
	}
}
