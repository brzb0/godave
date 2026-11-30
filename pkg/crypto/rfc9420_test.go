package crypto

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// OpenMLS key-schedule.json (https://github.com/openmls/openmls/blob/main/
// openmls/test_vectors/key-schedule.json) suite 2, epochs[0]: the exporter.label field is a
// JSON string holding ASCII hex, NOT decoded bytes (context/secret are hex
// of binary). Verified live against openmls derive_exported_secret, which
// passes &String(label) directly.
func TestMLSExporterRFC9420Suite2(t *testing.T) {
	exporterSecret := mustDecodeHex(t, "37b4777fbfa0bb7b83d5a4e52d1d249000564918b96436704595c36b57c1e366")
	label := "9ba13d54ecdec7cbefcb47b4268d7b1990fabc6d6e67681e167959389d84e4e4"
	ctx := mustDecodeHex(t, "884f1af892ab002f5be4c5d5081ade9e0e6418c6ea7a9a92e90534f19dcef785")
	want := mustDecodeHex(t, "fb21b093a965ca191ddc236dd38791d738d37818d8d3861020151dfdd8ee70b0")
	got, err := MLSExporter(exporterSecret, string(label), ctx, 32)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("MLS-Exporter mismatch:\ngot  %x\nwant %x", got, want)
	}
}
