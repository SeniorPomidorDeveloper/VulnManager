package store

import (
	"bytes"
	"testing"

	"vulnmanager/services/processing/gen/db"
)

func TestToFindingPreservesRaw(t *testing.T) {
	raw := []byte(`{"message":{"arguments":["java/io/File.<init>(Ljava/lang/String;)V"]}}`)
	finding, err := toFinding(Run{}, db.ListRunFindingsRow{Kind: "sast", Raw: raw})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(finding.Raw, raw) {
		t.Fatalf("got raw %s, want %s", finding.Raw, raw)
	}
}
