package main

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
)

const fixture = `<vulnerabilities>
<vul><identifier>BDU:2024-00001</identifier><name>Test entry</name><severity>High</severity>
<cvss><vector score="7.5">test-vector</vector></cvss>
<identifiers><identifier type="CVE"> cve-2024-1234 </identifier>
<identifier type="CVE">CVE-2024-1234</identifier>
<identifier type="OTHER">CVE-2024-5678</identifier></identifiers></vul>
<vul><identifier>BDU:2024-00002</identifier><identifiers>
<identifier type="CVE">CVE-2024-1234</identifier></identifiers></vul>
<vul><identifier>BDU:2024-00003</identifier></vul>
</vulnerabilities>`

func zipFixture(t *testing.T, data string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	f, err := w.Create("vulxml.xml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte(data)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestCatalogKeepsExplicitAliasesAndBDUOnlyEntries(t *testing.T) {
	archive := zipFixture(t, fixture)
	reader, err := catalogXML(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	var records []card
	n, err := parseCatalog(reader, func(record card) error {
		records = append(records, record)
		return nil
	})
	if err != nil || n != 3 {
		t.Fatalf("parsed %d entries: %v", n, err)
	}
	if len(records[0].CVEs) != 1 || records[0].CVEs[0] != "CVE-2024-1234" ||
		len(records[1].CVEs) != 1 || len(records[2].CVEs) != 0 {
		t.Fatalf("unexpected alias mapping: %+v", records)
	}
	if len(records[0].CVSS) != 1 || records[0].CVSS[0].Score != "7.5" {
		t.Fatalf("unexpected CVSS: %+v", records[0])
	}
}

func TestCatalogRejectsInvalidOrTruncatedExport(t *testing.T) {
	for _, data := range []string{
		"<html></html>",
		strings.TrimSuffix(fixture, "</vulnerabilities>"),
		strings.Replace(fixture, "BDU:2024-00001", "invalid", 1),
	} {
		if _, err := parseCatalog(strings.NewReader(data), func(card) error { return nil }); err == nil {
			t.Fatal("broken export was accepted")
		}
	}
}
