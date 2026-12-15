package main

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
)

const (
	maxArchive = 256 << 20
	maxXML     = 2 << 30
	stageBatch = 1000
)

var (
	bduPattern = regexp.MustCompile(`^BDU:[0-9]{4}-[0-9]{5}$`)
	cvePattern = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)
)

type card struct {
	ID       string   `json:"id"`
	CVEs     []string `json:"cves,omitempty"`
	Title    string   `json:"title,omitempty"`
	Severity string   `json:"severity,omitempty"`
	CVSS     []vector `json:"cvss,omitempty"`
}

type vector struct {
	Value string `xml:",chardata" json:"vector"`
	Score string `xml:"score,attr" json:"score,omitempty"`
}

type xmlCard struct {
	ID       string   `xml:"identifier"`
	Title    string   `xml:"name"`
	Severity string   `xml:"severity"`
	CVSS     []vector `xml:"cvss>vector"`
	IDs      []struct {
		Type  string `xml:"type,attr"`
		Value string `xml:",chardata"`
	} `xml:"identifiers>identifier"`
}

func parseCatalog(r io.Reader, emit func(card) error) (int, error) {
	dec := xml.NewDecoder(r)
	depth, count := 0, 0
	root := false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			if depth != 0 || !root || count == 0 {
				return count, errors.New("catalog is empty or incomplete")
			}
			return count, nil
		}
		if err != nil {
			return count, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if depth == 0 {
				if root {
					return count, errors.New("multiple XML roots in catalog")
				}
				root = true
			}
			if t.Name.Local != "vul" {
				depth++
				continue
			}
			var row xmlCard
			if err := dec.DecodeElement(&row, &t); err != nil {
				return count, err
			}
			id := strings.ToUpper(strings.TrimSpace(row.ID))
			if !bduPattern.MatchString(id) {
				return count, fmt.Errorf("invalid BDU identifier in entry %d", count+1)
			}
			record := card{ID: id, Title: row.Title, Severity: row.Severity, CVSS: row.CVSS}
			seen := map[string]bool{}
			for _, alias := range row.IDs {
				value := strings.ToUpper(strings.TrimSpace(alias.Value))
				if strings.EqualFold(alias.Type, "CVE") && cvePattern.MatchString(value) && !seen[value] {
					record.CVEs = append(record.CVEs, value)
					seen[value] = true
				}
			}
			sort.Strings(record.CVEs)
			if err := emit(record); err != nil {
				return count, err
			}
			count++
		case xml.EndElement:
			depth--
		}
	}
}

func download(ctx context.Context, client *http.Client, url string) (*os.File, int64, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, 0, "", err
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, 0, "", err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, 0, "", fmt.Errorf("catalog download: HTTP %d", res.StatusCode)
	}
	f, err := os.CreateTemp("", "vulnmanager-bdu-*.zip")
	if err != nil {
		return nil, 0, "", err
	}
	digest := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, digest), io.LimitReader(res.Body, maxArchive+1))
	if err != nil || n > maxArchive {
		removeTemp(f)
		if err != nil {
			return nil, 0, "", err
		}
		return nil, 0, "", errors.New("catalog archive exceeds size limit")
	}
	return f, n, "v1-" + hex.EncodeToString(digest.Sum(nil)), nil
}

func removeTemp(f *os.File) {
	_ = f.Close()
	_ = os.Remove(f.Name())
}

func catalogXML(r io.ReaderAt, size int64) (io.ReadCloser, error) {
	z, err := zip.NewReader(r, size)
	if err != nil {
		return nil, err
	}
	var entry *zip.File
	for _, f := range z.File {
		if !strings.EqualFold(path.Base(f.Name), "vulxml.xml") {
			continue
		}
		if entry != nil || f.UncompressedSize64 > maxXML || !f.Mode().IsRegular() {
			return nil, errors.New("invalid vulxml.xml archive entry")
		}
		entry = f
	}
	if entry == nil {
		return nil, errors.New("vulxml.xml is missing")
	}
	return entry.Open()
}

func stageCatalog(ctx context.Context, tx pgx.Tx, xmlReader io.Reader, minRecords int) error {
	rows := make([][]any, 0, stageBatch)
	flush := func() error {
		if len(rows) == 0 {
			return nil
		}
		_, err := tx.CopyFrom(ctx, pgx.Identifier{"bdu_stage"}, []string{"identifier", "bdu_id", "card"}, pgx.CopyFromRows(rows))
		rows = rows[:0]
		return err
	}
	count, err := parseCatalog(xmlReader, func(record card) error {
		data, err := json.Marshal(record)
		if err != nil {
			return err
		}
		rows = append(rows, []any{record.ID, record.ID, data})
		for _, alias := range record.CVEs {
			rows = append(rows, []any{alias, record.ID, data})
		}
		if len(rows) >= stageBatch {
			return flush()
		}
		return nil
	})
	if err != nil {
		return err
	}
	if count < minRecords {
		return fmt.Errorf("catalog has only %d entries, minimum %d", count, minRecords)
	}
	return flush()
}
