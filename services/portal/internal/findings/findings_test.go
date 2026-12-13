package findings

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"vulnmanager/services/portal/internal/auth"
)

type fakeStore struct {
	ids        []uuid.UUID
	findings   []Finding
	err        error
	fetchErr   error
	gotFilter  Filter
	gotSort    Sort
	gotAfter   Cursor
	gotLimit   int
	fetchedIDs []uuid.UUID
}

func (f *fakeStore) ListFindingIDs(_ context.Context, _, _ string, filter Filter, sort Sort, after Cursor, limit int) ([]uuid.UUID, error) {
	f.gotFilter = filter
	f.gotSort = sort
	f.gotAfter = after
	f.gotLimit = limit
	return f.ids, f.err
}

func (f *fakeStore) FindingsByIDs(_ context.Context, _, _ string, ids []uuid.UUID) ([]Finding, error) {
	f.fetchedIDs = ids
	return f.findings, f.fetchErr
}

func session() auth.Session {
	return auth.Session{TenantID: "acme", UserID: uuid.New()}
}

func findingAt(id uuid.UUID, detectedAt time.Time) Finding {
	return Finding{ID: id, DetectedAt: detectedAt}
}

func TestListPaginatesAndEncodesCursor(t *testing.T) {
	now := time.Now().UTC()
	first := findingAt(uuid.New(), now)
	second := findingAt(uuid.New(), now.Add(-time.Minute))
	third := findingAt(uuid.New(), now.Add(-2*time.Minute))
	store := &fakeStore{
		ids:      []uuid.UUID{first.ID, second.ID, third.ID},
		findings: []Finding{third, first, second},
	}

	page, err := New(store).List(context.Background(), session(), "shop", Filter{}, SortDetectedDesc, "", 2)
	if err != nil {
		t.Fatal(err)
	}
	if store.gotLimit != 3 {
		t.Fatalf("store limit = %d, want limit+1", store.gotLimit)
	}
	if len(page.Items) != 2 || page.Items[0].ID != first.ID || page.Items[1].ID != second.ID {
		t.Fatalf("items are not ordered by the id page: %+v", page.Items)
	}
	if page.NextCursor == "" {
		t.Fatalf("cursor must point to the next page")
	}

	cursor, err := DecodeCursor(page.NextCursor, SortDetectedDesc)
	if err != nil {
		t.Fatal(err)
	}
	if cursor.ID != sourceID(page.Items[1]) {
		t.Fatalf("cursor id = %v", cursor.ID)
	}
}

func sourceID(finding Finding) uuid.UUID {
	return finding.ID
}

func TestListWithoutItemsSkipsFetch(t *testing.T) {
	store := &fakeStore{}

	page, err := New(store).List(context.Background(), session(), "shop", Filter{}, SortDetectedDesc, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 0 || store.fetchedIDs != nil {
		t.Fatalf("empty page must not fetch rows: %+v", page)
	}
}

func TestListPassesFilters(t *testing.T) {
	store := &fakeStore{}
	filter := Filter{Tool: "trivy", Context: "main", Kind: "sca", Severity: "high", CWE: "CWE-89", RuleID: "r-1"}

	if _, err := New(store).List(context.Background(), session(), "shop", filter, SortDetectedDesc, "", 10); err != nil {
		t.Fatal(err)
	}
	if store.gotFilter != filter {
		t.Fatalf("filter = %+v", store.gotFilter)
	}
}

func TestListRejectsInvalidFilters(t *testing.T) {
	cvssLow := 1.0
	cvssHigh := 9.0
	from := time.Now()
	to := from.Add(-time.Hour)

	cases := map[string]Filter{
		"unknown kind":      {Kind: "binary"},
		"unknown severity":  {Severity: "urgent"},
		"cvss out of range": {CVSSMin: &cvssHigh, CVSSMax: func() *float64 { v := 11.0; return &v }()},
		"cvss min over max": {CVSSMin: func() *float64 { return &cvssHigh }(), CVSSMax: func() *float64 { return &cvssLow }()},
		"detected range":    {DetectedFrom: &from, DetectedTo: &to},
		"query too long":    {Query: string(make([]byte, maxQueryLength+1))},
	}
	for name, filter := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := New(&fakeStore{}).List(context.Background(), session(), "shop", filter, SortDetectedDesc, "", 10)
			if !errors.Is(err, ErrInvalidFilter) {
				t.Fatalf("error = %v, want ErrInvalidFilter", err)
			}
		})
	}
}

func TestListRejectsCursorOfAnotherSort(t *testing.T) {
	store := &fakeStore{}
	cursor := EncodeCursor(SortDetectedDesc, findingAt(uuid.New(), time.Now()))

	_, err := New(store).List(context.Background(), session(), "shop", Filter{}, SortSeverityDesc, cursor, 10)

	if !errors.Is(err, ErrInvalidCursor) {
		t.Fatalf("error = %v, want ErrInvalidCursor", err)
	}
}

func TestCursorRoundTripBothSorts(t *testing.T) {
	id := uuid.New()
	detected := time.Now().UTC().Truncate(time.Nanosecond)
	finding := Finding{ID: id, DetectedAt: detected, Severity: "high"}

	for _, sort := range []Sort{SortDetectedAsc, SortDetectedDesc} {
		cursor, err := DecodeCursor(EncodeCursor(sort, finding), sort)
		if err != nil {
			t.Fatal(err)
		}
		if cursor.ID != id || !cursor.DetectedAt.Equal(detected) {
			t.Fatalf("%s cursor = %+v", sort, cursor)
		}
	}

	for _, sort := range []Sort{SortSeverityAsc, SortSeverityDesc} {
		cursor, err := DecodeCursor(EncodeCursor(sort, finding), sort)
		if err != nil {
			t.Fatal(err)
		}
		if cursor.ID != id || cursor.SeverityRank != 5 {
			t.Fatalf("%s cursor = %+v", sort, cursor)
		}
	}
}

func TestCursorSeparatorSurvivesTimestamps(t *testing.T) {
	finding := findingAt(uuid.New(), time.Date(2024, 5, 6, 7, 8, 9, 123456789, time.UTC))

	cursor, err := DecodeCursor(EncodeCursor(SortDetectedDesc, finding), SortDetectedDesc)
	if err != nil {
		t.Fatalf("timestamp must not break the cursor: %v", err)
	}
	if !cursor.DetectedAt.Equal(finding.DetectedAt) {
		t.Fatalf("detected_at = %v", cursor.DetectedAt)
	}
}

func TestDecodeCursorRejectsGarbage(t *testing.T) {
	cases := []string{"!!!", "Zm9v", "ZnxkfHg", "ZnxkfDIwMjQtMDEtMDFUMDA6MDA6MDBafG5vdC1hLXV1aWQ"}
	for _, raw := range cases {
		if _, err := DecodeCursor(raw, SortDetectedDesc); !errors.Is(err, ErrInvalidCursor) {
			t.Fatalf("cursor %q: error = %v", raw, err)
		}
	}
}

func TestParseSort(t *testing.T) {
	if sort, err := ParseSort(""); err != nil || sort != SortDetectedDesc {
		t.Fatalf("default sort = %q, %v", sort, err)
	}
	for _, raw := range []string{"detected_at_asc", "detected_at_desc", "severity_asc", "severity_desc"} {
		if _, err := ParseSort(raw); err != nil {
			t.Fatalf("sort %q: %v", raw, err)
		}
	}
	if _, err := ParseSort("created_at"); !errors.Is(err, ErrInvalidFilter) {
		t.Fatalf("unknown sort must be rejected")
	}
}

func TestListPropagatesStorageErrors(t *testing.T) {
	listErr := errors.New("db down")
	_, err := New(&fakeStore{err: listErr}).List(context.Background(), session(), "shop", Filter{}, SortDetectedDesc, "", 10)
	if !errors.Is(err, listErr) {
		t.Fatalf("error = %v", err)
	}

	fetchErr := errors.New("db down again")
	store := &fakeStore{ids: []uuid.UUID{uuid.New()}, fetchErr: fetchErr}
	_, err = New(store).List(context.Background(), session(), "shop", Filter{}, SortDetectedDesc, "", 10)
	if !errors.Is(err, fetchErr) {
		t.Fatalf("error = %v", err)
	}
}

func TestListDropsMissingFindings(t *testing.T) {
	id := uuid.New()
	store := &fakeStore{ids: []uuid.UUID{id}, findings: nil}

	page, err := New(store).List(context.Background(), session(), "shop", Filter{}, SortDetectedDesc, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 0 || page.NextCursor != "" {
		t.Fatalf("missing finding must be dropped: %+v", page)
	}
}

func TestSeverityRank(t *testing.T) {
	ranks := map[string]int16{"info": 1, "unknown": 2, "low": 3, "medium": 4, "high": 5, "critical": 6, "other": 0}
	for severity, want := range ranks {
		if got := SeverityRank(severity); got != want {
			t.Fatalf("SeverityRank(%q) = %d, want %d", severity, got, want)
		}
	}
}

func TestGetReturnsFinding(t *testing.T) {
	id := uuid.New()
	clusterID := uuid.New()
	store := &fakeStore{
		ids:      []uuid.UUID{id},
		findings: []Finding{{ID: id, ClusterID: &clusterID, Title: "card"}},
	}

	finding, err := New(store).Get(context.Background(), session(), "shop", id)
	if err != nil {
		t.Fatal(err)
	}
	if finding.ID != id || finding.ClusterID == nil || *finding.ClusterID != clusterID {
		t.Fatalf("finding = %+v", finding)
	}
}

func TestGetScopesByProduct(t *testing.T) {
	store := &fakeStore{}
	if _, err := New(store).Get(context.Background(), session(), "shop", uuid.New()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("error = %v, want ErrNotFound", err)
	}
	if store.fetchedIDs == nil || len(store.fetchedIDs) != 1 {
		t.Fatalf("store must be asked for exactly one finding: %+v", store.fetchedIDs)
	}
}

func TestGetPropagatesStorageError(t *testing.T) {
	boom := errors.New("db down")
	_, err := New(&fakeStore{fetchErr: boom}).Get(context.Background(), session(), "shop", uuid.New())

	if !errors.Is(err, boom) {
		t.Fatalf("error = %v", err)
	}
	if errors.Is(err, ErrNotFound) {
		t.Fatalf("storage failure must not look like not found")
	}
}
