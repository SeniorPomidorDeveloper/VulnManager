package scans

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"vulnmanager/services/portal/internal/auth"
)

type fakeStore struct {
	items       []Scan
	scan        Scan
	diagnostics []Diagnostic
	found       bool
	err         error
	diagErr     error
	gotFilter   Filter
	gotAfter    Cursor
	gotLimit    int
}

func (f *fakeStore) ListScans(_ context.Context, _, _ string, filter Filter, after Cursor, limit int) ([]Scan, error) {
	f.gotFilter = filter
	f.gotAfter = after
	f.gotLimit = limit
	return f.items, f.err
}

func (f *fakeStore) Scan(_ context.Context, _, _ string, _ uuid.UUID) (Scan, bool, error) {
	return f.scan, f.found, f.err
}

func (f *fakeStore) ScanDiagnostics(_ context.Context, _ string, _ uuid.UUID) ([]Diagnostic, error) {
	return f.diagnostics, f.diagErr
}

func session() auth.Session {
	return auth.Session{TenantID: "acme", UserID: uuid.New()}
}

func TestListPaginates(t *testing.T) {
	first := Scan{ID: uuid.New(), StartedAt: time.Now()}
	second := Scan{ID: uuid.New(), StartedAt: time.Now().Add(-time.Minute)}
	third := Scan{ID: uuid.New(), StartedAt: time.Now().Add(-2 * time.Minute)}
	store := &fakeStore{items: []Scan{first, second, third}}

	page, err := New(store).List(context.Background(), session(), "shop", "", Filter{}, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 2 || page.NextCursor == "" {
		t.Fatalf("page = %+v", page)
	}
	if store.gotLimit != 3 {
		t.Fatalf("store limit = %d, want limit+1", store.gotLimit)
	}

	after, err := DecodeCursor(page.NextCursor)
	if err != nil {
		t.Fatal(err)
	}
	if after.ID != second.ID || !after.StartedAt.Equal(second.StartedAt) {
		t.Fatalf("cursor = %+v, want last item of the page", after)
	}
}

func TestListPassesFilter(t *testing.T) {
	store := &fakeStore{}
	filter := Filter{Tool: "trivy", Context: "main", Status: "completed"}

	if _, err := New(store).List(context.Background(), session(), "shop", "", filter, 10); err != nil {
		t.Fatal(err)
	}
	if store.gotFilter != filter {
		t.Fatalf("filter = %+v", store.gotFilter)
	}
}

func TestListRejectsUnknownStatus(t *testing.T) {
	_, err := New(&fakeStore{}).List(context.Background(), session(), "shop", "", Filter{Status: "broken"}, 10)

	if !errors.Is(err, ErrInvalidFilter) {
		t.Fatalf("error = %v, want ErrInvalidFilter", err)
	}
}

func TestListRejectsBrokenCursor(t *testing.T) {
	_, err := New(&fakeStore{}).List(context.Background(), session(), "shop", "!!!", Filter{}, 10)

	if !errors.Is(err, ErrInvalidCursor) {
		t.Fatalf("error = %v, want ErrInvalidCursor", err)
	}
}

func TestCursorRoundTrip(t *testing.T) {
	scan := Scan{ID: uuid.New(), StartedAt: time.Now().UTC().Truncate(time.Nanosecond)}

	cursor, err := DecodeCursor(EncodeCursor(scan))
	if err != nil {
		t.Fatal(err)
	}
	if cursor.ID != scan.ID || !cursor.StartedAt.Equal(scan.StartedAt) {
		t.Fatalf("cursor = %+v", cursor)
	}
}

func TestGetReturnsNotFound(t *testing.T) {
	store := &fakeStore{found: false}

	_, err := New(store).Get(context.Background(), session(), "shop", uuid.New())

	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("error = %v, want ErrNotFound", err)
	}
}

func TestGetIncludesFindingDiagnostics(t *testing.T) {
	store := &fakeStore{
		found: true,
		scan:  Scan{ID: uuid.New(), Stats: map[string]any{}},
		diagnostics: []Diagnostic{
			{Level: "warn", Code: "unknown_tool", Message: "tool is unknown", Count: 3},
		},
	}

	scan, err := New(store).Get(context.Background(), session(), "shop", uuid.New())
	if err != nil {
		t.Fatal(err)
	}
	if len(scan.Diagnostics) != 1 || scan.Diagnostics[0].Code != "unknown_tool" || scan.Diagnostics[0].Count != 3 {
		t.Fatalf("diagnostics = %+v", scan.Diagnostics)
	}
}

func TestGetAddsRunFailureDiagnostic(t *testing.T) {
	store := &fakeStore{
		found: true,
		scan: Scan{
			ID:     uuid.New(),
			Status: StatusFailed,
			Stats:  map[string]any{"error": "cannot parse report"},
		},
	}

	scan, err := New(store).Get(context.Background(), session(), "shop", uuid.New())
	if err != nil {
		t.Fatal(err)
	}
	if len(scan.Diagnostics) != 1 {
		t.Fatalf("diagnostics = %+v", scan.Diagnostics)
	}
	first := scan.Diagnostics[0]
	if first.Level != "error" || first.Code != "run_failed" || first.Message != "cannot parse report" || first.Count != 1 {
		t.Fatalf("run failure diagnostic = %+v", first)
	}
}

func TestGetKeepsRunFailureFirst(t *testing.T) {
	store := &fakeStore{
		found: true,
		scan: Scan{
			ID:     uuid.New(),
			Status: StatusPartial,
			Stats:  map[string]any{"error": "partial report"},
		},
		diagnostics: []Diagnostic{{Level: "warn", Code: "unknown_tool", Message: "tool is unknown", Count: 1}},
	}

	scan, err := New(store).Get(context.Background(), session(), "shop", uuid.New())
	if err != nil {
		t.Fatal(err)
	}
	if len(scan.Diagnostics) != 2 || scan.Diagnostics[0].Code != "run_failed" {
		t.Fatalf("diagnostics = %+v", scan.Diagnostics)
	}
}

func TestGetPropagatesStorageErrors(t *testing.T) {
	boom := errors.New("db down")
	_, err := New(&fakeStore{found: true, err: boom}).Get(context.Background(), session(), "shop", uuid.New())

	if !errors.Is(err, boom) {
		t.Fatalf("error = %v, want wrapped %v", err, boom)
	}
	if errors.Is(err, ErrNotFound) {
		t.Fatalf("storage failure must not look like not found")
	}
}

func TestInProgressState(t *testing.T) {
	if !(Scan{Status: StatusRunning}).InProgress() {
		t.Fatalf("running scan must be in progress")
	}
	if (Scan{Status: StatusCompleted}).InProgress() {
		t.Fatalf("completed scan must not be in progress")
	}
}
