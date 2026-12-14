package portalhttp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	openapi_types "github.com/oapi-codegen/runtime/types"

	"vulnmanager/services/portal/internal/access"
	"vulnmanager/services/portal/internal/auth"
	"vulnmanager/services/portal/internal/scans"
)

type fakeScans struct {
	page      scans.Page
	scan      scans.Scan
	err       error
	gotFilter scans.Filter
	gotID     openapi_types.UUID
	called    string
}

func (f *fakeScans) List(_ context.Context, _ auth.Session, _ string, _ string, filter scans.Filter, _ int) (scans.Page, error) {
	f.called = "list"
	f.gotFilter = filter
	return f.page, f.err
}

func (f *fakeScans) Get(_ context.Context, _ auth.Session, _ string, id openapi_types.UUID) (scans.Scan, error) {
	f.called = "get"
	f.gotID = id
	return f.scan, f.err
}

func scansRouter(t *testing.T, fake *fakeScans, roles map[string]access.Role) http.Handler {
	t.Helper()
	sessions := &fakeSessions{sessions: map[string]auth.Session{
		"good": {TenantID: "acme", UserID: uuid.New(), CSRFToken: "csrf-value"},
	}}
	guard := NewAuth(sessions, "portal_session", discardLogger())
	projectGuard := NewProjectGuard(access.NewChecker(&fakeRoles{roles: roles}), discardLogger())
	return Router(
		NewHandler(&fakeLogin{}, CookieSettings{Name: "portal_session"}, discardLogger()),
		NewProjects(&fakeProjects{}, discardLogger()),
		NewScans(fake, discardLogger()),
		NewFindings(&fakeFindings{}, discardLogger()),
		NewClusters(&fakeClusters{}, discardLogger()),
		NewReports(&fakeReports{}, discardLogger()),
		guard, projectGuard, discardLogger(),
	)
}

func scanRequest(method, target string) *http.Request {
	req := httptest.NewRequest(method, target, nil)
	req.AddCookie(&http.Cookie{Name: "portal_session", Value: "good"})
	return req
}

func TestListScansReturnsPage(t *testing.T) {
	finished := time.Now()
	fake := &fakeScans{page: scans.Page{
		Items: []scans.Scan{{
			ID:               uuid.New(),
			ScannerScanID:    "scan-1",
			ContextID:        "main",
			Tool:             "trivy",
			Status:           scans.StatusCompleted,
			Completeness:     scans.CompletenessFull,
			ProcessingStatus: scans.ProcessingCompleted,
			StartedAt:        time.Now().Add(-time.Hour),
			FinishedAt:       &finished,
			FindingCount:     intPtr(12),
			Stats:            map[string]any{"findings": float64(12)},
		}},
		NextCursor: "next",
	}}
	h := scansRouter(t, fake, map[string]access.Role{"shop": access.RoleMember})

	rec := serve(t, h, scanRequest(http.MethodGet, "/api/v1/projects/shop/scans"))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	var page struct {
		Items []struct {
			ID               string `json:"id"`
			ScannerScanID    string `json:"scanner_scan_id"`
			Context          string `json:"context"`
			Tool             string `json:"tool"`
			Status           string `json:"status"`
			Completeness     string `json:"completeness"`
			ProcessingStatus string `json:"processing_status"`
			StartedAt        string `json:"started_at"`
			FinishedAt       string `json:"finished_at"`
			FindingCount     *int   `json:"finding_count"`
		} `json:"items"`
		NextCursor *string `json:"next_cursor"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 1 {
		t.Fatalf("items = %s", rec.Body.String())
	}
	item := page.Items[0]
	if item.Tool != "trivy" || item.Context != "main" || item.Status != "completed" ||
		item.Completeness != "full" || item.ProcessingStatus != "completed" {
		t.Fatalf("unexpected scan: %+v", item)
	}
	if item.FindingCount == nil || *item.FindingCount != 12 {
		t.Fatalf("finding_count = %v", item.FindingCount)
	}
	if page.NextCursor == nil || *page.NextCursor != "next" {
		t.Fatalf("next_cursor = %v", page.NextCursor)
	}
}

func TestListScansPassesFilter(t *testing.T) {
	fake := &fakeScans{}
	h := scansRouter(t, fake, map[string]access.Role{"shop": access.RoleMember})

	serve(t, h, scanRequest(http.MethodGet, "/api/v1/projects/shop/scans?tool=trivy&context=main&status=failed"))

	if fake.gotFilter.Tool != "trivy" || fake.gotFilter.Context != "main" || fake.gotFilter.Status != "failed" {
		t.Fatalf("filter = %+v", fake.gotFilter)
	}
}

func TestListScansMapsBadFilterTo400(t *testing.T) {
	h := scansRouter(t, &fakeScans{err: scans.ErrInvalidFilter}, map[string]access.Role{"shop": access.RoleMember})

	rec := serve(t, h, scanRequest(http.MethodGet, "/api/v1/projects/shop/scans"))

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestGetScanReturnsDetails(t *testing.T) {
	id := uuid.New()
	diagnostics := []scans.Diagnostic{{Level: "warn", Code: "unknown_tool", Message: "tool is unknown", Count: 4}}
	fake := &fakeScans{scan: scans.Scan{
		ID:               id,
		ScannerScanID:    "scan-1",
		ContextID:        "main",
		Tool:             "unknown",
		Status:           scans.StatusPartial,
		Completeness:     scans.CompletenessPartial,
		ProcessingStatus: scans.ProcessingPending,
		StartedAt:        time.Now(),
		FindingCount:     intPtr(4),
		Diagnostics:      diagnostics,
	}}
	h := scansRouter(t, fake, map[string]access.Role{"shop": access.RoleMember})

	rec := serve(t, h, scanRequest(http.MethodGet, "/api/v1/projects/shop/scans/"+id.String()))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	var scan struct {
		Status       string `json:"status"`
		Completeness string `json:"completeness"`
		Diagnostics  []struct {
			Level string `json:"level"`
			Code  string `json:"code"`
			Count int    `json:"count"`
		} `json:"diagnostics"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &scan); err != nil {
		t.Fatal(err)
	}
	if scan.Status != "partial" || scan.Completeness != "partial" {
		t.Fatalf("unexpected state: %+v", scan)
	}
	if len(scan.Diagnostics) != 1 || scan.Diagnostics[0].Code != "unknown_tool" || scan.Diagnostics[0].Count != 4 {
		t.Fatalf("diagnostics = %+v", scan.Diagnostics)
	}
	if fake.gotID != id {
		t.Fatalf("requested id = %v", fake.gotID)
	}
}

func TestGetScanMapsNotFoundTo404(t *testing.T) {
	h := scansRouter(t, &fakeScans{err: scans.ErrNotFound}, map[string]access.Role{"shop": access.RoleMember})

	rec := serve(t, h, scanRequest(http.MethodGet, "/api/v1/projects/shop/scans/"+uuid.NewString()))

	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
}

func TestScansRequireProjectAccess(t *testing.T) {
	h := scansRouter(t, &fakeScans{}, map[string]access.Role{"other": access.RoleOwner})

	rec := serve(t, h, scanRequest(http.MethodGet, "/api/v1/projects/shop/scans"))

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
}

func TestRunningScanHasNoFindingCount(t *testing.T) {
	fake := &fakeScans{scan: scans.Scan{
		ID:               uuid.New(),
		ScannerScanID:    "scan-2",
		ContextID:        "main",
		Tool:             "trivy",
		Status:           scans.StatusRunning,
		Completeness:     scans.CompletenessFull,
		ProcessingStatus: scans.ProcessingPending,
		StartedAt:        time.Now(),
	}}
	h := scansRouter(t, fake, map[string]access.Role{"shop": access.RoleMember})

	rec := serve(t, h, scanRequest(http.MethodGet, "/api/v1/projects/shop/scans/"+fake.scan.ID.String()))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	var scan struct {
		Status       string  `json:"status"`
		FinishedAt   *string `json:"finished_at"`
		FindingCount *int    `json:"finding_count"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &scan); err != nil {
		t.Fatal(err)
	}
	if scan.Status != "running" || scan.FinishedAt != nil || scan.FindingCount != nil {
		t.Fatalf("running scan must not expose finish time or finding count: %+v", scan)
	}
}

func intPtr(value int) *int {
	return &value
}
