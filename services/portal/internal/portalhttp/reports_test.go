package portalhttp

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"vulnmanager/services/portal/internal/access"
	"vulnmanager/services/portal/internal/auth"
	"vulnmanager/services/portal/internal/reports"
)

func reportsRouter(t *testing.T, fake *fakeReports, roles map[string]access.Role) http.Handler {
	t.Helper()
	sessions := &fakeSessions{sessions: map[string]auth.Session{
		"good": {TenantID: "acme", UserID: uuid.New(), CSRFToken: "csrf-value"},
	}}
	guard := NewAuth(sessions, "portal_session", discardLogger())
	projectGuard := NewProjectGuard(access.NewChecker(&fakeRoles{roles: roles}), discardLogger())
	return Router(
		NewHandler(&fakeLogin{}, CookieSettings{Name: "portal_session"}, discardLogger()),
		NewProjects(&fakeProjects{}, discardLogger()),
		NewScans(&fakeScans{}, discardLogger()),
		NewFindings(&fakeFindings{}, discardLogger()),
		NewClusters(&fakeClusters{}, discardLogger()),
		NewReports(fake, discardLogger()),
		guard, projectGuard, discardLogger(),
	)
}

func TestRawFindingReturnsJSON(t *testing.T) {
	fake := &fakeReports{raw: []byte(`{"scanner":"trivy","results":[]}`)}
	h := reportsRouter(t, fake, map[string]access.Role{"shop": access.RoleMember})

	rec := serve(t, h, findingsRequest("/api/v1/projects/shop/findings/"+uuid.NewString()+"/raw"))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Fatalf("content type = %q", got)
	}
	if rec.Body.String() != `{"scanner":"trivy","results":[]}` {
		t.Fatalf("body = %s", rec.Body.String())
	}
}

func TestRawFindingMapsNotFound(t *testing.T) {
	h := reportsRouter(t, &fakeReports{err: reports.ErrNotFound}, map[string]access.Role{"shop": access.RoleMember})

	rec := serve(t, h, findingsRequest("/api/v1/projects/shop/findings/"+uuid.NewString()+"/raw"))

	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
}

func TestScanReportStreamsWithHeaders(t *testing.T) {
	fake := &fakeReports{report: reports.Report{
		Body:     io.NopCloser(strings.NewReader(`{"results":[]}`)),
		Size:     14,
		Filename: "trivy-scan-1.json",
	}}
	h := reportsRouter(t, fake, map[string]access.Role{"shop": access.RoleMember})

	rec := serve(t, h, findingsRequest("/api/v1/projects/shop/scans/"+uuid.NewString()+"/report"))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); got != "application/octet-stream" {
		t.Fatalf("content type = %q", got)
	}
	if got := rec.Header().Get("Content-Disposition"); got != `attachment; filename="trivy-scan-1.json"` {
		t.Fatalf("content disposition = %q", got)
	}
	if got := rec.Header().Get("Content-Length"); got != "14" {
		t.Fatalf("content length = %q", got)
	}
	if rec.Body.String() != `{"results":[]}` {
		t.Fatalf("body = %s", rec.Body.String())
	}
}

func TestScanReportMapsUnavailable(t *testing.T) {
	cases := map[error]string{
		reports.ErrUnavailable:          "report storage is unavailable",
		reports.ErrStorageNotConfigured: "report storage is not configured",
	}
	for domainErr, want := range cases {
		h := reportsRouter(t, &fakeReports{err: domainErr}, map[string]access.Role{"shop": access.RoleMember})
		rec := serve(t, h, findingsRequest("/api/v1/projects/shop/scans/"+uuid.NewString()+"/report"))
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("error %v: status = %d, want 503", domainErr, rec.Code)
		}
		var problem struct {
			Detail string `json:"detail"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil {
			t.Fatal(err)
		}
		if problem.Detail != want {
			t.Fatalf("error %v: detail = %q, want %q", domainErr, problem.Detail, want)
		}
	}
}

func TestReportsRequireProjectAccess(t *testing.T) {
	fake := &fakeReports{}
	h := reportsRouter(t, fake, map[string]access.Role{"other": access.RoleOwner})

	raw := serve(t, h, findingsRequest("/api/v1/projects/shop/findings/"+uuid.NewString()+"/raw"))
	if raw.Code != http.StatusForbidden {
		t.Fatalf("raw status = %d, want 403", raw.Code)
	}

	report := serve(t, h, findingsRequest("/api/v1/projects/shop/scans/"+uuid.NewString()+"/report"))
	if report.Code != http.StatusForbidden {
		t.Fatalf("report status = %d, want 403", report.Code)
	}
	if fake.called != "" {
		t.Fatalf("service must not be called for a foreign project")
	}
}

func TestReportsRequireSession(t *testing.T) {
	h := reportsRouter(t, &fakeReports{}, map[string]access.Role{"shop": access.RoleMember})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/projects/shop/scans/"+uuid.NewString()+"/report", nil)
	if rec := serve(t, h, req); rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}
