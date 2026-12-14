package portalhttp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

	"vulnmanager/services/portal/internal/access"
	"vulnmanager/services/portal/internal/auth"
	"vulnmanager/services/portal/internal/findings"
)

func findingsRouter(t *testing.T, fake *fakeFindings, roles map[string]access.Role) http.Handler {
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
		NewFindings(fake, discardLogger()),
		NewClusters(&fakeClusters{}, discardLogger()),
		NewReports(&fakeReports{}, discardLogger()),
		guard, projectGuard, discardLogger(),
	)
}

func findingsRequest(target string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	req.AddCookie(&http.Cookie{Name: "portal_session", Value: "good"})
	return req
}

func TestListFindingsReturnsPage(t *testing.T) {
	scanID := uuid.New()
	clusterID := uuid.New()
	ruleID := "rule-1"
	severityRaw := "HIGH"
	location := map[string]any{"uri": "src/app.go", "start_line": float64(10)}
	fake := &fakeFindings{page: findings.Page{
		Items: []findings.Finding{{
			ID:            uuid.New(),
			ScanID:        scanID,
			ToolFindingID: "tf-1",
			ContextID:     "main",
			Kind:          "sca",
			Title:         "CVE in package",
			Description:   "outdated",
			Severity:      "high",
			SeverityRaw:   severityRaw,
			RuleID:        &ruleID,
			VulnSource:    strPtr("CVE"),
			VulnID:        strPtr("CVE-2024-1000"),
			CWE:           []string{"CWE-79"},
			Component:     &findings.Component{PURL: "pkg:npm/x@1", Type: "npm", Name: "x", Version: "1"},
			Ratings:       []findings.Rating{{Source: "nvd", Scheme: "CVSSv3", Score: 7.5}},
			Location:      location,
			Tool:          "trivy",
			ToolVersion:   "0.50.0",
			DetectedAt:    time.Now(),
			AlgoVersion:   "v1",
			Diagnostics:   []map[string]any{{"code": "unknown_tool"}},
			ClusterID:     &clusterID,
		}},
		NextCursor: "next",
	}}
	h := findingsRouter(t, fake, map[string]access.Role{"shop": access.RoleMember})

	rec := serve(t, h, findingsRequest("/api/v1/projects/shop/findings"))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	var page struct {
		Items []struct {
			ScanID        string   `json:"scan_id"`
			Kind          string   `json:"kind"`
			Severity      string   `json:"severity"`
			Cwe           []string `json:"cwe"`
			Tool          string   `json:"tool"`
			ToolVersion   string   `json:"tool_version"`
			Vulnerability *struct {
				Source string `json:"source"`
				Value  string `json:"value"`
			} `json:"vulnerability"`
			Component *struct {
				Purl string `json:"purl"`
				Name string `json:"name"`
			} `json:"component"`
			Ratings []struct {
				Score float64 `json:"score"`
			} `json:"ratings"`
			Location    map[string]any   `json:"location"`
			ClusterID   *string          `json:"cluster_id"`
			Diagnostics []map[string]any `json:"diagnostics"`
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
	if item.ScanID != scanID.String() || item.Kind != "sca" || item.Severity != "high" {
		t.Fatalf("unexpected finding: %+v", item)
	}
	if item.Vulnerability == nil || item.Vulnerability.Value != "CVE-2024-1000" {
		t.Fatalf("vulnerability = %+v", item.Vulnerability)
	}
	if item.Component == nil || item.Component.Purl != "pkg:npm/x@1" {
		t.Fatalf("component = %+v", item.Component)
	}
	if len(item.Ratings) != 1 || item.Ratings[0].Score != 7.5 {
		t.Fatalf("ratings = %+v", item.Ratings)
	}
	if item.Location["uri"] != "src/app.go" {
		t.Fatalf("location = %+v", item.Location)
	}
	if item.ClusterID == nil || *item.ClusterID != clusterID.String() {
		t.Fatalf("cluster_id = %v", item.ClusterID)
	}
	if page.NextCursor == nil || *page.NextCursor != "next" {
		t.Fatalf("next_cursor = %v", page.NextCursor)
	}
}

func strPtr(value string) *string {
	return &value
}

func TestListFindingsPassesEveryFilter(t *testing.T) {
	scanID := uuid.New()
	fake := &fakeFindings{}
	h := findingsRouter(t, fake, map[string]access.Role{"shop": access.RoleMember})

	target := "/api/v1/projects/shop/findings?scan_id=" + scanID.String() +
		"&context=main&tool=trivy&kind=sca&severity=high&cwe=CWE-89&vulnerability_id=CVE-2024-1" +
		"&rule_id=rule-1&path=src/app.go&package_name=pkg&package_version=1.0&purl=pkg:npm/pkg@1.0" +
		"&cvss_min=7.5&cvss_max=9.0&detected_from=2024-01-01T00:00:00Z&detected_to=2024-02-01T00:00:00Z" +
		"&q=injection&sort=severity_desc"
	serve(t, h, findingsRequest(target))

	filter := fake.gotFilter
	if filter.ScanID == nil || *filter.ScanID != scanID {
		t.Fatalf("scan_id = %v", filter.ScanID)
	}
	if filter.Context != "main" || filter.Tool != "trivy" || filter.Kind != "sca" || filter.Severity != "high" {
		t.Fatalf("filters = %+v", filter)
	}
	if filter.CWE != "CWE-89" || filter.Vulnerability != "CVE-2024-1" || filter.RuleID != "rule-1" {
		t.Fatalf("filters = %+v", filter)
	}
	if filter.Path != "src/app.go" || filter.PackageName != "pkg" || filter.PackageVersion != "1.0" || filter.PURL != "pkg:npm/pkg@1.0" {
		t.Fatalf("filters = %+v", filter)
	}
	if filter.CVSSMin == nil || *filter.CVSSMin != 7.5 || filter.CVSSMax == nil || *filter.CVSSMax != 9.0 {
		t.Fatalf("cvss = %+v", filter)
	}
	if filter.DetectedFrom == nil || filter.DetectedTo == nil {
		t.Fatalf("detected range = %+v", filter)
	}
	if filter.Query != "injection" {
		t.Fatalf("query = %q", filter.Query)
	}
	if fake.gotSort != findings.SortSeverityDesc {
		t.Fatalf("sort = %q", fake.gotSort)
	}
}

func TestListFindingsPassesCursorAndLimit(t *testing.T) {
	fake := &fakeFindings{}
	h := findingsRouter(t, fake, map[string]access.Role{"shop": access.RoleMember})

	serve(t, h, findingsRequest("/api/v1/projects/shop/findings?limit=25&cursor=abc"))

	if fake.gotLimit != 25 || fake.gotCursor != "abc" {
		t.Fatalf("limit = %d, cursor = %q", fake.gotLimit, fake.gotCursor)
	}
}

func TestListFindingsMapsBadSortTo400(t *testing.T) {
	h := findingsRouter(t, &fakeFindings{err: findings.ErrInvalidFilter}, map[string]access.Role{"shop": access.RoleMember})

	rec := serve(t, h, findingsRequest("/api/v1/projects/shop/findings"))

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestListFindingsRequiresProjectAccess(t *testing.T) {
	fake := &fakeFindings{}
	h := findingsRouter(t, fake, map[string]access.Role{"other": access.RoleOwner})

	rec := serve(t, h, findingsRequest("/api/v1/projects/shop/findings"))

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	if fake.called != "" {
		t.Fatalf("service must not be called for a foreign project")
	}
}

func TestListFindingsRequiresSession(t *testing.T) {
	h := findingsRouter(t, &fakeFindings{}, map[string]access.Role{"shop": access.RoleMember})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/projects/shop/findings", nil)
	rec := serve(t, h, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

func TestListFindingsEmptyPage(t *testing.T) {
	h := findingsRouter(t, &fakeFindings{}, map[string]access.Role{"shop": access.RoleMember})

	rec := serve(t, h, findingsRequest("/api/v1/projects/shop/findings"))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var page struct {
		Items      []map[string]any `json:"items"`
		NextCursor *string          `json:"next_cursor"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 0 || page.NextCursor != nil {
		t.Fatalf("empty page = %s", rec.Body.String())
	}
}
