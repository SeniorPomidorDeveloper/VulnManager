package portalhttp

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"vulnmanager/services/portal/internal/access"
	"vulnmanager/services/portal/internal/auth"
	"vulnmanager/services/portal/internal/clusters"
	"vulnmanager/services/portal/internal/findings"
)

func TestGetFindingReturnsCard(t *testing.T) {
	clusterID := uuid.New()
	ruleID := "rule-1"
	fake := &fakeFindings{finding: findings.Finding{
		ID:          uuid.New(),
		ScanID:      uuid.New(),
		ContextID:   "main",
		Kind:        "sca",
		Title:       "CVE in package",
		Description: "outdated",
		Severity:    "high",
		RuleID:      &ruleID,
		VulnSource:  strPtr("CVE"),
		VulnID:      strPtr("CVE-2024-1"),
		CWE:         []string{"CWE-79"},
		Component:   &findings.Component{PURL: "pkg:npm/x@1", Name: "x", Version: "1"},
		Ratings:     []findings.Rating{{Source: "nvd", Scheme: "CVSSv3", Score: 7.5}},
		Location:    map[string]any{"uri": "src/app.go"},
		Tool:        "trivy",
		ToolVersion: "0.50.0",
		DetectedAt:  time.Now(),
		AlgoVersion: "v1",
		Diagnostics: []map[string]any{{"code": "unknown_tool"}},
		ClusterID:   &clusterID,
	}}
	h := findingsRouter(t, fake, map[string]access.Role{"shop": access.RoleMember})

	rec := serve(t, h, findingsRequest("/api/v1/projects/shop/findings/"+fake.finding.ID.String()))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	var card struct {
		Description   string           `json:"description"`
		Severity      string           `json:"severity"`
		Cwe           []string         `json:"cwe"`
		ClusterID     *string          `json:"cluster_id"`
		Diagnostics   []map[string]any `json:"diagnostics"`
		Vulnerability *struct {
			Value string `json:"value"`
		} `json:"vulnerability"`
		Component *struct {
			Purl string `json:"purl"`
		} `json:"component"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &card); err != nil {
		t.Fatal(err)
	}
	if card.Description != "outdated" || card.Severity != "high" || len(card.Cwe) != 1 {
		t.Fatalf("unexpected card: %+v", card)
	}
	if card.ClusterID == nil || *card.ClusterID != clusterID.String() {
		t.Fatalf("cluster_id = %v", card.ClusterID)
	}
	if card.Vulnerability == nil || card.Vulnerability.Value != "CVE-2024-1" || card.Component == nil {
		t.Fatalf("unexpected card: %s", rec.Body.String())
	}
}

func TestGetFindingMapsNotFound(t *testing.T) {
	h := findingsRouter(t, &fakeFindings{err: findings.ErrNotFound}, map[string]access.Role{"shop": access.RoleMember})

	rec := serve(t, h, findingsRequest("/api/v1/projects/shop/findings/"+uuid.NewString()))

	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
}

func TestGetFindingRequiresProjectAccess(t *testing.T) {
	fake := &fakeFindings{}
	h := findingsRouter(t, fake, map[string]access.Role{"other": access.RoleOwner})

	rec := serve(t, h, findingsRequest("/api/v1/projects/shop/findings/"+uuid.NewString()))

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	if fake.called != "" {
		t.Fatalf("service must not be called for a foreign project")
	}
}

func TestGetClusterReturnsMembers(t *testing.T) {
	fake := &fakeClusters{cluster: clusters.Cluster{
		ID:          uuid.New(),
		AlgoVersion: "v1",
		CreatedAt:   time.Now(),
		Members: []clusters.Member{{
			FindingID:   uuid.New(),
			Confidence:  0.85,
			Reasons:     []map[string]any{{"kind": "same_cve"}},
			AlgoVersion: "v1",
			DecidedAt:   time.Now(),
			DecidedBy:   "algo",
		}},
		NextCursor: "next",
	}}
	h := findingsRouterWithClusters(t, &fakeFindings{}, fake, map[string]access.Role{"shop": access.RoleMember})

	rec := serve(t, h, findingsRequest("/api/v1/projects/shop/clusters/"+uuid.NewString()))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	var cluster struct {
		Members []struct {
			Confidence float64          `json:"confidence"`
			Reasons    []map[string]any `json:"reasons"`
			DecidedBy  string           `json:"decided_by"`
		} `json:"members"`
		NextCursor *string `json:"next_cursor"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &cluster); err != nil {
		t.Fatal(err)
	}
	if len(cluster.Members) != 1 || cluster.Members[0].Confidence != 0.85 {
		t.Fatalf("members = %+v", cluster.Members)
	}
	if len(cluster.Members[0].Reasons) != 1 || cluster.Members[0].Reasons[0]["kind"] != "same_cve" {
		t.Fatalf("reasons = %+v", cluster.Members[0].Reasons)
	}
	if cluster.Members[0].DecidedBy != "algo" || cluster.NextCursor == nil {
		t.Fatalf("cluster = %s", rec.Body.String())
	}
}

func TestGetClusterPassesCursorAndLimit(t *testing.T) {
	fake := &fakeClusters{}
	h := findingsRouterWithClusters(t, &fakeFindings{}, fake, map[string]access.Role{"shop": access.RoleMember})

	serve(t, h, findingsRequest("/api/v1/projects/shop/clusters/"+uuid.NewString()+"?limit=25&cursor=abc"))

	if fake.gotLimit != 25 || fake.gotCursor != "abc" {
		t.Fatalf("limit = %d, cursor = %q", fake.gotLimit, fake.gotCursor)
	}
}

func TestGetClusterMapsErrors(t *testing.T) {
	cases := map[error]int{
		clusters.ErrNotFound:      http.StatusNotFound,
		clusters.ErrInvalidCursor: http.StatusBadRequest,
	}
	for domainErr, want := range cases {
		fake := &fakeClusters{err: domainErr}
		h := findingsRouterWithClusters(t, &fakeFindings{}, fake, map[string]access.Role{"shop": access.RoleMember})
		rec := serve(t, h, findingsRequest("/api/v1/projects/shop/clusters/"+uuid.NewString()))
		if rec.Code != want {
			t.Fatalf("error %v: status = %d, want %d", domainErr, rec.Code, want)
		}
	}
}

func TestGetClusterRequiresProjectAccess(t *testing.T) {
	fake := &fakeClusters{}
	h := findingsRouterWithClusters(t, &fakeFindings{}, fake, map[string]access.Role{"other": access.RoleOwner})

	rec := serve(t, h, findingsRequest("/api/v1/projects/shop/clusters/"+uuid.NewString()))

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	if fake.called != "" {
		t.Fatalf("service must not be called for a foreign project")
	}
}

func findingsRouterWithClusters(t *testing.T, fake *fakeFindings, clusterFake *fakeClusters, roles map[string]access.Role) http.Handler {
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
		NewClusters(clusterFake, discardLogger()),
		NewReports(&fakeReports{}, discardLogger()),
		guard, projectGuard, discardLogger(),
	)
}

func TestGetFindingReturnsEnrichments(t *testing.T) {
	cves := []any{"CVE-2024-0001"}
	cvss := []any{map[string]any{"vector": "AV:N/AC:L", "score": "9.8"}}
	fake := &fakeFindings{finding: findings.Finding{
		ID:    uuid.New(),
		Title: "card",
		Enrichments: []findings.Enrichment{{
			Source:        "bdu",
			SourceVersion: "2024.11",
			LookupID:      "BDU:2024-00001",
			ObservedAt:    time.Now(),
			Matches: []map[string]any{{
				"id":       "BDU:2024-00001",
				"title":    "Уязвимость",
				"severity": "critical",
				"cves":     cves,
				"cvss":     cvss,
			}},
		}},
	}}
	h := findingsRouter(t, fake, map[string]access.Role{"shop": access.RoleMember})

	rec := serve(t, h, findingsRequest("/api/v1/projects/shop/findings/"+fake.finding.ID.String()))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	var card struct {
		Enrichments []struct {
			Source        string `json:"source"`
			SourceVersion string `json:"source_version"`
			LookupID      string `json:"lookup_id"`
			Matches       []struct {
				ID       string   `json:"id"`
				Title    string   `json:"title"`
				Severity string   `json:"severity"`
				Cves     []string `json:"cves"`
			} `json:"matches"`
		} `json:"enrichments"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &card); err != nil {
		t.Fatal(err)
	}
	if len(card.Enrichments) != 1 {
		t.Fatalf("enrichments = %s", rec.Body.String())
	}
	enrichment := card.Enrichments[0]
	if enrichment.Source != "bdu" || enrichment.SourceVersion != "2024.11" || enrichment.LookupID != "BDU:2024-00001" {
		t.Fatalf("enrichment = %+v", enrichment)
	}
	if len(enrichment.Matches) != 1 || enrichment.Matches[0].ID != "BDU:2024-00001" || enrichment.Matches[0].Severity != "critical" {
		t.Fatalf("matches = %+v", enrichment.Matches)
	}
	if len(enrichment.Matches[0].Cves) != 1 || enrichment.Matches[0].Cves[0] != "CVE-2024-0001" {
		t.Fatalf("cves = %+v", enrichment.Matches[0].Cves)
	}
}

func TestGetFindingWithoutEnrichmentsReturnsEmptyList(t *testing.T) {
	fake := &fakeFindings{finding: findings.Finding{ID: uuid.New(), Title: "card"}}
	h := findingsRouter(t, fake, map[string]access.Role{"shop": access.RoleMember})

	rec := serve(t, h, findingsRequest("/api/v1/projects/shop/findings/"+fake.finding.ID.String()))

	var card struct {
		Enrichments []map[string]any `json:"enrichments"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &card); err != nil {
		t.Fatal(err)
	}
	if card.Enrichments == nil || len(card.Enrichments) != 0 {
		t.Fatalf("enrichments = %s", rec.Body.String())
	}
}
