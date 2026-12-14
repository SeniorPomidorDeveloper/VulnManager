package portalhttp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"vulnmanager/services/portal/internal/access"
	"vulnmanager/services/portal/internal/auth"
	"vulnmanager/services/portal/internal/projects"
)

func projectsRouter(t *testing.T, fake *fakeProjects, roles map[string]access.Role) http.Handler {
	t.Helper()
	sessions := &fakeSessions{sessions: map[string]auth.Session{
		"good": {TenantID: "acme", UserID: uuid.New(), CSRFToken: "csrf-value"},
	}}
	guard := NewAuth(sessions, "portal_session", discardLogger())
	handler := NewProjects(fake, discardLogger())
	projectGuard := NewProjectGuard(access.NewChecker(&fakeRoles{roles: roles}), discardLogger())
	return Router(NewHandler(&fakeLogin{}, CookieSettings{Name: "portal_session"}, discardLogger()), handler, NewScans(&fakeScans{}, discardLogger()), NewFindings(&fakeFindings{}, discardLogger()), NewClusters(&fakeClusters{}, discardLogger()), NewReports(&fakeReports{}, discardLogger()), guard, projectGuard, discardLogger())
}

func projectRequest(method, target, body string, csrf bool) *http.Request {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.AddCookie(&http.Cookie{Name: "portal_session", Value: "good"})
	if csrf {
		req.Header.Set("X-CSRF-Token", "csrf-value")
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	return req
}

func TestListProjectsReturnsPage(t *testing.T) {
	fake := &fakeProjects{page: projects.Page[projects.Project]{
		Items: []projects.Project{{
			ProductID: "shop",
			Name:      "Shop",
			Role:      projects.ProjectRoleOwner,
			Owner:     projects.Member{UserID: uuid.New(), DisplayName: "Owner", Email: "owner@example.test"},
		}},
		NextCursor: "next",
	}}
	h := projectsRouter(t, fake, nil)

	rec := serve(t, h, projectRequest(http.MethodGet, "/api/v1/projects", "", false))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	var page struct {
		Items      []map[string]any `json:"items"`
		NextCursor *string          `json:"next_cursor"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 1 || page.Items[0]["id"] != "shop" || page.NextCursor == nil || *page.NextCursor != "next" {
		t.Fatalf("unexpected page: %s", rec.Body.String())
	}
}

func TestCreateProjectRequiresCsrfHeader(t *testing.T) {
	fake := &fakeProjects{}
	h := projectsRouter(t, fake, nil)

	rec := serve(t, h, projectRequest(http.MethodPost, "/api/v1/projects", `{"id":"shop","name":"Shop"}`, false))

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400: the contract marks X-CSRF-Token as required", rec.Code)
	}
	if fake.called != "" {
		t.Fatalf("service must not be called without csrf")
	}
}

func TestCreateProjectRejectsWrongCsrf(t *testing.T) {
	fake := &fakeProjects{}
	h := projectsRouter(t, fake, nil)

	req := projectRequest(http.MethodPost, "/api/v1/projects", `{"id":"shop","name":"Shop"}`, false)
	req.Header.Set("X-CSRF-Token", "stale")
	rec := serve(t, h, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	if fake.called != "" {
		t.Fatalf("service must not be called with a stale csrf token")
	}
}

func TestCreateProjectPassesInput(t *testing.T) {
	owner := uuid.New()
	fake := &fakeProjects{project: projects.Project{ProductID: "shop", Name: "Shop", Role: projects.ProjectRoleOwner, Owner: projects.Member{UserID: owner, IsOwner: true}}}
	h := projectsRouter(t, fake, nil)

	rec := serve(t, h, projectRequest(http.MethodPost, "/api/v1/projects", `{"id":"shop","name":"Shop","description":"d"}`, true))

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	if fake.gotCreate.ProductID != "shop" || fake.gotCreate.Name != "Shop" || fake.gotCreate.Description != "d" {
		t.Fatalf("unexpected input: %+v", fake.gotCreate)
	}
	if loc := rec.Header().Get("Location"); loc != "/api/v1/projects/shop" {
		t.Fatalf("location = %q", loc)
	}
}

func TestCreateProjectMapsPermissionErrorTo403(t *testing.T) {
	h := projectsRouter(t, &fakeProjects{err: projects.ErrNoCreatePermission}, nil)

	rec := serve(t, h, projectRequest(http.MethodPost, "/api/v1/projects", `{"id":"shop","name":"Shop"}`, true))

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
}

func TestCreateProjectMapsConflictTo409(t *testing.T) {
	h := projectsRouter(t, &fakeProjects{err: projects.ErrProjectExists}, nil)

	rec := serve(t, h, projectRequest(http.MethodPost, "/api/v1/projects", `{"id":"shop","name":"Shop"}`, true))

	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409", rec.Code)
	}
}

func TestGetProjectMapsMissingTo404(t *testing.T) {
	h := projectsRouter(t, &fakeProjects{err: projects.ErrProjectNotFound}, map[string]access.Role{"shop": access.RoleMember})

	rec := serve(t, h, projectRequest(http.MethodGet, "/api/v1/projects/shop", "", false))

	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
}

func TestAddMemberRequiresCsrfAndOwner(t *testing.T) {
	fake := &fakeProjects{member: projects.Member{UserID: uuid.New(), Email: "member@example.test"}}
	memberRouter := projectsRouter(t, fake, map[string]access.Role{"shop": access.RoleMember})
	rec := serve(t, memberRouter, projectRequest(http.MethodPost, "/api/v1/projects/shop/members", `{"email":"member@example.test"}`, true))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("member add status = %d, want 403", rec.Code)
	}

	ownerRouter := projectsRouter(t, fake, map[string]access.Role{"shop": access.RoleOwner})
	rec = serve(t, ownerRouter, projectRequest(http.MethodPost, "/api/v1/projects/shop/members", `{"email":"member@example.test"}`, true))
	if rec.Code != http.StatusCreated {
		t.Fatalf("owner add status = %d: %s", rec.Code, rec.Body.String())
	}
	if fake.gotEmail != "member@example.test" {
		t.Fatalf("email = %q", fake.gotEmail)
	}
}

func TestAddMemberMapsUnknownEmailTo400(t *testing.T) {
	h := projectsRouter(t, &fakeProjects{err: projects.ErrMemberNotFound}, map[string]access.Role{"shop": access.RoleOwner})

	rec := serve(t, h, projectRequest(http.MethodPost, "/api/v1/projects/shop/members", `{"email":"ghost@example.test"}`, true))

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestRemoveMemberMapsOwnerConflict(t *testing.T) {
	h := projectsRouter(t, &fakeProjects{err: projects.ErrOwnerRemoval}, map[string]access.Role{"shop": access.RoleOwner})

	rec := serve(t, h, projectRequest(http.MethodDelete, "/api/v1/projects/shop/members/"+uuid.NewString(), "", true))

	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409", rec.Code)
	}
}

func TestRemoveMemberReturnsNoContent(t *testing.T) {
	fake := &fakeProjects{}
	target := uuid.New()
	h := projectsRouter(t, fake, map[string]access.Role{"shop": access.RoleOwner})

	rec := serve(t, h, projectRequest(http.MethodDelete, "/api/v1/projects/shop/members/"+target.String(), "", true))

	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	if fake.gotRemove != target {
		t.Fatalf("removed %v, want %v", fake.gotRemove, target)
	}
}

func TestListMembersReturnsOwnerAndMembers(t *testing.T) {
	fake := &fakeProjects{members: projects.Page[projects.Member]{
		Items: []projects.Member{
			{UserID: uuid.New(), DisplayName: "Owner", Email: "owner@example.test", IsOwner: true},
			{UserID: uuid.New(), DisplayName: "Member", Email: "member@example.test"},
		},
	}}
	h := projectsRouter(t, fake, map[string]access.Role{"shop": access.RoleMember})

	rec := serve(t, h, projectRequest(http.MethodGet, "/api/v1/projects/shop/members", "", false))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	var page struct {
		Items []struct {
			Role string `json:"role"`
		} `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 2 || page.Items[0].Role != "owner" || page.Items[1].Role != "member" {
		t.Fatalf("unexpected roles: %s", rec.Body.String())
	}
}

func TestSetMemberUploadPermission(t *testing.T) {
	fake := &fakeProjects{member: projects.Member{UserID: uuid.New(), Email: "member@example.test", CanUploadReports: true}}
	h := projectsRouter(t, fake, map[string]access.Role{"shop": access.RoleOwner})

	rec := serve(t, h, memberPatchRequest("/api/v1/projects/shop/members/"+fake.member.UserID.String(), `{"can_upload_reports":true}`))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	if fake.called != "set-upload" || !fake.gotAllowed {
		t.Fatalf("service called = %q, allowed = %v", fake.called, fake.gotAllowed)
	}
	var member struct {
		CanUploadReports bool `json:"can_upload_reports"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &member); err != nil {
		t.Fatal(err)
	}
	if !member.CanUploadReports {
		t.Fatalf("body = %s", rec.Body.String())
	}
}

func TestSetMemberUploadRequiresOwner(t *testing.T) {
	fake := &fakeProjects{}
	h := projectsRouter(t, fake, map[string]access.Role{"shop": access.RoleMember})

	rec := serve(t, h, memberPatchRequest("/api/v1/projects/shop/members/"+uuid.NewString(), `{"can_upload_reports":true}`))

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	if fake.called != "" {
		t.Fatalf("service must not be called by a member")
	}
}

func memberPatchRequest(target, body string) *http.Request {
	req := httptest.NewRequest(http.MethodPatch, target, strings.NewReader(body))
	req.AddCookie(&http.Cookie{Name: "portal_session", Value: "good"})
	req.Header.Set("X-CSRF-Token", "csrf-value")
	return req
}

func TestSetMemberUploadRequiresExplicitValue(t *testing.T) {
	fake := &fakeProjects{}
	h := projectsRouter(t, fake, map[string]access.Role{"shop": access.RoleOwner})

	rec := serve(t, h, memberPatchRequest("/api/v1/projects/shop/members/"+uuid.NewString(), `{}`))

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	if fake.called != "" {
		t.Fatalf("service must not be called without can_upload_reports")
	}
}
