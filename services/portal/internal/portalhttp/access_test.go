package portalhttp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"

	"vulnmanager/services/portal/internal/access"
	"vulnmanager/services/portal/internal/auth"
)

type fakeRoles struct {
	roles  map[string]access.Role
	upload map[string]bool
	users  map[uuid.UUID]bool
}

func (f *fakeRoles) ProjectRole(_ context.Context, _ string, productID string, userID uuid.UUID) (access.Membership, error) {
	if f.users != nil && !f.users[userID] {
		return access.Membership{}, nil
	}
	return access.Membership{Role: f.roles[productID], CanUploadReports: f.upload[productID]}, nil
}

func newProjectGuard(t *testing.T, roles ...map[string]access.Role) *ProjectGuard {
	t.Helper()
	granted := map[string]access.Role{}
	for _, set := range roles {
		for product, role := range set {
			granted[product] = role
		}
	}
	return NewProjectGuard(access.NewChecker(&fakeRoles{roles: granted}), discardLogger())
}

func TestProjectPageWithoutSessionIsUnauthorized(t *testing.T) {
	guard := NewProjectGuard(access.NewChecker(&fakeRoles{}), discardLogger())
	h := guard.Require(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("protected handler must not run")
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/v1/projects/shop/findings", nil)
	req.SetPathValue("project_id", "shop")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

func TestOutsiderIsForbidden(t *testing.T) {
	guard := newProjectGuard(t, map[string]access.Role{"other": access.RoleOwner})
	h := guard.Require(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("outsider must not reach the handler")
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/v1/projects/shop/findings", nil)
	req.SetPathValue("project_id", "shop")
	req = req.WithContext(withSession(req.Context(), auth.Session{TenantID: "acme", UserID: uuid.New()}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
}

func TestMemberCanReadProject(t *testing.T) {
	var got access.Grant
	guard := newProjectGuard(t, map[string]access.Role{"shop": access.RoleMember})
	h := guard.Require(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		grant, ok := grantFrom(r.Context())
		if !ok {
			t.Fatal("grant is missing in context")
		}
		got = grant
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/v1/projects/shop/findings", nil)
	req.SetPathValue("project_id", "shop")
	req = req.WithContext(withSession(req.Context(), auth.Session{TenantID: "acme", UserID: uuid.New()}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got.Role != access.RoleMember || got.ProductID != "shop" {
		t.Fatalf("unexpected grant: %+v", got)
	}
}

func TestOwnerCanReadProject(t *testing.T) {
	guard := newProjectGuard(t, map[string]access.Role{"shop": access.RoleOwner})
	h := guard.Require(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		grant, _ := grantFrom(r.Context())
		if grant.Role != access.RoleOwner {
			t.Fatalf("role = %v, want owner", grant.Role)
		}
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/v1/projects/shop/members", nil)
	req.SetPathValue("project_id", "shop")
	req = req.WithContext(withSession(req.Context(), auth.Session{TenantID: "acme", UserID: uuid.New()}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
}

func TestMemberCannotWriteProject(t *testing.T) {
	guard := newProjectGuard(t, map[string]access.Role{"shop": access.RoleMember})
	h := guard.Require(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("member must not modify project data")
	}))

	req := httptest.NewRequest(http.MethodPost, "/api/v1/projects/shop/members", nil)
	req.SetPathValue("project_id", "shop")
	req = req.WithContext(withSession(req.Context(), auth.Session{TenantID: "acme", UserID: uuid.New()}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
}

func TestOwnerCanWriteProject(t *testing.T) {
	guard := newProjectGuard(t, map[string]access.Role{"shop": access.RoleOwner})
	reached := false
	h := guard.Require(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/projects/shop/members/"+uuid.NewString(), nil)
	req.SetPathValue("project_id", "shop")
	req = req.WithContext(withSession(req.Context(), auth.Session{TenantID: "acme", UserID: uuid.New()}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if !reached {
		t.Fatalf("owner did not reach the handler: %d", rec.Code)
	}
}

func TestDisabledUserHasNoAccess(t *testing.T) {
	userID := uuid.New()
	guard := NewProjectGuard(access.NewChecker(&fakeRoles{
		roles: map[string]access.Role{"shop": access.RoleOwner},
		users: map[uuid.UUID]bool{},
	}), discardLogger())
	h := guard.Require(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("disabled user must not reach the handler")
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/v1/projects/shop/findings", nil)
	req.SetPathValue("project_id", "shop")
	req = req.WithContext(withSession(req.Context(), auth.Session{TenantID: "acme", UserID: userID}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
}

func TestNonProjectPathSkipsProjectGuard(t *testing.T) {
	guard := NewProjectGuard(access.NewChecker(&fakeRoles{}), discardLogger())
	reached := false
	h := guard.Require(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/me", nil))

	if !reached {
		t.Fatalf("non-project path must not require project access")
	}
}
