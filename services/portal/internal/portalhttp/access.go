package portalhttp

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"vulnmanager/services/portal/internal/access"
)

type grantKey struct{}

type ProjectGuard struct {
	checker *access.Checker
	log     *slog.Logger
}

func NewProjectGuard(checker *access.Checker, log *slog.Logger) *ProjectGuard {
	return &ProjectGuard{checker: checker, log: log}
}

func (g *ProjectGuard) Require(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		productID := r.PathValue("project_id")
		if productID == "" {
			if isProjectPath(r.URL.Path) {
				fail(w, g.log, badRequest("project_id is missing"))
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		sess, ok := sessionFrom(r.Context())
		if !ok {
			fail(w, g.log, unauthorized("session is not established"))
			return
		}
		grant, err := g.checker.Resolve(r.Context(), sess, productID)
		if errors.Is(err, access.ErrNoAccess) {
			fail(w, g.log, forbidden("user has no access to this project"))
			return
		}
		if err != nil {
			fail(w, g.log, internal("resolve project access", err))
			return
		}
		if isReportUpload(r) && !grant.UploadAllowed() {
			fail(w, g.log, forbidden("user cannot upload reports to this project"))
			return
		}
		if requiresOwner(r) && !grant.Role.CanManage() {
			fail(w, g.log, forbidden("only the project owner can change the project"))
			return
		}
		next.ServeHTTP(w, r.WithContext(withGrant(r.Context(), grant)))
	})
}

func requiresOwner(r *http.Request) bool {
	if isReportUpload(r) {
		return false
	}
	switch r.Method {
	case http.MethodPost, http.MethodPatch, http.MethodPut, http.MethodDelete:
		return true
	default:
		return false
	}
}

func isReportUpload(r *http.Request) bool {
	return r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/reports")
}

func isProjectPath(path string) bool {
	return strings.HasPrefix(path, "/api/v1/projects/")
}

func withGrant(ctx context.Context, grant access.Grant) context.Context {
	return context.WithValue(ctx, grantKey{}, grant)
}

func grantFrom(ctx context.Context) (access.Grant, bool) {
	grant, ok := ctx.Value(grantKey{}).(access.Grant)
	return grant, ok
}
