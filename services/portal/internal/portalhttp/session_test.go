package portalhttp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

	"vulnmanager/services/portal/gen/api"
	"vulnmanager/services/portal/internal/access"
	"vulnmanager/services/portal/internal/auth"
	"vulnmanager/services/portal/internal/session"
)

type fakeLogin struct {
	start      session.LoginStart
	startErr   error
	result     session.LoginResult
	compErr    error
	logoutErr  error
	gotCode    string
	gotState   string
	gotBinding string
}

func (f *fakeLogin) Begin(context.Context) (session.LoginStart, error) {
	return f.start, f.startErr
}

func (f *fakeLogin) Complete(_ context.Context, code, state, binding string) (session.LoginResult, error) {
	f.gotCode, f.gotState, f.gotBinding = code, state, binding
	return f.result, f.compErr
}

func (f *fakeLogin) Logout(context.Context, string) error { return f.logoutErr }

type fakeSessions struct {
	sessions map[string]auth.Session
	err      error
}

func (f *fakeSessions) Authenticate(_ context.Context, token string) (auth.Session, error) {
	if f.err != nil {
		return auth.Session{}, f.err
	}
	sess, ok := f.sessions[token]
	if !ok {
		return auth.Session{}, session.ErrNoSession
	}
	return sess, nil
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func newRouterWithProjects(t *testing.T, login *fakeLogin, sessions *fakeSessions, cookie string, roles map[string]access.Role) http.Handler {
	t.Helper()
	guard := NewAuth(sessions, cookie, discardLogger())
	handler := NewHandler(login, CookieSettings{Name: cookie, LoginName: cookie + "_login", TTL: time.Minute, LoginTTL: 10 * time.Minute}, discardLogger())
	projects := NewProjectGuard(access.NewChecker(&fakeRoles{roles: roles}), discardLogger())
	return Router(handler, NewProjects(&fakeProjects{}, discardLogger()), NewScans(&fakeScans{}, discardLogger()), NewFindings(&fakeFindings{}, discardLogger()), NewClusters(&fakeClusters{}, discardLogger()), NewReports(&fakeReports{}, discardLogger()), guard, projects, discardLogger())
}

func newRouter(t *testing.T, login *fakeLogin, sessions *fakeSessions, cookie string) http.Handler {
	t.Helper()
	guard := NewAuth(sessions, cookie, discardLogger())
	handler := NewHandler(login, CookieSettings{Name: cookie, LoginName: cookie + "_login", TTL: time.Minute, LoginTTL: 10 * time.Minute}, discardLogger())
	return Router(handler, NewProjects(&fakeProjects{}, discardLogger()), NewScans(&fakeScans{}, discardLogger()), NewFindings(&fakeFindings{}, discardLogger()), NewClusters(&fakeClusters{}, discardLogger()), NewReports(&fakeReports{}, discardLogger()), guard, newProjectGuard(t), discardLogger())
}

func TestProjectRoutesGoThroughAccessGuard(t *testing.T) {
	userID := uuid.New()
	sessions := &fakeSessions{sessions: map[string]auth.Session{
		"good": {TenantID: "acme", UserID: userID, CSRFToken: "csrf-value"},
	}}
	h := newRouterWithProjects(t, &fakeLogin{}, sessions, "portal_session", map[string]access.Role{"shop": access.RoleMember})

	allowed := httptest.NewRequest(http.MethodGet, "/api/v1/projects/shop/findings", nil)
	allowed.AddCookie(&http.Cookie{Name: "portal_session", Value: "good"})
	if rec := serve(t, h, allowed); rec.Code != http.StatusOK {
		t.Fatalf("member on own project = %d, want 200 from the findings handler", rec.Code)
	}

	denied := httptest.NewRequest(http.MethodGet, "/api/v1/projects/other/findings", nil)
	denied.AddCookie(&http.Cookie{Name: "portal_session", Value: "good"})
	if rec := serve(t, h, denied); rec.Code != http.StatusForbidden {
		t.Fatalf("member on foreign project = %d, want 403", rec.Code)
	}
}

func serve(t *testing.T, h http.Handler, req *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestLoginRedirectsToProvider(t *testing.T) {
	h := newRouter(t, &fakeLogin{start: session.LoginStart{URL: "https://id.example/auth", State: "s", Binding: "bind"}}, &fakeSessions{}, "portal_session")

	rec := serve(t, h, httptest.NewRequest(http.MethodGet, "/api/v1/session/login", nil))

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	if got := rec.Header().Get("Location"); got != "https://id.example/auth" {
		t.Fatalf("location = %q", got)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "portal_session_login" || cookies[0].Value != "bind" {
		t.Fatalf("attempt cookie = %+v", cookies)
	}
	if !cookies[0].HttpOnly || cookies[0].Path != "/api/v1/session" {
		t.Fatalf("attempt cookie must be HttpOnly and scoped to the session path: %+v", cookies[0])
	}
}

func TestCallbackSetsCookieAndRedirects(t *testing.T) {
	login := &fakeLogin{result: session.LoginResult{
		Token:   "token-value",
		Session: auth.Session{UserID: uuid.New(), ExpiresAt: time.Now().Add(time.Hour)},
	}}
	h := newRouter(t, login, &fakeSessions{}, "portal_session")

	req := httptest.NewRequest(http.MethodGet, "/api/v1/session/callback?code=abc&state=st", nil)
	req.AddCookie(&http.Cookie{Name: "portal_session_login", Value: "bind"})

	rec := serve(t, h, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	if login.gotCode != "abc" || login.gotState != "st" || login.gotBinding != "bind" {
		t.Fatalf("callback received code=%q state=%q binding=%q", login.gotCode, login.gotState, login.gotBinding)
	}
	var sessionCookie *http.Cookie
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == "portal_session" {
			sessionCookie = cookie
		}
		if cookie.Name == "portal_session_login" && cookie.Value != "" {
			t.Fatalf("attempt cookie must be cleared: %+v", cookie)
		}
	}
	if sessionCookie == nil || sessionCookie.Value != "token-value" {
		t.Fatalf("session cookie = %+v", sessionCookie)
	}
	if !sessionCookie.HttpOnly {
		t.Fatalf("session cookie must be HttpOnly")
	}
}

func TestCallbackReportsProviderError(t *testing.T) {
	h := newRouter(t, &fakeLogin{}, &fakeSessions{}, "portal_session")

	req := httptest.NewRequest(http.MethodGet, "/api/v1/session/callback?state=st&error=access_denied", nil)
	req.AddCookie(&http.Cookie{Name: "portal_session_login", Value: "bind"})
	rec := serve(t, h, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestCallbackRejectsUnknownState(t *testing.T) {
	login := &fakeLogin{compErr: session.ErrInvalidState}
	h := newRouter(t, login, &fakeSessions{}, "portal_session")

	req := httptest.NewRequest(http.MethodGet, "/api/v1/session/callback?code=abc&state=st", nil)
	req.AddCookie(&http.Cookie{Name: "portal_session_login", Value: "bind"})
	rec := serve(t, h, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestCallbackWithoutAttemptCookieCreatesNoSession(t *testing.T) {
	login := &fakeLogin{result: session.LoginResult{
		Token:   "token-value",
		Session: auth.Session{UserID: uuid.New(), ExpiresAt: time.Now().Add(time.Hour)},
	}}
	h := newRouter(t, login, &fakeSessions{}, "portal_session")

	rec := serve(t, h, httptest.NewRequest(http.MethodGet, "/api/v1/session/callback?code=abc&state=st", nil))

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	if login.gotCode != "" {
		t.Fatalf("login must not be completed without the attempt cookie")
	}
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == "portal_session" && cookie.Value != "" {
			t.Fatalf("session cookie must not be set: %+v", cookie)
		}
	}
}

func TestCallbackWithForeignAttemptCookieCreatesNoSession(t *testing.T) {
	login := &fakeLogin{compErr: session.ErrInvalidState}
	h := newRouter(t, login, &fakeSessions{}, "portal_session")

	req := httptest.NewRequest(http.MethodGet, "/api/v1/session/callback?code=abc&state=st", nil)
	req.AddCookie(&http.Cookie{Name: "portal_session_login", Value: "another-browser"})
	rec := serve(t, h, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == "portal_session" && cookie.Value != "" {
			t.Fatalf("session cookie must not be set: %+v", cookie)
		}
	}
}

func TestProtectedEndpointRequiresSession(t *testing.T) {
	h := newRouter(t, &fakeLogin{}, &fakeSessions{}, "portal_session")

	rec := serve(t, h, httptest.NewRequest(http.MethodGet, "/api/v1/me", nil))

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

func TestCurrentUserReturnsProfile(t *testing.T) {
	userID := uuid.New()
	sessions := &fakeSessions{sessions: map[string]auth.Session{
		"good": {
			UserID:            userID,
			DisplayName:       "Alice",
			Email:             "alice@example.test",
			CanCreateProjects: true,
			CSRFToken:         "csrf-value",
		},
	}}
	h := newRouter(t, &fakeLogin{}, sessions, "portal_session")

	req := httptest.NewRequest(http.MethodGet, "/api/v1/me", nil)
	req.AddCookie(&http.Cookie{Name: "portal_session", Value: "good"})
	rec := serve(t, h, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var got api.CurrentUser
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Id != userID || got.Name != "Alice" || string(got.Email) != "alice@example.test" {
		t.Fatalf("unexpected profile: %+v", got)
	}
	if !got.CanCreateProjects || got.CsrfToken != "csrf-value" {
		t.Fatalf("profile is missing authority or csrf token: %+v", got)
	}
}

func TestLogoutRequiresMatchingCsrf(t *testing.T) {
	sessions := &fakeSessions{sessions: map[string]auth.Session{
		"good": {UserID: uuid.New(), CSRFToken: "csrf-value"},
	}}
	login := &fakeLogin{}
	h := newRouter(t, login, sessions, "portal_session")

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/session", nil)
	req.AddCookie(&http.Cookie{Name: "portal_session", Value: "good"})
	req.Header.Set("X-CSRF-Token", "wrong")
	rec := serve(t, h, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
}

func TestLogoutRevokesAndClearsCookie(t *testing.T) {
	sessions := &fakeSessions{sessions: map[string]auth.Session{
		"good": {UserID: uuid.New(), CSRFToken: "csrf-value"},
	}}
	h := newRouter(t, &fakeLogin{}, sessions, "portal_session")

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/session", nil)
	req.AddCookie(&http.Cookie{Name: "portal_session", Value: "good"})
	req.Header.Set("X-CSRF-Token", "csrf-value")
	rec := serve(t, h, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204: %s", rec.Code, rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].MaxAge >= 0 {
		t.Fatalf("session cookie was not cleared: %+v", cookies)
	}
}

func TestProjectEndpointIsForbiddenWithoutRole(t *testing.T) {
	sessions := &fakeSessions{sessions: map[string]auth.Session{
		"good": {UserID: uuid.New(), CSRFToken: "csrf-value"},
	}}
	h := newRouter(t, &fakeLogin{}, sessions, "portal_session")

	req := httptest.NewRequest(http.MethodGet, "/api/v1/projects/shop/scans", nil)
	req.AddCookie(&http.Cookie{Name: "portal_session", Value: "good"})
	rec := serve(t, h, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403: the test router grants no project roles", rec.Code)
	}
}

func TestSessionStoreErrorIsInternal(t *testing.T) {
	sessions := &fakeSessions{err: errors.New("db down")}
	h := newRouter(t, &fakeLogin{}, sessions, "portal_session")

	req := httptest.NewRequest(http.MethodGet, "/api/v1/me", nil)
	req.AddCookie(&http.Cookie{Name: "portal_session", Value: "good"})
	rec := serve(t, h, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
}
