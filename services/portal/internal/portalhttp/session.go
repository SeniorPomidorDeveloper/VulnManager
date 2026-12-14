package portalhttp

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	openapi_types "github.com/oapi-codegen/runtime/types"

	"vulnmanager/services/portal/gen/api"
	"vulnmanager/services/portal/internal/session"
)

type Login interface {
	Begin(ctx context.Context) (session.LoginStart, error)
	Complete(ctx context.Context, code, state, binding string) (session.LoginResult, error)
	Logout(ctx context.Context, token string) error
}

type Handler struct {
	login  Login
	cookie CookieSettings
	log    *slog.Logger
}

type CookieSettings struct {
	Name      string
	LoginName string
	Secure    bool
	TTL       time.Duration
	LoginTTL  time.Duration
}

func NewHandler(login Login, cookie CookieSettings, log *slog.Logger) *Handler {
	return &Handler{login: login, cookie: cookie, log: log}
}

func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	start, err := h.login.Begin(r.Context())
	if err != nil {
		fail(w, h.log, internal("begin login", err))
		return
	}
	h.setLoginCookie(w, start.Binding)
	w.Header().Set("Location", start.URL)
	w.WriteHeader(http.StatusFound)
}

func (h *Handler) LoginCallback(w http.ResponseWriter, r *http.Request, params api.LoginCallbackParams) {
	if params.Error != nil && *params.Error != "" {
		fail(w, h.log, badRequest("provider rejected the login: "+*params.Error))
		return
	}
	if params.Code == nil || *params.Code == "" {
		fail(w, h.log, badRequest("authorization code is missing"))
		return
	}
	binding, ok := h.loginBinding(r)
	if !ok {
		h.clearLoginCookie(w)
		fail(w, h.log, badRequest("login attempt cookie is missing, start the login again"))
		return
	}
	result, err := h.login.Complete(r.Context(), *params.Code, params.State, binding)
	if errors.Is(err, session.ErrInvalidState) {
		h.clearLoginCookie(w)
		fail(w, h.log, badRequest("login state is unknown or expired"))
		return
	}
	if err != nil {
		fail(w, h.log, internal("complete login", err))
		return
	}
	h.clearLoginCookie(w)
	h.setCookie(w, result.Token, result.Session.ExpiresAt)
	w.Header().Set("Location", "/")
	w.WriteHeader(http.StatusFound)
}

func (h *Handler) Logout(w http.ResponseWriter, r *http.Request, params api.LogoutParams) {
	sess, ok := sessionFrom(r.Context())
	if !ok {
		fail(w, h.log, unauthorized("session is not established"))
		return
	}
	if params.XCSRFToken != sess.CSRFToken {
		fail(w, h.log, forbidden("csrf token does not match the session"))
		return
	}
	cookie, err := r.Cookie(h.cookie.Name)
	if err != nil || cookie.Value == "" {
		fail(w, h.log, unauthorized("session cookie is missing"))
		return
	}
	if err := h.login.Logout(r.Context(), cookie.Value); err != nil {
		fail(w, h.log, internal("logout", err))
		return
	}
	h.clearCookie(w)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) GetCurrentUser(w http.ResponseWriter, r *http.Request) {
	sessionValue, ok := sessionFrom(r.Context())
	if !ok {
		fail(w, h.log, unauthorized("session is not established"))
		return
	}
	writeJSON(w, h.log, http.StatusOK, "application/json", api.CurrentUser{
		Id:                sessionValue.UserID,
		Name:              sessionValue.DisplayName,
		Email:             openapi_types.Email(sessionValue.Email),
		CanCreateProjects: sessionValue.CanCreateProjects,
		CsrfToken:         sessionValue.CSRFToken,
	})
}

func (h *Handler) setCookie(w http.ResponseWriter, token string, expiresAt time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     h.cookie.Name,
		Value:    token,
		Path:     "/",
		Expires:  expiresAt,
		MaxAge:   int(time.Until(expiresAt).Seconds()),
		HttpOnly: true,
		Secure:   h.cookie.Secure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (h *Handler) clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     h.cookie.Name,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   h.cookie.Secure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (h *Handler) setLoginCookie(w http.ResponseWriter, binding string) {
	http.SetCookie(w, &http.Cookie{
		Name:     h.cookie.LoginName,
		Value:    binding,
		Path:     "/api/v1/session",
		MaxAge:   int(h.cookie.LoginTTL.Seconds()),
		HttpOnly: true,
		Secure:   h.cookie.Secure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (h *Handler) loginBinding(r *http.Request) (string, bool) {
	cookie, err := r.Cookie(h.cookie.LoginName)
	if err != nil || cookie.Value == "" {
		return "", false
	}
	return cookie.Value, true
}

func (h *Handler) clearLoginCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     h.cookie.LoginName,
		Value:    "",
		Path:     "/api/v1/session",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   h.cookie.Secure,
		SameSite: http.SameSiteLaxMode,
	})
}
