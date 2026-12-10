package portalhttp

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"vulnmanager/services/portal/internal/auth"
	"vulnmanager/services/portal/internal/session"
)

type sessionKey struct{}

type SessionReader interface {
	Authenticate(ctx context.Context, token string) (auth.Session, error)
}

type Auth struct {
	sessions SessionReader
	cookie   string
	log      *slog.Logger
}

func NewAuth(sessions SessionReader, cookie string, log *slog.Logger) *Auth {
	return &Auth{sessions: sessions, cookie: cookie, log: log}
}

func (a *Auth) Require(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess, ok := a.readSession(w, r)
		if !ok {
			return
		}
		next.ServeHTTP(w, r.WithContext(withSession(r.Context(), sess)))
	})
}

func (a *Auth) RequireUnlessPublic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isPublic(r) {
			next.ServeHTTP(w, r)
			return
		}
		a.Require(next).ServeHTTP(w, r)
	})
}

func isPublic(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	switch r.URL.Path {
	case "/api/v1/session/login", "/api/v1/session/callback":
		return true
	default:
		return false
	}
}

func (a *Auth) Optional(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess, ok := a.readSession(w, r)
		if !ok {
			next.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r.WithContext(withSession(r.Context(), sess)))
	})
}

func (a *Auth) readSession(w http.ResponseWriter, r *http.Request) (auth.Session, bool) {
	cookie, err := r.Cookie(a.cookie)
	if err != nil || cookie.Value == "" {
		fail(w, a.log, unauthorized("session cookie is missing"))
		return auth.Session{}, false
	}
	sess, err := a.sessions.Authenticate(r.Context(), cookie.Value)
	if errors.Is(err, session.ErrNoSession) {
		fail(w, a.log, unauthorized("session is not valid"))
		return auth.Session{}, false
	}
	if err != nil {
		fail(w, a.log, internal("authenticate session", err))
		return auth.Session{}, false
	}
	return sess, true
}

func withSession(ctx context.Context, sess auth.Session) context.Context {
	return context.WithValue(ctx, sessionKey{}, sess)
}

func sessionFrom(ctx context.Context) (auth.Session, bool) {
	sess, ok := ctx.Value(sessionKey{}).(auth.Session)
	return sess, ok
}
