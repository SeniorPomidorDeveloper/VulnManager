package session

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"vulnmanager/services/portal/internal/auth"
	"vulnmanager/services/portal/internal/store"
)

var (
	ErrInvalidState   = errors.New("session: login state is unknown or expired")
	ErrNoSession      = errors.New("session: no active session")
	ErrCSRFMismatch   = errors.New("session: csrf token mismatch")
	ErrProviderDenied = errors.New("session: provider rejected the login")
)

type Store interface {
	UserByIdentity(ctx context.Context, tenant string, identity auth.Identity) (auth.User, bool, error)
	CreateUser(ctx context.Context, tenant string, identity auth.Identity) (auth.User, error)
	UpdateUserProfile(ctx context.Context, tenant string, id uuid.UUID, displayName, email string) error

	SaveLoginFlow(ctx context.Context, state, verifier, nonce, binding string) error
	TakeLoginFlow(ctx context.Context, state, binding string, createdAfter time.Time) (store.LoginFlow, error)
	DeleteExpiredLoginFlows(ctx context.Context, before time.Time) error

	InsertSession(ctx context.Context, tenant string, userID uuid.UUID, tokenHash, csrf string, expiresAt time.Time) error
	SessionByTokenHash(ctx context.Context, tokenHash string) (auth.Session, error)
	RevokeSession(ctx context.Context, tokenHash string) error
}

type Provider interface {
	AuthCodeURL(state, nonce, challenge string) string
	Exchange(ctx context.Context, code, verifier, nonce string) (auth.Identity, error)
}

type Config struct {
	Tenant     string
	SessionTTL time.Duration
	FlowTTL    time.Duration
	Now        func() time.Time
}

type Service struct {
	store    Store
	provider Provider
	cfg      Config
	log      *slog.Logger
}

func New(st Store, provider Provider, cfg Config, log *slog.Logger) *Service {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Service{store: st, provider: provider, cfg: cfg, log: log}
}

type LoginStart struct {
	URL     string
	State   string
	Binding string
}

type LoginResult struct {
	Session auth.Session
	Token   string
}

func (s *Service) Begin(ctx context.Context) (LoginStart, error) {
	state, err := auth.NewToken()
	if err != nil {
		return LoginStart{}, err
	}
	verifier, err := auth.NewToken()
	if err != nil {
		return LoginStart{}, err
	}
	nonce, err := auth.NewToken()
	if err != nil {
		return LoginStart{}, err
	}
	binding, err := auth.NewToken()
	if err != nil {
		return LoginStart{}, err
	}
	if err := s.store.SaveLoginFlow(ctx, state, verifier, nonce, binding); err != nil {
		return LoginStart{}, err
	}
	if err := s.store.DeleteExpiredLoginFlows(ctx, s.cfg.Now().Add(-s.cfg.FlowTTL)); err != nil {
		s.log.Warn("cannot delete expired login flows", "error", err)
	}
	return LoginStart{
		URL:     s.provider.AuthCodeURL(state, nonce, auth.CodeChallenge(verifier)),
		State:   state,
		Binding: binding,
	}, nil
}

func (s *Service) Complete(ctx context.Context, code, state, binding string) (LoginResult, error) {
	flow, err := s.store.TakeLoginFlow(ctx, state, binding, s.cfg.Now().Add(-s.cfg.FlowTTL))
	if errors.Is(err, store.ErrLoginFlowGone) {
		return LoginResult{}, ErrInvalidState
	}
	if err != nil {
		return LoginResult{}, err
	}

	identity, err := s.provider.Exchange(ctx, code, flow.CodeVerifier, flow.Nonce)
	if err != nil {
		return LoginResult{}, fmt.Errorf("exchange code: %w", err)
	}
	user, err := s.bindUser(ctx, identity)
	if err != nil {
		return LoginResult{}, err
	}

	token, err := auth.NewToken()
	if err != nil {
		return LoginResult{}, err
	}
	csrf, err := auth.NewToken()
	if err != nil {
		return LoginResult{}, err
	}
	expiresAt := s.cfg.Now().Add(s.cfg.SessionTTL)
	if err := s.store.InsertSession(ctx, s.cfg.Tenant, user.ID, auth.HashToken(token), csrf, expiresAt); err != nil {
		return LoginResult{}, err
	}
	return LoginResult{
		Token: token,
		Session: auth.Session{
			TenantID:          s.cfg.Tenant,
			UserID:            user.ID,
			CSRFToken:         csrf,
			ExpiresAt:         expiresAt,
			DisplayName:       user.DisplayName,
			Email:             user.Email,
			CanCreateProjects: user.CanCreateProjects,
		},
	}, nil
}

func (s *Service) bindUser(ctx context.Context, identity auth.Identity) (auth.User, error) {
	user, found, err := s.store.UserByIdentity(ctx, s.cfg.Tenant, identity)
	if err != nil {
		return auth.User{}, err
	}
	if found {
		if err := s.store.UpdateUserProfile(ctx, s.cfg.Tenant, user.ID, identity.DisplayName, identity.Email); err != nil {
			s.log.Warn("cannot refresh portal user profile", "user", user.ID, "error", err)
			return user, nil
		}
		user.DisplayName = identity.DisplayName
		user.Email = identity.Email
		return user, nil
	}

	created, err := s.store.CreateUser(ctx, s.cfg.Tenant, identity)
	if errors.Is(err, auth.ErrIdentityConflict) {
		existing, found, err := s.store.UserByIdentity(ctx, s.cfg.Tenant, identity)
		if err != nil {
			return auth.User{}, err
		}
		if !found {
			return auth.User{}, auth.ErrIdentityConflict
		}
		return existing, nil
	}
	if err != nil {
		return auth.User{}, err
	}
	return created, nil
}

func (s *Service) Authenticate(ctx context.Context, token string) (auth.Session, error) {
	if token == "" {
		return auth.Session{}, ErrNoSession
	}
	sess, err := s.store.SessionByTokenHash(ctx, auth.HashToken(token))
	if errors.Is(err, store.ErrSessionNotFound) {
		return auth.Session{}, ErrNoSession
	}
	if err != nil {
		return auth.Session{}, err
	}
	if !sess.ExpiresAt.After(s.cfg.Now()) {
		return auth.Session{}, ErrNoSession
	}
	return sess, nil
}

func (s *Service) Logout(ctx context.Context, token string) error {
	if token == "" {
		return ErrNoSession
	}
	if err := s.store.RevokeSession(ctx, auth.HashToken(token)); err != nil {
		return err
	}
	return nil
}
