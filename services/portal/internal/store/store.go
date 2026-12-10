package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"vulnmanager/services/portal/gen/db"
	"vulnmanager/services/portal/internal/access"
	"vulnmanager/services/portal/internal/auth"
)

var (
	ErrUserNotFound    = errors.New("store: portal user not found")
	ErrSessionNotFound = errors.New("store: portal session not found")
	ErrLoginFlowGone   = errors.New("store: login flow not found")
)

type LoginFlow struct {
	CodeVerifier string
	Nonce        string
	CreatedAt    time.Time
}

type Store struct {
	pool *pgxpool.Pool
	q    *db.Queries
}

func New(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool, q: db.New(pool)}
}

func (s *Store) UserByIdentity(ctx context.Context, tenant string, identity auth.Identity) (auth.User, bool, error) {
	row, err := s.q.GetPortalUserByIdentity(ctx, db.GetPortalUserByIdentityParams{
		TenantID:        tenant,
		IdentityIssuer:  identity.Issuer,
		IdentitySubject: identity.Subject,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.User{}, false, nil
	}
	if err != nil {
		return auth.User{}, false, fmt.Errorf("query portal user: %w", err)
	}
	return auth.User{
		ID:                row.ID,
		DisplayName:       row.DisplayName,
		Email:             row.Email,
		CanCreateProjects: row.CanCreateProjects,
	}, true, nil
}

func (s *Store) CreateUser(ctx context.Context, tenant string, identity auth.Identity) (auth.User, error) {
	row, err := s.q.InsertPortalUser(ctx, db.InsertPortalUserParams{
		TenantID:        tenant,
		IdentityIssuer:  identity.Issuer,
		IdentitySubject: identity.Subject,
		DisplayName:     identity.DisplayName,
		Email:           identity.Email,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.User{}, auth.ErrIdentityConflict
	}
	if err != nil {
		return auth.User{}, fmt.Errorf("insert portal user: %w", err)
	}
	return auth.User{
		ID:                row.ID,
		DisplayName:       row.DisplayName,
		Email:             row.Email,
		CanCreateProjects: row.CanCreateProjects,
	}, nil
}

func (s *Store) UpdateUserProfile(ctx context.Context, tenant string, id uuid.UUID, displayName, email string) error {
	err := s.q.TouchPortalUserProfile(ctx, db.TouchPortalUserProfileParams{
		TenantID:    tenant,
		ID:          id,
		DisplayName: displayName,
		Email:       email,
	})
	if err != nil {
		return fmt.Errorf("update portal user profile: %w", err)
	}
	return nil
}

func (s *Store) SaveLoginFlow(ctx context.Context, state, verifier, nonce string) error {
	err := s.q.SaveLoginFlow(ctx, db.SaveLoginFlowParams{State: state, CodeVerifier: verifier, Nonce: nonce})
	if err != nil {
		return fmt.Errorf("save login flow: %w", err)
	}
	return nil
}

func (s *Store) TakeLoginFlow(ctx context.Context, state string) (LoginFlow, error) {
	row, err := s.q.TakeLoginFlow(ctx, state)
	if errors.Is(err, pgx.ErrNoRows) {
		return LoginFlow{}, ErrLoginFlowGone
	}
	if err != nil {
		return LoginFlow{}, fmt.Errorf("take login flow: %w", err)
	}
	return LoginFlow{CodeVerifier: row.CodeVerifier, Nonce: row.Nonce, CreatedAt: row.CreatedAt}, nil
}

func (s *Store) DeleteExpiredLoginFlows(ctx context.Context, before time.Time) error {
	if err := s.q.DeleteExpiredLoginFlows(ctx, before); err != nil {
		return fmt.Errorf("delete expired login flows: %w", err)
	}
	return nil
}

func (s *Store) InsertSession(ctx context.Context, tenant string, userID uuid.UUID, tokenHash, csrf string, expiresAt time.Time) error {
	err := s.q.InsertPortalSession(ctx, db.InsertPortalSessionParams{
		TenantID:  tenant,
		UserID:    userID,
		TokenHash: tokenHash,
		CsrfToken: csrf,
		ExpiresAt: expiresAt,
	})
	if err != nil {
		return fmt.Errorf("insert portal session: %w", err)
	}
	return nil
}

func (s *Store) SessionByTokenHash(ctx context.Context, tokenHash string) (auth.Session, error) {
	row, err := s.q.GetPortalSession(ctx, tokenHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.Session{}, ErrSessionNotFound
	}
	if err != nil {
		return auth.Session{}, fmt.Errorf("get portal session: %w", err)
	}
	return auth.Session{
		TenantID:          row.TenantID,
		UserID:            row.UserID,
		CSRFToken:         row.CsrfToken,
		ExpiresAt:         row.ExpiresAt,
		DisplayName:       row.DisplayName,
		Email:             row.Email,
		CanCreateProjects: row.CanCreateProjects,
	}, nil
}

func (s *Store) RevokeSession(ctx context.Context, tokenHash string) error {
	if err := s.q.RevokePortalSession(ctx, tokenHash); err != nil {
		return fmt.Errorf("revoke portal session: %w", err)
	}
	return nil
}

func (s *Store) ProjectRole(ctx context.Context, tenant, productID string, userID uuid.UUID) (access.Role, error) {
	row, err := s.q.GetPortalProjectRole(ctx, db.GetPortalProjectRoleParams{
		TenantID:  tenant,
		ProductID: productID,
		UserID:    userID,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return access.RoleNone, nil
	}
	if err != nil {
		return access.RoleNone, fmt.Errorf("get project role: %w", err)
	}
	switch {
	case row.IsOwner:
		return access.RoleOwner, nil
	case row.IsMember:
		return access.RoleMember, nil
	default:
		return access.RoleNone, nil
	}
}
