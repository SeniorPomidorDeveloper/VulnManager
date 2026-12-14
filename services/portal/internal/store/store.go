package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"vulnmanager/modules/model"
	"vulnmanager/services/portal/gen/db"
	"vulnmanager/services/portal/internal/access"
	"vulnmanager/services/portal/internal/auth"
	"vulnmanager/services/portal/internal/projects"
)

var (
	ErrUserNotFound    = errors.New("store: portal user not found")
	ErrSessionNotFound = errors.New("store: portal session not found")
	ErrLoginFlowGone   = errors.New("store: login flow not found")
)

type LoginFlow struct {
	CodeVerifier string
	Nonce        string
	Binding      string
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

func (s *Store) SaveLoginFlow(ctx context.Context, state, verifier, nonce, binding string) error {
	err := s.q.SaveLoginFlow(ctx, db.SaveLoginFlowParams{State: state, CodeVerifier: verifier, Nonce: nonce, Binding: pgtype.Text{String: binding, Valid: true}})
	if err != nil {
		return fmt.Errorf("save login flow: %w", err)
	}
	return nil
}

func (s *Store) TakeLoginFlow(ctx context.Context, state, binding string, createdAfter time.Time) (LoginFlow, error) {
	row, err := s.q.TakeLoginFlow(ctx, db.TakeLoginFlowParams{State: state, Binding: pgtype.Text{String: binding, Valid: true}, CreatedAfter: createdAfter})
	if errors.Is(err, pgx.ErrNoRows) {
		return LoginFlow{}, ErrLoginFlowGone
	}
	if err != nil {
		return LoginFlow{}, fmt.Errorf("take login flow: %w", err)
	}
	return LoginFlow{CodeVerifier: row.CodeVerifier, Nonce: row.Nonce, Binding: row.Binding.String, CreatedAt: row.CreatedAt}, nil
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

func (s *Store) ProjectRole(ctx context.Context, tenant, productID string, userID uuid.UUID) (access.Membership, error) {
	row, err := s.q.GetPortalProjectRole(ctx, db.GetPortalProjectRoleParams{
		TenantID:  tenant,
		ProductID: productID,
		UserID:    userID,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return access.Membership{}, nil
	}
	if err != nil {
		return access.Membership{}, fmt.Errorf("get project role: %w", err)
	}
	membership := access.Membership{CanUploadReports: row.CanUploadReports}
	switch {
	case row.IsOwner:
		membership.Role = access.RoleOwner
	case row.IsMember:
		membership.Role = access.RoleMember
	}
	return membership, nil
}

func (s *Store) ListVisibleProjects(ctx context.Context, tenant string, userID uuid.UUID, afterProductID string, limit int) ([]projects.Project, error) {
	rows, err := s.q.ListVisibleProjects(ctx, db.ListVisibleProjectsParams{
		TenantID:       tenant,
		UserID:         userID,
		AfterProductID: afterProductID,
		PageLimit:      int32(limit),
	})
	if err != nil {
		return nil, fmt.Errorf("list visible projects: %w", err)
	}
	items := make([]projects.Project, 0, len(rows))
	for _, row := range rows {
		items = append(items, projectFromRow(row))
	}
	return items, nil
}

func (s *Store) VisibleProject(ctx context.Context, tenant, productID string, userID uuid.UUID) (projects.Project, bool, error) {
	row, err := s.q.GetVisibleProject(ctx, db.GetVisibleProjectParams{
		TenantID:  tenant,
		ProductID: productID,
		UserID:    userID,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return projects.Project{}, false, nil
	}
	if err != nil {
		return projects.Project{}, false, fmt.Errorf("read visible project: %w", err)
	}
	return projectFromRow(db.ListVisibleProjectsRow(row)), true, nil
}

func (s *Store) CreateProject(ctx context.Context, tenant string, owner uuid.UUID, in projects.CreateInput) (projects.Project, error) {
	scope, err := model.NewScope(model.TenantID(tenant), model.ProductID(in.ProductID), "")
	if err != nil {
		return projects.Project{}, fmt.Errorf("build scope: %w", err)
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return projects.Project{}, fmt.Errorf("begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	q := db.New(tx)
	productCreated, err := q.InsertProduct(ctx, db.InsertProductParams{
		TenantID: tenant,
		ID:       in.ProductID,
		ScopeKey: string(scope.Key()),
	})
	if err != nil {
		return projects.Project{}, fmt.Errorf("insert product: %w", err)
	}
	if productCreated == 0 {
		return projects.Project{}, projects.ErrProjectExists
	}

	projectCreated, err := q.InsertPortalProject(ctx, db.InsertPortalProjectParams{
		TenantID:    tenant,
		ProductID:   in.ProductID,
		Name:        in.Name,
		Description: in.Description,
		OwnerID:     owner,
	})
	if err != nil {
		return projects.Project{}, fmt.Errorf("insert portal project: %w", err)
	}
	if projectCreated == 0 {
		return projects.Project{}, projects.ErrProjectExists
	}

	if err := tx.Commit(ctx); err != nil {
		return projects.Project{}, fmt.Errorf("commit project: %w", err)
	}

	project, found, err := s.VisibleProject(ctx, tenant, in.ProductID, owner)
	if err != nil {
		return projects.Project{}, err
	}
	if !found {
		return projects.Project{}, projects.ErrProjectNotFound
	}
	return project, nil
}

func projectFromRow(row db.ListVisibleProjectsRow) projects.Project {
	role := projects.ProjectRoleMember
	if row.IsOwner {
		role = projects.ProjectRoleOwner
	}
	return projects.Project{
		ProductID:   row.ProductID,
		Name:        row.Name,
		Description: row.Description,
		CreatedAt:   row.CreatedAt,
		Role:        role,
		Owner: projects.Member{
			UserID:      row.OwnerID,
			DisplayName: row.OwnerName,
			Email:       row.OwnerEmail,
			IsOwner:     true,
		},
	}
}

func (s *Store) ListMembers(ctx context.Context, tenant, productID string, afterUserID uuid.UUID, limit int) ([]projects.Member, error) {
	rows, err := s.q.ListProjectMemberships(ctx, db.ListProjectMembershipsParams{
		TenantID:    tenant,
		ProductID:   productID,
		AfterUserID: afterUserID,
		PageLimit:   int32(limit),
	})
	if err != nil {
		return nil, fmt.Errorf("list project members: %w", err)
	}
	items := make([]projects.Member, 0, len(rows))
	for _, row := range rows {
		items = append(items, projects.Member{
			UserID:           row.UserID,
			DisplayName:      row.DisplayName,
			Email:            row.Email,
			IsOwner:          row.IsOwner,
			CanUploadReports: row.CanUploadReports,
			AddedAt:          row.AddedAt,
		})
	}
	return items, nil
}

func (s *Store) SetUploadPermission(ctx context.Context, tenant, productID string, userID uuid.UUID, allowed bool) (bool, error) {
	_, err := s.q.SetProjectMemberUpload(ctx, db.SetProjectMemberUploadParams{
		TenantID:         tenant,
		ProductID:        productID,
		UserID:           userID,
		CanUploadReports: allowed,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("set upload permission: %w", err)
	}
	return true, nil
}

func (s *Store) ProjectOwner(ctx context.Context, tenant, productID string) (projects.Member, error) {
	row, err := s.q.ListProjectOwner(ctx, db.ListProjectOwnerParams{TenantID: tenant, ProductID: productID})
	if errors.Is(err, pgx.ErrNoRows) {
		return projects.Member{}, projects.ErrProjectNotFound
	}
	if err != nil {
		return projects.Member{}, fmt.Errorf("read project owner: %w", err)
	}
	return projects.Member{
		UserID:      row.OwnerID,
		DisplayName: row.DisplayName,
		Email:       row.Email,
		IsOwner:     true,
		AddedAt:     row.CreatedAt,
	}, nil
}

func (s *Store) UserByEmail(ctx context.Context, tenant, email string) (projects.Member, bool, error) {
	row, err := s.q.FindPortalUserByEmail(ctx, db.FindPortalUserByEmailParams{TenantID: tenant, Lower: email})
	if errors.Is(err, pgx.ErrNoRows) {
		return projects.Member{}, false, nil
	}
	if err != nil {
		return projects.Member{}, false, fmt.Errorf("find user by email: %w", err)
	}
	return projects.Member{UserID: row.ID, DisplayName: row.DisplayName, Email: row.Email}, true, nil
}

func (s *Store) AddMember(ctx context.Context, tenant, productID string, userID, addedBy uuid.UUID) (time.Time, bool, error) {
	row, err := s.q.InsertProjectMember(ctx, db.InsertProjectMemberParams{
		TenantID:  tenant,
		ProductID: productID,
		UserID:    userID,
		AddedBy:   addedBy,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, fmt.Errorf("insert project member: %w", err)
	}
	return row.AddedAt, true, nil
}

func (s *Store) RemoveMember(ctx context.Context, tenant, productID string, userID uuid.UUID) (bool, error) {
	deleted, err := s.q.DeleteProjectMember(ctx, db.DeleteProjectMemberParams{
		TenantID:  tenant,
		ProductID: productID,
		UserID:    userID,
	})
	if err != nil {
		return false, fmt.Errorf("delete project member: %w", err)
	}
	return deleted > 0, nil
}
