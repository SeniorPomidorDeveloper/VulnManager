package projects

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"vulnmanager/services/portal/internal/access"
)

var (
	ErrNoCreatePermission = errors.New("projects: user cannot create projects")
	ErrInvalidProjectID   = errors.New("projects: project id is invalid")
	ErrInvalidName        = errors.New("projects: project name is invalid")
	ErrInvalidDescription = errors.New("projects: project description is invalid")
	ErrProjectExists      = errors.New("projects: project already exists")
	ErrProjectNotFound    = errors.New("projects: project not found")
	ErrMemberNotFound     = errors.New("projects: user is not found in the tenant")
	ErrOwnerRemoval       = errors.New("projects: the owner cannot be removed from members")
	ErrNotOwner           = errors.New("projects: only the owner can manage members")
	ErrInvalidCursor      = errors.New("projects: cursor is invalid")
)

type Project struct {
	ProductID   string
	Name        string
	Description string
	CreatedAt   time.Time
	Role        ProjectRole
	Owner       Member
}

type Member struct {
	UserID      uuid.UUID
	DisplayName string
	Email       string
	IsOwner     bool
	AddedAt     time.Time
}

type ProjectRole string

const (
	ProjectRoleOwner  ProjectRole = "owner"
	ProjectRoleMember ProjectRole = "member"
)

type Page[T any] struct {
	Items      []T
	NextCursor string
}

type CreateInput struct {
	ProductID   string
	Name        string
	Description string
}

type Store interface {
	ProjectRole(ctx context.Context, tenant, productID string, userID uuid.UUID) (access.Role, error)
	ListVisibleProjects(ctx context.Context, tenant string, userID uuid.UUID, afterProductID string, limit int) ([]Project, error)
	VisibleProject(ctx context.Context, tenant, productID string, userID uuid.UUID) (Project, bool, error)
	CreateProject(ctx context.Context, tenant string, owner uuid.UUID, in CreateInput) (Project, error)
	ListMembers(ctx context.Context, tenant, productID string, afterUserID uuid.UUID, limit int) ([]Member, error)
	ProjectOwner(ctx context.Context, tenant, productID string) (Member, error)
	UserByEmail(ctx context.Context, tenant, email string) (Member, bool, error)
	AddMember(ctx context.Context, tenant, productID string, userID, addedBy uuid.UUID) (time.Time, bool, error)
	RemoveMember(ctx context.Context, tenant, productID string, userID uuid.UUID) (bool, error)
}
