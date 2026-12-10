package projects

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"vulnmanager/services/portal/internal/access"
	"vulnmanager/services/portal/internal/auth"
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

const (
	maxProjectIDLength   = 128
	maxProjectNameLength = 200
	maxDescriptionLength = 4000
	defaultPageLimit     = 50
	maxPageLimit         = 100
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

type Service struct {
	store Store
	roles access.Roles
}

func New(st Store, roles access.Roles) *Service {
	return &Service{store: st, roles: roles}
}

func (s *Service) List(ctx context.Context, sess auth.Session, cursor string, limit int) (Page[Project], error) {
	limit = clampLimit(limit)
	after, err := decodeCursor(cursor)
	if err != nil {
		return Page[Project]{}, err
	}
	items, err := s.store.ListVisibleProjects(ctx, sess.TenantID, sess.UserID, after, limit+1)
	if err != nil {
		return Page[Project]{}, fmt.Errorf("list projects: %w", err)
	}
	page := Page[Project]{}
	if len(items) > limit {
		items = items[:limit]
		page.NextCursor = encodeCursor(items[len(items)-1].ProductID)
	}
	page.Items = items
	return page, nil
}

func (s *Service) Get(ctx context.Context, sess auth.Session, productID string) (Project, error) {
	project, found, err := s.store.VisibleProject(ctx, sess.TenantID, productID, sess.UserID)
	if err != nil {
		return Project{}, fmt.Errorf("read project: %w", err)
	}
	if !found {
		return Project{}, ErrProjectNotFound
	}
	return project, nil
}

func (s *Service) Create(ctx context.Context, sess auth.Session, in CreateInput) (Project, error) {
	if !sess.CanCreateProjects {
		return Project{}, ErrNoCreatePermission
	}
	productID, err := normalizeProductID(in.ProductID)
	if err != nil {
		return Project{}, err
	}
	name, err := normalizeName(in.Name)
	if err != nil {
		return Project{}, err
	}
	description, err := normalizeDescription(in.Description)
	if err != nil {
		return Project{}, err
	}

	project, err := s.store.CreateProject(ctx, sess.TenantID, sess.UserID, CreateInput{
		ProductID:   productID,
		Name:        name,
		Description: description,
	})
	if errors.Is(err, ErrProjectExists) {
		return Project{}, ErrProjectExists
	}
	if err != nil {
		return Project{}, fmt.Errorf("create project: %w", err)
	}
	return project, nil
}

func clampLimit(limit int) int {
	if limit <= 0 {
		return defaultPageLimit
	}
	if limit > maxPageLimit {
		return maxPageLimit
	}
	return limit
}

func encodeCursor(productID string) string {
	return base64.RawURLEncoding.EncodeToString([]byte("p:" + productID))
}

func decodeCursor(cursor string) (string, error) {
	if cursor == "" {
		return "", nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return "", ErrInvalidCursor
	}
	value, ok := strings.CutPrefix(string(raw), "p:")
	if !ok || value == "" {
		return "", ErrInvalidCursor
	}
	return value, nil
}

func normalizeProductID(raw string) (string, error) {
	id := strings.TrimSpace(raw)
	if id == "" || len(id) > maxProjectIDLength {
		return "", ErrInvalidProjectID
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.', r == '_', r == '-':
		default:
			return "", ErrInvalidProjectID
		}
	}
	return id, nil
}

func normalizeName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" || utf8.RuneCountInString(name) > maxProjectNameLength {
		return "", ErrInvalidName
	}
	return name, nil
}

func normalizeDescription(raw string) (string, error) {
	description := strings.TrimSpace(raw)
	if utf8.RuneCountInString(description) > maxDescriptionLength {
		return "", ErrInvalidDescription
	}
	return description, nil
}
