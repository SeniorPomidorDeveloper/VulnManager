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
	UserID           uuid.UUID
	DisplayName      string
	Email            string
	IsOwner          bool
	CanUploadReports bool
	AddedAt          time.Time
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
	ProjectRole(ctx context.Context, tenant, productID string, userID uuid.UUID) (access.Membership, error)
	ListVisibleProjects(ctx context.Context, tenant string, userID uuid.UUID, afterProductID string, limit int) ([]Project, error)
	VisibleProject(ctx context.Context, tenant, productID string, userID uuid.UUID) (Project, bool, error)
	CreateProject(ctx context.Context, tenant string, owner uuid.UUID, in CreateInput) (Project, error)
	ListMembers(ctx context.Context, tenant, productID string, afterUserID uuid.UUID, limit int) ([]Member, error)
	ProjectOwner(ctx context.Context, tenant, productID string) (Member, error)
	UserByEmail(ctx context.Context, tenant, email string) (Member, bool, error)
	AddMember(ctx context.Context, tenant, productID string, userID, addedBy uuid.UUID) (time.Time, bool, error)
	RemoveMember(ctx context.Context, tenant, productID string, userID uuid.UUID) (bool, error)
	SetUploadPermission(ctx context.Context, tenant, productID string, userID uuid.UUID, allowed bool) (bool, error)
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

func (s *Service) Members(ctx context.Context, sess auth.Session, productID, cursor string, limit int) (Page[Member], error) {
	if _, err := s.requireProject(ctx, sess, productID); err != nil {
		return Page[Member]{}, err
	}
	limit = clampLimit(limit)
	after, err := decodeUUIDCursor(cursor)
	if err != nil {
		return Page[Member]{}, err
	}

	owner, err := s.store.ProjectOwner(ctx, sess.TenantID, productID)
	if err != nil {
		return Page[Member]{}, fmt.Errorf("read project owner: %w", err)
	}
	owner.IsOwner = true

	items := make([]Member, 0, limit+1)
	items = append(items, owner)
	members, err := s.store.ListMembers(ctx, sess.TenantID, productID, after, limit+1)
	if err != nil {
		return Page[Member]{}, fmt.Errorf("list project members: %w", err)
	}
	page := Page[Member]{}
	if len(members) > limit {
		members = members[:limit]
		page.NextCursor = encodeUUIDCursor(members[len(members)-1].UserID)
	}
	items = append(items, members...)
	page.Items = items
	return page, nil
}

func (s *Service) AddMember(ctx context.Context, sess auth.Session, productID, email string) (Member, error) {
	if err := s.requireOwner(ctx, sess, productID); err != nil {
		return Member{}, err
	}
	email = strings.TrimSpace(email)
	if email == "" {
		return Member{}, ErrMemberNotFound
	}

	target, found, err := s.store.UserByEmail(ctx, sess.TenantID, email)
	if err != nil {
		return Member{}, fmt.Errorf("find user by email: %w", err)
	}
	if !found {
		return Member{}, ErrMemberNotFound
	}
	if target.IsOwner {
		return Member{}, ErrOwnerRemoval
	}

	addedAt, added, err := s.store.AddMember(ctx, sess.TenantID, productID, target.UserID, sess.UserID)
	if err != nil {
		return Member{}, fmt.Errorf("add member: %w", err)
	}
	if !added {
		return Member{}, ErrOwnerRemoval
	}
	return Member{
		UserID:      target.UserID,
		DisplayName: target.DisplayName,
		Email:       target.Email,
		AddedAt:     addedAt,
	}, nil
}

func (s *Service) SetUploadPermission(ctx context.Context, sess auth.Session, productID string, userID uuid.UUID, allowed bool) (Member, error) {
	if err := s.requireOwner(ctx, sess, productID); err != nil {
		return Member{}, err
	}
	owner, err := s.store.ProjectOwner(ctx, sess.TenantID, productID)
	if errors.Is(err, ErrProjectNotFound) {
		return Member{}, ErrProjectNotFound
	}
	if err != nil {
		return Member{}, fmt.Errorf("read project owner: %w", err)
	}
	if owner.UserID == userID {
		return Member{}, ErrOwnerRemoval
	}
	updated, err := s.store.SetUploadPermission(ctx, sess.TenantID, productID, userID, allowed)
	if err != nil {
		return Member{}, fmt.Errorf("set upload permission: %w", err)
	}
	if !updated {
		return Member{}, ErrMemberNotFound
	}
	members, err := s.store.ListMembers(ctx, sess.TenantID, productID, uuid.Nil, 1000)
	if err != nil {
		return Member{}, fmt.Errorf("read project members: %w", err)
	}
	for _, member := range members {
		if member.UserID == userID {
			return member, nil
		}
	}
	return Member{}, ErrMemberNotFound
}

func (s *Service) RemoveMember(ctx context.Context, sess auth.Session, productID string, userID uuid.UUID) error {
	if err := s.requireOwner(ctx, sess, productID); err != nil {
		return err
	}
	owner, err := s.store.ProjectOwner(ctx, sess.TenantID, productID)
	if err != nil {
		return fmt.Errorf("read project owner: %w", err)
	}
	if owner.UserID == userID {
		return ErrOwnerRemoval
	}

	removed, err := s.store.RemoveMember(ctx, sess.TenantID, productID, userID)
	if err != nil {
		return fmt.Errorf("remove member: %w", err)
	}
	if !removed {
		return ErrProjectNotFound
	}
	return nil
}

func (s *Service) requireProject(ctx context.Context, sess auth.Session, productID string) (access.Grant, error) {
	membership, err := s.roles.ProjectRole(ctx, sess.TenantID, productID, sess.UserID)
	if err != nil {
		return access.Grant{}, fmt.Errorf("resolve project role: %w", err)
	}
	if !membership.Role.CanRead() {
		return access.Grant{}, ErrProjectNotFound
	}
	return access.Grant{
		Role:             membership.Role,
		CanUploadReports: membership.CanUploadReports,
		TenantID:         sess.TenantID,
		ProductID:        productID,
		UserID:           sess.UserID,
	}, nil
}

func (s *Service) requireOwner(ctx context.Context, sess auth.Session, productID string) error {
	grant, err := s.requireProject(ctx, sess, productID)
	if err != nil {
		return err
	}
	if !grant.Role.CanManage() {
		return ErrNotOwner
	}
	return nil
}

func encodeUUIDCursor(id uuid.UUID) string {
	return base64.RawURLEncoding.EncodeToString([]byte("u:" + id.String()))
}

func decodeUUIDCursor(cursor string) (uuid.UUID, error) {
	if cursor == "" {
		return uuid.Nil, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return uuid.Nil, ErrInvalidCursor
	}
	value, ok := strings.CutPrefix(string(raw), "u:")
	if !ok {
		return uuid.Nil, ErrInvalidCursor
	}
	id, err := uuid.Parse(value)
	if err != nil {
		return uuid.Nil, ErrInvalidCursor
	}
	return id, nil
}
