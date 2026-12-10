package access

import (
	"context"
	"errors"
	"fmt"

	openapi_types "github.com/oapi-codegen/runtime/types"

	"vulnmanager/services/portal/internal/auth"
)

var (
	ErrNoAccess  = errors.New("access: user has no access to the project")
	ErrOwnerOnly = errors.New("access: user is not the project owner")
)

type Role int

const (
	RoleNone Role = iota
	RoleMember
	RoleOwner
)

func (r Role) String() string {
	switch r {
	case RoleOwner:
		return "owner"
	case RoleMember:
		return "member"
	case RoleNone:
		return "none"
	default:
		return "unknown"
	}
}

func (r Role) CanRead() bool {
	return r == RoleOwner || r == RoleMember
}

func (r Role) CanManage() bool {
	return r == RoleOwner
}

type Grant struct {
	Role      Role
	TenantID  string
	ProductID string
	UserID    openapi_types.UUID
}

type Roles interface {
	ProjectRole(ctx context.Context, tenant string, productID string, userID openapi_types.UUID) (Role, error)
}

type Checker struct {
	roles Roles
}

func NewChecker(roles Roles) *Checker {
	return &Checker{roles: roles}
}

func (c *Checker) Resolve(ctx context.Context, sess auth.Session, productID string) (Grant, error) {
	role, err := c.roles.ProjectRole(ctx, sess.TenantID, productID, sess.UserID)
	if err != nil {
		return Grant{}, fmt.Errorf("resolve project role: %w", err)
	}
	if !role.CanRead() {
		return Grant{}, ErrNoAccess
	}
	return Grant{
		Role:      role,
		TenantID:  sess.TenantID,
		ProductID: productID,
		UserID:    sess.UserID,
	}, nil
}

func (c *Checker) RequireManage(grant Grant) error {
	if !grant.Role.CanManage() {
		return ErrOwnerOnly
	}
	return nil
}
