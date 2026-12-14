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
	Role             Role
	CanUploadReports bool
	TenantID         string
	ProductID        string
	UserID           openapi_types.UUID
}

func (g Grant) UploadAllowed() bool {
	return g.Role.CanManage() || g.CanUploadReports
}

type Membership struct {
	Role             Role
	CanUploadReports bool
}

type Roles interface {
	ProjectRole(ctx context.Context, tenant string, productID string, userID openapi_types.UUID) (Membership, error)
}

type Checker struct {
	roles Roles
}

func NewChecker(roles Roles) *Checker {
	return &Checker{roles: roles}
}

func (c *Checker) Resolve(ctx context.Context, sess auth.Session, productID string) (Grant, error) {
	membership, err := c.roles.ProjectRole(ctx, sess.TenantID, productID, sess.UserID)
	if err != nil {
		return Grant{}, fmt.Errorf("resolve project role: %w", err)
	}
	if !membership.Role.CanRead() {
		return Grant{}, ErrNoAccess
	}
	return Grant{
		Role:             membership.Role,
		CanUploadReports: membership.CanUploadReports,
		TenantID:         sess.TenantID,
		ProductID:        productID,
		UserID:           sess.UserID,
	}, nil
}

func (c *Checker) RequireManage(grant Grant) error {
	if !grant.Role.CanManage() {
		return ErrOwnerOnly
	}
	return nil
}
