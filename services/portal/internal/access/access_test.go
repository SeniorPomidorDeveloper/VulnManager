package access

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"vulnmanager/services/portal/internal/auth"
)

type fakeRoles struct {
	roles map[string]Role
	err   error
}

func (f *fakeRoles) ProjectRole(_ context.Context, _ string, productID string, _ uuid.UUID) (Membership, error) {
	if f.err != nil {
		return Membership{}, f.err
	}
	return Membership{Role: f.roles[productID]}, nil
}

func session(userID uuid.UUID) auth.Session {
	return auth.Session{TenantID: "acme", UserID: userID}
}

func checker(roles map[string]Role) *Checker {
	return NewChecker(&fakeRoles{roles: roles})
}

func TestResolveOwner(t *testing.T) {
	grant, err := checker(map[string]Role{"shop": RoleOwner}).Resolve(context.Background(), session(uuid.New()), "shop")
	if err != nil {
		t.Fatal(err)
	}
	if grant.Role != RoleOwner || grant.ProductID != "shop" || grant.TenantID != "acme" {
		t.Fatalf("unexpected grant: %+v", grant)
	}
	if err := checker(map[string]Role{"shop": RoleOwner}).RequireManage(grant); err != nil {
		t.Fatalf("owner must be able to manage: %v", err)
	}
}

func TestResolveMember(t *testing.T) {
	c := checker(map[string]Role{"shop": RoleMember})
	grant, err := c.Resolve(context.Background(), session(uuid.New()), "shop")
	if err != nil {
		t.Fatal(err)
	}
	if grant.Role != RoleMember {
		t.Fatalf("role = %v, want member", grant.Role)
	}
	if !grant.Role.CanRead() {
		t.Fatalf("member must be able to read")
	}
	if err := c.RequireManage(grant); !errors.Is(err, ErrOwnerOnly) {
		t.Fatalf("member manage = %v, want ErrOwnerOnly", err)
	}
}

func TestResolveOutsiderHasNoAccess(t *testing.T) {
	_, err := checker(map[string]Role{"other": RoleOwner}).Resolve(context.Background(), session(uuid.New()), "shop")
	if !errors.Is(err, ErrNoAccess) {
		t.Fatalf("outsider error = %v, want ErrNoAccess", err)
	}
}

func TestResolveUnknownProjectHasNoAccess(t *testing.T) {
	_, err := checker(nil).Resolve(context.Background(), session(uuid.New()), "ghost")
	if !errors.Is(err, ErrNoAccess) {
		t.Fatalf("unknown project error = %v, want ErrNoAccess", err)
	}
}

func TestResolvePropagatesStorageErrors(t *testing.T) {
	boom := errors.New("db down")
	c := NewChecker(&fakeRoles{err: boom})

	_, err := c.Resolve(context.Background(), session(uuid.New()), "shop")

	if !errors.Is(err, boom) {
		t.Fatalf("error = %v, want wrapped %v", err, boom)
	}
	if errors.Is(err, ErrNoAccess) {
		t.Fatalf("storage failure must not look like missing access")
	}
}

func TestRolePermissions(t *testing.T) {
	cases := []struct {
		role         Role
		read, manage bool
		name         string
	}{
		{name: "owner", role: RoleOwner, read: true, manage: true},
		{name: "member", role: RoleMember, read: true, manage: false},
		{name: "none", role: RoleNone, read: false, manage: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.role.CanRead() != tc.read || tc.role.CanManage() != tc.manage {
				t.Fatalf("role %v: read=%v manage=%v", tc.role, tc.role.CanRead(), tc.role.CanManage())
			}
		})
	}
}
