package projects

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"vulnmanager/services/portal/internal/access"
	"vulnmanager/services/portal/internal/auth"
)

type fakeStore struct {
	roles        map[string]access.Role
	projects     map[string]Project
	order        []string
	members      map[string][]Member
	owners       map[string]Member
	users        map[string]Member
	createErr    error
	addResult    bool
	removed      bool
	searches     []string
	created      *CreateInput
	added        []uuid.UUID
	setUploadErr error
	removeCall   []uuid.UUID
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		roles:    map[string]access.Role{},
		projects: map[string]Project{},
		members:  map[string][]Member{},
		owners:   map[string]Member{},
		users:    map[string]Member{},
	}
}

func (f *fakeStore) SetUploadPermission(_ context.Context, _, productID string, userID uuid.UUID, allowed bool) (bool, error) {
	if f.setUploadErr != nil {
		return false, f.setUploadErr
	}
	members := f.members[productID]
	for i := range members {
		if members[i].UserID == userID {
			members[i].CanUploadReports = allowed
			f.members[productID] = members
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeStore) ProjectRole(_ context.Context, _ string, productID string, _ uuid.UUID) (access.Membership, error) {
	return access.Membership{Role: f.roles[productID]}, nil
}

func (f *fakeStore) ListVisibleProjects(_ context.Context, _ string, _ uuid.UUID, after string, limit int) ([]Project, error) {
	items := make([]Project, 0, len(f.order))
	for _, id := range f.order {
		if id > after {
			items = append(items, f.projects[id])
		}
		if len(items) == limit {
			break
		}
	}
	return items, nil
}

func (f *fakeStore) VisibleProject(_ context.Context, _ string, productID string, _ uuid.UUID) (Project, bool, error) {
	project, ok := f.projects[productID]
	return project, ok, nil
}

func (f *fakeStore) CreateProject(_ context.Context, _ string, owner uuid.UUID, in CreateInput) (Project, error) {
	f.created = &in
	if f.createErr != nil {
		return Project{}, f.createErr
	}
	project := Project{
		ProductID:   in.ProductID,
		Name:        in.Name,
		Description: in.Description,
		Role:        ProjectRoleOwner,
		Owner:       Member{UserID: owner, IsOwner: true},
	}
	f.projects[in.ProductID] = project
	return project, nil
}

func (f *fakeStore) ListMembers(_ context.Context, _ string, productID string, after uuid.UUID, limit int) ([]Member, error) {
	items := make([]Member, 0, len(f.members[productID]))
	for _, member := range f.members[productID] {
		if member.UserID.String() > after.String() {
			items = append(items, member)
		}
		if len(items) == limit {
			break
		}
	}
	return items, nil
}

func (f *fakeStore) ProjectOwner(_ context.Context, _ string, productID string) (Member, error) {
	owner, ok := f.owners[productID]
	if !ok {
		return Member{}, ErrProjectNotFound
	}
	return owner, nil
}

func (f *fakeStore) UserByEmail(_ context.Context, _ string, email string) (Member, bool, error) {
	f.searches = append(f.searches, email)
	member, ok := f.users[strings.ToLower(email)]
	return member, ok, nil
}

func (f *fakeStore) AddMember(_ context.Context, _ string, _ string, userID, _ uuid.UUID) (time.Time, bool, error) {
	f.added = append(f.added, userID)
	return time.Unix(0, 0).UTC(), f.addResult, nil
}

func (f *fakeStore) RemoveMember(_ context.Context, _ string, _ string, userID uuid.UUID) (bool, error) {
	f.removeCall = append(f.removeCall, userID)
	return f.removed, nil
}

func session(canCreate bool) auth.Session {
	return auth.Session{TenantID: "acme", UserID: uuid.New(), CanCreateProjects: canCreate}
}

func service(st *fakeStore) *Service {
	return New(st, st)
}

func TestCreateRequiresPermission(t *testing.T) {
	st := newFakeStore()
	_, err := service(st).Create(context.Background(), session(false), CreateInput{ProductID: "shop", Name: "Shop"})

	if !errors.Is(err, ErrNoCreatePermission) {
		t.Fatalf("error = %v, want ErrNoCreatePermission", err)
	}
	if st.created != nil {
		t.Fatalf("project must not be created without permission")
	}
}

func TestCreateRegistersProject(t *testing.T) {
	st := newFakeStore()
	created, err := service(st).Create(context.Background(), session(true), CreateInput{
		ProductID:   "  shop  ",
		Name:        " Shop ",
		Description: " desc ",
	})
	if err != nil {
		t.Fatal(err)
	}

	if st.created == nil || st.created.ProductID != "shop" || st.created.Name != "Shop" || st.created.Description != "desc" {
		t.Fatalf("unexpected normalized input: %+v", st.created)
	}
	if created.ProductID != "shop" || created.Role != ProjectRoleOwner {
		t.Fatalf("unexpected project: %+v", created)
	}
}

func TestCreateRejectsInvalidInput(t *testing.T) {
	cases := map[string]CreateInput{
		"empty id":         {ProductID: "  ", Name: "Shop"},
		"id with slash":    {ProductID: "sh/op", Name: "Shop"},
		"id too long":      {ProductID: string(make([]byte, 200)), Name: "Shop"},
		"empty name":       {ProductID: "shop", Name: " "},
		"description long": {ProductID: "shop", Name: "Shop", Description: string(make([]byte, 5000))},
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := service(newFakeStore()).Create(context.Background(), session(true), in)
			if err == nil {
				t.Fatalf("input %+v must be rejected", in)
			}
		})
	}
}

func TestCreatePropagatesConflict(t *testing.T) {
	st := newFakeStore()
	st.createErr = ErrProjectExists
	_, err := service(st).Create(context.Background(), session(true), CreateInput{ProductID: "shop", Name: "Shop"})

	if !errors.Is(err, ErrProjectExists) {
		t.Fatalf("error = %v, want ErrProjectExists", err)
	}
}

func TestListPaginates(t *testing.T) {
	st := newFakeStore()
	for _, id := range []string{"a", "b", "c"} {
		st.projects[id] = Project{ProductID: id}
		st.order = append(st.order, id)
	}

	page, err := service(st).List(context.Background(), session(false), "", 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 2 || page.NextCursor == "" {
		t.Fatalf("page = %+v", page)
	}

	next, err := service(st).List(context.Background(), session(false), page.NextCursor, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(next.Items) != 1 || next.Items[0].ProductID != "c" || next.NextCursor != "" {
		t.Fatalf("second page = %+v", next)
	}
}

func TestListRejectsBrokenCursor(t *testing.T) {
	_, err := service(newFakeStore()).List(context.Background(), session(false), "!!!", 10)

	if !errors.Is(err, ErrInvalidCursor) {
		t.Fatalf("error = %v, want ErrInvalidCursor", err)
	}
}

func TestMembersIncludeOwner(t *testing.T) {
	st := newFakeStore()
	owner := Member{UserID: uuid.New(), IsOwner: true, Email: "o@x"}
	st.owners["shop"] = owner
	st.members["shop"] = []Member{{UserID: uuid.New(), Email: "m@x"}}
	st.roles["shop"] = access.RoleMember

	page, err := service(st).Members(context.Background(), session(false), "shop", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 2 || !page.Items[0].IsOwner {
		t.Fatalf("owner must be listed first: %+v", page.Items)
	}
}

func TestMembersRequireAccess(t *testing.T) {
	_, err := service(newFakeStore()).Members(context.Background(), session(false), "shop", "", 10)

	if !errors.Is(err, ErrProjectNotFound) {
		t.Fatalf("error = %v, want ErrProjectNotFound", err)
	}
}

func TestAddMemberRequiresOwner(t *testing.T) {
	st := newFakeStore()
	st.roles["shop"] = access.RoleMember
	_, err := service(st).AddMember(context.Background(), session(false), "shop", "m@x")

	if !errors.Is(err, ErrNotOwner) {
		t.Fatalf("error = %v, want ErrNotOwner", err)
	}
	if len(st.searches) != 0 {
		t.Fatalf("member lookup must not run for a non-owner")
	}
}

func TestAddMemberFindsExistingUserByEmail(t *testing.T) {
	st := newFakeStore()
	st.roles["shop"] = access.RoleOwner
	target := Member{UserID: uuid.New(), DisplayName: "Member", Email: "m@x"}
	st.users["m@x"] = target
	st.owners["shop"] = Member{UserID: uuid.New(), IsOwner: true}
	st.addResult = true

	member, err := service(st).AddMember(context.Background(), session(false), "shop", " M@X ")
	if err != nil {
		t.Fatal(err)
	}
	if member.UserID != target.UserID {
		t.Fatalf("unexpected member: %+v", member)
	}
	if len(st.added) != 1 || st.added[0] != target.UserID {
		t.Fatalf("member was not stored: %+v", st.added)
	}
}

func TestAddMemberRejectsUnknownEmail(t *testing.T) {
	st := newFakeStore()
	st.roles["shop"] = access.RoleOwner

	_, err := service(st).AddMember(context.Background(), session(false), "shop", "ghost@x")

	if !errors.Is(err, ErrMemberNotFound) {
		t.Fatalf("error = %v, want ErrMemberNotFound", err)
	}
}

func TestAddMemberRejectsOwner(t *testing.T) {
	st := newFakeStore()
	st.roles["shop"] = access.RoleOwner
	ownerID := uuid.New()
	st.owners["shop"] = Member{UserID: ownerID, IsOwner: true}
	st.users["o@x"] = Member{UserID: ownerID, Email: "o@x"}

	_, err := service(st).AddMember(context.Background(), session(false), "shop", "o@x")

	if !errors.Is(err, ErrOwnerRemoval) {
		t.Fatalf("error = %v, want ErrOwnerRemoval", err)
	}
}

func TestRemoveMemberGuardsOwner(t *testing.T) {
	st := newFakeStore()
	st.roles["shop"] = access.RoleOwner
	ownerID := uuid.New()
	st.owners["shop"] = Member{UserID: ownerID, IsOwner: true}

	err := service(st).RemoveMember(context.Background(), session(false), "shop", ownerID)

	if !errors.Is(err, ErrOwnerRemoval) {
		t.Fatalf("error = %v, want ErrOwnerRemoval", err)
	}
}

func TestRemoveMemberRequiresOwner(t *testing.T) {
	st := newFakeStore()
	st.roles["shop"] = access.RoleMember

	err := service(st).RemoveMember(context.Background(), session(false), "shop", uuid.New())

	if !errors.Is(err, ErrNotOwner) {
		t.Fatalf("error = %v, want ErrNotOwner", err)
	}
}

func TestRemoveMemberReportsMissingMember(t *testing.T) {
	st := newFakeStore()
	st.roles["shop"] = access.RoleOwner
	st.owners["shop"] = Member{UserID: uuid.New(), IsOwner: true}
	st.removed = false

	err := service(st).RemoveMember(context.Background(), session(false), "shop", uuid.New())

	if !errors.Is(err, ErrProjectNotFound) {
		t.Fatalf("error = %v, want ErrProjectNotFound", err)
	}
}

func TestRemoveMemberDeletes(t *testing.T) {
	st := newFakeStore()
	st.roles["shop"] = access.RoleOwner
	st.owners["shop"] = Member{UserID: uuid.New(), IsOwner: true}
	st.removed = true
	target := uuid.New()

	if err := service(st).RemoveMember(context.Background(), session(false), "shop", target); err != nil {
		t.Fatal(err)
	}
	if len(st.removeCall) != 1 || st.removeCall[0] != target {
		t.Fatalf("member was not removed: %+v", st.removeCall)
	}
}

func TestSetUploadPermissionRequiresOwner(t *testing.T) {
	st := newFakeStore()
	st.roles["shop"] = access.RoleMember
	svc := New(st, st)

	if _, err := svc.SetUploadPermission(context.Background(), session(true), "shop", uuid.New(), true); !errors.Is(err, ErrNotOwner) {
		t.Fatalf("error = %v, want ErrNotOwner", err)
	}
}

func TestSetUploadPermissionRejectsOwnerTarget(t *testing.T) {
	st := newFakeStore()
	st.roles["shop"] = access.RoleOwner
	owner := Member{UserID: uuid.New(), Email: "owner@example.test", IsOwner: true}
	st.owners["shop"] = owner
	svc := New(st, st)

	if _, err := svc.SetUploadPermission(context.Background(), session(true), "shop", owner.UserID, true); !errors.Is(err, ErrOwnerRemoval) {
		t.Fatalf("error = %v, want ErrOwnerRemoval", err)
	}
}

func TestSetUploadPermissionUpdatesMember(t *testing.T) {
	st := newFakeStore()
	st.roles["shop"] = access.RoleOwner
	st.owners["shop"] = Member{UserID: uuid.New(), IsOwner: true}
	member := Member{UserID: uuid.New(), Email: "member@example.test"}
	st.members["shop"] = []Member{member}
	svc := New(st, st)

	updated, err := svc.SetUploadPermission(context.Background(), session(true), "shop", member.UserID, true)
	if err != nil {
		t.Fatal(err)
	}
	if !updated.CanUploadReports || updated.UserID != member.UserID {
		t.Fatalf("member = %+v", updated)
	}
}

func TestSetUploadPermissionMissingMember(t *testing.T) {
	st := newFakeStore()
	st.roles["shop"] = access.RoleOwner
	st.owners["shop"] = Member{UserID: uuid.New(), IsOwner: true}
	svc := New(st, st)

	if _, err := svc.SetUploadPermission(context.Background(), session(true), "shop", uuid.New(), true); !errors.Is(err, ErrMemberNotFound) {
		t.Fatalf("error = %v, want ErrMemberNotFound", err)
	}
}
