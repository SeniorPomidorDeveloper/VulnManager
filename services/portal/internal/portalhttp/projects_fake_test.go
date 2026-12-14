package portalhttp

import (
	"context"

	"github.com/google/uuid"

	"vulnmanager/services/portal/internal/auth"
	"vulnmanager/services/portal/internal/projects"
)

type fakeProjects struct {
	page       projects.Page[projects.Project]
	members    projects.Page[projects.Member]
	project    projects.Project
	member     projects.Member
	err        error
	gotCreate  projects.CreateInput
	gotEmail   string
	gotRemove  uuid.UUID
	gotAllowed bool
	called     string
}

func (f *fakeProjects) List(context.Context, auth.Session, string, int) (projects.Page[projects.Project], error) {
	f.called = "list"
	return f.page, f.err
}

func (f *fakeProjects) Get(context.Context, auth.Session, string) (projects.Project, error) {
	f.called = "get"
	return f.project, f.err
}

func (f *fakeProjects) Create(_ context.Context, _ auth.Session, in projects.CreateInput) (projects.Project, error) {
	f.called = "create"
	f.gotCreate = in
	return f.project, f.err
}

func (f *fakeProjects) Members(context.Context, auth.Session, string, string, int) (projects.Page[projects.Member], error) {
	f.called = "members"
	return f.members, f.err
}

func (f *fakeProjects) AddMember(_ context.Context, _ auth.Session, _, email string) (projects.Member, error) {
	f.called = "add"
	f.gotEmail = email
	return f.member, f.err
}

func (f *fakeProjects) SetUploadPermission(_ context.Context, _ auth.Session, _ string, userID uuid.UUID, allowed bool) (projects.Member, error) {
	f.called = "set-upload"
	f.gotRemove = userID
	f.gotAllowed = allowed
	return f.member, f.err
}

func (f *fakeProjects) RemoveMember(_ context.Context, _ auth.Session, _ string, userID uuid.UUID) error {
	f.called = "remove"
	f.gotRemove = userID
	return f.err
}
