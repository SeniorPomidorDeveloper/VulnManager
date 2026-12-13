package portalhttp

import (
	"context"

	openapi_types "github.com/oapi-codegen/runtime/types"

	"vulnmanager/services/portal/internal/auth"
	"vulnmanager/services/portal/internal/findings"
)

type fakeFindings struct {
	finding   findings.Finding
	gotID     openapi_types.UUID
	page      findings.Page
	err       error
	gotFilter findings.Filter
	gotSort   findings.Sort
	gotCursor string
	gotLimit  int
	called    string
}

func (f *fakeFindings) Get(_ context.Context, _ auth.Session, _ string, id openapi_types.UUID) (findings.Finding, error) {
	f.called = "get"
	f.gotID = id
	return f.finding, f.err
}

func (f *fakeFindings) List(_ context.Context, _ auth.Session, _ string, filter findings.Filter, sort findings.Sort, cursor string, limit int) (findings.Page, error) {
	f.called = "list"
	f.gotFilter = filter
	f.gotSort = sort
	f.gotCursor = cursor
	f.gotLimit = limit
	return f.page, f.err
}
