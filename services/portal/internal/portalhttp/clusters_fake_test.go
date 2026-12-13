package portalhttp

import (
	"context"

	openapi_types "github.com/oapi-codegen/runtime/types"

	"vulnmanager/services/portal/internal/auth"
	"vulnmanager/services/portal/internal/clusters"
)

type fakeClusters struct {
	cluster   clusters.Cluster
	err       error
	gotID     openapi_types.UUID
	gotCursor string
	gotLimit  int
	called    string
}

func (f *fakeClusters) Get(_ context.Context, _ auth.Session, _ string, id openapi_types.UUID, cursor string, limit int) (clusters.Cluster, error) {
	f.called = "get"
	f.gotID = id
	f.gotCursor = cursor
	f.gotLimit = limit
	return f.cluster, f.err
}
