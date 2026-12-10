package portalhttp

import (
	"log/slog"
	"net/http"

	openapi_types "github.com/oapi-codegen/runtime/types"

	"vulnmanager/services/portal/gen/api"
)

func Router(handler *Handler, stubs *Stubs, guard *Auth, projects *ProjectGuard, log *slog.Logger) *http.ServeMux {
	mux := http.NewServeMux()
	api.HandlerWithOptions(combined{handler: handler, stubs: stubs}, api.StdHTTPServerOptions{
		BaseRouter:       mux,
		ErrorHandlerFunc: InvalidRequest(log),
		Middlewares: []api.MiddlewareFunc{
			projects.Require,
			guard.RequireUnlessPublic,
		},
	})
	return mux
}

type combined struct {
	handler *Handler
	stubs   *Stubs
}

func (c combined) Login(w http.ResponseWriter, r *http.Request) {
	c.handler.Login(w, r)
}

func (c combined) LoginCallback(w http.ResponseWriter, r *http.Request, params api.LoginCallbackParams) {
	c.handler.LoginCallback(w, r, params)
}

func (c combined) Logout(w http.ResponseWriter, r *http.Request, params api.LogoutParams) {
	c.handler.Logout(w, r, params)
}

func (c combined) GetCurrentUser(w http.ResponseWriter, r *http.Request) {
	c.handler.GetCurrentUser(w, r)
}

func (c combined) ListProjects(w http.ResponseWriter, r *http.Request, params api.ListProjectsParams) {
	c.stubs.ListProjects(w, r, params)
}

func (c combined) CreateProject(w http.ResponseWriter, r *http.Request, params api.CreateProjectParams) {
	c.stubs.CreateProject(w, r, params)
}

func (c combined) GetProject(w http.ResponseWriter, r *http.Request, projectID api.ProjectId) {
	c.stubs.GetProject(w, r, projectID)
}

func (c combined) ListProjectMembers(w http.ResponseWriter, r *http.Request, projectID api.ProjectId, params api.ListProjectMembersParams) {
	c.stubs.ListProjectMembers(w, r, projectID, params)
}

func (c combined) AddProjectMember(w http.ResponseWriter, r *http.Request, projectID api.ProjectId, params api.AddProjectMemberParams) {
	c.stubs.AddProjectMember(w, r, projectID, params)
}

func (c combined) RemoveProjectMember(w http.ResponseWriter, r *http.Request, projectID api.ProjectId, userID openapi_types.UUID, params api.RemoveProjectMemberParams) {
	c.stubs.RemoveProjectMember(w, r, projectID, userID, params)
}

func (c combined) ListScans(w http.ResponseWriter, r *http.Request, projectID api.ProjectId, params api.ListScansParams) {
	c.stubs.ListScans(w, r, projectID, params)
}

func (c combined) GetScan(w http.ResponseWriter, r *http.Request, projectID api.ProjectId, scanID api.ScanId) {
	c.stubs.GetScan(w, r, projectID, scanID)
}

func (c combined) DownloadScanReport(w http.ResponseWriter, r *http.Request, projectID api.ProjectId, scanID api.ScanId) {
	c.stubs.DownloadScanReport(w, r, projectID, scanID)
}

func (c combined) ListFindings(w http.ResponseWriter, r *http.Request, projectID api.ProjectId, params api.ListFindingsParams) {
	c.stubs.ListFindings(w, r, projectID, params)
}

func (c combined) GetFinding(w http.ResponseWriter, r *http.Request, projectID api.ProjectId, findingID api.FindingId) {
	c.stubs.GetFinding(w, r, projectID, findingID)
}

func (c combined) GetRawFinding(w http.ResponseWriter, r *http.Request, projectID api.ProjectId, findingID api.FindingId) {
	c.stubs.GetRawFinding(w, r, projectID, findingID)
}

func (c combined) GetCluster(w http.ResponseWriter, r *http.Request, projectID api.ProjectId, clusterID openapi_types.UUID, params api.GetClusterParams) {
	c.stubs.GetCluster(w, r, projectID, clusterID, params)
}
