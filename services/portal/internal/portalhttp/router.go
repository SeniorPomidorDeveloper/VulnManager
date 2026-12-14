package portalhttp

import (
	"log/slog"
	"net/http"

	openapi_types "github.com/oapi-codegen/runtime/types"

	"vulnmanager/services/portal/gen/api"
)

func Router(handler *Handler, projectsHandler *Projects, scansHandler *Scans, findingsHandler *Findings, clustersHandler *Clusters, reportsHandler *Reports, guard *Auth, projectGuard *ProjectGuard, log *slog.Logger) *http.ServeMux {
	mux := http.NewServeMux()
	api.HandlerWithOptions(combined{handler: handler, projects: projectsHandler, scans: scansHandler, findings: findingsHandler, clusters: clustersHandler, reports: reportsHandler}, api.StdHTTPServerOptions{
		BaseRouter:       mux,
		ErrorHandlerFunc: InvalidRequest(log),
		Middlewares: []api.MiddlewareFunc{
			projectGuard.Require,
			guard.RequireUnlessPublic,
		},
	})
	return mux
}

type combined struct {
	handler  *Handler
	projects *Projects
	scans    *Scans
	findings *Findings
	clusters *Clusters
	reports  *Reports
}

func (c combined) GetRawFinding(w http.ResponseWriter, r *http.Request, projectID api.ProjectId, findingID api.FindingId) {
	c.reports.RawFinding(w, r, projectID, findingID)
}

func (c combined) DownloadScanReport(w http.ResponseWriter, r *http.Request, projectID api.ProjectId, scanID api.ScanId) {
	c.reports.ScanReport(w, r, projectID, scanID)
}

func (c combined) SetProjectMemberReportUpload(w http.ResponseWriter, r *http.Request, projectID api.ProjectId, userID openapi_types.UUID, params api.SetProjectMemberReportUploadParams) {
	c.projects.SetMemberUpload(w, r, projectID, userID, params)
}

func (c combined) UploadReport(w http.ResponseWriter, r *http.Request, projectID api.ProjectId, params api.UploadReportParams) {
	c.reports.Upload(w, r, projectID, params)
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
	c.projects.List(w, r, params)
}

func (c combined) CreateProject(w http.ResponseWriter, r *http.Request, params api.CreateProjectParams) {
	c.projects.Create(w, r, params)
}

func (c combined) GetProject(w http.ResponseWriter, r *http.Request, projectID api.ProjectId) {
	c.projects.Get(w, r, projectID)
}

func (c combined) ListProjectMembers(w http.ResponseWriter, r *http.Request, projectID api.ProjectId, params api.ListProjectMembersParams) {
	c.projects.Members(w, r, projectID, params)
}

func (c combined) AddProjectMember(w http.ResponseWriter, r *http.Request, projectID api.ProjectId, params api.AddProjectMemberParams) {
	c.projects.AddMember(w, r, projectID, params)
}

func (c combined) RemoveProjectMember(w http.ResponseWriter, r *http.Request, projectID api.ProjectId, userID openapi_types.UUID, params api.RemoveProjectMemberParams) {
	c.projects.RemoveMember(w, r, projectID, userID, params)
}

func (c combined) ListScans(w http.ResponseWriter, r *http.Request, projectID api.ProjectId, params api.ListScansParams) {
	c.scans.List(w, r, projectID, params)
}

func (c combined) GetScan(w http.ResponseWriter, r *http.Request, projectID api.ProjectId, scanID api.ScanId) {
	c.scans.Get(w, r, projectID, scanID)
}

func (c combined) ListFindings(w http.ResponseWriter, r *http.Request, projectID api.ProjectId, params api.ListFindingsParams) {
	c.findings.List(w, r, projectID, params)
}

func (c combined) GetFinding(w http.ResponseWriter, r *http.Request, projectID api.ProjectId, findingID api.FindingId) {
	c.findings.GetByID(w, r, projectID, findingID)
}

func (c combined) GetCluster(w http.ResponseWriter, r *http.Request, projectID api.ProjectId, clusterID openapi_types.UUID, params api.GetClusterParams) {
	c.clusters.Get(w, r, projectID, clusterID, params)
}
