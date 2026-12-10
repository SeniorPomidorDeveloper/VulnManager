package portalhttp

import (
	"log/slog"
	"net/http"

	openapi_types "github.com/oapi-codegen/runtime/types"

	"vulnmanager/services/portal/gen/api"
)

type Stubs struct {
	log *slog.Logger
}

func NewStubs(log *slog.Logger) *Stubs {
	return &Stubs{log: log}
}

func (s *Stubs) ListScans(w http.ResponseWriter, _ *http.Request, _ api.ProjectId, _ api.ListScansParams) {
	s.pending(w, "list scans")
}

func (s *Stubs) GetScan(w http.ResponseWriter, _ *http.Request, _ api.ProjectId, _ api.ScanId) {
	s.pending(w, "get scan")
}

func (s *Stubs) DownloadScanReport(w http.ResponseWriter, _ *http.Request, _ api.ProjectId, _ api.ScanId) {
	s.pending(w, "download scan report")
}

func (s *Stubs) ListFindings(w http.ResponseWriter, _ *http.Request, _ api.ProjectId, _ api.ListFindingsParams) {
	s.pending(w, "list findings")
}

func (s *Stubs) GetFinding(w http.ResponseWriter, _ *http.Request, _ api.ProjectId, _ api.FindingId) {
	s.pending(w, "get finding")
}

func (s *Stubs) GetRawFinding(w http.ResponseWriter, _ *http.Request, _ api.ProjectId, _ api.FindingId) {
	s.pending(w, "get raw finding")
}

func (s *Stubs) GetCluster(w http.ResponseWriter, _ *http.Request, _ api.ProjectId, _ openapi_types.UUID, _ api.GetClusterParams) {
	s.pending(w, "get cluster")
}

func (s *Stubs) pending(w http.ResponseWriter, op string) {
	s.log.Warn("portal endpoint is not implemented yet", "operation", op)
	fail(w, s.log, notImplemented("endpoint is not implemented yet"))
}
