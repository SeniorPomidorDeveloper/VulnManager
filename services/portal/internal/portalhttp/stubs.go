package portalhttp

import (
	"log/slog"
	"net/http"

	"vulnmanager/services/portal/gen/api"
)

type Stubs struct {
	log *slog.Logger
}

func NewStubs(log *slog.Logger) *Stubs {
	return &Stubs{log: log}
}

func (s *Stubs) DownloadScanReport(w http.ResponseWriter, _ *http.Request, _ api.ProjectId, _ api.ScanId) {
	s.pending(w, "download scan report")
}

func (s *Stubs) GetRawFinding(w http.ResponseWriter, _ *http.Request, _ api.ProjectId, _ api.FindingId) {
	s.pending(w, "get raw finding")
}

func (s *Stubs) pending(w http.ResponseWriter, op string) {
	s.log.Warn("portal endpoint is not implemented yet", "operation", op)
	fail(w, s.log, notImplemented("endpoint is not implemented yet"))
}
