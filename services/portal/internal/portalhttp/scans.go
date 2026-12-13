package portalhttp

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	openapi_types "github.com/oapi-codegen/runtime/types"

	"vulnmanager/services/portal/gen/api"
	"vulnmanager/services/portal/internal/auth"
	"vulnmanager/services/portal/internal/scans"
)

type ScanService interface {
	List(ctx context.Context, sess auth.Session, productID, cursor string, filter scans.Filter, limit int) (scans.Page, error)
	Get(ctx context.Context, sess auth.Session, productID string, id openapi_types.UUID) (scans.Scan, error)
}

type Scans struct {
	service ScanService
	log     *slog.Logger
}

func NewScans(service ScanService, log *slog.Logger) *Scans {
	return &Scans{service: service, log: log}
}

func (h *Scans) List(w http.ResponseWriter, r *http.Request, projectID api.ProjectId, params api.ListScansParams) {
	sess, ok := sessionFrom(r.Context())
	if !ok {
		fail(w, h.log, unauthorized("session is not established"))
		return
	}
	filter := scans.Filter{}
	if params.Tool != nil {
		filter.Tool = *params.Tool
	}
	if params.Context != nil {
		filter.Context = *params.Context
	}
	if params.Status != nil {
		filter.Status = string(*params.Status)
	}

	page, err := h.service.List(r.Context(), sess, projectID, valueOrEmpty(params.Cursor), filter, limitOf(params.Limit))
	if h.failed(w, err, "list project scans") {
		return
	}
	writeJSON(w, h.log, http.StatusOK, "application/json", api.ScanPage{
		Items:      scanModels(page.Items),
		NextCursor: cursorOrNil(page.NextCursor),
	})
}

func (h *Scans) Get(w http.ResponseWriter, r *http.Request, projectID api.ProjectId, scanID api.ScanId) {
	sess, ok := sessionFrom(r.Context())
	if !ok {
		fail(w, h.log, unauthorized("session is not established"))
		return
	}
	scan, err := h.service.Get(r.Context(), sess, projectID, scanID)
	if h.failed(w, err, "read project scan") {
		return
	}
	writeJSON(w, h.log, http.StatusOK, "application/json", scanModel(scan))
}

func (h *Scans) failed(w http.ResponseWriter, err error, op string) bool {
	if err == nil {
		return false
	}
	switch {
	case errors.Is(err, scans.ErrNotFound):
		fail(w, h.log, notFound("scan is not found"))
	case errors.Is(err, scans.ErrInvalidCursor), errors.Is(err, scans.ErrInvalidFilter):
		fail(w, h.log, badRequest(err.Error()))
	default:
		fail(w, h.log, internal(op, err))
	}
	return true
}

func scanModels(items []scans.Scan) []api.Scan {
	models := make([]api.Scan, 0, len(items))
	for _, item := range items {
		models = append(models, scanModel(item))
	}
	return models
}

func scanModel(scan scans.Scan) api.Scan {
	model := api.Scan{
		Id:               scan.ID,
		ScannerScanId:    scan.ScannerScanID,
		Context:          scan.ContextID,
		Tool:             scan.Tool,
		Status:           api.ScanStatus(scan.Status),
		Completeness:     api.ScanCompleteness(scan.Completeness),
		ProcessingStatus: api.ScanProcessingStatus(scan.ProcessingStatus),
		StartedAt:        scan.StartedAt,
		FinishedAt:       scan.FinishedAt,
		FindingCount:     scan.FindingCount,
	}
	if len(scan.Stats) > 0 {
		stats := scan.Stats
		model.Stats = &stats
	}
	if scan.Diagnostics != nil {
		diagnostics := make([]api.ScanDiagnostic, 0, len(scan.Diagnostics))
		for _, item := range scan.Diagnostics {
			diagnostics = append(diagnostics, api.ScanDiagnostic{
				Level:   api.ScanDiagnosticLevel(item.Level),
				Code:    item.Code,
				Message: item.Message,
				Count:   item.Count,
			})
		}
		model.Diagnostics = &diagnostics
	}
	return model
}
