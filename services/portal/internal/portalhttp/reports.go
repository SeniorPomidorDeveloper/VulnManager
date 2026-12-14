package portalhttp

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"

	openapi_types "github.com/oapi-codegen/runtime/types"

	"vulnmanager/services/portal/gen/api"
	"vulnmanager/services/portal/internal/auth"
	"vulnmanager/services/portal/internal/reports"
)

type ReportService interface {
	RawFinding(ctx context.Context, sess auth.Session, productID string, id openapi_types.UUID) ([]byte, error)
	ScanReport(ctx context.Context, sess auth.Session, productID string, id openapi_types.UUID) (reports.Report, error)
	Upload(ctx context.Context, productID, tool, reportContext, scanID string, body io.Reader, size int64) (reports.Accepted, error)
}

type Reports struct {
	service ReportService
	log     *slog.Logger
}

func NewReports(service ReportService, log *slog.Logger) *Reports {
	return &Reports{service: service, log: log}
}

func (h *Reports) RawFinding(w http.ResponseWriter, r *http.Request, projectID api.ProjectId, findingID api.FindingId) {
	sess, ok := sessionFrom(r.Context())
	if !ok {
		fail(w, h.log, unauthorized("session is not established"))
		return
	}
	raw, err := h.service.RawFinding(r.Context(), sess, projectID, findingID)
	if h.failed(w, err, "read raw finding") {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(raw); err != nil {
		h.log.Warn("cannot write raw finding", "error", err)
	}
}

func (h *Reports) ScanReport(w http.ResponseWriter, r *http.Request, projectID api.ProjectId, scanID api.ScanId) {
	sess, ok := sessionFrom(r.Context())
	if !ok {
		fail(w, h.log, unauthorized("session is not established"))
		return
	}
	report, err := h.service.ScanReport(r.Context(), sess, projectID, scanID)
	if h.failed(w, err, "open scan report") {
		return
	}
	defer func() { _ = report.Body.Close() }()

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename=\""+report.Filename+"\"")
	if report.Size > 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(report.Size, 10))
	}
	w.WriteHeader(http.StatusOK)
	if _, err := io.Copy(w, report.Body); err != nil {
		h.log.Warn("cannot stream scan report", "error", err)
	}
}

func (h *Reports) Upload(w http.ResponseWriter, r *http.Request, projectID api.ProjectId, params api.UploadReportParams) {
	sess, ok := sessionFrom(r.Context())
	if !ok {
		fail(w, h.log, unauthorized("session is not established"))
		return
	}
	if !checkCSRF(w, h.log, params.XCSRFToken, sess.CSRFToken) {
		return
	}
	accepted, err := h.service.Upload(
		r.Context(),
		projectID,
		params.Tool,
		valueOrEmpty(params.Context),
		valueOrEmpty(params.ScanId),
		r.Body,
		r.ContentLength,
	)
	if h.uploadFailed(w, err) {
		return
	}
	writeJSON(w, h.log, http.StatusAccepted, "application/json", api.ReportAccepted{
		ScanId: accepted.ScanID,
		Sha256: accepted.SHA256,
	})
}

func (h *Reports) uploadFailed(w http.ResponseWriter, err error) bool {
	if err == nil {
		return false
	}
	switch {
	case errors.Is(err, reports.ErrNotConfigured), errors.Is(err, reports.ErrUnavailable):
		h.log.Error("cannot upload report to ingest", "error", err)
		fail(w, h.log, unavailable("ingest is unavailable"))
	case errors.Is(err, reports.ErrInvalid):
		fail(w, h.log, badRequest(err.Error()))
	case errors.Is(err, reports.ErrTooLarge):
		fail(w, h.log, reportTooLarge("report exceeds the allowed size"))
	default:
		fail(w, h.log, internal("upload report", err))
	}
	return true
}

func (h *Reports) failed(w http.ResponseWriter, err error, op string) bool {
	if err == nil {
		return false
	}
	switch {
	case errors.Is(err, reports.ErrNotFound):
		fail(w, h.log, notFound("report is not found"))
	case errors.Is(err, reports.ErrStorageNotConfigured):
		h.log.Error("report storage is not configured", "error", err)
		fail(w, h.log, unavailable("report storage is not configured"))
	case errors.Is(err, reports.ErrUnavailable):
		h.log.Error("report storage is unavailable", "error", err)
		fail(w, h.log, unavailable("report storage is unavailable"))
	default:
		fail(w, h.log, internal(op, err))
	}
	return true
}
