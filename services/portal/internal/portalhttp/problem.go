package portalhttp

import (
	"encoding/json"
	"log/slog"
	"net/http"

	"vulnmanager/services/portal/gen/api"
)

const retryAfterSeconds = "5"

type problem struct {
	status int
	code   string
	detail string
	op     string
	cause  error
}

func badRequest(detail string) *problem {
	return &problem{status: http.StatusBadRequest, code: "bad_request", detail: detail}
}

func unauthorized(detail string) *problem {
	return &problem{status: http.StatusUnauthorized, code: "unauthorized", detail: detail}
}

func forbidden(detail string) *problem {
	return &problem{status: http.StatusForbidden, code: "forbidden", detail: detail}
}

func reportTooLarge(detail string) *problem {
	return &problem{status: http.StatusRequestEntityTooLarge, code: "report_too_large", detail: detail}
}

func notFound(detail string) *problem {
	return &problem{status: http.StatusNotFound, code: "not_found", detail: detail}
}

func conflict(detail string) *problem {
	return &problem{status: http.StatusConflict, code: "conflict", detail: detail}
}

func unavailable(detail string) *problem {
	return &problem{status: http.StatusServiceUnavailable, code: "unavailable", detail: detail}
}

func internal(op string, err error) *problem {
	return &problem{status: http.StatusInternalServerError, code: "internal", detail: "internal error", op: op, cause: err}
}

func checkCSRF(w http.ResponseWriter, log *slog.Logger, token, want string) bool {
	if token != want {
		fail(w, log, forbidden("csrf token does not match the session"))
		return false
	}
	return true
}

func fail(w http.ResponseWriter, log *slog.Logger, p *problem) {
	if p.cause != nil {
		log.Error("portal request failed", "op", p.op, "error", p.cause)
	}
	if p.status == http.StatusServiceUnavailable {
		w.Header().Set("Retry-After", retryAfterSeconds)
	}
	writeProblem(w, log, p.status, p.code, p.detail)
}

func writeProblem(w http.ResponseWriter, log *slog.Logger, status int, code, detail string) {
	writeJSON(w, log, status, "application/problem+json", api.Problem{
		Type:   code,
		Title:  http.StatusText(status),
		Status: status,
		Detail: &detail,
	})
}

func writeJSON(w http.ResponseWriter, log *slog.Logger, status int, contentType string, v any) {
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Warn("cannot write response", "error", err)
	}
}

func InvalidRequest(log *slog.Logger) func(http.ResponseWriter, *http.Request, error) {
	return func(w http.ResponseWriter, _ *http.Request, err error) {
		writeProblem(w, log, http.StatusBadRequest, "bad_request", err.Error())
	}
}
