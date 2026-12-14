package portalhttp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"

	openapi_types "github.com/oapi-codegen/runtime/types"

	"vulnmanager/services/portal/gen/api"
	"vulnmanager/services/portal/internal/auth"
	"vulnmanager/services/portal/internal/projects"
)

const maxProjectBodyBytes = 64 * 1024

type ProjectService interface {
	List(ctx context.Context, sess auth.Session, cursor string, limit int) (projects.Page[projects.Project], error)
	Get(ctx context.Context, sess auth.Session, productID string) (projects.Project, error)
	Create(ctx context.Context, sess auth.Session, in projects.CreateInput) (projects.Project, error)
	Members(ctx context.Context, sess auth.Session, productID, cursor string, limit int) (projects.Page[projects.Member], error)
	AddMember(ctx context.Context, sess auth.Session, productID, email string) (projects.Member, error)
	RemoveMember(ctx context.Context, sess auth.Session, productID string, userID openapi_types.UUID) error
	SetUploadPermission(ctx context.Context, sess auth.Session, productID string, userID openapi_types.UUID, allowed bool) (projects.Member, error)
}

type Projects struct {
	service ProjectService
	log     *slog.Logger
}

func NewProjects(service ProjectService, log *slog.Logger) *Projects {
	return &Projects{service: service, log: log}
}

func (h *Projects) List(w http.ResponseWriter, r *http.Request, params api.ListProjectsParams) {
	sess, ok := h.session(w, r)
	if !ok {
		return
	}
	page, err := h.service.List(r.Context(), sess, valueOrEmpty(params.Cursor), limitOf(params.Limit))
	if h.failed(w, err, "list projects") {
		return
	}
	writeJSON(w, h.log, http.StatusOK, "application/json", api.ProjectPage{
		Items:      projectModels(page.Items),
		NextCursor: cursorOrNil(page.NextCursor),
	})
}

func (h *Projects) Create(w http.ResponseWriter, r *http.Request, params api.CreateProjectParams) {
	sess, ok := h.session(w, r)
	if !ok {
		return
	}
	if !h.csrfOK(w, sess, params.XCSRFToken) {
		return
	}

	var body api.CreateProject
	if !h.decode(w, r, &body) {
		return
	}
	description := ""
	if body.Description != nil {
		description = *body.Description
	}

	project, err := h.service.Create(r.Context(), sess, projects.CreateInput{
		ProductID:   body.Id,
		Name:        body.Name,
		Description: description,
	})
	if h.failed(w, err, "create project") {
		return
	}
	w.Header().Set("Location", "/api/v1/projects/"+project.ProductID)
	writeJSON(w, h.log, http.StatusCreated, "application/json", projectModel(project))
}

func (h *Projects) Get(w http.ResponseWriter, r *http.Request, projectID api.ProjectId) {
	sess, ok := h.session(w, r)
	if !ok {
		return
	}
	project, err := h.service.Get(r.Context(), sess, projectID)
	if h.failed(w, err, "read project") {
		return
	}
	writeJSON(w, h.log, http.StatusOK, "application/json", projectModel(project))
}

func (h *Projects) Members(w http.ResponseWriter, r *http.Request, projectID api.ProjectId, params api.ListProjectMembersParams) {
	sess, ok := h.session(w, r)
	if !ok {
		return
	}
	page, err := h.service.Members(r.Context(), sess, projectID, valueOrEmpty(params.Cursor), limitOf(params.Limit))
	if h.failed(w, err, "list project members") {
		return
	}
	writeJSON(w, h.log, http.StatusOK, "application/json", api.MemberPage{
		Items:      memberModels(page.Items),
		NextCursor: cursorOrNil(page.NextCursor),
	})
}

func (h *Projects) AddMember(w http.ResponseWriter, r *http.Request, projectID api.ProjectId, params api.AddProjectMemberParams) {
	sess, ok := h.session(w, r)
	if !ok {
		return
	}
	if !h.csrfOK(w, sess, params.XCSRFToken) {
		return
	}

	var body struct {
		Email string `json:"email"`
	}
	if !h.decode(w, r, &body) {
		return
	}

	member, err := h.service.AddMember(r.Context(), sess, projectID, body.Email)
	if h.failed(w, err, "add project member") {
		return
	}
	writeJSON(w, h.log, http.StatusCreated, "application/json", memberModel(member))
}

func (h *Projects) RemoveMember(w http.ResponseWriter, r *http.Request, projectID api.ProjectId, userID openapi_types.UUID, params api.RemoveProjectMemberParams) {
	sess, ok := h.session(w, r)
	if !ok {
		return
	}
	if !h.csrfOK(w, sess, params.XCSRFToken) {
		return
	}

	err := h.service.RemoveMember(r.Context(), sess, projectID, userID)
	if h.failed(w, err, "remove project member") {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Projects) SetMemberUpload(w http.ResponseWriter, r *http.Request, projectID api.ProjectId, userID openapi_types.UUID, params api.SetProjectMemberReportUploadParams) {
	sess, ok := h.session(w, r)
	if !ok {
		return
	}
	if !h.csrfOK(w, sess, params.XCSRFToken) {
		return
	}

	var body struct {
		CanUploadReports *bool `json:"can_upload_reports"`
	}
	if !h.decode(w, r, &body) {
		return
	}
	if body.CanUploadReports == nil {
		fail(w, h.log, badRequest("can_upload_reports is required"))
		return
	}

	member, err := h.service.SetUploadPermission(r.Context(), sess, projectID, userID, *body.CanUploadReports)
	if h.failed(w, err, "set member upload permission") {
		return
	}
	writeJSON(w, h.log, http.StatusOK, "application/json", memberModel(member))
}

func (h *Projects) session(w http.ResponseWriter, r *http.Request) (auth.Session, bool) {
	sess, ok := sessionFrom(r.Context())
	if !ok {
		fail(w, h.log, unauthorized("session is not established"))
		return auth.Session{}, false
	}
	return sess, true
}

func (h *Projects) csrfOK(w http.ResponseWriter, sess auth.Session, token api.CsrfToken) bool {
	return checkCSRF(w, h.log, token, sess.CSRFToken)
}

func (h *Projects) decode(w http.ResponseWriter, r *http.Request, target any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxProjectBodyBytes))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		if errors.Is(err, io.EOF) {
			fail(w, h.log, badRequest("request body is empty"))
			return false
		}
		fail(w, h.log, badRequest("request body is not valid json"))
		return false
	}
	return true
}

func (h *Projects) failed(w http.ResponseWriter, err error, op string) bool {
	if err == nil {
		return false
	}
	switch {
	case errors.Is(err, projects.ErrNoCreatePermission):
		fail(w, h.log, forbidden("user cannot create projects"))
	case errors.Is(err, projects.ErrNotOwner):
		fail(w, h.log, forbidden("only the project owner can manage members"))
	case errors.Is(err, projects.ErrInvalidProjectID),
		errors.Is(err, projects.ErrInvalidName),
		errors.Is(err, projects.ErrInvalidDescription),
		errors.Is(err, projects.ErrInvalidCursor),
		errors.Is(err, projects.ErrMemberNotFound):
		fail(w, h.log, badRequest(err.Error()))
	case errors.Is(err, projects.ErrProjectExists):
		fail(w, h.log, conflict("project already exists"))
	case errors.Is(err, projects.ErrOwnerRemoval):
		fail(w, h.log, conflict("the project owner cannot be removed or re-added"))
	case errors.Is(err, projects.ErrProjectNotFound):
		fail(w, h.log, notFound("project is not found or not accessible"))
	default:
		fail(w, h.log, internal(op, err))
	}
	return true
}

func projectModels(items []projects.Project) []api.Project {
	models := make([]api.Project, 0, len(items))
	for _, item := range items {
		models = append(models, projectModel(item))
	}
	return models
}

func projectModel(project projects.Project) api.Project {
	return api.Project{
		Id:          project.ProductID,
		Name:        project.Name,
		Description: project.Description,
		CreatedAt:   project.CreatedAt,
		Role:        api.ProjectRole(project.Role),
		Owner:       userModel(project.Owner),
	}
}

func memberModels(items []projects.Member) []api.ProjectMember {
	models := make([]api.ProjectMember, 0, len(items))
	for _, item := range items {
		models = append(models, memberModel(item))
	}
	return models
}

func memberModel(member projects.Member) api.ProjectMember {
	role := api.ProjectMemberRoleMember
	if member.IsOwner {
		role = api.ProjectMemberRoleOwner
	}
	return api.ProjectMember{
		User:             userModel(member),
		Role:             role,
		CanUploadReports: member.CanUploadReports || member.IsOwner,
		AddedAt:          member.AddedAt,
	}
}

func userModel(member projects.Member) api.User {
	return api.User{
		Id:    member.UserID,
		Name:  member.DisplayName,
		Email: openapi_types.Email(member.Email),
	}
}

func cursorOrNil(cursor string) *string {
	if cursor == "" {
		return nil
	}
	return &cursor
}

func valueOrEmpty[T any](value *T) T {
	if value == nil {
		var zero T
		return zero
	}
	return *value
}

func limitOf(limit *api.Limit) int {
	if limit == nil {
		return 0
	}
	return *limit
}
