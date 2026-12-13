package portalhttp

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	openapi_types "github.com/oapi-codegen/runtime/types"

	"vulnmanager/services/portal/gen/api"
	"vulnmanager/services/portal/internal/auth"
	"vulnmanager/services/portal/internal/clusters"
	"vulnmanager/services/portal/internal/findings"
)

type FindingCardService interface {
	Get(ctx context.Context, sess auth.Session, productID string, id openapi_types.UUID) (findings.Finding, error)
}

type ClusterService interface {
	Get(ctx context.Context, sess auth.Session, productID string, id openapi_types.UUID, cursor string, limit int) (clusters.Cluster, error)
}

func (h *Findings) GetByID(w http.ResponseWriter, r *http.Request, projectID api.ProjectId, findingID api.FindingId) {
	sess, ok := sessionFrom(r.Context())
	if !ok {
		fail(w, h.log, unauthorized("session is not established"))
		return
	}
	finding, err := h.card.Get(r.Context(), sess, projectID, findingID)
	if h.failed(w, err, "read project finding") {
		return
	}
	writeJSON(w, h.log, http.StatusOK, "application/json", findingModel(finding))
}

func (h *Clusters) Get(w http.ResponseWriter, r *http.Request, projectID api.ProjectId, clusterID openapi_types.UUID, params api.GetClusterParams) {
	sess, ok := sessionFrom(r.Context())
	if !ok {
		fail(w, h.log, unauthorized("session is not established"))
		return
	}
	cluster, err := h.service.Get(r.Context(), sess, projectID, clusterID, valueOrEmpty(params.Cursor), limitOf(params.Limit))
	if h.failed(w, err, "read project cluster") {
		return
	}
	writeJSON(w, h.log, http.StatusOK, "application/json", clusterModel(cluster))
}

type Clusters struct {
	service ClusterService
	log     *slog.Logger
}

func NewClusters(service ClusterService, log *slog.Logger) *Clusters {
	return &Clusters{service: service, log: log}
}

func (h *Clusters) failed(w http.ResponseWriter, err error, op string) bool {
	if err == nil {
		return false
	}
	switch {
	case errors.Is(err, clusters.ErrNotFound):
		fail(w, h.log, notFound("cluster is not found"))
	case errors.Is(err, clusters.ErrInvalidCursor):
		fail(w, h.log, badRequest(err.Error()))
	default:
		fail(w, h.log, internal(op, err))
	}
	return true
}

func clusterModel(cluster clusters.Cluster) api.Cluster {
	members := make([]api.ClusterMember, 0, len(cluster.Members))
	for _, member := range cluster.Members {
		members = append(members, api.ClusterMember{
			FindingId:   member.FindingID,
			Confidence:  float32(member.Confidence),
			Reasons:     member.Reasons,
			AlgoVersion: member.AlgoVersion,
			DecidedAt:   member.DecidedAt,
			DecidedBy:   api.ClusterMemberDecidedBy(member.DecidedBy),
		})
	}
	return api.Cluster{
		Id:          cluster.ID,
		AlgoVersion: cluster.AlgoVersion,
		CreatedAt:   cluster.CreatedAt,
		Members:     members,
		NextCursor:  cursorOrNil(cluster.NextCursor),
	}
}
