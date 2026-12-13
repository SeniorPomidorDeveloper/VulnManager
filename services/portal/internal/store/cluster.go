package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"vulnmanager/services/portal/gen/db"
	"vulnmanager/services/portal/internal/clusters"
)

func (s *Store) GetCluster(ctx context.Context, tenant, productID string, id uuid.UUID) (clusters.Cluster, bool, error) {
	row, err := s.q.GetCluster(ctx, db.GetClusterParams{TenantID: tenant, ProductID: productID, ID: id})
	if errors.Is(err, pgx.ErrNoRows) {
		return clusters.Cluster{}, false, nil
	}
	if err != nil {
		return clusters.Cluster{}, false, fmt.Errorf("read cluster: %w", err)
	}
	return clusters.Cluster{ID: row.ID, AlgoVersion: row.AlgoVersion, CreatedAt: row.CreatedAt}, true, nil
}

func (s *Store) ListClusterMembers(ctx context.Context, tenant, productID string, clusterID uuid.UUID, after uuid.UUID, limit int) ([]clusters.Member, error) {
	params := db.ListClusterMembersParams{
		TenantID:  tenant,
		ProductID: productID,
		ClusterID: clusterID,
		PageLimit: int32(limit),
	}
	if after != uuid.Nil {
		params.AfterFindingID = pgtype.UUID{Bytes: after, Valid: true}
	}
	rows, err := s.q.ListClusterMembers(ctx, params)
	if err != nil {
		return nil, fmt.Errorf("list cluster members: %w", err)
	}
	items := make([]clusters.Member, 0, len(rows))
	for _, row := range rows {
		confidence, err := row.Confidence.Float64Value()
		if err != nil {
			confidence = pgtype.Float8{}
		}
		items = append(items, clusters.Member{
			FindingID:   row.FindingID,
			Confidence:  confidence.Float64,
			Reasons:     decodeReasons(row.Reasons),
			AlgoVersion: row.AlgoVersion,
			DecidedAt:   row.DecidedAt,
			DecidedBy:   row.DecidedBy,
		})
	}
	return items, nil
}

func decodeReasons(raw []byte) []map[string]any {
	if len(raw) == 0 {
		return []map[string]any{}
	}
	var value []map[string]any
	if err := json.Unmarshal(raw, &value); err != nil {
		return []map[string]any{}
	}
	if value == nil {
		return []map[string]any{}
	}
	return value
}
