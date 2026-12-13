package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"vulnmanager/services/portal/gen/db"
	"vulnmanager/services/portal/internal/scans"
)

func (s *Store) ListScans(ctx context.Context, tenant, productID string, filter scans.Filter, after scans.Cursor, limit int) ([]scans.Scan, error) {
	params := db.ListProjectScansParams{
		TenantID:  tenant,
		ProductID: productID,
		PageLimit: int32(limit),
	}
	if filter.Tool != "" {
		params.ToolName = pgtype.Text{String: filter.Tool, Valid: true}
	}
	if filter.Context != "" {
		params.ContextID = pgtype.Text{String: filter.Context, Valid: true}
	}
	if filter.Status != "" {
		params.Status = pgtype.Text{String: filter.Status, Valid: true}
	}
	if !after.StartedAt.IsZero() {
		params.AfterStartedAt = pgtype.Timestamptz{Time: after.StartedAt, Valid: true}
		params.AfterID = pgtype.UUID{Bytes: after.ID, Valid: true}
	}

	rows, err := s.q.ListProjectScans(ctx, params)
	if err != nil {
		return nil, fmt.Errorf("list project scans: %w", err)
	}
	items := make([]scans.Scan, 0, len(rows))
	for _, row := range rows {
		scan, err := scanFromRow(
			row.ID, row.ScanID, row.ContextID, row.ToolName, row.Status, row.Completeness,
			row.StartedAt, row.FinishedAt, row.Stats, row.Processed, row.FindingCount,
		)
		if err != nil {
			return nil, err
		}
		items = append(items, scan)
	}
	return items, nil
}

func (s *Store) Scan(ctx context.Context, tenant, productID string, id uuid.UUID) (scans.Scan, bool, error) {
	row, err := s.q.GetProjectScan(ctx, db.GetProjectScanParams{
		TenantID:  tenant,
		ProductID: productID,
		ID:        id,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return scans.Scan{}, false, nil
	}
	if err != nil {
		return scans.Scan{}, false, fmt.Errorf("read project scan: %w", err)
	}
	scan, err := scanFromRow(
		row.ID, row.ScanID, row.ContextID, row.ToolName, row.Status, row.Completeness,
		row.StartedAt, row.FinishedAt, row.Stats, row.Processed, row.FindingCount,
	)
	if err != nil {
		return scans.Scan{}, false, err
	}
	return scan, true, nil
}

func (s *Store) ScanDiagnostics(ctx context.Context, tenant string, id uuid.UUID) ([]scans.Diagnostic, error) {
	rows, err := s.q.ListScanFindingDiagnostics(ctx, db.ListScanFindingDiagnosticsParams{
		TenantID:    tenant,
		ImportRunID: id,
	})
	if err != nil {
		return nil, fmt.Errorf("list scan diagnostics: %w", err)
	}
	items := make([]scans.Diagnostic, 0, len(rows))
	for _, row := range rows {
		items = append(items, scans.Diagnostic{
			Level:   row.Level,
			Code:    row.Code,
			Message: row.Message,
			Count:   int(row.Findings),
		})
	}
	return items, nil
}

func scanFromRow(
	id uuid.UUID,
	scanID, contextID, tool, status, completeness string,
	startedAt time.Time,
	finishedAt pgtype.Timestamptz,
	stats []byte,
	processed bool,
	findingCount int64,
) (scans.Scan, error) {
	scan := scans.Scan{
		ID:            id,
		ScannerScanID: scanID,
		ContextID:     contextID,
		Tool:          tool,
		Status:        scans.Status(status),
		Completeness:  scans.Completeness(completeness),
		StartedAt:     startedAt,
		Stats:         decodeStats(stats),
	}
	if finishedAt.Valid {
		finished := finishedAt.Time
		scan.FinishedAt = &finished
	}
	scan.ProcessingStatus = scans.ProcessingPending
	if processed {
		scan.ProcessingStatus = scans.ProcessingCompleted
	}
	if scan.Status != scans.StatusRunning {
		count := int(findingCount)
		scan.FindingCount = &count
	}
	return scan, nil
}

func decodeStats(raw []byte) map[string]any {
	if len(raw) == 0 {
		return map[string]any{}
	}
	var stats map[string]any
	if err := json.Unmarshal(raw, &stats); err != nil {
		return map[string]any{}
	}
	if stats == nil {
		return map[string]any{}
	}
	return stats
}
