package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"vulnmanager/services/portal/gen/db"
	"vulnmanager/services/portal/internal/reports"
)

func (s *Store) ScanReport(ctx context.Context, tenant, productID string, id uuid.UUID) (reports.ScanReport, bool, error) {
	row, err := s.q.GetScanReportKey(ctx, db.GetScanReportKeyParams{TenantID: tenant, ProductID: productID, ID: id})
	if errors.Is(err, pgx.ErrNoRows) {
		return reports.ScanReport{}, false, nil
	}
	if err != nil {
		return reports.ScanReport{}, false, fmt.Errorf("read scan report key: %w", err)
	}
	return reports.ScanReport{Key: row.RawKey, Tool: row.ToolName, Scan: row.ScanID}, true, nil
}
