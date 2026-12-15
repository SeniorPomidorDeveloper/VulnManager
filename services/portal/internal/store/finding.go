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
	"vulnmanager/services/portal/internal/findings"
)

type findingParams struct {
	tenant         string
	product        string
	scanID         pgtype.UUID
	contextID      pgtype.Text
	toolName       pgtype.Text
	kind           pgtype.Text
	severity       pgtype.Text
	cwe            pgtype.Text
	vulnID         pgtype.Text
	ruleID         pgtype.Text
	path           pgtype.Text
	packageName    pgtype.Text
	packageVersion pgtype.Text
	purl           pgtype.Text
	cvssMin        pgtype.Float8
	cvssMax        pgtype.Float8
	detectedFrom   pgtype.Timestamptz
	detectedTo     pgtype.Timestamptz
	query          pgtype.Text
	pageLimit      int32
}

func newFindingParams(tenant, productID string, filter findings.Filter, limit int) findingParams {
	params := findingParams{
		tenant:    tenant,
		product:   productID,
		pageLimit: int32(limit),
	}
	if filter.ScanID != nil {
		params.scanID = pgtype.UUID{Bytes: *filter.ScanID, Valid: true}
	}
	params.contextID = textValue(filter.Context)
	params.toolName = textValue(filter.Tool)
	params.kind = textValue(filter.Kind)
	params.severity = textValue(filter.Severity)
	params.cwe = textValue(filter.CWE)
	params.vulnID = textValue(filter.Vulnerability)
	params.ruleID = textValue(filter.RuleID)
	params.path = textValue(filter.Path)
	params.packageName = textValue(filter.PackageName)
	params.packageVersion = textValue(filter.PackageVersion)
	params.purl = textValue(filter.PURL)
	params.query = textValue(filter.Query)
	if filter.CVSSMin != nil {
		params.cvssMin = pgtype.Float8{Float64: *filter.CVSSMin, Valid: true}
	}
	if filter.CVSSMax != nil {
		params.cvssMax = pgtype.Float8{Float64: *filter.CVSSMax, Valid: true}
	}
	if filter.DetectedFrom != nil {
		params.detectedFrom = pgtype.Timestamptz{Time: *filter.DetectedFrom, Valid: true}
	}
	if filter.DetectedTo != nil {
		params.detectedTo = pgtype.Timestamptz{Time: *filter.DetectedTo, Valid: true}
	}
	return params
}

func textValue(value string) pgtype.Text {
	if value == "" {
		return pgtype.Text{}
	}
	return pgtype.Text{String: value, Valid: true}
}

func (s *Store) ListFindingIDs(ctx context.Context, tenant, productID string, filter findings.Filter, sort findings.Sort, after findings.Cursor, limit int) ([]uuid.UUID, error) {
	params := newFindingParams(tenant, productID, filter, limit)

	switch sort {
	case findings.SortDetectedDesc:
		rows, err := s.q.ListFindingIDsByDetectedDesc(ctx, db.ListFindingIDsByDetectedDescParams{
			TenantID: params.tenant, ProductID: params.product,
			ScanID: params.scanID, ContextID: params.contextID, ToolName: params.toolName,
			Kind: params.kind, Severity: params.severity, Cwe: params.cwe, VulnID: params.vulnID,
			RuleID: params.ruleID, Path: params.path, PackageName: params.packageName,
			PackageVersion: params.packageVersion, Purl: params.purl, CvssMin: params.cvssMin,
			CvssMax: params.cvssMax, DetectedFrom: params.detectedFrom, DetectedTo: params.detectedTo,
			Query:           params.query,
			AfterDetectedAt: pgtype.Timestamptz{Time: after.DetectedAt, Valid: !after.Empty()},
			AfterID:         pgtype.UUID{Bytes: after.ID, Valid: !after.Empty()},
			PageLimit:       params.pageLimit,
		})
		if err != nil {
			return nil, fmt.Errorf("list finding ids: %w", err)
		}
		return rows, nil
	case findings.SortDetectedAsc:
		rows, err := s.q.ListFindingIDsByDetectedAsc(ctx, db.ListFindingIDsByDetectedAscParams{
			TenantID: params.tenant, ProductID: params.product,
			ScanID: params.scanID, ContextID: params.contextID, ToolName: params.toolName,
			Kind: params.kind, Severity: params.severity, Cwe: params.cwe, VulnID: params.vulnID,
			RuleID: params.ruleID, Path: params.path, PackageName: params.packageName,
			PackageVersion: params.packageVersion, Purl: params.purl, CvssMin: params.cvssMin,
			CvssMax: params.cvssMax, DetectedFrom: params.detectedFrom, DetectedTo: params.detectedTo,
			Query:           params.query,
			AfterDetectedAt: pgtype.Timestamptz{Time: after.DetectedAt, Valid: !after.Empty()},
			AfterID:         pgtype.UUID{Bytes: after.ID, Valid: !after.Empty()},
			PageLimit:       params.pageLimit,
		})
		if err != nil {
			return nil, fmt.Errorf("list finding ids: %w", err)
		}
		return rows, nil
	case findings.SortSeverityDesc:
		rows, err := s.q.ListFindingIDsBySeverityDesc(ctx, db.ListFindingIDsBySeverityDescParams{
			TenantID: params.tenant, ProductID: params.product,
			ScanID: params.scanID, ContextID: params.contextID, ToolName: params.toolName,
			Kind: params.kind, Severity: params.severity, Cwe: params.cwe, VulnID: params.vulnID,
			RuleID: params.ruleID, Path: params.path, PackageName: params.packageName,
			PackageVersion: params.packageVersion, Purl: params.purl, CvssMin: params.cvssMin,
			CvssMax: params.cvssMax, DetectedFrom: params.detectedFrom, DetectedTo: params.detectedTo,
			Query:             params.query,
			AfterSeverityRank: pgtype.Int2{Int16: after.SeverityRank, Valid: !after.Empty()},
			AfterID:           pgtype.UUID{Bytes: after.ID, Valid: !after.Empty()},
			PageLimit:         params.pageLimit,
		})
		if err != nil {
			return nil, fmt.Errorf("list finding ids: %w", err)
		}
		return rows, nil
	case findings.SortSeverityAsc:
		rows, err := s.q.ListFindingIDsBySeverityAsc(ctx, db.ListFindingIDsBySeverityAscParams{
			TenantID: params.tenant, ProductID: params.product,
			ScanID: params.scanID, ContextID: params.contextID, ToolName: params.toolName,
			Kind: params.kind, Severity: params.severity, Cwe: params.cwe, VulnID: params.vulnID,
			RuleID: params.ruleID, Path: params.path, PackageName: params.packageName,
			PackageVersion: params.packageVersion, Purl: params.purl, CvssMin: params.cvssMin,
			CvssMax: params.cvssMax, DetectedFrom: params.detectedFrom, DetectedTo: params.detectedTo,
			Query:             params.query,
			AfterSeverityRank: pgtype.Int2{Int16: after.SeverityRank, Valid: !after.Empty()},
			AfterID:           pgtype.UUID{Bytes: after.ID, Valid: !after.Empty()},
			PageLimit:         params.pageLimit,
		})
		if err != nil {
			return nil, fmt.Errorf("list finding ids: %w", err)
		}
		return rows, nil
	default:
		return nil, fmt.Errorf("list finding ids: unsupported sort %q", sort)
	}
}

func (s *Store) findingsByIDs(ctx context.Context, tenant, productID string, ids []uuid.UUID) ([]findings.Finding, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	rows, err := s.q.ListFindingsByIDs(ctx, db.ListFindingsByIDsParams{TenantID: tenant, ProductID: productID, Ids: ids})
	if err != nil {
		return nil, fmt.Errorf("read findings: %w", err)
	}
	items := make([]findings.Finding, 0, len(rows))
	for _, row := range rows {
		items = append(items, findingFromRow(row))
	}
	return items, nil
}

func findingFromRow(row db.ListFindingsByIDsRow) findings.Finding {
	finding := findings.Finding{
		ID:            row.ID,
		ScanID:        row.ImportRunID,
		ToolFindingID: row.ToolFindingID,
		ContextID:     row.ContextID,
		Kind:          row.Kind,
		Title:         row.Title,
		Description:   row.Description,
		Severity:      row.Severity,
		SeverityRaw:   row.SeverityRaw,
		Tool:          row.ToolName,
		DetectedAt:    row.DetectedAt,
		AlgoVersion:   row.AlgoVersion,
		CWE:           row.Cwe,
		Location:      decodeObject(row.Location),
		Diagnostics:   decodeDiagnostics(row.Diagnostics),
		ToolVersion:   decodeProvenance(row.Provenance),
	}
	if row.RuleID.Valid {
		value := row.RuleID.String
		finding.RuleID = &value
	}
	if row.VulnSource.Valid {
		value := row.VulnSource.String
		finding.VulnSource = &value
	}
	if row.VulnID.Valid {
		value := row.VulnID.String
		finding.VulnID = &value
	}
	if row.ClusterID.Valid {
		value := uuid.UUID(row.ClusterID.Bytes)
		finding.ClusterID = &value
	}
	if row.Purl.Valid {
		finding.Component = &findings.Component{
			PURL:      row.Purl.String,
			Type:      row.Type.String,
			Namespace: row.Namespace.String,
			Name:      row.Name.String,
			Version:   row.Version.String,
		}
	}
	finding.Ratings = decodeRatings(row.Ratings)
	return finding
}

func decodeObject(raw []byte) map[string]any {
	if len(raw) == 0 {
		return nil
	}
	var value map[string]any
	if err := json.Unmarshal(raw, &value); err != nil {
		return nil
	}
	return value
}

func decodeDiagnostics(raw []byte) []map[string]any {
	if len(raw) == 0 {
		return []map[string]any{}
	}
	var value []map[string]any
	if err := json.Unmarshal(raw, &value); err != nil {
		return nil
	}
	return value
}

func decodeProvenance(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	var value struct {
		ToolVersion string `json:"tool_version"`
	}
	if err := json.Unmarshal(raw, &value); err != nil {
		return ""
	}
	return value.ToolVersion
}

func decodeRatings(raw string) []findings.Rating {
	if raw == "" {
		return nil
	}
	var value []findings.Rating
	if err := json.Unmarshal([]byte(raw), &value); err != nil {
		return nil
	}
	return value
}

func (s *Store) FindingRaw(ctx context.Context, tenant, productID string, id uuid.UUID) ([]byte, bool, error) {
	raw, err := s.q.GetFindingRaw(ctx, db.GetFindingRawParams{TenantID: tenant, ProductID: productID, ID: id})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("read raw finding: %w", err)
	}
	return raw, true, nil
}

func (s *Store) FindingsByIDs(ctx context.Context, tenant, productID string, ids []uuid.UUID) ([]findings.Finding, error) {
	items, err := s.findingsByIDs(ctx, tenant, productID, ids)
	if err != nil || len(items) == 0 {
		return items, err
	}
	byID, err := s.enrichmentsByFinding(ctx, tenant, ids)
	if err != nil {
		return nil, err
	}
	for i := range items {
		items[i].Enrichments = byID[items[i].ID]
	}
	return items, nil
}

func (s *Store) enrichmentsByFinding(ctx context.Context, tenant string, ids []uuid.UUID) (map[uuid.UUID][]findings.Enrichment, error) {
	rows, err := s.q.ListFindingEnrichments(ctx, db.ListFindingEnrichmentsParams{TenantID: tenant, FindingIds: ids})
	if err != nil {
		return nil, fmt.Errorf("list finding enrichments: %w", err)
	}
	byID := make(map[uuid.UUID][]findings.Enrichment, len(rows))
	for _, row := range rows {
		enrichment := findings.Enrichment{
			Source:        row.Source,
			SourceVersion: row.SourceVersion,
			LookupID:      row.LookupID,
			ObservedAt:    row.ObservedAt,
			Matches:       decodeMatches(row.Data),
		}
		byID[row.FindingID] = append(byID[row.FindingID], enrichment)
	}
	return byID, nil
}

func decodeMatches(raw []byte) []map[string]any {
	if len(raw) == 0 {
		return nil
	}
	var value []map[string]any
	if err := json.Unmarshal(raw, &value); err != nil {
		return nil
	}
	return value
}
