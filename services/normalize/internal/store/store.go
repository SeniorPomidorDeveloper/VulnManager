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
	"github.com/jackc/pgx/v5/pgxpool"

	"vulnmanager/modules/model"
	"vulnmanager/services/normalize/gen/db"
)

const (
	componentAttempts = 3
	defaultBatchSize  = 1000
	schemeCVSS        = "cvss"
	schemeScanner     = "scanner"
)

var (
	ErrAlreadyCompleted = errors.New("store: report is already processed")
	ErrComponentRace    = errors.New("store: component was created concurrently and is not visible yet")
)

type Store struct {
	pool      *pgxpool.Pool
	newID     func() uuid.UUID
	batchSize int
}

type Tx struct {
	queries    *db.Queries
	shared     *db.Queries
	components map[string]uuid.UUID
	newID      func() uuid.UUID
	batchSize  int
	batch      batch
}

type batch struct {
	findings []db.CopyFindingsParams
	cwes     []db.CopyFindingCWEsParams
	ratings  []db.CopyFindingRatingsParams
}

type Run struct {
	Scope  model.Scope
	Tool   model.ToolName
	ScanID model.ScanID
	RawKey string
	SHA256 string
}

type provenanceRecord struct {
	Tool                   string `json:"tool"`
	ToolVersion            string `json:"tool_version"`
	ScanID                 string `json:"scan_id"`
	ContextSnapshotVersion string `json:"context_snapshot_version"`
}

type diagnosticRecord struct {
	Level   string `json:"level"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

type statsRecord struct {
	Findings int    `json:"findings"`
	Error    string `json:"error,omitempty"`
}

type Backlog struct {
	Runs      int
	OldestAge time.Duration
}

func New(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool, newID: uuid.New, batchSize: defaultBatchSize}
}

func (s *Store) InTx(ctx context.Context, fn func(*Tx) error) (err error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer func() {
		if rbErr := tx.Rollback(ctx); rbErr != nil && !errors.Is(rbErr, pgx.ErrTxClosed) {
			err = errors.Join(err, fmt.Errorf("rollback: %w", rbErr))
		}
	}()

	if err := fn(s.newTx(db.New(tx), db.New(s.pool))); err != nil {
		return err
	}
	return commit(ctx, tx)
}

func (s *Store) newTx(queries, shared *db.Queries) *Tx {
	return &Tx{
		queries: queries, shared: shared, components: map[string]uuid.UUID{},
		newID: s.newID, batchSize: s.batchSize,
	}
}

func commit(ctx context.Context, tx pgx.Tx) error {
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

func (s *Store) MarkPublished(ctx context.Context, tenant model.TenantID, id model.ImportRunID) (bool, error) {
	runID, err := uuid.Parse(string(id))
	if err != nil {
		return false, fmt.Errorf("import run id: %w", err)
	}
	changed, err := db.New(s.pool).MarkImportRunPublished(ctx, db.MarkImportRunPublishedParams{TenantID: string(tenant), ID: runID})
	if err != nil {
		return false, fmt.Errorf("mark import run published: %w", err)
	}
	return changed > 0, nil
}

func (s *Store) UnpublishedRun(ctx context.Context, run Run) (model.ImportRunID, bool, error) {
	id, err := db.New(s.pool).UnpublishedImportRun(ctx, db.UnpublishedImportRunParams{
		TenantID:  string(run.Scope.TenantID),
		ScopeKey:  string(run.Scope.Key()),
		ToolName:  string(run.Tool),
		RawSha256: run.SHA256,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("unpublished import run: %w", err)
	}
	return model.ImportRunID(id.String()), true, nil
}

func (s *Store) Backlog(ctx context.Context) (Backlog, error) {
	row, err := db.New(s.pool).UnpublishedImportRuns(ctx)
	if err != nil {
		return Backlog{}, fmt.Errorf("unpublished import runs: %w", err)
	}
	return Backlog{Runs: int(row.Runs), OldestAge: time.Duration(row.OldestAgeSeconds * float64(time.Second))}, nil
}

func (s *Store) FailRun(ctx context.Context, run Run, reason string) error {
	stats, err := json.Marshal(statsRecord{Error: reason})
	if err != nil {
		return fmt.Errorf("encode stats: %w", err)
	}
	return s.InTx(ctx, func(tx *Tx) error {
		return tx.queries.FailImportRun(ctx, db.FailImportRunParams{
			TenantID:  string(run.Scope.TenantID),
			ScopeKey:  string(run.Scope.Key()),
			ProductID: string(run.Scope.ProductID),
			ContextID: string(run.Scope.ContextID),
			ToolName:  string(run.Tool),
			ScanID:    string(run.ScanID),
			RawKey:    run.RawKey,
			RawSha256: run.SHA256,
			Stats:     stats,
		})
	})
}

func (t *Tx) StartRun(ctx context.Context, run Run) (model.ImportRunID, error) {
	id, err := t.queries.UpsertImportRun(ctx, db.UpsertImportRunParams{
		TenantID:  string(run.Scope.TenantID),
		ScopeKey:  string(run.Scope.Key()),
		ProductID: string(run.Scope.ProductID),
		ContextID: string(run.Scope.ContextID),
		ToolName:  string(run.Tool),
		ScanID:    string(run.ScanID),
		RawKey:    run.RawKey,
		RawSha256: run.SHA256,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrAlreadyCompleted
	}
	if err != nil {
		return "", fmt.Errorf("start import run: %w", err)
	}
	return model.ImportRunID(id.String()), nil
}

func vulnColumns(id model.VulnID) (source, value pgtype.Text) {
	valid := !id.IsZero()
	return pgtype.Text{String: string(id.Source), Valid: valid}, pgtype.Text{String: id.Value, Valid: valid}
}

func (t *Tx) componentID(ctx context.Context, tenant model.TenantID, component model.Component) (pgtype.UUID, error) {
	if component.IsZero() {
		return pgtype.UUID{}, nil
	}
	key := string(tenant) + "|" + string(component.PURL)
	if id, cached := t.components[key]; cached {
		return pgtype.UUID{Bytes: id, Valid: true}, nil
	}
	id, err := t.getOrCreateComponent(ctx, db.GetOrCreateComponentParams{
		TenantID:  string(tenant),
		Purl:      string(component.PURL),
		Type:      string(component.Type),
		Namespace: component.Namespace,
		Name:      component.Name,
		Version:   component.Version,
	})
	if err != nil {
		return pgtype.UUID{}, fmt.Errorf("component: %w", err)
	}
	t.components[key] = id
	return pgtype.UUID{Bytes: id, Valid: true}, nil
}

func (t *Tx) getOrCreateComponent(ctx context.Context, params db.GetOrCreateComponentParams) (uuid.UUID, error) {
	for range componentAttempts {
		id, err := t.shared.GetOrCreateComponent(ctx, params)
		if !errors.Is(err, pgx.ErrNoRows) {
			return id, err
		}
	}
	return uuid.UUID{}, ErrComponentRace
}

func (t *Tx) AddFinding(ctx context.Context, finding model.Finding) error {
	runID, err := uuid.Parse(string(finding.ImportRunID))
	if err != nil {
		return fmt.Errorf("import run id: %w", err)
	}
	provenance, err := provenanceJSON(finding.Provenance)
	if err != nil {
		return err
	}
	diagnostics, err := diagnosticsJSON(finding.Diagnostics)
	if err != nil {
		return err
	}
	vulnSource, vulnValue := vulnColumns(finding.VulnID)
	componentID, err := t.componentID(ctx, finding.Scope.TenantID, finding.Component)
	if err != nil {
		return err
	}
	findingID := t.newID()
	t.batch.findings = append(t.batch.findings, db.CopyFindingsParams{
		ID:            findingID,
		TenantID:      string(finding.Scope.TenantID),
		ImportRunID:   runID,
		ScopeKey:      string(finding.Scope.Key()),
		ProductID:     string(finding.Scope.ProductID),
		ContextID:     string(finding.Scope.ContextID),
		ToolFindingID: string(finding.ToolFindingID),
		Kind:          finding.Kind.String(),
		Title:         finding.Title,
		Description:   finding.Description,
		SeverityRaw:   string(finding.SeverityRaw),
		Severity:      finding.Severity.String(),
		VulnSource:    vulnSource,
		VulnID:        vulnValue,
		ComponentID:   componentID,
		Location:      finding.Location,
		Raw:           finding.Raw,
		Provenance:    provenance,
		AlgoVersion:   finding.AlgoVersion,
		Diagnostics:   diagnostics,
		DetectedAt:    finding.DetectedAt,
		RuleID:        pgtype.Text{String: string(finding.RuleID), Valid: finding.RuleID != ""},
	})
	t.addCWEs(finding.Scope.TenantID, findingID, finding.CWE)
	t.addRatings(finding.Scope.TenantID, findingID, ratingsOf(finding))
	if len(t.batch.findings) >= t.batchSize {
		return t.flush(ctx)
	}
	return nil
}

func (t *Tx) addCWEs(tenant model.TenantID, findingID uuid.UUID, list []model.CWEName) {
	seen := make(map[model.CWEName]bool, len(list))
	for _, cwe := range list {
		if seen[cwe] {
			continue
		}
		seen[cwe] = true
		t.batch.cwes = append(t.batch.cwes, db.CopyFindingCWEsParams{
			TenantID: string(tenant), FindingID: findingID, Cwe: string(cwe),
		})
	}
}

func (t *Tx) flush(ctx context.Context) error {
	if len(t.batch.findings) > 0 {
		if _, err := t.queries.CopyFindings(ctx, t.batch.findings); err != nil {
			return fmt.Errorf("copy findings: %w", err)
		}
	}
	if len(t.batch.cwes) > 0 {
		if _, err := t.queries.CopyFindingCWEs(ctx, t.batch.cwes); err != nil {
			return fmt.Errorf("copy finding cwes: %w", err)
		}
	}
	if len(t.batch.ratings) > 0 {
		if _, err := t.queries.CopyFindingRatings(ctx, t.batch.ratings); err != nil {
			return fmt.Errorf("copy finding ratings: %w", err)
		}
	}
	t.batch.findings = t.batch.findings[:0]
	t.batch.cwes = t.batch.cwes[:0]
	t.batch.ratings = t.batch.ratings[:0]
	return nil
}

type rating struct {
	source  string
	scheme  string
	version string
	vector  string
	score   float64
}

type ratingKey struct {
	source  string
	scheme  string
	version string
	vector  string
}

func ratingsOf(finding model.Finding) []rating {
	ratings := make([]rating, 0, len(finding.CVSS)+1)
	for _, score := range finding.CVSS {
		ratings = append(ratings, rating{
			source: string(score.Source), scheme: schemeCVSS,
			version: string(score.Version), vector: string(score.Vector), score: float64(score.BaseScore),
		})
	}
	if finding.ScannerScore != nil {
		ratings = append(ratings, rating{
			source: string(finding.Provenance.Tool), scheme: schemeScanner, score: float64(*finding.ScannerScore),
		})
	}
	return ratings
}

func (t *Tx) addRatings(tenant model.TenantID, findingID uuid.UUID, ratings []rating) {
	seen := make(map[ratingKey]bool, len(ratings))
	for _, r := range ratings {
		key := ratingKey{source: r.source, scheme: r.scheme, version: r.version, vector: r.vector}
		if seen[key] {
			continue
		}
		seen[key] = true
		t.batch.ratings = append(t.batch.ratings, db.CopyFindingRatingsParams{
			TenantID: string(tenant), FindingID: findingID, Source: r.source, Scheme: r.scheme,
			Version: r.version, Vector: r.vector, Score: r.score,
		})
	}
}

func (t *Tx) CompleteRun(ctx context.Context, id model.ImportRunID, findings int) error {
	runID, err := uuid.Parse(string(id))
	if err != nil {
		return fmt.Errorf("import run id: %w", err)
	}
	if err := t.flush(ctx); err != nil {
		return err
	}
	stats, err := json.Marshal(statsRecord{Findings: findings})
	if err != nil {
		return fmt.Errorf("encode stats: %w", err)
	}
	if err := t.queries.CompleteImportRun(ctx, db.CompleteImportRunParams{ID: runID, Stats: stats}); err != nil {
		return fmt.Errorf("complete import run: %w", err)
	}
	return nil
}

func provenanceJSON(provenance model.Provenance) ([]byte, error) {
	encoded, err := json.Marshal(provenanceRecord{
		Tool:                   string(provenance.Tool),
		ToolVersion:            string(provenance.ToolVersion),
		ScanID:                 string(provenance.ScanID),
		ContextSnapshotVersion: provenance.ContextSnapshotVersion,
	})
	if err != nil {
		return nil, fmt.Errorf("encode provenance: %w", err)
	}
	return encoded, nil
}

func diagnosticsJSON(diagnostics model.Diagnostics) ([]byte, error) {
	records := make([]diagnosticRecord, 0, len(diagnostics))
	for _, diagnostic := range diagnostics {
		records = append(records, diagnosticRecord{
			Level:   string(diagnostic.Level),
			Code:    diagnostic.Code,
			Message: diagnostic.Message,
		})
	}
	encoded, err := json.Marshal(records)
	if err != nil {
		return nil, fmt.Errorf("encode diagnostics: %w", err)
	}
	return encoded, nil
}
