package app

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"vulnmanager/services/enrichment/gen/db"
	"vulnmanager/services/enrichment/internal/catalog"
)

type service struct {
	db      *pgxpool.Pool
	cache   *redis.Client
	client  *http.Client
	config  config
	log     *slog.Logger
	metrics *metrics
}

const activateCatalog = `
CREATE TEMP TABLE bdu_next ON COMMIT DROP AS
SELECT identifier, jsonb_agg(card ORDER BY bdu_id) AS matches
FROM bdu_stage GROUP BY identifier;
CREATE UNIQUE INDEX ON bdu_next (identifier);
ANALYZE bdu_next;
CREATE TEMP TABLE bdu_changed ON COMMIT DROP AS
SELECT COALESCE(n.identifier, b.identifier) AS identifier
FROM bdu_next n FULL JOIN bdu_lookup b USING (identifier)
WHERE n.matches IS DISTINCT FROM b.matches;
DELETE FROM bdu_lookup b USING bdu_changed c
WHERE b.identifier = c.identifier;
INSERT INTO bdu_lookup (identifier, matches)
SELECT n.identifier, n.matches FROM bdu_next n JOIN bdu_changed c USING (identifier);
INSERT INTO bdu_enrichment_job (tenant_id, import_run_id)
SELECT DISTINCT p.tenant_id, p.import_run_id
FROM bdu_changed c
JOIN finding f ON f.vuln_id = c.identifier AND f.vuln_source IN ('bdu', 'cve')
JOIN processing_run p ON p.tenant_id = f.tenant_id AND p.import_run_id = f.import_run_id
ORDER BY p.tenant_id, p.import_run_id
ON CONFLICT (tenant_id, import_run_id) DO UPDATE SET available_at = now(), attempts = 0;
`

func (s *service) importCatalog(ctx context.Context) (resultErr error) {
	ctx, span := startSpan(ctx, "bdu.refresh")
	defer func() { endSpan(span, resultErr) }()
	conn, err := s.db.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	q := db.New(tx)
	locked, err := q.LockSnapshotImport(ctx)
	if err != nil || !locked {
		return err
	}
	snapshot, err := q.GetSnapshot(ctx)
	current, loaded := snapshot.Checksum, snapshot.ImportedAt.Time
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if time.Since(loaded) < s.config.refresh {
		return nil
	}
	f, size, version, err := catalog.Download(ctx, s.client, s.config.catalogURL)
	if err != nil {
		return err
	}
	defer catalog.RemoveTemp(f)
	if current != version {
		reader, err := catalog.OpenXML(f, size)
		if err != nil {
			return err
		}
		defer reader.Close()
		const createStage = `CREATE TEMP TABLE bdu_stage (
			identifier text NOT NULL, bdu_id text NOT NULL, card jsonb NOT NULL,
			PRIMARY KEY (identifier, bdu_id)
		) ON COMMIT DROP`
		if _, err := tx.Exec(ctx, createStage); err != nil {
			return err
		}
		if err := catalog.Stage(ctx, tx, reader, s.config.minRecords); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, activateCatalog); err != nil {
			return err
		}
	}
	err = q.UpsertSnapshot(ctx, version)
	if err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	s.metrics.imports.WithLabelValues("success").Inc()
	s.log.Info("BDU snapshot checked", "checksum", version, "changed", current != version)
	return nil
}

type job struct {
	tenant string
	run    pgtype.UUID
}

func (s *service) processJob(ctx context.Context) (bool, error) {
	tx, err := s.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return false, err
	}
	defer tx.Rollback(context.Background())
	q := db.New(tx)
	snapshot, err := q.GetSnapshot(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	row, err := q.ClaimJob(ctx)
	task := job{tenant: row.TenantID, run: row.ImportRunID}
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}

	work, err := tx.Begin(ctx)
	if err != nil {
		return false, err
	}
	if err := s.enrich(ctx, work, task, snapshot.Version); err != nil {
		if rollbackErr := work.Rollback(ctx); rollbackErr != nil {
			return true, errors.Join(err, rollbackErr)
		}
		retryErr := q.RetryJob(ctx, db.RetryJobParams{TenantID: task.tenant, ImportRunID: task.run})
		if retryErr == nil {
			retryErr = tx.Commit(ctx)
		}
		return true, errors.Join(err, retryErr)
	}
	if err := work.Commit(ctx); err != nil {
		return true, err
	}
	err = q.DeleteJob(ctx, db.DeleteJobParams{TenantID: task.tenant, ImportRunID: task.run})
	if err != nil {
		return true, err
	}
	return true, tx.Commit(ctx)
}

func (s *service) enrich(ctx context.Context, tx pgx.Tx, task job, version string) (resultErr error) {
	ctx, span := startSpan(ctx, "bdu.enrich_run")
	defer func() { endSpan(span, resultErr) }()
	q := db.New(tx)
	ids, err := q.ListFindingIdentifiers(ctx, db.ListFindingIdentifiersParams{TenantID: task.tenant, ImportRunID: task.run})
	if err != nil {
		return err
	}

	for start := 0; start < len(ids); start += 512 {
		matches, err := s.lookup(ctx, tx, version, ids[start:min(start+512, len(ids))])
		if err != nil {
			return err
		}
		data, err := json.Marshal(matches)
		if err != nil {
			return err
		}
		if err := q.SaveFindingEnrichment(ctx, db.SaveFindingEnrichmentParams{TenantID: task.tenant, ImportRunID: task.run, SourceVersion: version, Column4: data}); err != nil {
			return err
		}
	}
	return nil
}
