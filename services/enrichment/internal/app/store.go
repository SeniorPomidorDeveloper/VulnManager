package app

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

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
	var locked bool
	if err := tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock(840498, 1)").Scan(&locked); err != nil || !locked {
		return err
	}
	var current string
	var loaded time.Time
	err = tx.QueryRow(ctx, "SELECT checksum, imported_at FROM bdu_snapshot WHERE singleton").Scan(&current, &loaded)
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
	_, err = tx.Exec(ctx, `INSERT INTO bdu_snapshot (version, checksum) VALUES (gen_random_uuid()::text, $1)
		ON CONFLICT (singleton) DO UPDATE SET
			version = CASE WHEN bdu_snapshot.checksum = EXCLUDED.checksum THEN bdu_snapshot.version ELSE EXCLUDED.version END,
			checksum = EXCLUDED.checksum, imported_at = now()`, version)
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
	run    string
}

func (s *service) processJob(ctx context.Context) (bool, error) {
	tx, err := s.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return false, err
	}
	defer tx.Rollback(context.Background())
	var version string
	err = tx.QueryRow(ctx, "SELECT version FROM bdu_snapshot WHERE singleton").Scan(&version)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var task job
	err = tx.QueryRow(ctx, `SELECT tenant_id, import_run_id::text FROM bdu_enrichment_job
		WHERE available_at <= now() ORDER BY available_at, tenant_id, import_run_id
		LIMIT 1 FOR UPDATE SKIP LOCKED`).Scan(&task.tenant, &task.run)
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
	if err := s.enrich(ctx, work, task, version); err != nil {
		if rollbackErr := work.Rollback(ctx); rollbackErr != nil {
			return true, errors.Join(err, rollbackErr)
		}
		_, retryErr := tx.Exec(ctx, `UPDATE bdu_enrichment_job
			SET attempts = attempts + 1,
			    available_at = now() + make_interval(secs => LEAST(300, (1 << LEAST(attempts, 8))))
			WHERE tenant_id = $1 AND import_run_id = $2::text::uuid`, task.tenant, task.run)
		if retryErr == nil {
			retryErr = tx.Commit(ctx)
		}
		return true, errors.Join(err, retryErr)
	}
	if err := work.Commit(ctx); err != nil {
		return true, err
	}
	_, err = tx.Exec(ctx, "DELETE FROM bdu_enrichment_job WHERE tenant_id = $1 AND import_run_id = $2::text::uuid", task.tenant, task.run)
	if err != nil {
		return true, err
	}
	return true, tx.Commit(ctx)
}

func (s *service) enrich(ctx context.Context, tx pgx.Tx, task job, version string) (resultErr error) {
	ctx, span := startSpan(ctx, "bdu.enrich_run")
	defer func() { endSpan(span, resultErr) }()
	const selectIDs = `SELECT DISTINCT vuln_id FROM finding WHERE tenant_id = $1
		AND import_run_id = $2::text::uuid AND vuln_source IN ('bdu', 'cve')`
	rows, err := tx.Query(ctx, selectIDs, task.tenant, task.run)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	const save = `
		INSERT INTO finding_enrichment (finding_id, tenant_id, source, source_version, lookup_id, data)
		SELECT f.id, f.tenant_id, 'bdu', $3, f.vuln_id, matches.value
		FROM jsonb_each($4::jsonb) matches
		JOIN finding f ON f.tenant_id = $1 AND f.import_run_id = $2::text::uuid
			AND f.vuln_id = matches.key AND f.vuln_source IN ('bdu', 'cve')
		WHERE NOT EXISTS (
			SELECT 1 FROM LATERAL (
				SELECT e.data FROM finding_enrichment e
				WHERE e.tenant_id = f.tenant_id AND e.finding_id = f.id AND e.source = 'bdu'
				ORDER BY e.observed_at DESC, e.source_version DESC LIMIT 1
			) last WHERE last.data = matches.value
		)
		ON CONFLICT (finding_id, source, source_version) DO NOTHING
	`
	for start := 0; start < len(ids); start += 512 {
		matches, err := s.lookup(ctx, tx, version, ids[start:min(start+512, len(ids))])
		if err != nil {
			return err
		}
		data, err := json.Marshal(matches)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, save, task.tenant, task.run, version, data); err != nil {
			return err
		}
	}
	return nil
}
