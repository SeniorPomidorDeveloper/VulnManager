-- name: LockSnapshotImport :one
SELECT pg_try_advisory_xact_lock(840498, 1);

-- name: LockJobPublisher :one
SELECT pg_try_advisory_xact_lock(840498, 2);

-- name: GetSnapshot :one
SELECT version, checksum, imported_at FROM bdu_snapshot WHERE singleton;

-- name: UpsertSnapshot :exec
INSERT INTO bdu_snapshot (version, checksum) VALUES (gen_random_uuid()::text, $1)
ON CONFLICT (singleton) DO UPDATE SET
    version = CASE WHEN bdu_snapshot.checksum = EXCLUDED.checksum THEN bdu_snapshot.version ELSE EXCLUDED.version END,
    checksum = EXCLUDED.checksum, imported_at = now();

-- name: ClaimJob :one
SELECT tenant_id, import_run_id FROM bdu_enrichment_job
WHERE available_at <= now() ORDER BY available_at, tenant_id, import_run_id
LIMIT 1 FOR UPDATE SKIP LOCKED;

-- name: RetryJob :exec
UPDATE bdu_enrichment_job
SET attempts = attempts + 1,
    available_at = now() + make_interval(secs => LEAST(300, (1 << LEAST(attempts, 8))))
WHERE tenant_id = $1 AND import_run_id = $2;

-- name: DeleteJob :exec
DELETE FROM bdu_enrichment_job WHERE tenant_id = $1 AND import_run_id = $2;

-- name: ListFindingIdentifiers :many
SELECT DISTINCT vuln_id::text FROM finding WHERE tenant_id = $1
AND import_run_id = $2 AND vuln_source IN ('bdu', 'cve');

-- name: GetCatalogMatches :many
SELECT identifier, matches FROM bdu_lookup WHERE identifier = ANY($1::text[]);

-- name: CountReadyJobs :one
SELECT count(*) FROM (
    SELECT 1 FROM bdu_enrichment_job WHERE available_at <= now()
    AND EXISTS (SELECT 1 FROM bdu_snapshot WHERE singleton) LIMIT 32
) ready;
