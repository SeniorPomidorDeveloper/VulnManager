-- name: ListProjectScans :many
SELECT r.id,
       r.scan_id,
       r.context_id,
       r.tool_name,
       r.status,
       r.completeness,
       r.started_at,
       r.finished_at,
       r.stats,
       (pr.import_run_id IS NOT NULL)::boolean AS processed,
       (SELECT count(*) FROM finding f
        WHERE f.tenant_id = r.tenant_id AND f.import_run_id = r.id)::bigint AS finding_count
FROM import_run r
LEFT JOIN processing_run pr ON pr.tenant_id = r.tenant_id AND pr.import_run_id = r.id
WHERE r.tenant_id = @tenant_id
  AND r.product_id = @product_id
  AND (sqlc.narg('tool_name')::text IS NULL OR r.tool_name = sqlc.narg('tool_name')::text)
  AND (sqlc.narg('context_id')::text IS NULL OR r.context_id = sqlc.narg('context_id')::text)
  AND (sqlc.narg('status')::text IS NULL OR r.status = sqlc.narg('status')::text)
  AND (
      sqlc.narg('after_started_at')::timestamptz IS NULL
      OR (r.started_at, r.id) < (sqlc.narg('after_started_at')::timestamptz, sqlc.narg('after_id')::uuid)
  )
ORDER BY r.started_at DESC, r.id DESC
LIMIT @page_limit::integer;

-- name: GetProjectScan :one
SELECT r.id,
       r.scan_id,
       r.context_id,
       r.tool_name,
       r.status,
       r.completeness,
       r.started_at,
       r.finished_at,
       r.stats,
       (pr.import_run_id IS NOT NULL)::boolean AS processed,
       (SELECT count(*) FROM finding f
        WHERE f.tenant_id = r.tenant_id AND f.import_run_id = r.id)::bigint AS finding_count
FROM import_run r
LEFT JOIN processing_run pr ON pr.tenant_id = r.tenant_id AND pr.import_run_id = r.id
WHERE r.tenant_id = @tenant_id
  AND r.product_id = @product_id
  AND r.id = @id;

-- name: ListScanFindingDiagnostics :many
SELECT (d->>'level')::text AS level,
       (d->>'code')::text AS code,
       (d->>'message')::text AS message,
       count(*)::bigint AS findings
FROM finding f
CROSS JOIN LATERAL jsonb_array_elements(
    CASE WHEN jsonb_typeof(f.diagnostics) = 'array' THEN f.diagnostics ELSE '[]'::jsonb END
) AS d
WHERE f.tenant_id = @tenant_id
  AND f.import_run_id = @import_run_id
GROUP BY 1, 2, 3
ORDER BY 4 DESC, 3;
