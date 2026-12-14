-- name: ListFindingIDsByDetectedDesc :many
SELECT f.id
FROM finding f
JOIN import_run r ON r.id = f.import_run_id
WHERE f.tenant_id = @tenant_id
  AND f.product_id = @product_id
  AND (sqlc.narg('scan_id')::uuid IS NULL OR f.import_run_id = sqlc.narg('scan_id')::uuid)
  AND (sqlc.narg('context_id')::text IS NULL OR f.context_id = sqlc.narg('context_id')::text)
  AND (sqlc.narg('tool_name')::text IS NULL OR r.tool_name = sqlc.narg('tool_name')::text)
  AND (sqlc.narg('kind')::text IS NULL OR f.kind = sqlc.narg('kind')::text)
  AND (sqlc.narg('severity')::text IS NULL OR f.severity = sqlc.narg('severity')::text)
  AND (sqlc.narg('cwe')::text IS NULL OR EXISTS (
      SELECT 1 FROM finding_cwe fc
      WHERE fc.tenant_id = f.tenant_id AND fc.finding_id = f.id AND fc.cwe = sqlc.narg('cwe')::text))
  AND (sqlc.narg('vuln_id')::text IS NULL OR f.vuln_id = sqlc.narg('vuln_id')::text)
  AND (sqlc.narg('rule_id')::text IS NULL OR f.rule_id = sqlc.narg('rule_id')::text)
  AND (sqlc.narg('path')::text IS NULL
       OR coalesce(f.location->>'uri', f.location->>'target') = sqlc.narg('path')::text)
  AND (
      (sqlc.narg('package_name')::text IS NULL AND sqlc.narg('package_version')::text IS NULL AND sqlc.narg('purl')::text IS NULL)
      OR EXISTS (
          SELECT 1 FROM component c
          WHERE c.id = f.component_id
            AND (sqlc.narg('package_name')::text IS NULL OR c.name = sqlc.narg('package_name')::text)
            AND (sqlc.narg('package_version')::text IS NULL OR c.version = sqlc.narg('package_version')::text)
            AND (sqlc.narg('purl')::text IS NULL OR c.purl = sqlc.narg('purl')::text)))
  AND (
      (sqlc.narg('cvss_min')::float8 IS NULL AND sqlc.narg('cvss_max')::float8 IS NULL)
      OR EXISTS (
          SELECT 1 FROM finding_rating fr
          WHERE fr.tenant_id = f.tenant_id AND fr.finding_id = f.id
            AND (sqlc.narg('cvss_min')::float8 IS NULL OR fr.score >= sqlc.narg('cvss_min')::float8)
            AND (sqlc.narg('cvss_max')::float8 IS NULL OR fr.score <= sqlc.narg('cvss_max')::float8)))
  AND (sqlc.narg('detected_from')::timestamptz IS NULL OR f.detected_at >= sqlc.narg('detected_from')::timestamptz)
  AND (sqlc.narg('detected_to')::timestamptz IS NULL OR f.detected_at < sqlc.narg('detected_to')::timestamptz)
  AND (sqlc.narg('query')::text IS NULL
       OR f.title ILIKE '%' || sqlc.narg('query')::text || '%'
       OR f.description ILIKE '%' || sqlc.narg('query')::text || '%')
  AND (sqlc.narg('after_detected_at')::timestamptz IS NULL
       OR (f.detected_at, f.id) < (sqlc.narg('after_detected_at')::timestamptz, sqlc.narg('after_id')::uuid))
ORDER BY f.detected_at DESC, f.id DESC
LIMIT @page_limit::integer;

-- name: ListFindingIDsByDetectedAsc :many
SELECT f.id
FROM finding f
JOIN import_run r ON r.id = f.import_run_id
WHERE f.tenant_id = @tenant_id
  AND f.product_id = @product_id
  AND (sqlc.narg('scan_id')::uuid IS NULL OR f.import_run_id = sqlc.narg('scan_id')::uuid)
  AND (sqlc.narg('context_id')::text IS NULL OR f.context_id = sqlc.narg('context_id')::text)
  AND (sqlc.narg('tool_name')::text IS NULL OR r.tool_name = sqlc.narg('tool_name')::text)
  AND (sqlc.narg('kind')::text IS NULL OR f.kind = sqlc.narg('kind')::text)
  AND (sqlc.narg('severity')::text IS NULL OR f.severity = sqlc.narg('severity')::text)
  AND (sqlc.narg('cwe')::text IS NULL OR EXISTS (
      SELECT 1 FROM finding_cwe fc
      WHERE fc.tenant_id = f.tenant_id AND fc.finding_id = f.id AND fc.cwe = sqlc.narg('cwe')::text))
  AND (sqlc.narg('vuln_id')::text IS NULL OR f.vuln_id = sqlc.narg('vuln_id')::text)
  AND (sqlc.narg('rule_id')::text IS NULL OR f.rule_id = sqlc.narg('rule_id')::text)
  AND (sqlc.narg('path')::text IS NULL
       OR coalesce(f.location->>'uri', f.location->>'target') = sqlc.narg('path')::text)
  AND (
      (sqlc.narg('package_name')::text IS NULL AND sqlc.narg('package_version')::text IS NULL AND sqlc.narg('purl')::text IS NULL)
      OR EXISTS (
          SELECT 1 FROM component c
          WHERE c.id = f.component_id
            AND (sqlc.narg('package_name')::text IS NULL OR c.name = sqlc.narg('package_name')::text)
            AND (sqlc.narg('package_version')::text IS NULL OR c.version = sqlc.narg('package_version')::text)
            AND (sqlc.narg('purl')::text IS NULL OR c.purl = sqlc.narg('purl')::text)))
  AND (
      (sqlc.narg('cvss_min')::float8 IS NULL AND sqlc.narg('cvss_max')::float8 IS NULL)
      OR EXISTS (
          SELECT 1 FROM finding_rating fr
          WHERE fr.tenant_id = f.tenant_id AND fr.finding_id = f.id
            AND (sqlc.narg('cvss_min')::float8 IS NULL OR fr.score >= sqlc.narg('cvss_min')::float8)
            AND (sqlc.narg('cvss_max')::float8 IS NULL OR fr.score <= sqlc.narg('cvss_max')::float8)))
  AND (sqlc.narg('detected_from')::timestamptz IS NULL OR f.detected_at >= sqlc.narg('detected_from')::timestamptz)
  AND (sqlc.narg('detected_to')::timestamptz IS NULL OR f.detected_at < sqlc.narg('detected_to')::timestamptz)
  AND (sqlc.narg('query')::text IS NULL
       OR f.title ILIKE '%' || sqlc.narg('query')::text || '%'
       OR f.description ILIKE '%' || sqlc.narg('query')::text || '%')
  AND (sqlc.narg('after_detected_at')::timestamptz IS NULL
       OR (f.detected_at, f.id) > (sqlc.narg('after_detected_at')::timestamptz, sqlc.narg('after_id')::uuid))
ORDER BY f.detected_at ASC, f.id ASC
LIMIT @page_limit::integer;

-- name: ListFindingIDsBySeverityDesc :many
SELECT f.id
FROM finding f
JOIN import_run r ON r.id = f.import_run_id
WHERE f.tenant_id = @tenant_id
  AND f.product_id = @product_id
  AND (sqlc.narg('scan_id')::uuid IS NULL OR f.import_run_id = sqlc.narg('scan_id')::uuid)
  AND (sqlc.narg('context_id')::text IS NULL OR f.context_id = sqlc.narg('context_id')::text)
  AND (sqlc.narg('tool_name')::text IS NULL OR r.tool_name = sqlc.narg('tool_name')::text)
  AND (sqlc.narg('kind')::text IS NULL OR f.kind = sqlc.narg('kind')::text)
  AND (sqlc.narg('severity')::text IS NULL OR f.severity = sqlc.narg('severity')::text)
  AND (sqlc.narg('cwe')::text IS NULL OR EXISTS (
      SELECT 1 FROM finding_cwe fc
      WHERE fc.tenant_id = f.tenant_id AND fc.finding_id = f.id AND fc.cwe = sqlc.narg('cwe')::text))
  AND (sqlc.narg('vuln_id')::text IS NULL OR f.vuln_id = sqlc.narg('vuln_id')::text)
  AND (sqlc.narg('rule_id')::text IS NULL OR f.rule_id = sqlc.narg('rule_id')::text)
  AND (sqlc.narg('path')::text IS NULL
       OR coalesce(f.location->>'uri', f.location->>'target') = sqlc.narg('path')::text)
  AND (
      (sqlc.narg('package_name')::text IS NULL AND sqlc.narg('package_version')::text IS NULL AND sqlc.narg('purl')::text IS NULL)
      OR EXISTS (
          SELECT 1 FROM component c
          WHERE c.id = f.component_id
            AND (sqlc.narg('package_name')::text IS NULL OR c.name = sqlc.narg('package_name')::text)
            AND (sqlc.narg('package_version')::text IS NULL OR c.version = sqlc.narg('package_version')::text)
            AND (sqlc.narg('purl')::text IS NULL OR c.purl = sqlc.narg('purl')::text)))
  AND (
      (sqlc.narg('cvss_min')::float8 IS NULL AND sqlc.narg('cvss_max')::float8 IS NULL)
      OR EXISTS (
          SELECT 1 FROM finding_rating fr
          WHERE fr.tenant_id = f.tenant_id AND fr.finding_id = f.id
            AND (sqlc.narg('cvss_min')::float8 IS NULL OR fr.score >= sqlc.narg('cvss_min')::float8)
            AND (sqlc.narg('cvss_max')::float8 IS NULL OR fr.score <= sqlc.narg('cvss_max')::float8)))
  AND (sqlc.narg('detected_from')::timestamptz IS NULL OR f.detected_at >= sqlc.narg('detected_from')::timestamptz)
  AND (sqlc.narg('detected_to')::timestamptz IS NULL OR f.detected_at < sqlc.narg('detected_to')::timestamptz)
  AND (sqlc.narg('query')::text IS NULL
       OR f.title ILIKE '%' || sqlc.narg('query')::text || '%'
       OR f.description ILIKE '%' || sqlc.narg('query')::text || '%')
  AND (sqlc.narg('after_severity_rank')::smallint IS NULL
       OR (f.severity_rank, f.id) < (sqlc.narg('after_severity_rank')::smallint, sqlc.narg('after_id')::uuid))
ORDER BY f.severity_rank DESC, f.id DESC
LIMIT @page_limit::integer;

-- name: ListFindingIDsBySeverityAsc :many
SELECT f.id
FROM finding f
JOIN import_run r ON r.id = f.import_run_id
WHERE f.tenant_id = @tenant_id
  AND f.product_id = @product_id
  AND (sqlc.narg('scan_id')::uuid IS NULL OR f.import_run_id = sqlc.narg('scan_id')::uuid)
  AND (sqlc.narg('context_id')::text IS NULL OR f.context_id = sqlc.narg('context_id')::text)
  AND (sqlc.narg('tool_name')::text IS NULL OR r.tool_name = sqlc.narg('tool_name')::text)
  AND (sqlc.narg('kind')::text IS NULL OR f.kind = sqlc.narg('kind')::text)
  AND (sqlc.narg('severity')::text IS NULL OR f.severity = sqlc.narg('severity')::text)
  AND (sqlc.narg('cwe')::text IS NULL OR EXISTS (
      SELECT 1 FROM finding_cwe fc
      WHERE fc.tenant_id = f.tenant_id AND fc.finding_id = f.id AND fc.cwe = sqlc.narg('cwe')::text))
  AND (sqlc.narg('vuln_id')::text IS NULL OR f.vuln_id = sqlc.narg('vuln_id')::text)
  AND (sqlc.narg('rule_id')::text IS NULL OR f.rule_id = sqlc.narg('rule_id')::text)
  AND (sqlc.narg('path')::text IS NULL
       OR coalesce(f.location->>'uri', f.location->>'target') = sqlc.narg('path')::text)
  AND (
      (sqlc.narg('package_name')::text IS NULL AND sqlc.narg('package_version')::text IS NULL AND sqlc.narg('purl')::text IS NULL)
      OR EXISTS (
          SELECT 1 FROM component c
          WHERE c.id = f.component_id
            AND (sqlc.narg('package_name')::text IS NULL OR c.name = sqlc.narg('package_name')::text)
            AND (sqlc.narg('package_version')::text IS NULL OR c.version = sqlc.narg('package_version')::text)
            AND (sqlc.narg('purl')::text IS NULL OR c.purl = sqlc.narg('purl')::text)))
  AND (
      (sqlc.narg('cvss_min')::float8 IS NULL AND sqlc.narg('cvss_max')::float8 IS NULL)
      OR EXISTS (
          SELECT 1 FROM finding_rating fr
          WHERE fr.tenant_id = f.tenant_id AND fr.finding_id = f.id
            AND (sqlc.narg('cvss_min')::float8 IS NULL OR fr.score >= sqlc.narg('cvss_min')::float8)
            AND (sqlc.narg('cvss_max')::float8 IS NULL OR fr.score <= sqlc.narg('cvss_max')::float8)))
  AND (sqlc.narg('detected_from')::timestamptz IS NULL OR f.detected_at >= sqlc.narg('detected_from')::timestamptz)
  AND (sqlc.narg('detected_to')::timestamptz IS NULL OR f.detected_at < sqlc.narg('detected_to')::timestamptz)
  AND (sqlc.narg('query')::text IS NULL
       OR f.title ILIKE '%' || sqlc.narg('query')::text || '%'
       OR f.description ILIKE '%' || sqlc.narg('query')::text || '%')
  AND (sqlc.narg('after_severity_rank')::smallint IS NULL
       OR (f.severity_rank, f.id) > (sqlc.narg('after_severity_rank')::smallint, sqlc.narg('after_id')::uuid))
ORDER BY f.severity_rank ASC, f.id ASC
LIMIT @page_limit::integer;
-- name: ListFindingsByIDs :many
SELECT f.id,
       f.import_run_id,
       f.tool_finding_id,
       f.context_id,
       f.kind,
       f.title,
       f.description,
       f.severity,
       f.severity_raw,
       f.rule_id,
       f.vuln_source,
       f.vuln_id,
       f.location,
       f.diagnostics,
       f.provenance,
       f.detected_at,
       f.algo_version,
       r.tool_name,
       c.purl,
       c.type,
       c.namespace,
       c.name,
       c.version,
       cm.cluster_id,
       COALESCE((
           SELECT array_agg(fc.cwe ORDER BY fc.cwe)
           FROM finding_cwe fc
           WHERE fc.tenant_id = f.tenant_id AND fc.finding_id = f.id
       ), '{}')::text[] AS cwe,
       COALESCE((
           SELECT jsonb_agg(jsonb_build_object(
               'source', fr.source,
               'scheme', fr.scheme,
               'version', fr.version,
               'vector', fr.vector,
               'score', fr.score
           ) ORDER BY fr.source, fr.scheme, fr.version, fr.vector)
           FROM finding_rating fr
           WHERE fr.tenant_id = f.tenant_id AND fr.finding_id = f.id
       ), '[]'::jsonb)::text AS ratings
FROM finding f
JOIN import_run r ON r.id = f.import_run_id
LEFT JOIN component c ON c.id = f.component_id
LEFT JOIN cluster_member cm ON cm.tenant_id = f.tenant_id AND cm.finding_id = f.id
WHERE f.tenant_id = @tenant_id
  AND f.product_id = @product_id
  AND f.id = ANY(@ids::uuid[]);

-- name: GetFindingRaw :one
SELECT f.raw
FROM finding f
WHERE f.tenant_id = @tenant_id
  AND f.product_id = @product_id
  AND f.id = @id;
