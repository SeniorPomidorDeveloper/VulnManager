-- name: ListFindingEnrichments :many
SELECT DISTINCT ON (e.finding_id, e.source)
       e.finding_id,
       e.source,
       e.source_version,
       e.lookup_id,
       e.data,
       e.observed_at
FROM finding_enrichment e
WHERE e.tenant_id = @tenant_id
  AND e.finding_id = ANY(@finding_ids::uuid[])
ORDER BY e.finding_id, e.source, e.observed_at DESC, e.source_version DESC;
