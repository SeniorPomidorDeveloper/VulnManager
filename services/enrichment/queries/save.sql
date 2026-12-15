-- name: SaveFindingEnrichment :exec
INSERT INTO finding_enrichment (finding_id, tenant_id, source, source_version, lookup_id, data)
SELECT f.id, f.tenant_id, 'bdu', $3, f.vuln_id, matches.value
FROM jsonb_each($4::jsonb) matches
JOIN finding f ON f.tenant_id = $1 AND f.import_run_id = $2
    AND f.vuln_id = matches.key AND f.vuln_source IN ('bdu', 'cve')
WHERE NOT EXISTS (
    SELECT 1 FROM LATERAL (
        SELECT e.data FROM finding_enrichment e
        WHERE e.tenant_id = f.tenant_id AND e.finding_id = f.id AND e.source = 'bdu'
        ORDER BY e.observed_at DESC, e.source_version DESC LIMIT 1
    ) last WHERE last.data = matches.value
)
ON CONFLICT (finding_id, source, source_version) DO NOTHING;
