CREATE EXTENSION IF NOT EXISTS pg_trgm;

CREATE INDEX finding_project_detected_idx
    ON finding (tenant_id, product_id, detected_at, id);

CREATE INDEX finding_project_severity_idx
    ON finding (tenant_id, product_id, severity_rank, id);

CREATE INDEX finding_project_scan_idx
    ON finding (tenant_id, product_id, import_run_id, detected_at, id);

CREATE INDEX finding_project_context_idx
    ON finding (tenant_id, product_id, context_id, detected_at DESC);

CREATE INDEX finding_project_kind_idx
    ON finding (tenant_id, product_id, kind, detected_at DESC);

CREATE INDEX finding_project_rule_idx
    ON finding (tenant_id, product_id, rule_id)
    WHERE rule_id IS NOT NULL;

CREATE INDEX finding_project_vuln_idx
    ON finding (tenant_id, product_id, vuln_id)
    WHERE vuln_id IS NOT NULL;

CREATE INDEX finding_project_path_idx
    ON finding (tenant_id, product_id, coalesce(location->>'uri', location->>'target'));

CREATE INDEX finding_title_trgm_idx
    ON finding USING gin (title gin_trgm_ops);

CREATE INDEX finding_description_trgm_idx
    ON finding USING gin (description gin_trgm_ops);