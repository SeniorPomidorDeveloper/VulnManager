CREATE TABLE bdu_snapshot (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    version text NOT NULL,
    checksum text NOT NULL,
    imported_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE bdu_lookup (
    identifier text PRIMARY KEY,
    matches jsonb NOT NULL CHECK (jsonb_typeof(matches) = 'array')
);

CREATE TABLE bdu_enrichment_job (
    tenant_id text NOT NULL,
    import_run_id uuid NOT NULL,
    available_at timestamptz NOT NULL DEFAULT now(),
    attempts integer NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, import_run_id),
    FOREIGN KEY (tenant_id, import_run_id) REFERENCES processing_run (tenant_id, import_run_id) ON DELETE CASCADE
);

CREATE INDEX bdu_enrichment_job_ready_idx ON bdu_enrichment_job (available_at, tenant_id, import_run_id);

CREATE INDEX finding_bdu_identifier_idx ON finding (vuln_id, tenant_id, import_run_id)
    WHERE vuln_source IN ('bdu', 'cve');

CREATE FUNCTION queue_bdu_enrichment() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO bdu_enrichment_job (tenant_id, import_run_id)
    VALUES (NEW.tenant_id, NEW.import_run_id)
    ON CONFLICT DO NOTHING;
    RETURN NEW;
END;
$$;

CREATE TRIGGER processing_run_bdu_enrichment
AFTER INSERT ON processing_run
FOR EACH ROW EXECUTE FUNCTION queue_bdu_enrichment();

INSERT INTO bdu_enrichment_job (tenant_id, import_run_id)
SELECT tenant_id, import_run_id FROM processing_run
ON CONFLICT DO NOTHING;
