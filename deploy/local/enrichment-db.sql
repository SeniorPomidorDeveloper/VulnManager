DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'enrichment_app') THEN
        CREATE ROLE enrichment_app LOGIN PASSWORD 'enrichment-app-local-dev' NOSUPERUSER;
    END IF;
END
$$;

GRANT USAGE ON SCHEMA public TO enrichment_app;
GRANT SELECT ON finding, processing_run TO enrichment_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON bdu_snapshot, bdu_lookup, bdu_enrichment_job TO enrichment_app;
GRANT SELECT, INSERT ON finding_enrichment TO enrichment_app;
