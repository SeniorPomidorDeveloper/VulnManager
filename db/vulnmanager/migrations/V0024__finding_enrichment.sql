CREATE TABLE finding_enrichment (
    finding_id     uuid        NOT NULL REFERENCES finding (id) ON DELETE CASCADE,
    tenant_id      text        NOT NULL,
    source         text        NOT NULL,
    source_version text        NOT NULL,
    lookup_id      text        NOT NULL,
    data           jsonb       NOT NULL CHECK (jsonb_typeof(data) = 'array'),
    observed_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (finding_id, source, source_version)
);

CREATE INDEX finding_enrichment_latest_idx
    ON finding_enrichment (tenant_id, finding_id, source, observed_at DESC);
