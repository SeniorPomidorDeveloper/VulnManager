CREATE TABLE tenant_token (
    tenant_id  text        NOT NULL REFERENCES tenant (id) ON DELETE CASCADE,
    token_hash text        NOT NULL,
    name       text        NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz,
    revoked_at timestamptz,
    PRIMARY KEY (tenant_id, token_hash)
);

CREATE UNIQUE INDEX tenant_token_hash_idx ON tenant_token (token_hash);
