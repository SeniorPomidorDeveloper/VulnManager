CREATE TABLE portal_login_flow (
    state         text        PRIMARY KEY,
    code_verifier text        NOT NULL CHECK (btrim(code_verifier) <> ''),
    nonce         text        NOT NULL CHECK (btrim(nonce) <> ''),
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX portal_login_flow_created_idx ON portal_login_flow (created_at);

CREATE TABLE portal_session (
    id         uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id  text        NOT NULL,
    user_id    uuid        NOT NULL,
    token_hash text        NOT NULL CHECK (btrim(token_hash) <> ''),
    csrf_token text        NOT NULL CHECK (btrim(csrf_token) <> ''),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    UNIQUE (token_hash),
    FOREIGN KEY (tenant_id, user_id) REFERENCES portal_user (tenant_id, id)
);

CREATE INDEX portal_session_user_idx ON portal_session (tenant_id, user_id);
CREATE INDEX portal_session_expires_idx ON portal_session (expires_at);
