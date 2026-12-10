ALTER TABLE portal_user ADD COLUMN disabled_at timestamptz;

CREATE INDEX portal_user_disabled_idx ON portal_user (tenant_id, disabled_at) WHERE disabled_at IS NOT NULL;