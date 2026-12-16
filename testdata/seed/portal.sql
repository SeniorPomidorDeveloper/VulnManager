INSERT INTO portal_user (tenant_id, identity_issuer, identity_subject, display_name, email, can_create_projects)
VALUES ('local', :'issuer', 'aef38d0e-3db5-4617-8744-c51d030ec399', 'Demo', 'demo@example.test', true)
ON CONFLICT DO NOTHING;

INSERT INTO tenant_token (tenant_id, token_hash, name)
VALUES ('local', encode(sha256('portal-local-dev-token'::bytea), 'hex'), 'portal-service')
ON CONFLICT DO NOTHING;
