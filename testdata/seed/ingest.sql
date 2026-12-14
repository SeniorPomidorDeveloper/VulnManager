INSERT INTO tenant (id, max_report_bytes)
VALUES ('local', 104857600)
ON CONFLICT (id) DO NOTHING;

INSERT INTO tenant_token (tenant_id, token_hash, name) VALUES
    ('local', '0cd48eed49739dfdd99efaef37d251aae5a80866e5954763c6597943fff5ce9b', 'scanner-local'),
    ('local', 'bfaaedd0ebb55c8192a6e7e77088d7d8fc4e69a76a2da737e052c1f020c8fea7', 'portal-service')
ON CONFLICT DO NOTHING;
