BEGIN;

INSERT INTO portal_user (tenant_id, identity_issuer, identity_subject, display_name, email, can_create_projects)
VALUES
    ('local', :'issuer', '25a0e01a-a894-4aeb-899d-23f600f00d81', 'Test Owner', 'test-owner@example.test', true),
    ('local', :'issuer', 'b26d4930-6002-49e3-8bd5-3cc2ff4df2b1', 'Test Reader', 'test-reader@example.test', false),
    ('local', :'issuer', '11a3b2c1-5b64-44b2-9fd3-1848fec44d29', 'Test Outsider', 'test-outsider@example.test', false)
ON CONFLICT (tenant_id, identity_issuer, identity_subject) DO UPDATE
SET can_create_projects = EXCLUDED.can_create_projects;

INSERT INTO product (tenant_id, id, scope_key)
VALUES ('local', 'portal-access-test', encode(sha256('local/portal-access-test/'::bytea), 'hex'))
ON CONFLICT (tenant_id, id) DO NOTHING;

INSERT INTO portal_project (tenant_id, product_id, name, description, owner_id)
SELECT tenant_id, 'portal-access-test', 'Проверка прав портала', '', id
FROM portal_user
WHERE tenant_id = 'local' AND identity_issuer = :'issuer'
    AND identity_subject = '25a0e01a-a894-4aeb-899d-23f600f00d81'
ON CONFLICT (tenant_id, product_id) DO NOTHING;

INSERT INTO portal_project_member (tenant_id, product_id, user_id, added_by, can_upload_reports)
SELECT member.tenant_id, project.product_id, member.id, project.owner_id, false
FROM portal_user member
JOIN portal_project project ON project.tenant_id = member.tenant_id AND project.product_id = 'portal-access-test'
WHERE member.tenant_id = 'local' AND member.identity_issuer = :'issuer'
    AND member.identity_subject = 'b26d4930-6002-49e3-8bd5-3cc2ff4df2b1'
ON CONFLICT (tenant_id, product_id, user_id) DO UPDATE
SET can_upload_reports = EXCLUDED.can_upload_reports;

COMMIT;
