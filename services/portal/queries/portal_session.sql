-- name: InsertPortalSession :exec
INSERT INTO portal_session (tenant_id, user_id, token_hash, csrf_token, expires_at)
VALUES ($1, $2, $3, $4, $5);

-- name: GetPortalSession :one
SELECT s.tenant_id, s.user_id, s.csrf_token, s.expires_at,
       u.display_name, u.email, u.can_create_projects
FROM portal_session s
JOIN portal_user u ON u.tenant_id = s.tenant_id AND u.id = s.user_id
WHERE s.token_hash = $1
  AND s.revoked_at IS NULL
  AND s.expires_at > now()
  AND u.disabled_at IS NULL;

-- name: RevokePortalSession :exec
UPDATE portal_session
SET revoked_at = now()
WHERE token_hash = $1 AND revoked_at IS NULL;
