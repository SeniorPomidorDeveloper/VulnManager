-- name: GetTenantToken :one
SELECT tenant_id
FROM tenant_token
WHERE token_hash = $1
  AND revoked_at IS NULL
  AND (expires_at IS NULL OR expires_at > now());
