-- name: SaveLoginFlow :exec
INSERT INTO portal_login_flow (state, code_verifier, nonce, binding)
VALUES ($1, $2, $3, $4);

-- name: TakeLoginFlow :one
DELETE FROM portal_login_flow
WHERE state = @state
  AND binding IS NOT NULL
  AND binding <> ''
  AND binding = @binding
  AND created_at > @created_after
RETURNING code_verifier, nonce, binding, created_at;

-- name: DeleteExpiredLoginFlows :exec
DELETE FROM portal_login_flow WHERE created_at < $1;
