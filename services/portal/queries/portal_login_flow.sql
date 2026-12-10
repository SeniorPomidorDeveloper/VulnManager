-- name: SaveLoginFlow :exec
INSERT INTO portal_login_flow (state, code_verifier, nonce)
VALUES ($1, $2, $3);

-- name: TakeLoginFlow :one
DELETE FROM portal_login_flow
WHERE state = $1
RETURNING code_verifier, nonce, created_at;

-- name: DeleteExpiredLoginFlows :exec
DELETE FROM portal_login_flow WHERE created_at < $1;
