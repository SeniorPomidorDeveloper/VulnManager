-- name: GetPortalUserByIdentity :one
SELECT id, display_name, email, can_create_projects, disabled_at
FROM portal_user
WHERE tenant_id = $1 AND identity_issuer = $2 AND identity_subject = $3;

-- name: InsertPortalUser :one
INSERT INTO portal_user (tenant_id, identity_issuer, identity_subject, display_name, email)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (tenant_id, identity_issuer, identity_subject) DO NOTHING
RETURNING id, display_name, email, can_create_projects, disabled_at;

-- name: GetPortalUser :one
SELECT id, display_name, email, can_create_projects, disabled_at
FROM portal_user
WHERE tenant_id = $1 AND id = $2;

-- name: TouchPortalUserProfile :exec
UPDATE portal_user
SET display_name = $3, email = $4
WHERE tenant_id = $1 AND id = $2;
