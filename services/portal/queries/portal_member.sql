-- name: ListProjectMemberships :many
SELECT m.user_id,
       u.display_name,
       u.email,
       (pp.owner_id = m.user_id)::boolean AS is_owner,
       m.can_upload_reports,
       m.added_at
FROM portal_project_member m
JOIN portal_user u ON u.tenant_id = m.tenant_id AND u.id = m.user_id
JOIN portal_project pp ON pp.tenant_id = m.tenant_id AND pp.product_id = m.product_id
WHERE m.tenant_id = @tenant_id
  AND m.product_id = @product_id
  AND (@after_user_id::uuid IS NULL OR m.user_id > @after_user_id::uuid)
ORDER BY m.user_id
LIMIT @page_limit::integer;

-- name: ListProjectOwner :one
SELECT pp.owner_id, u.display_name, u.email, pp.created_at
FROM portal_project pp
JOIN portal_user u ON u.tenant_id = pp.tenant_id AND u.id = pp.owner_id
WHERE pp.tenant_id = $1 AND pp.product_id = $2;

-- name: FindPortalUserByEmail :one
SELECT id, display_name, email, can_create_projects, disabled_at
FROM portal_user
WHERE tenant_id = $1 AND lower(email) = lower($2);

-- name: InsertProjectMember :one
INSERT INTO portal_project_member (tenant_id, product_id, user_id, added_by)
SELECT @tenant_id::text, @product_id::text, @user_id::uuid, @added_by::uuid
WHERE NOT EXISTS (
    SELECT 1
    FROM portal_project pp
    WHERE pp.tenant_id = @tenant_id::text
      AND pp.product_id = @product_id::text
      AND pp.owner_id = @user_id::uuid
)
ON CONFLICT (tenant_id, product_id, user_id) DO UPDATE
    SET added_at = portal_project_member.added_at
RETURNING user_id, added_at;

-- name: SetProjectMemberUpload :one
UPDATE portal_project_member m
SET can_upload_reports = @can_upload_reports::boolean
FROM portal_project pp
WHERE m.tenant_id = @tenant_id::text
  AND m.product_id = @product_id::text
  AND m.user_id = @user_id::uuid
  AND pp.tenant_id = m.tenant_id
  AND pp.product_id = m.product_id
  AND pp.owner_id <> m.user_id
RETURNING m.user_id, m.can_upload_reports, m.added_at;

-- name: DeleteProjectMember :execrows
DELETE FROM portal_project_member m
USING portal_project pp
WHERE m.tenant_id = @tenant_id::text
  AND m.product_id = @product_id::text
  AND m.user_id = @user_id::uuid
  AND pp.tenant_id = m.tenant_id
  AND pp.product_id = m.product_id
  AND pp.owner_id <> m.user_id;