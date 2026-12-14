-- name: GetPortalProjectRole :one
SELECT (p.owner_id = @user_id)::boolean AS is_owner,
       EXISTS (
           SELECT 1
           FROM portal_project_member m
           WHERE m.tenant_id = p.tenant_id
             AND m.product_id = p.product_id
             AND m.user_id = @user_id
       )::boolean AS is_member,
       COALESCE((
           SELECT m.can_upload_reports
           FROM portal_project_member m
           WHERE m.tenant_id = p.tenant_id
             AND m.product_id = p.product_id
             AND m.user_id = @user_id
       ), false)::boolean AS can_upload_reports
FROM portal_project p
JOIN portal_user u ON u.tenant_id = p.tenant_id AND u.id = @user_id
WHERE p.tenant_id = @tenant_id
  AND p.product_id = @product_id
  AND u.disabled_at IS NULL;