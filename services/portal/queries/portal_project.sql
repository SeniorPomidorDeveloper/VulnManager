-- name: ListVisibleProjects :many
SELECT pp.product_id,
       pp.name,
       pp.description,
       pp.created_at,
       (pp.owner_id = @user_id)::boolean AS is_owner,
       u.id AS owner_id,
       u.display_name AS owner_name,
       u.email AS owner_email
FROM portal_project pp
JOIN portal_user u ON u.tenant_id = pp.tenant_id AND u.id = pp.owner_id
WHERE pp.tenant_id = @tenant_id
  AND (
      pp.owner_id = @user_id
      OR EXISTS (
          SELECT 1
          FROM portal_project_member m
          WHERE m.tenant_id = pp.tenant_id
            AND m.product_id = pp.product_id
            AND m.user_id = @user_id
      )
  )
  AND (@after_product_id::text IS NULL OR pp.product_id > @after_product_id::text)
ORDER BY pp.product_id
LIMIT @page_limit::integer;

-- name: GetVisibleProject :one
SELECT pp.product_id,
       pp.name,
       pp.description,
       pp.created_at,
       (pp.owner_id = @user_id)::boolean AS is_owner,
       u.id AS owner_id,
       u.display_name AS owner_name,
       u.email AS owner_email
FROM portal_project pp
JOIN portal_user u ON u.tenant_id = pp.tenant_id AND u.id = pp.owner_id
WHERE pp.tenant_id = @tenant_id
  AND pp.product_id = @product_id
  AND (
      pp.owner_id = @user_id
      OR EXISTS (
          SELECT 1
          FROM portal_project_member m
          WHERE m.tenant_id = pp.tenant_id
            AND m.product_id = pp.product_id
            AND m.user_id = @user_id
      )
  );

-- name: InsertProduct :execrows
INSERT INTO product (tenant_id, id, scope_key)
VALUES ($1, $2, $3)
ON CONFLICT (tenant_id, id) DO NOTHING;

-- name: InsertPortalProject :execrows
INSERT INTO portal_project (tenant_id, product_id, name, description, owner_id)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (tenant_id, product_id) DO NOTHING;

-- name: CountProjectsByID :one
SELECT count(*) FROM portal_project WHERE tenant_id = $1 AND product_id = $2;