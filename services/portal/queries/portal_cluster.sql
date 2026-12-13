-- name: GetCluster :one
SELECT c.id, c.algo_version, c.created_at
FROM cluster c
WHERE c.tenant_id = @tenant_id
  AND c.id = @id
  AND EXISTS (
      SELECT 1
      FROM cluster_member cm
      JOIN finding f ON f.tenant_id = cm.tenant_id AND f.id = cm.finding_id
      WHERE cm.tenant_id = c.tenant_id
        AND cm.cluster_id = c.id
        AND f.product_id = @product_id
  );

-- name: ListClusterMembers :many
SELECT cm.finding_id,
       cm.confidence,
       cm.reasons,
       cm.algo_version,
       cm.decided_at,
       cm.decided_by
FROM cluster_member cm
JOIN finding f ON f.tenant_id = cm.tenant_id AND f.id = cm.finding_id
WHERE cm.tenant_id = @tenant_id
  AND cm.cluster_id = @cluster_id
  AND f.product_id = @product_id
  AND (sqlc.narg('after_finding_id')::uuid IS NULL OR cm.finding_id > sqlc.narg('after_finding_id')::uuid)
ORDER BY cm.finding_id
LIMIT @page_limit::integer;
