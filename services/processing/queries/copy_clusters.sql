-- name: CopyClusters :copyfrom
INSERT INTO cluster (id, tenant_id, scope_key, algo_version)
VALUES ($1, $2, $3, $4);
