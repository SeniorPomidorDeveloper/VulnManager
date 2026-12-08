-- name: CopyFindingCWEs :copyfrom
INSERT INTO finding_cwe (tenant_id, finding_id, cwe)
VALUES ($1, $2, $3);
