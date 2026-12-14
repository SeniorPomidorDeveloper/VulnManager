-- name: GetScanReportKey :one
SELECT r.raw_key, r.tool_name, r.scan_id
FROM import_run r
WHERE r.tenant_id = @tenant_id
  AND r.product_id = @product_id
  AND r.id = @id;
