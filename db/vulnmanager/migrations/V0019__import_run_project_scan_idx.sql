CREATE INDEX import_run_project_started_idx ON import_run (tenant_id, product_id, started_at DESC, id DESC);

CREATE INDEX import_run_project_tool_idx ON import_run (tenant_id, product_id, tool_name, started_at DESC);

CREATE INDEX import_run_project_status_idx ON import_run (tenant_id, product_id, status, started_at DESC);