package app

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/redis/go-redis/v9"
)

func testPool(t *testing.T, ctx context.Context, dsn string) *pgxpool.Pool {
	t.Helper()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	schema := pgx.Identifier{fmt.Sprintf("enrichment_test_%d", time.Now().UnixNano())}.Sanitize()
	execSQL(t, ctx, admin, "CREATE SCHEMA "+schema)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := admin.Exec(cleanup, "DROP SCHEMA "+schema+" CASCADE")
		if err != nil {
			t.Error(err)
		}
		admin.Close()
	})
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema + ",public"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	dir := "../../../../db/vulnmanager/migrations"
	for _, name := range []string{
		"V0005__import_run_finding.sql", "V0007__finding_vuln_id.sql",
		"V0013__finding_fingerprint.sql", "V0024__finding_enrichment.sql",
		"V0025__bdu_enrichment.sql",
	} {
		sql, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		execSQL(t, ctx, pool, string(sql))
	}
	return pool
}

func execSQL(t *testing.T, ctx context.Context, pool *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(ctx, sql, args...); err != nil {
		t.Fatal(err)
	}
}

const fixture = `<vulnerabilities>
<vul><identifier>BDU:2024-00001</identifier><name>Test entry</name><severity>High</severity>
<cvss><Vector score="7.5">test-Vector</Vector></cvss>
<identifiers><identifier type="CVE"> cve-2024-1234 </identifier>
<identifier type="CVE">CVE-2024-1234</identifier>
<identifier type="OTHER">CVE-2024-5678</identifier></identifiers></vul>
<vul><identifier>BDU:2024-00002</identifier><identifiers>
<identifier type="CVE">CVE-2024-1234</identifier></identifiers></vul>
<vul><identifier>BDU:2024-00003</identifier></vul>
</vulnerabilities>`

func zipFixture(t *testing.T, data string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	f, err := w.Create("vulxml.xml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte(data)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestEnrichmentReplaysOnlyAffectedRunsAndSurvivesCacheFailure(t *testing.T) {
	dsn := os.Getenv("ENRICHMENT_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("ENRICHMENT_TEST_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	pool := testPool(t, ctx, dsn)
	cache := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", MaxRetries: -1})
	defer cache.Close()
	var catalog atomic.Value
	catalog.Store(zipFixture(t, fixture))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(catalog.Load().([]byte))
	}))
	defer server.Close()
	s := &service{
		db: pool, cache: cache, client: server.Client(),
		config: config{catalogURL: server.URL, minRecords: 1, refresh: time.Hour},
		log:    slog.New(slog.NewTextHandler(io.Discard, nil)), metrics: registerMetrics(prometheus.NewRegistry()),
	}
	execSQL(t, ctx, pool, `
		INSERT INTO import_run (tenant_id, scope_key, product_id, context_id, tool_name, scan_id, raw_key, raw_sha256, status)
		VALUES ('tenant-a', 'a', 'p', '', 'trivy', 'a', 'a', 'a', 'completed'),
		       ('tenant-b', 'b', 'p', '', 'trivy', 'b', 'b', 'b', 'completed');
		INSERT INTO finding (tenant_id, import_run_id, scope_key, product_id, context_id, tool_finding_id, kind,
			title, description, severity_raw, raw, provenance, algo_version, detected_at, vuln_source, vuln_id)
		SELECT tenant_id, id, scope_key, product_id, '', 'test', 'sca', '', '', '', '{}', '{}', 'v1', now(),
			'cve', CASE WHEN tenant_id = 'tenant-a' THEN 'CVE-2024-1234' ELSE 'CVE-2024-5678' END FROM import_run;
		INSERT INTO processing_run (tenant_id, import_run_id, algo_version)
		SELECT tenant_id, id, 'v1' FROM import_run;
	`)
	if done, err := s.processJob(ctx); done || err != nil {
		t.Fatalf("job must wait for first snapshot: %v, %v", done, err)
	}
	if err := s.importCatalog(ctx); err != nil {
		t.Fatal(err)
	}
	drain := func(want int) {
		t.Helper()
		for i := 0; i <= want; i++ {
			done, err := s.processJob(ctx)
			if err != nil || done != (i < want) {
				t.Fatalf("job %d: processed=%v, error=%v", i, done, err)
			}
		}
	}
	assertLatest := func(tenant string, matches, history int) {
		t.Helper()
		const query = `SELECT jsonb_array_length(data), count(*) OVER () FROM finding_enrichment
			WHERE tenant_id = $1 ORDER BY observed_at DESC, source_version DESC LIMIT 1`
		var gotMatches, gotHistory int
		err := pool.QueryRow(ctx, query, tenant).Scan(&gotMatches, &gotHistory)
		if err != nil || gotMatches != matches || gotHistory != history {
			t.Fatalf("%s: matches=%d history=%d err=%v, want %d/%d", tenant, gotMatches, gotHistory, err, matches, history)
		}
	}
	drain(2)
	assertLatest("tenant-a", 2, 1)
	assertLatest("tenant-b", 0, 1)

	updated := strings.ReplaceAll(fixture, "CVE-2024-1234", "CVE-2024-9999")
	updated = strings.ReplaceAll(updated, "cve-2024-1234", "cve-2024-9999")
	catalog.Store(zipFixture(t, updated))
	execSQL(t, ctx, pool, "UPDATE bdu_snapshot SET imported_at = now() - interval '2 hours'")
	if err := s.importCatalog(ctx); err != nil {
		t.Fatal(err)
	}
	drain(1)
	assertLatest("tenant-a", 0, 2)
	assertLatest("tenant-b", 0, 1)

	catalog.Store(zipFixture(t, "<broken>"))
	execSQL(t, ctx, pool, "UPDATE bdu_snapshot SET imported_at = now() - interval '2 hours'")
	if err := s.importCatalog(ctx); err == nil {
		t.Fatal("broken update accepted")
	}
	var count int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM bdu_lookup WHERE identifier = 'CVE-2024-9999'").Scan(&count); err != nil || count != 1 {
		t.Fatalf("last valid snapshot lost: count=%d err=%v", count, err)
	}
}
