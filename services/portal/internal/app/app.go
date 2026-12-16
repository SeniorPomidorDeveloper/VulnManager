package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"vulnmanager/services/portal/internal/access"
	"vulnmanager/services/portal/internal/clusters"
	"vulnmanager/services/portal/internal/config"
	"vulnmanager/services/portal/internal/findings"
	"vulnmanager/services/portal/internal/ingestclient"
	"vulnmanager/services/portal/internal/oidc"
	"vulnmanager/services/portal/internal/portalhttp"
	"vulnmanager/services/portal/internal/projects"
	"vulnmanager/services/portal/internal/reports"
	"vulnmanager/services/portal/internal/scans"
	"vulnmanager/services/portal/internal/session"
	"vulnmanager/services/portal/internal/store"
)

const (
	shutdownTimeout   = 10 * time.Second
	readHeaderTimeout = 10 * time.Second
)

func Run(log *slog.Logger) error {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, cfg, log); err != nil {
		return err
	}
	return nil
}

func run(ctx context.Context, cfg config.Config, log *slog.Logger) error {
	poolConfig, err := pgxpool.ParseConfig(cfg.DatabaseURL)
	if err != nil {
		return fmt.Errorf("postgres config: %w", err)
	}
	poolConfig.MaxConns = cfg.DatabaseMaxConns
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		return fmt.Errorf("postgres: %w", err)
	}
	defer pool.Close()

	provider, err := oidc.New(ctx, oidc.Config{
		Issuer:       cfg.OIDCIssuer,
		InternalAddr: cfg.OIDCInternalAddr,
		ClientID:     cfg.OIDCClientID,
		ClientSecret: cfg.OIDCClientSecret,
		RedirectURL:  cfg.OIDCRedirectURL,
		Scopes:       splitScopes(cfg.OIDCScopes),
	})
	if err != nil {
		return fmt.Errorf("oidc: %w", err)
	}

	persistence := store.New(pool)
	sessions := session.New(persistence, provider, session.Config{
		Tenant:     cfg.Tenant,
		SessionTTL: cfg.SessionTTL,
		FlowTTL:    cfg.LoginFlowTTL,
	}, log)
	guard := portalhttp.NewAuth(sessions, cfg.CookieName, log)
	handler := portalhttp.NewHandler(sessions, portalhttp.CookieSettings{
		Name:      cfg.CookieName,
		LoginName: cfg.CookieName + "_login",
		Secure:    cfg.CookieSecure,
		TTL:       cfg.SessionTTL,
		LoginTTL:  cfg.LoginFlowTTL,
	}, log)
	roles := access.NewChecker(persistence)
	projectsHandler := portalhttp.NewProjects(projects.New(persistence, persistence), log)
	scansHandler := portalhttp.NewScans(scans.New(persistence), log)
	findingsHandler := portalhttp.NewFindings(findings.New(persistence), log)
	clustersHandler := portalhttp.NewClusters(clusters.New(persistence), log)
	reportReader, err := newReportReader(cfg)
	if err != nil {
		return err
	}
	reportsHandler := portalhttp.NewReports(reports.New(persistence, reportReader, newIngestUploader(cfg)), log)
	projectGuard := portalhttp.NewProjectGuard(roles, log)

	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	metrics := portalhttp.NewMetrics(reg)

	mux := portalhttp.Router(handler, projectsHandler, scansHandler, findingsHandler, clustersHandler, reportsHandler, guard, projectGuard, log)
	mux.HandleFunc("GET /ping", func(w http.ResponseWriter, _ *http.Request) {
		if _, err := w.Write([]byte("ok")); err != nil {
			log.Warn("cannot write ping response", "error", err)
		}
	})
	mux.Handle("GET /metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))

	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           metrics.Middleware(mux),
		ReadHeaderTimeout: readHeaderTimeout,
	}

	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe() }()
	log.Info("portal started", "addr", cfg.Addr, "issuer", cfg.OIDCIssuer)

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("shutdown: %w", err)
	}
	return nil
}

func splitScopes(raw string) []string {
	scopes := make([]string, 0, 3)
	start := 0
	for i := 0; i <= len(raw); i++ {
		if i == len(raw) || raw[i] == ' ' {
			if i > start {
				scopes = append(scopes, raw[start:i])
			}
			start = i + 1
		}
	}
	return scopes
}

func newIngestUploader(cfg config.Config) reports.Uploader {
	if cfg.IngestURL == "" || cfg.IngestToken == "" {
		return nil
	}
	return ingestclient.New(cfg.IngestURL, cfg.IngestToken)
}

func newReportReader(cfg config.Config) (reports.Reader, error) {
	if cfg.S3Endpoint == "" {
		return nil, nil
	}
	reader, err := reports.NewS3Reader(reports.S3Config{
		Endpoint:        cfg.S3Endpoint,
		AccessKeyID:     cfg.S3AccessKey,
		SecretAccessKey: cfg.S3SecretKey,
		UseSSL:          cfg.S3SSL,
		Bucket:          cfg.S3Bucket,
	})
	if err != nil {
		return nil, fmt.Errorf("create report reader: %w", err)
	}
	return reader, nil
}
