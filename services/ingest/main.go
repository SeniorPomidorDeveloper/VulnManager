package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"vulnmanager/modules/model"
	"vulnmanager/services/ingest/gen/api"
	"vulnmanager/services/ingest/internal/config"
	"vulnmanager/services/ingest/internal/events"
	"vulnmanager/services/ingest/internal/ingesthttp"
	"vulnmanager/services/ingest/internal/jobs"
	"vulnmanager/services/ingest/internal/jobs/pgstore"
	"vulnmanager/services/ingest/internal/rawstoreimpl"
	"vulnmanager/services/ingest/internal/tokenstore"
)

var version = "dev"

const shutdownTimeout = 10 * time.Second

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil)).With("service", "ingest", "version", version)
	if err := run(log); err != nil {
		log.Error("ingest stopped", "error", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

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

	raw, err := newRawWriter(cfg, pool)
	if err != nil {
		return fmt.Errorf("rawstore: %w", err)
	}

	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	metrics := ingesthttp.NewMetrics(reg)

	publisher, closePublisher, err := newPublisher(cfg, reg, log)
	if err != nil {
		return fmt.Errorf("events: %w", err)
	}
	defer closePublisher()

	handler := ingesthttp.New(
		jobs.NewEnqueuer(pgstore.New(pool), raw, publisher),
		func() model.ScanID { return model.ScanID(uuid.NewString()) },
		log,
	)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /ping", func(w http.ResponseWriter, _ *http.Request) {
		if _, err := w.Write([]byte("ok")); err != nil {
			log.Warn("cannot write ping response", "error", err)
		}
	})
	mux.Handle("GET /metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	api.HandlerWithOptions(handler, api.StdHTTPServerOptions{
		BaseRouter:       mux,
		ErrorHandlerFunc: ingesthttp.InvalidRequest(log),
		Middlewares:      []api.MiddlewareFunc{ingesthttp.Auth(tokenstore.New(pool), log)},
	})

	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           metrics.Middleware(mux),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe() }()
	log.Info("ingest started", "addr", cfg.Addr, "rawstore", cfg.RawStore)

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

func newPublisher(cfg config.Config, reg prometheus.Registerer, log *slog.Logger) (jobs.Publisher, func(), error) {
	pool, err := events.DialPool(events.Config{
		URL:      events.URL(cfg.AMQPURL),
		Exchange: events.ExchangeName(cfg.AMQPExchange),
		Log:      log,
	}, cfg.AMQPPublishers)
	if err != nil {
		return nil, nil, err
	}
	return events.NewMetrics(reg).Wrap(pool), closeWith(log, pool), nil
}

func newRawWriter(cfg config.Config, pool *pgxpool.Pool) (jobs.RawWriter, error) {
	if cfg.RawStore == config.RawStorePG {
		return rawstoreimpl.NewPGWriter(pool), nil
	}
	return rawstoreimpl.NewS3Writer(rawstoreimpl.S3Config{
		Endpoint:        cfg.S3Endpoint,
		AccessKeyID:     cfg.S3AccessKey,
		SecretAccessKey: cfg.S3SecretKey,
		UseSSL:          cfg.S3SSL,
		Bucket:          cfg.S3Bucket,
	})
}

func closeWith(log *slog.Logger, c io.Closer) func() {
	return func() {
		if err := c.Close(); err != nil {
			log.Warn("cannot close publisher", "error", err)
		}
	}
}
