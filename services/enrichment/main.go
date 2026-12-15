package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/redis/go-redis/v9"
)

type config struct {
	dbURL, amqpURL, redisURL, catalogURL, addr, cacheNamespace string
	refresh, cacheTTL                                          time.Duration
	minRecords                                                 int
}

func loadConfig(get func(string) string) (config, error) {
	value := func(key, fallback string) string {
		if v := get(key); v != "" {
			return v
		}
		return fallback
	}
	cfg := config{
		dbURL: get("ENRICHMENT_DATABASE_URL"), amqpURL: get("ENRICHMENT_AMQP_URL"),
		redisURL: get("ENRICHMENT_REDIS_URL"), addr: value("ENRICHMENT_ADDR", ":8085"),
		catalogURL:     value("ENRICHMENT_BDU_URL", "https://bdu.fstec.ru/files/documents/vulxml.zip"),
		cacheNamespace: value("ENRICHMENT_CACHE_NAMESPACE", "vulnmanager"),
	}
	if cfg.dbURL == "" || cfg.amqpURL == "" || cfg.redisURL == "" {
		return cfg, errors.New("database, RabbitMQ and Redis URLs are required")
	}
	u, err := url.ParseRequestURI(cfg.catalogURL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return cfg, errors.New("invalid ENRICHMENT_BDU_URL")
	}
	cfg.refresh, err = time.ParseDuration(value("ENRICHMENT_BDU_REFRESH", "24h"))
	if err != nil || cfg.refresh <= 0 {
		return cfg, errors.New("invalid ENRICHMENT_BDU_REFRESH")
	}
	cfg.cacheTTL, err = time.ParseDuration(value("ENRICHMENT_CACHE_TTL", "6h"))
	if err != nil || cfg.cacheTTL <= 0 {
		return cfg, errors.New("invalid ENRICHMENT_CACHE_TTL")
	}
	cfg.minRecords, err = strconv.Atoi(value("ENRICHMENT_BDU_MIN_RECORDS", "1000"))
	if err != nil || cfg.minRecords < 1 {
		return cfg, errors.New("invalid ENRICHMENT_BDU_MIN_RECORDS")
	}
	return cfg, nil
}

type metrics struct {
	cache, jobs  *prometheus.CounterVec
	jobDuration  prometheus.Histogram
	imports      *prometheus.CounterVec
	lastVerified prometheus.Gauge
}

func registerMetrics(reg *prometheus.Registry) *metrics {
	counters := func(name, label string) *prometheus.CounterVec {
		return prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "vulnmanager", Subsystem: "enrichment", Name: name,
		}, []string{label})
	}
	m := &metrics{
		cache: counters("cache_requests_total", "result"), jobs: counters("jobs_total", "result"),
		imports: counters("bdu_checks_total", "result"),
		jobDuration: prometheus.NewHistogram(prometheus.HistogramOpts{
			Namespace: "vulnmanager", Subsystem: "enrichment", Name: "job_duration_seconds",
		}),
		lastVerified: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: "vulnmanager", Subsystem: "enrichment", Name: "bdu_verified_timestamp_seconds",
		}),
	}
	reg.MustRegister(m.cache, m.jobs, m.imports, m.jobDuration, m.lastVerified)
	return m
}

func repeat(ctx context.Context, interval time.Duration, fn func(context.Context)) {
	for {
		fn(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}

func run(parent context.Context, cfg config, log *slog.Logger) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	pool, err := pgxpool.New(ctx, cfg.dbURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	options, err := redis.ParseURL(cfg.redisURL)
	if err != nil {
		return err
	}
	options.DialTimeout = 150 * time.Millisecond
	options.ReadTimeout = 150 * time.Millisecond
	options.WriteTimeout = 150 * time.Millisecond
	options.ContextTimeoutEnabled = true
	options.MaxRetries = -1
	cache := redis.NewClient(options)
	defer cache.Close()

	stopTracing, err := setupTracing(ctx)
	if err != nil {
		return err
	}
	defer func() {
		shutdown, done := context.WithTimeout(context.Background(), 5*time.Second)
		defer done()
		if err := stopTracing(shutdown); err != nil {
			log.Error("cannot flush traces", "error", err)
		}
	}()
	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	s := &service{
		db: pool, cache: cache, log: log, config: cfg, metrics: registerMetrics(reg),
		client: &http.Client{Timeout: 3 * time.Minute},
	}
	var loops sync.WaitGroup
	defer func() {
		cancel()
		loops.Wait()
	}()
	loops.Add(2)
	go func() {
		defer loops.Done()
		repeat(ctx, time.Minute, func(ctx context.Context) {
			importCtx, stop := context.WithTimeout(ctx, 10*time.Minute)
			defer stop()
			if err := s.importCatalog(importCtx); err != nil {
				s.metrics.imports.WithLabelValues("error").Inc()
				log.Error("cannot refresh BDU snapshot", "error", err)
			}
			var verified time.Time
			if err := pool.QueryRow(importCtx, "SELECT imported_at FROM bdu_snapshot WHERE singleton").Scan(&verified); err == nil {
				s.metrics.lastVerified.Set(float64(verified.Unix()))
			}
		})
	}()
	go func() {
		defer loops.Done()
		repeat(ctx, 2*time.Second, func(ctx context.Context) {
			if err := s.runBroker(ctx); err != nil && ctx.Err() == nil {
				log.Error("enrichment broker unavailable", "error", err)
			}
		})
	}()

	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	mux.HandleFunc("GET /ping", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "ok")
	})
	server := &http.Server{Addr: cfg.addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	errCh := make(chan error, 1)
	go func() { errCh <- server.ListenAndServe() }()
	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		shutdown, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		return server.Shutdown(shutdown)
	}
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil)).With("service", "enrichment")
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	cfg, err := loadConfig(os.Getenv)
	if err == nil {
		err = run(ctx, cfg, log)
	}
	if err != nil {
		log.Error("enrichment stopped", "error", err)
		os.Exit(1)
	}
}
