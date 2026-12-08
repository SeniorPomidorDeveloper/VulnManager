package config

import (
	"errors"
	"fmt"
	"strconv"
)

const (
	RawStoreS3 = "s3"
	RawStorePG = "pg"

	defaultExchange   = "vulnmanager.report.received"
	defaultMaxConns   = 4
	defaultPublishers = 8
)

type Config struct {
	Addr             string
	DatabaseURL      string
	DatabaseMaxConns int32
	Tenant           string
	RawStore         string

	AMQPURL        string
	AMQPExchange   string
	AMQPPublishers int

	S3Endpoint  string
	S3AccessKey string
	S3SecretKey string
	S3Bucket    string
	S3SSL       bool
}

func Load(getenv func(string) string) (Config, error) {
	cfg := Config{
		Addr:        withDefault(getenv("INGEST_ADDR"), ":8080"),
		DatabaseURL: getenv("INGEST_DATABASE_URL"),
		Tenant:      getenv("INGEST_TENANT"),
		RawStore:    withDefault(getenv("INGEST_RAWSTORE"), RawStoreS3),

		DatabaseMaxConns: defaultMaxConns,

		AMQPURL:        getenv("INGEST_AMQP_URL"),
		AMQPExchange:   withDefault(getenv("INGEST_AMQP_EXCHANGE"), defaultExchange),
		AMQPPublishers: defaultPublishers,
		S3Endpoint:     getenv("INGEST_S3_ENDPOINT"),
		S3AccessKey:    getenv("INGEST_S3_ACCESS_KEY"),
		S3SecretKey:    getenv("INGEST_S3_SECRET_KEY"),
		S3Bucket:       getenv("INGEST_S3_BUCKET"),
	}

	var errs []error
	if cfg.DatabaseURL == "" {
		errs = append(errs, errors.New("INGEST_DATABASE_URL is required"))
	}
	if cfg.Tenant == "" {
		errs = append(errs, errors.New("INGEST_TENANT is required"))
	}
	if raw := getenv("INGEST_DATABASE_MAX_CONNS"); raw != "" {
		value, err := strconv.ParseInt(raw, 10, 32)
		if err != nil || value <= 0 {
			errs = append(errs, fmt.Errorf("INGEST_DATABASE_MAX_CONNS: want a positive integer, got %q", raw))
		}
		cfg.DatabaseMaxConns = int32(value)
	}
	if raw := getenv("INGEST_AMQP_PUBLISHERS"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value <= 0 {
			errs = append(errs, fmt.Errorf("INGEST_AMQP_PUBLISHERS: want a positive integer, got %q", raw))
		}
		cfg.AMQPPublishers = value
	}
	if ssl := getenv("INGEST_S3_SSL"); ssl != "" {
		v, err := strconv.ParseBool(ssl)
		if err != nil {
			errs = append(errs, fmt.Errorf("INGEST_S3_SSL: %w", err))
		}
		cfg.S3SSL = v
	}

	switch cfg.RawStore {
	case RawStorePG:
	case RawStoreS3:
		errs = append(errs, requireS3(cfg)...)
	default:
		errs = append(errs, fmt.Errorf("INGEST_RAWSTORE: unknown profile %q", cfg.RawStore))
	}

	if cfg.AMQPURL == "" {
		errs = append(errs, errors.New("INGEST_AMQP_URL is required"))
	}

	return cfg, errors.Join(errs...)
}

func requireS3(cfg Config) []error {
	var errs []error
	for name, value := range map[string]string{
		"INGEST_S3_ENDPOINT":   cfg.S3Endpoint,
		"INGEST_S3_ACCESS_KEY": cfg.S3AccessKey,
		"INGEST_S3_SECRET_KEY": cfg.S3SecretKey,
		"INGEST_S3_BUCKET":     cfg.S3Bucket,
	} {
		if value == "" {
			errs = append(errs, fmt.Errorf("%s is required for rawstore %s", name, RawStoreS3))
		}
	}
	return errs
}

func withDefault(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}
