package config

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	defaultAddr       = ":8083"
	defaultTenant     = "local"
	defaultSessionTTL = 12 * time.Hour
	defaultCookieName = "portal_session"
	defaultOIDCScope  = "openid profile email"

	defaultDatabaseMaxConns = 4
)

type Config struct {
	Addr             string
	DatabaseURL      string
	DatabaseMaxConns int32
	Tenant           string

	PublicURL        string
	OIDCIssuer       string
	OIDCInternalAddr string
	OIDCClientID     string
	OIDCClientSecret string
	OIDCRedirectURL  string
	OIDCScopes       string
	CookieName       string
	CookieSecure     bool
	SessionTTL       time.Duration
	LoginFlowTTL     time.Duration

	IngestURL   string
	IngestToken string

	S3Endpoint  string
	S3AccessKey string
	S3SecretKey string
	S3Bucket    string
	S3SSL       bool
}

func Load(getenv func(string) string) (Config, error) {
	cfg := Config{
		Addr:        withDefault(getenv("PORTAL_ADDR"), defaultAddr),
		DatabaseURL: getenv("PORTAL_DATABASE_URL"),
		Tenant:      withDefault(getenv("PORTAL_TENANT"), defaultTenant),

		PublicURL:        strings.TrimSuffix(getenv("PORTAL_PUBLIC_URL"), "/"),
		OIDCIssuer:       strings.TrimSuffix(getenv("PORTAL_OIDC_ISSUER"), "/"),
		OIDCInternalAddr: getenv("PORTAL_OIDC_INTERNAL_ADDR"),
		OIDCClientID:     getenv("PORTAL_OIDC_CLIENT_ID"),
		OIDCClientSecret: getenv("PORTAL_OIDC_CLIENT_SECRET"),
		OIDCScopes:       withDefault(getenv("PORTAL_OIDC_SCOPES"), defaultOIDCScope),
		CookieName:       withDefault(getenv("PORTAL_COOKIE_NAME"), defaultCookieName),
		SessionTTL:       defaultSessionTTL,
		LoginFlowTTL:     10 * time.Minute,

		IngestURL:   strings.TrimSuffix(getenv("PORTAL_INGEST_URL"), "/"),
		IngestToken: getenv("PORTAL_INGEST_TOKEN"),

		S3Endpoint:  getenv("PORTAL_S3_ENDPOINT"),
		S3AccessKey: getenv("PORTAL_S3_ACCESS_KEY"),
		S3SecretKey: getenv("PORTAL_S3_SECRET_KEY"),
		S3Bucket:    getenv("PORTAL_S3_BUCKET"),
	}

	var errs []error
	for name, value := range map[string]string{
		"PORTAL_DATABASE_URL":       cfg.DatabaseURL,
		"PORTAL_PUBLIC_URL":         cfg.PublicURL,
		"PORTAL_OIDC_ISSUER":        cfg.OIDCIssuer,
		"PORTAL_OIDC_CLIENT_ID":     cfg.OIDCClientID,
		"PORTAL_OIDC_CLIENT_SECRET": cfg.OIDCClientSecret,
	} {
		if value == "" {
			errs = append(errs, fmt.Errorf("%s is required", name))
		}
	}

	if cfg.PublicURL != "" {
		if _, err := url.ParseRequestURI(cfg.PublicURL); err != nil {
			errs = append(errs, fmt.Errorf("PORTAL_PUBLIC_URL: %w", err))
		}
	}
	cfg.OIDCRedirectURL = cfg.PublicURL + "/api/v1/session/callback"

	if (cfg.IngestURL == "") != (cfg.IngestToken == "") {
		errs = append(errs, errors.New("PORTAL_INGEST_URL and PORTAL_INGEST_TOKEN must be set together"))
	}
	if cfg.IngestURL != "" {
		if _, err := url.ParseRequestURI(cfg.IngestURL); err != nil {
			errs = append(errs, fmt.Errorf("PORTAL_INGEST_URL: %w", err))
		}
	}

	s3Values := map[string]string{
		"PORTAL_S3_ENDPOINT":   cfg.S3Endpoint,
		"PORTAL_S3_ACCESS_KEY": cfg.S3AccessKey,
		"PORTAL_S3_SECRET_KEY": cfg.S3SecretKey,
		"PORTAL_S3_BUCKET":     cfg.S3Bucket,
	}
	configured := 0
	for _, value := range s3Values {
		if value != "" {
			configured++
		}
	}
	if configured > 0 && configured < len(s3Values) {
		for name, value := range s3Values {
			if value == "" {
				errs = append(errs, fmt.Errorf("%s is required when report storage is configured", name))
			}
		}
	}
	if raw := getenv("PORTAL_S3_SSL"); raw != "" {
		value, err := strconv.ParseBool(raw)
		if err != nil {
			errs = append(errs, fmt.Errorf("PORTAL_S3_SSL: %w", err))
		}
		cfg.S3SSL = value
	}

	if raw := getenv("PORTAL_DATABASE_MAX_CONNS"); raw != "" {
		value, err := strconv.ParseInt(raw, 10, 32)
		if err != nil || value <= 0 {
			errs = append(errs, fmt.Errorf("PORTAL_DATABASE_MAX_CONNS: want a positive integer, got %q", raw))
		}
		cfg.DatabaseMaxConns = int32(value)
	} else {
		cfg.DatabaseMaxConns = defaultDatabaseMaxConns
	}

	if raw := getenv("PORTAL_SESSION_TTL"); raw != "" {
		value, err := time.ParseDuration(raw)
		if err != nil || value <= 0 {
			errs = append(errs, fmt.Errorf("PORTAL_SESSION_TTL: want a positive duration, got %q", raw))
		}
		cfg.SessionTTL = value
	}
	if raw := getenv("PORTAL_LOGIN_FLOW_TTL"); raw != "" {
		value, err := time.ParseDuration(raw)
		if err != nil || value <= 0 {
			errs = append(errs, fmt.Errorf("PORTAL_LOGIN_FLOW_TTL: want a positive duration, got %q", raw))
		}
		cfg.LoginFlowTTL = value
	}
	if raw := getenv("PORTAL_COOKIE_SECURE"); raw != "" {
		value, err := strconv.ParseBool(raw)
		if err != nil {
			errs = append(errs, fmt.Errorf("PORTAL_COOKIE_SECURE: %w", err))
		}
		cfg.CookieSecure = value
	}

	return cfg, errors.Join(errs...)
}

func withDefault(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}
