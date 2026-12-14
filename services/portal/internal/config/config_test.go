package config

import (
	"strings"
	"testing"
	"time"
)

func env(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

func validEnv() map[string]string {
	return map[string]string{
		"PORTAL_DATABASE_URL":       "postgres://x",
		"PORTAL_PUBLIC_URL":         "http://localhost:8083",
		"PORTAL_OIDC_ISSUER":        "http://localhost:8084/realms/vulnmanager",
		"PORTAL_OIDC_CLIENT_ID":     "portal",
		"PORTAL_OIDC_CLIENT_SECRET": "secret",
	}
}

func TestLoad_AppliesDefaults(t *testing.T) {
	cfg, err := Load(env(validEnv()))
	if err != nil {
		t.Fatal(err)
	}

	if cfg.Addr != ":8083" || cfg.Tenant != "local" || cfg.SessionTTL != 12*time.Hour {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if cfg.CookieName != "portal_session" || cfg.OIDCScopes != "openid profile email" {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
}

func TestLoad_DerivesRedirectURL(t *testing.T) {
	values := validEnv()
	values["PORTAL_PUBLIC_URL"] = "https://portal.example/"

	cfg, err := Load(env(values))
	if err != nil {
		t.Fatal(err)
	}

	if cfg.OIDCRedirectURL != "https://portal.example/api/v1/session/callback" {
		t.Fatalf("redirect url = %q", cfg.OIDCRedirectURL)
	}
}

func TestLoad_ReadsOverrides(t *testing.T) {
	values := validEnv()
	values["PORTAL_SESSION_TTL"] = "30m"
	values["PORTAL_LOGIN_FLOW_TTL"] = "2m"
	values["PORTAL_COOKIE_SECURE"] = "true"
	values["PORTAL_DATABASE_MAX_CONNS"] = "6"

	cfg, err := Load(env(values))
	if err != nil {
		t.Fatal(err)
	}

	if cfg.SessionTTL != 30*time.Minute || cfg.LoginFlowTTL != 2*time.Minute {
		t.Fatalf("unexpected durations: %+v", cfg)
	}
	if !cfg.CookieSecure || cfg.DatabaseMaxConns != 6 {
		t.Fatalf("unexpected overrides: %+v", cfg)
	}
}

func TestLoad_Rejects(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(map[string]string)
		wantErr string
	}{
		{"database missing", func(m map[string]string) { delete(m, "PORTAL_DATABASE_URL") }, "PORTAL_DATABASE_URL"},
		{"issuer missing", func(m map[string]string) { delete(m, "PORTAL_OIDC_ISSUER") }, "PORTAL_OIDC_ISSUER"},
		{"client id missing", func(m map[string]string) { delete(m, "PORTAL_OIDC_CLIENT_ID") }, "PORTAL_OIDC_CLIENT_ID"},
		{"bad public url", func(m map[string]string) { m["PORTAL_PUBLIC_URL"] = "not a url" }, "PORTAL_PUBLIC_URL"},
		{"bad ttl", func(m map[string]string) { m["PORTAL_SESSION_TTL"] = "soon" }, "PORTAL_SESSION_TTL"},
		{"non-positive ttl", func(m map[string]string) { m["PORTAL_LOGIN_FLOW_TTL"] = "-1s" }, "PORTAL_LOGIN_FLOW_TTL"},
		{"bad secure flag", func(m map[string]string) { m["PORTAL_COOKIE_SECURE"] = "maybe" }, "PORTAL_COOKIE_SECURE"},
		{"bad max conns", func(m map[string]string) { m["PORTAL_DATABASE_MAX_CONNS"] = "0" }, "PORTAL_DATABASE_MAX_CONNS"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			values := validEnv()
			tc.mutate(values)

			_, err := Load(env(values))

			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("got %v, want error containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestS3SettingsAreOptional(t *testing.T) {
	cfg, err := Load(env(validEnv()))
	if err != nil {
		t.Fatalf("S3 settings must be optional: %v", err)
	}
	if cfg.S3Endpoint != "" || cfg.S3Bucket != "" {
		t.Fatalf("S3 must stay disabled when nothing is set: %+v", cfg)
	}
}

func TestS3SettingsRequireAllValues(t *testing.T) {
	values := validEnv()
	values["PORTAL_S3_ENDPOINT"] = "garage:3900"
	values["PORTAL_S3_BUCKET"] = "vulnmanager-raw"

	_, err := Load(env(values))
	if err == nil {
		t.Fatalf("partial S3 configuration must be rejected")
	}
	if !strings.Contains(err.Error(), "PORTAL_S3_ACCESS_KEY") || !strings.Contains(err.Error(), "PORTAL_S3_SECRET_KEY") {
		t.Fatalf("error must name missing keys: %v", err)
	}
}

func TestS3SettingsAreLoaded(t *testing.T) {
	values := validEnv()
	values["PORTAL_S3_ENDPOINT"] = "garage:3900"
	values["PORTAL_S3_ACCESS_KEY"] = "key"
	values["PORTAL_S3_SECRET_KEY"] = "secret"
	values["PORTAL_S3_BUCKET"] = "vulnmanager-raw"
	values["PORTAL_S3_SSL"] = "true"

	cfg, err := Load(env(values))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.S3Endpoint != "garage:3900" || cfg.S3Bucket != "vulnmanager-raw" || !cfg.S3SSL {
		t.Fatalf("S3 config = %+v", cfg)
	}
}

func TestS3SSLRejectsGarbage(t *testing.T) {
	values := validEnv()
	values["PORTAL_S3_SSL"] = "maybe"

	_, err := Load(env(values))
	if err == nil || !strings.Contains(err.Error(), "PORTAL_S3_SSL") {
		t.Fatalf("error = %v", err)
	}
}

func TestIngestSettingsAreOptional(t *testing.T) {
	cfg, err := Load(env(validEnv()))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.IngestURL != "" || cfg.IngestToken != "" {
		t.Fatalf("ingest must stay unconfigured when nothing is set: %+v", cfg)
	}
}

func TestIngestSettingsRequireBothValues(t *testing.T) {
	values := validEnv()
	values["PORTAL_INGEST_URL"] = "http://ingest:8080"

	_, err := Load(env(values))
	if err == nil || !strings.Contains(err.Error(), "PORTAL_INGEST_URL") {
		t.Fatalf("error = %v", err)
	}
}

func TestIngestSettingsAreLoaded(t *testing.T) {
	values := validEnv()
	values["PORTAL_INGEST_URL"] = "http://ingest:8080/"
	values["PORTAL_INGEST_TOKEN"] = "service-token"

	cfg, err := Load(env(values))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.IngestURL != "http://ingest:8080" || cfg.IngestToken != "service-token" {
		t.Fatalf("ingest config = %+v", cfg)
	}
}
