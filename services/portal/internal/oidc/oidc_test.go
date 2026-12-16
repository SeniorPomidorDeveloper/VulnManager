package oidc_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"vulnmanager/services/portal/internal/oidc"
)

func TestInternalAddressKeepsPublicIssuer(t *testing.T) {
	const publicHost = "keycloak.invalid:8084"
	const issuer = "http://" + publicHost + "/realms/vulnmanager"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != publicHost {
			t.Errorf("host = %q, want %q", r.Host, publicHost)
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/realms/vulnmanager/.well-known/openid-configuration":
			if err := json.NewEncoder(w).Encode(map[string]string{
				"issuer": issuer, "authorization_endpoint": issuer + "/auth",
				"token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys",
			}); err != nil {
				t.Error(err)
			}
		case "/realms/vulnmanager/token":
			if r.Method != http.MethodPost || r.FormValue("code") != "code" {
				t.Errorf("unexpected token exchange: %s %s", r.Method, r.URL)
			}
			if _, err := w.Write([]byte(`{"access_token":"access","token_type":"Bearer"}`)); err != nil {
				t.Error(err)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	ctx := context.Background()
	provider, err := oidc.New(ctx, oidc.Config{
		Issuer: issuer, InternalAddr: server.Listener.Addr().String(), ClientID: "portal",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := provider.AuthCodeURL("state", "nonce", "challenge"); !strings.HasPrefix(got, issuer+"/auth?") {
		t.Fatalf("authorization URL = %q", got)
	}
	if _, err := provider.Exchange(ctx, "code", "verifier", "nonce"); err == nil || err.Error() != "token response has no id_token" {
		t.Fatalf("exchange error = %v", err)
	}
}
