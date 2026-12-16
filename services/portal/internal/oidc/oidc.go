package oidc

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"vulnmanager/services/portal/internal/auth"
)

type Config struct {
	Issuer       string
	InternalAddr string
	ClientID     string
	ClientSecret string
	RedirectURL  string
	Scopes       []string
}

type Provider struct {
	verifier *oidc.IDTokenVerifier
	oauth    *oauth2.Config
	scopes   []string
	client   *http.Client
}

type claims struct {
	Subject       string `json:"sub"`
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
	Name          string `json:"name"`
	PreferredName string `json:"preferred_username"`
}

func New(ctx context.Context, cfg Config) (*Provider, error) {
	var client *http.Client
	if cfg.InternalAddr != "" {
		var err error
		client, err = internalClient(cfg.Issuer, cfg.InternalAddr)
		if err != nil {
			return nil, err
		}
		ctx = oidc.ClientContext(ctx, client)
	}
	provider, err := oidc.NewProvider(ctx, cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("oidc discovery: %w", err)
	}
	return &Provider{
		verifier: provider.Verifier(&oidc.Config{ClientID: cfg.ClientID}),
		oauth: &oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			Endpoint:     provider.Endpoint(),
			RedirectURL:  cfg.RedirectURL,
			Scopes:       cfg.Scopes,
		},
		scopes: cfg.Scopes,
		client: client,
	}, nil
}

func internalClient(issuer, internalAddr string) (*http.Client, error) {
	publicURL, err := url.ParseRequestURI(issuer)
	if err != nil || publicURL.Hostname() == "" || (publicURL.Scheme != "http" && publicURL.Scheme != "https") {
		return nil, fmt.Errorf("OIDC issuer must be an absolute HTTP URL")
	}
	host, port, err := net.SplitHostPort(internalAddr)
	if err != nil || host == "" || port == "" {
		return nil, fmt.Errorf("PORTAL_OIDC_INTERNAL_ADDR must be a host and port")
	}
	publicPort := publicURL.Port()
	if publicPort == "" {
		publicPort = "80"
		if publicURL.Scheme == "https" {
			publicPort = "443"
		}
	}
	publicAddr := net.JoinHostPort(publicURL.Hostname(), publicPort)
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	dialContext := transport.DialContext
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == publicAddr {
			addr = internalAddr
		}
		return dialContext(ctx, network, addr)
	}
	return &http.Client{Transport: transport, Timeout: 15 * time.Second}, nil
}

func (p *Provider) AuthCodeURL(state, nonce, challenge string) string {
	return p.oauth.AuthCodeURL(state,
		oidc.Nonce(nonce),
		oauth2.SetAuthURLParam("code_challenge", challenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
	)
}

func (p *Provider) Exchange(ctx context.Context, code, verifier, nonce string) (auth.Identity, error) {
	if p.client != nil {
		ctx = oidc.ClientContext(ctx, p.client)
	}
	token, err := p.oauth.Exchange(ctx, code, oauth2.SetAuthURLParam("code_verifier", verifier))
	if err != nil {
		return auth.Identity{}, fmt.Errorf("token exchange: %w", err)
	}
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return auth.Identity{}, fmt.Errorf("token response has no id_token")
	}
	idToken, err := p.verifier.Verify(ctx, rawIDToken)
	if err != nil {
		return auth.Identity{}, fmt.Errorf("verify id_token: %w", err)
	}
	if idToken.Nonce != nonce {
		return auth.Identity{}, fmt.Errorf("id_token nonce mismatch")
	}

	var c claims
	if err := idToken.Claims(&c); err != nil {
		return auth.Identity{}, fmt.Errorf("decode id_token claims: %w", err)
	}
	if c.Subject == "" {
		return auth.Identity{}, fmt.Errorf("id_token has no subject")
	}
	if c.Email == "" {
		return auth.Identity{}, fmt.Errorf("id_token has no email")
	}
	name := c.Name
	if name == "" {
		name = c.PreferredName
	}
	if name == "" {
		name = c.Email
	}
	return auth.Identity{
		Issuer:      idToken.Issuer,
		Subject:     c.Subject,
		DisplayName: name,
		Email:       c.Email,
	}, nil
}

func (p *Provider) Now() time.Time { return time.Now() }
