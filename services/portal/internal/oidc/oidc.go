package oidc

import (
	"context"
	"fmt"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"vulnmanager/services/portal/internal/auth"
)

type Config struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURL  string
	Scopes       []string
}

type Provider struct {
	verifier *oidc.IDTokenVerifier
	oauth    *oauth2.Config
	scopes   []string
}

type claims struct {
	Subject       string `json:"sub"`
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
	Name          string `json:"name"`
	PreferredName string `json:"preferred_username"`
}

func New(ctx context.Context, cfg Config) (*Provider, error) {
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
	}, nil
}

func (p *Provider) AuthCodeURL(state, nonce, challenge string) string {
	return p.oauth.AuthCodeURL(state,
		oidc.Nonce(nonce),
		oauth2.SetAuthURLParam("code_challenge", challenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
	)
}

func (p *Provider) Exchange(ctx context.Context, code, verifier, nonce string) (auth.Identity, error) {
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
