package mcp

import (
	"context"
	"errors"
	"sync"

	"donetick.com/core/config"
	"github.com/coreos/go-oidc/v3/oidc"
)

// oauthTokens checks access tokens from the OpenID Connect provider named in
// mcp.oauth and returns the email they were issued to.
type oauthTokens struct {
	issuer   string
	audience string

	mu       sync.Mutex
	verifier *oidc.IDTokenVerifier
}

// newOAuthTokens returns nil when mcp.oauth is not configured.
func newOAuthTokens(cfg *config.Config) (*oauthTokens, error) {
	issuer := cfg.MCP.OAuth.Issuer
	if issuer == "" {
		return nil, nil
	}
	audience := cfg.MCP.OAuth.Audience
	if audience == "" {
		audience = cfg.OAuth2Config.ClientID
	}
	// Without an audience any token the provider issued, to any application,
	// would be accepted.
	if audience == "" {
		return nil, errors.New("mcp.oauth.issuer is set but neither mcp.oauth.audience nor oauth2.client_id is")
	}
	return &oauthTokens{issuer: issuer, audience: audience}, nil
}

// email verifies the token's signature, issuer, audience and expiry.
func (o *oauthTokens) email(ctx context.Context, token string) (string, error) {
	verifier, err := o.load(ctx)
	if err != nil {
		return "", err
	}
	verified, err := verifier.Verify(ctx, token)
	if err != nil {
		return "", err
	}
	var claims struct {
		Email string `json:"email"`
	}
	if err := verified.Claims(&claims); err != nil {
		return "", err
	}
	if claims.Email == "" {
		return "", errors.New("token has no email claim")
	}
	return claims.Email, nil
}

// load runs discovery on first use rather than at startup, so a provider that
// is down costs OAuth callers only, and a failed attempt is retried on the
// next request.
func (o *oauthTokens) load(ctx context.Context) (*oidc.IDTokenVerifier, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.verifier != nil {
		return o.verifier, nil
	}
	// The key set keeps this context for later key fetches, so it must
	// outlive the request that happened to trigger discovery.
	provider, err := oidc.NewProvider(context.WithoutCancel(ctx), o.issuer)
	if err != nil {
		return nil, err
	}
	o.verifier = provider.Verifier(&oidc.Config{ClientID: o.audience})
	return o.verifier, nil
}
