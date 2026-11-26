package mcp

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"donetick.com/core/config"
	uModel "donetick.com/core/internal/user/model"
	"donetick.com/core/internal/utils"
	"github.com/gin-gonic/gin"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/require"
)

const (
	audience   = "donetick"
	alexEmail  = "alex@example.com"
	samEmail   = "sam@example.com"
	publicHost = "https://tasks.example.com"
)

// provider is a minimal OpenID Connect provider: discovery, one signing key,
// and a way to issue tokens.
type provider struct {
	issuer string
	key    *rsa.PrivateKey
	down   atomic.Bool
}

func newProvider(t *testing.T) *provider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	p := &provider{key: key}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		if p.down.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                p.issuer,
			"jwks_uri":                              p.issuer + "/jwks",
			"authorization_endpoint":                p.issuer + "/authorize",
			"token_endpoint":                        p.issuer + "/token",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"},
		}})
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	p.issuer = server.URL
	return p
}

type claims struct {
	jwt.Claims
	Email string `json:"email,omitempty"`
}

// token signs claims, filling in a valid issuer, audience and expiry first.
// edit then breaks whichever of them a test is about.
func (p *provider) token(t *testing.T, email string, edit func(*claims), key ...*rsa.PrivateKey) string {
	t.Helper()
	signingKey := p.key
	if len(key) > 0 {
		signingKey = key[0]
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: signingKey},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
	require.NoError(t, err)
	c := claims{
		Claims: jwt.Claims{
			Issuer:   p.issuer,
			Subject:  "someone",
			Audience: jwt.Audience{audience},
			IssuedAt: jwt.NewNumericDate(time.Now()),
			Expiry:   jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
		Email: email,
	}
	if edit != nil {
		edit(&c)
	}
	raw, err := jwt.Signed(signer).Claims(c).Serialize()
	require.NoError(t, err)
	return raw
}

// people looks users up by API token and by email.
type people struct {
	tokens tokens
	emails map[string]uModel.User
}

func (p people) GetUserByToken(ctx context.Context, token string) (*uModel.UserDetails, error) {
	return p.tokens.GetUserByToken(ctx, token)
}

func (p people) FindByEmail(_ context.Context, email string) (*uModel.UserDetails, error) {
	user, ok := p.emails[email]
	if !ok {
		return nil, errors.New("record not found")
	}
	return &uModel.UserDetails{User: user}, nil
}

// sessions stands in for the API's JWT middleware.
type sessions struct{}

func (sessions) TokenGenerator(data interface{}) (string, time.Time, error) {
	return fmt.Sprintf("session-%d", data.(*uModel.UserDetails).ID), time.Now().Add(time.Hour), nil
}

func oauthConfig(t *testing.T, issuer string) *config.Config {
	cfg := testConfig(t)
	cfg.MCP.OAuth.Issuer = issuer
	cfg.OAuth2Config.ClientID = audience
	cfg.Server.PublicHost = publicHost + "/"
	return cfg
}

// oauthServer serves /mcp with OAuth enabled in front of a stand-in API route
// that records the authorization each tool call carries.
func oauthServer(t *testing.T, issuer string) (*gin.Engine, *http.Header) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	cfg := oauthConfig(t, issuer)
	engine := gin.New()
	seen := &http.Header{}
	engine.GET("/api/v1/things", func(c *gin.Context) {
		*seen = c.Request.Header.Clone()
		c.JSON(http.StatusOK, gin.H{"res": []string{}})
	})
	oauth, err := newOAuthTokens(cfg)
	require.NoError(t, err)
	h := newHandler(cfg, people{
		tokens: tokens{alexToken: alex},
		emails: map[string]uModel.User{
			alexEmail: {ID: alex},
			samEmail:  {ID: sam, Disabled: true},
		},
	}, engine)
	h.enableOAuth(cfg, oauth, sessions{})
	Routes(cfg, engine, h, utils.NewRateLimiter(cfg))
	return engine, seen
}

func TestOAuthAccessTokens(t *testing.T) {
	idp := newProvider(t)
	engine, seen := oauthServer(t, idp.issuer)
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	t.Run("a valid token acts as the user with its email", func(t *testing.T) {
		_, isError := callTool(t, engine, idp.token(t, alexEmail, nil), "list_things", nil)
		require.False(t, isError)
		require.Equal(t, http.Header{"Authorization": {"Bearer session-1"}}, *seen)
	})

	t.Run("API tokens still work", func(t *testing.T) {
		_, isError := callTool(t, engine, alexToken, "list_things", nil)
		require.False(t, isError)
		require.Equal(t, http.Header{"Secretkey": {alexToken}}, *seen)
	})

	ping := legacy("ping", nil)
	for _, test := range []struct {
		name  string
		token string
	}{
		{"wrong audience", idp.token(t, alexEmail, func(c *claims) { c.Audience = jwt.Audience{"another-app"} })},
		{"wrong issuer", idp.token(t, alexEmail, func(c *claims) { c.Issuer = "https://elsewhere.example.com" })},
		{"expired", idp.token(t, alexEmail, func(c *claims) { c.Expiry = jwt.NewNumericDate(time.Now().Add(-time.Hour)) })},
		{"signed by another key", idp.token(t, alexEmail, nil, otherKey)},
		{"no email claim", idp.token(t, "", nil)},
		{"no Donetick account with that email", idp.token(t, "nobody@example.com", nil)},
		{"disabled account", idp.token(t, samEmail, nil)},
		{"not a JWT", "nope"},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := post(t, engine, test.token, ping)
			require.Equal(t, http.StatusUnauthorized, r.status, r.body)
			require.Equal(t,
				`Bearer realm="donetick", resource_metadata="`+publicHost+resourceMetadataPath+`"`,
				r.header.Get("WWW-Authenticate"))
		})
	}
}

func TestProtectedResourceMetadata(t *testing.T) {
	idp := newProvider(t)
	engine, _ := oauthServer(t, idp.issuer)

	recorder := httptest.NewRecorder()
	engine.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, resourceMetadataPath, nil))
	require.Equal(t, http.StatusOK, recorder.Code)
	var metadata map[string]any
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &metadata))
	require.Equal(t, publicHost+"/mcp", metadata["resource"])
	require.Equal(t, []any{idp.issuer}, metadata["authorization_servers"])
}

func TestProtectedResourceMetadataIsOffWithoutOAuth(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cfg := testConfig(t)
	engine := gin.New()
	Routes(cfg, engine, newHandler(cfg, tokens{}, engine), utils.NewRateLimiter(cfg))

	recorder := httptest.NewRecorder()
	engine.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, resourceMetadataPath, nil))
	require.Equal(t, http.StatusNotFound, recorder.Code)

	r := post(t, engine, "", legacy("ping", nil))
	require.Equal(t, `Bearer realm="donetick"`, r.header.Get("WWW-Authenticate"))
}

func TestOAuthNeedsAnAudience(t *testing.T) {
	cfg := testConfig(t)
	cfg.MCP.OAuth.Issuer = "https://idp.example.com"
	_, err := newOAuthTokens(cfg)
	require.Error(t, err, "with no audience, a token issued to any application would be accepted")

	cfg.OAuth2Config.ClientID = "login-client"
	oauth, err := newOAuthTokens(cfg)
	require.NoError(t, err)
	require.Equal(t, "login-client", oauth.audience)

	cfg.MCP.OAuth.Audience = "mcp-client"
	oauth, err = newOAuthTokens(cfg)
	require.NoError(t, err)
	require.Equal(t, "mcp-client", oauth.audience)
}

func TestOAuthDiscoveryIsRetried(t *testing.T) {
	// A provider that is down when the first token arrives must not leave
	// OAuth broken until a restart.
	idp := newProvider(t)
	oauth, err := newOAuthTokens(oauthConfig(t, idp.issuer))
	require.NoError(t, err)

	idp.down.Store(true)
	_, err = oauth.email(context.Background(), idp.token(t, alexEmail, nil))
	require.Error(t, err)

	idp.down.Store(false)
	email, err := oauth.email(context.Background(), idp.token(t, alexEmail, nil))
	require.NoError(t, err)
	require.Equal(t, alexEmail, email)
}
