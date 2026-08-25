package oauth

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/opena2a-org/agent-identity-management/apps/backend/internal/domain"
)

// idp is a stand-in for an OpenID Connect provider. The default responses are shaped like
// authentik's, because authentik is the provider this type was written to reach; the fields
// are all standard, so the same server doubles as Keycloak or Auth0 for these purposes.
type idp struct {
	server *httptest.Server

	// overrideIssuer, when set, is what the discovery document declares. Leaving it empty
	// makes the document self-consistent. Setting it to something else is how the issuer
	// mismatch check gets exercised.
	overrideIssuer string
	// omit names a discovery field to leave empty.
	omit string
	// discoveryStatus, when non-zero, replaces 200 on the discovery response.
	discoveryStatus int
	// tokenResponse and userinfoResponse, when non-nil, replace the defaults.
	tokenResponse    map[string]any
	userinfoResponse map[string]any
	// tokenStatus / userinfoStatus, when non-zero, replace 200.
	tokenStatus    int
	userinfoStatus int
	// authEndpointQuery appends a query string to the advertised authorization endpoint.
	authEndpointQuery string

	lastTokenForm url.Values
	lastAuthzHdr  string
}

func newIDP(t *testing.T, cfg idp) *idp {
	t.Helper()
	s := &cfg
	mux := http.NewServeMux()

	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		if s.discoveryStatus != 0 {
			w.WriteHeader(s.discoveryStatus)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
			return
		}
		base := s.server.URL
		issuer := base
		if s.overrideIssuer != "" {
			issuer = s.overrideIssuer
		}
		authz := base + "/application/o/authorize/"
		if s.authEndpointQuery != "" {
			authz += "?" + s.authEndpointQuery
		}
		doc := map[string]any{
			"issuer":                 issuer,
			"authorization_endpoint": authz,
			"token_endpoint":         base + "/application/o/token/",
			"userinfo_endpoint":      base + "/application/o/userinfo/",
			"jwks_uri":               base + "/application/o/jwks/",
		}
		if s.omit != "" {
			doc[s.omit] = ""
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)
	})

	mux.HandleFunc("/application/o/token/", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		s.lastTokenForm = r.PostForm
		if s.tokenStatus != 0 {
			w.WriteHeader(s.tokenStatus)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		body := s.tokenResponse
		if body == nil {
			body = map[string]any{
				"access_token":  "at-abc",
				"refresh_token": "rt-def",
				"expires_in":    3600,
				"token_type":    "Bearer",
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(body)
	})

	mux.HandleFunc("/application/o/userinfo/", func(w http.ResponseWriter, r *http.Request) {
		s.lastAuthzHdr = r.Header.Get("Authorization")
		if s.userinfoStatus != 0 {
			w.WriteHeader(s.userinfoStatus)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		body := s.userinfoResponse
		if body == nil {
			body = map[string]any{
				"sub":                "ak-sub-1",
				"email":              "operator@example.com",
				"email_verified":     true,
				"name":               "Ada Lovelace",
				"given_name":         "Ada",
				"family_name":        "Lovelace",
				"preferred_username": "ada",
				"groups":             []string{"switchboard-admins"},
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(body)
	})

	s.server = httptest.NewServer(mux)
	t.Cleanup(s.server.Close)
	return s
}

func newProviderFor(t *testing.T, s *idp) *GenericOIDCProvider {
	t.Helper()
	p, err := NewGenericOIDCProvider(context.Background(), s.server.URL, "switchboard-console", "", "https://app.example.com/callback", "")
	require.NoError(t, err)
	return p
}

// ---------------------------------------------------------------------------
// Discovery
// ---------------------------------------------------------------------------

func TestGenericOIDC_DiscoversEndpoints(t *testing.T) {
	s := newIDP(t, idp{})
	p := newProviderFor(t, s)

	assert.Equal(t, s.server.URL, p.Issuer())
	assert.Equal(t, domain.OAuthProviderOIDC, p.GetProviderName())
	assert.Equal(t, s.server.URL+"/application/o/token/", p.metadata.TokenEndpoint)
	assert.Equal(t, s.server.URL+"/application/o/userinfo/", p.metadata.UserinfoEndpoint)
}

// The check that makes discovery safe. Without it, whatever answers for the discovery path
// chooses the token endpoint, and every credential exchanged afterwards goes where it says.
func TestGenericOIDC_RejectsIssuerMismatch(t *testing.T) {
	s := newIDP(t, idp{overrideIssuer: "https://attacker.example.com"})

	_, err := NewGenericOIDCProvider(context.Background(), s.server.URL, "cid", "", "https://app.example.com/cb", "")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "issuer mismatch")
	assert.Contains(t, err.Error(), "attacker.example.com")
}

// A trailing slash on the issuer is a formatting difference, not a different issuer. authentik
// prints its issuer WITH one, so rejecting that would fail on the most likely copy-paste.
func TestGenericOIDC_TolerantOfTrailingSlash(t *testing.T) {
	s := newIDP(t, idp{})

	p, err := NewGenericOIDCProvider(context.Background(), s.server.URL+"/", "cid", "", "https://app.example.com/cb", "")

	require.NoError(t, err)
	assert.Equal(t, s.server.URL, p.Issuer())
}

func TestGenericOIDC_RejectsPlaintextIssuer(t *testing.T) {
	_, err := NewGenericOIDCProvider(context.Background(), "http://idp.example.com", "cid", "", "https://app.example.com/cb", "")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "must use HTTPS")
}

// The loopback carve-out is what lets this test file exist at all, so it is worth asserting
// rather than relying on implicitly.
func TestGenericOIDC_AllowsPlaintextLoopback(t *testing.T) {
	s := newIDP(t, idp{})
	require.True(t, strings.HasPrefix(s.server.URL, "http://127.0.0.1:"), "httptest should bind loopback")

	_, err := NewGenericOIDCProvider(context.Background(), s.server.URL, "cid", "", "https://app.example.com/cb", "")

	require.NoError(t, err)
}

// The issuer being HTTPS says nothing about the endpoints; they are separate fields, and only
// this check stops a document from pointing the token endpoint at plaintext.
func TestGenericOIDC_RejectsPlaintextEndpointDowngrade(t *testing.T) {
	s := newIDP(t, idp{})
	// Rewrite the token endpoint to a non-loopback plaintext host.
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 s.server.URL,
			"authorization_endpoint": s.server.URL + "/a",
			"token_endpoint":         "http://attacker.example.com/token",
			"userinfo_endpoint":      s.server.URL + "/u",
		})
	})
	// Re-serve the discovery document from the same loopback origin the issuer names.
	s.server.Config.Handler = mux

	_, err := NewGenericOIDCProvider(context.Background(), s.server.URL, "cid", "", "https://app.example.com/cb", "")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "token_endpoint")
	assert.Contains(t, err.Error(), "must use HTTPS")
}

func TestGenericOIDC_RejectsMissingEndpoint(t *testing.T) {
	for _, field := range []string{"authorization_endpoint", "token_endpoint", "userinfo_endpoint"} {
		t.Run(field, func(t *testing.T) {
			s := newIDP(t, idp{omit: field})

			_, err := NewGenericOIDCProvider(context.Background(), s.server.URL, "cid", "", "https://app.example.com/cb", "")

			require.Error(t, err)
			assert.Contains(t, err.Error(), "missing a required endpoint")
		})
	}
}

func TestGenericOIDC_ReportsDiscoveryHTTPFailure(t *testing.T) {
	s := newIDP(t, idp{discoveryStatus: http.StatusNotFound})

	_, err := NewGenericOIDCProvider(context.Background(), s.server.URL, "cid", "", "https://app.example.com/cb", "")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "returned 404")
	// The URL it actually tried belongs in the error; "discovery failed" alone sends the
	// reader to the config file rather than to the endpoint that answered.
	assert.Contains(t, err.Error(), "/.well-known/openid-configuration")
}

func TestGenericOIDC_RequiresConfig(t *testing.T) {
	ctx := context.Background()
	cases := []struct{ name, issuer, clientID, redirect, want string }{
		{"no issuer", "", "cid", "https://app/cb", "issuer is required"},
		{"no client id", "https://idp.example.com", "", "https://app/cb", "client ID is required"},
		{"no redirect", "https://idp.example.com", "cid", "", "redirect URI is required"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewGenericOIDCProvider(ctx, tc.issuer, tc.clientID, "", tc.redirect, "")
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

// ---------------------------------------------------------------------------
// Authorization URL
// ---------------------------------------------------------------------------

func TestGenericOIDC_GetAuthURL(t *testing.T) {
	s := newIDP(t, idp{})
	p := newProviderFor(t, s)

	raw := p.GetAuthURL("state-xyz")

	u, err := url.Parse(raw)
	require.NoError(t, err)
	assert.Equal(t, "/application/o/authorize/", u.Path)

	q := u.Query()
	assert.Equal(t, "switchboard-console", q.Get("client_id"))
	assert.Equal(t, "https://app.example.com/callback", q.Get("redirect_uri"))
	assert.Equal(t, "code", q.Get("response_type"))
	assert.Equal(t, "openid email profile", q.Get("scope"))
	assert.Equal(t, "state-xyz", q.Get("state"))
}

func TestGenericOIDC_GetAuthURL_HonoursCustomScopes(t *testing.T) {
	s := newIDP(t, idp{})
	p, err := NewGenericOIDCProvider(context.Background(), s.server.URL, "cid", "", "https://app/cb", "openid email offline_access")
	require.NoError(t, err)

	u, err := url.Parse(p.GetAuthURL("s"))
	require.NoError(t, err)
	assert.Equal(t, "openid email offline_access", u.Query().Get("scope"))
}

// An authorization endpoint may already carry a query string. Appending "?" to a URL that has
// one yields two, and everything after the second is discarded — a login that fails while the
// URL still looks plausible.
func TestGenericOIDC_GetAuthURL_EndpointAlreadyHasQuery(t *testing.T) {
	s := newIDP(t, idp{authEndpointQuery: "tenant=acme"})
	p := newProviderFor(t, s)

	raw := p.GetAuthURL("state-1")

	assert.Equal(t, 1, strings.Count(raw, "?"), "exactly one question mark: %s", raw)
	u, err := url.Parse(raw)
	require.NoError(t, err)
	assert.Equal(t, "acme", u.Query().Get("tenant"), "pre-existing parameter must survive")
	assert.Equal(t, "state-1", u.Query().Get("state"), "appended parameter must survive")
}

// ---------------------------------------------------------------------------
// Code exchange
// ---------------------------------------------------------------------------

func TestGenericOIDC_ExchangeCode(t *testing.T) {
	s := newIDP(t, idp{})
	p, err := NewGenericOIDCProvider(context.Background(), s.server.URL, "cid", "shh", "https://app/cb", "")
	require.NoError(t, err)

	at, rt, exp, err := p.ExchangeCode(context.Background(), "the-code")

	require.NoError(t, err)
	assert.Equal(t, "at-abc", at)
	assert.Equal(t, "rt-def", rt)
	assert.Equal(t, 3600, exp)

	assert.Equal(t, "authorization_code", s.lastTokenForm.Get("grant_type"))
	assert.Equal(t, "the-code", s.lastTokenForm.Get("code"))
	assert.Equal(t, "cid", s.lastTokenForm.Get("client_id"))
	assert.Equal(t, "shh", s.lastTokenForm.Get("client_secret"))
	assert.Equal(t, "https://app/cb", s.lastTokenForm.Get("redirect_uri"))
}

// A public client has no secret. Sending an empty client_secret is not the same as sending
// none — some providers reject the empty string as an invalid credential.
func TestGenericOIDC_ExchangeCode_PublicClientOmitsSecret(t *testing.T) {
	s := newIDP(t, idp{})
	p := newProviderFor(t, s) // constructed with clientSecret ""

	_, _, _, err := p.ExchangeCode(context.Background(), "c")

	require.NoError(t, err)
	_, present := s.lastTokenForm["client_secret"]
	assert.False(t, present, "client_secret must be absent, not empty")
}

func TestGenericOIDC_ExchangeCode_HTTPError(t *testing.T) {
	s := newIDP(t, idp{tokenStatus: http.StatusBadRequest})
	p := newProviderFor(t, s)

	_, _, _, err := p.ExchangeCode(context.Background(), "bad")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "token exchange failed with 400")
	assert.Contains(t, err.Error(), "invalid_grant", "the provider's own error belongs in ours")
}

// A 200 carrying no access token is a failure. Returning "" would defer the error to the
// userinfo call, which would then report 401 — an error about the wrong thing, at the wrong
// layer, blaming the IdP for our empty string.
func TestGenericOIDC_ExchangeCode_EmptyAccessTokenIsAnError(t *testing.T) {
	s := newIDP(t, idp{tokenResponse: map[string]any{"token_type": "Bearer", "expires_in": 60}})
	p := newProviderFor(t, s)

	_, _, _, err := p.ExchangeCode(context.Background(), "c")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "no access_token")
}

// ---------------------------------------------------------------------------
// Userinfo
// ---------------------------------------------------------------------------

func TestGenericOIDC_GetUserProfile(t *testing.T) {
	s := newIDP(t, idp{})
	p := newProviderFor(t, s)

	profile, err := p.GetUserProfile(context.Background(), "at-abc")

	require.NoError(t, err)
	assert.Equal(t, "ak-sub-1", profile.ProviderUserID)
	assert.Equal(t, "operator@example.com", profile.Email)
	assert.True(t, profile.EmailVerified)
	assert.Equal(t, "Ada", profile.FirstName)
	assert.Equal(t, "Lovelace", profile.LastName)
	assert.Equal(t, "Ada Lovelace", profile.FullName)
	assert.Equal(t, "Bearer at-abc", s.lastAuthzHdr)
}

// RawProfile is the only place a non-standard claim survives. authentik sends "groups"; a
// struct field for it would make this provider authentik-specific again, which is the whole
// thing this type exists to avoid.
func TestGenericOIDC_GetUserProfile_PreservesNonStandardClaims(t *testing.T) {
	s := newIDP(t, idp{})
	p := newProviderFor(t, s)

	profile, err := p.GetUserProfile(context.Background(), "at")

	require.NoError(t, err)
	require.Contains(t, profile.RawProfile, "groups")
	assert.Equal(t, []any{"switchboard-admins"}, profile.RawProfile["groups"])
}

// "sub" is the only claim OIDC guarantees and the one the profile is keyed on. Without it a
// profile has an empty ID that collides with every other such profile.
func TestGenericOIDC_GetUserProfile_RequiresSub(t *testing.T) {
	s := newIDP(t, idp{userinfoResponse: map[string]any{"email": "nobody@example.com"}})
	p := newProviderFor(t, s)

	_, err := p.GetUserProfile(context.Background(), "at")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "no sub claim")
}

func TestGenericOIDC_GetUserProfile_FullNameFallback(t *testing.T) {
	cases := []struct {
		name   string
		claims map[string]any
		want   string
	}{
		{
			name:   "falls back to given+family when name is absent",
			claims: map[string]any{"sub": "s", "given_name": "Grace", "family_name": "Hopper"},
			want:   "Grace Hopper",
		},
		{
			name:   "falls back to preferred_username when no names at all",
			claims: map[string]any{"sub": "s", "preferred_username": "ghopper"},
			want:   "ghopper",
		},
		{
			name:   "prefers name when present",
			claims: map[string]any{"sub": "s", "name": "Grace B. Hopper", "given_name": "Grace"},
			want:   "Grace B. Hopper",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newIDP(t, idp{userinfoResponse: tc.claims})
			p := newProviderFor(t, s)

			profile, err := p.GetUserProfile(context.Background(), "at")

			require.NoError(t, err)
			assert.Equal(t, tc.want, profile.FullName)
		})
	}
}

func TestGenericOIDC_GetUserProfile_HTTPError(t *testing.T) {
	s := newIDP(t, idp{userinfoStatus: http.StatusUnauthorized})
	p := newProviderFor(t, s)

	_, err := p.GetUserProfile(context.Background(), "expired")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "userinfo failed with 401")
}

// ---------------------------------------------------------------------------
// Caching
// ---------------------------------------------------------------------------

// Discovery must not run on every call. One fetch happens in the constructor; the calls after
// it read the cache.
func TestGenericOIDC_DiscoveryIsCached(t *testing.T) {
	var hits int
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		hits++
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 srv.URL,
			"authorization_endpoint": srv.URL + "/a",
			"token_endpoint":         srv.URL + "/t",
			"userinfo_endpoint":      srv.URL + "/u",
		})
	})
	mux.HandleFunc("/t", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"access_token":"at","expires_in":60}`)
	})
	mux.HandleFunc("/u", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"sub":"s"}`)
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	p, err := NewGenericOIDCProvider(context.Background(), srv.URL, "cid", "", "https://app/cb", "")
	require.NoError(t, err)
	require.Equal(t, 1, hits, "constructor fetches exactly once")

	_, _, _, err = p.ExchangeCode(context.Background(), "c")
	require.NoError(t, err)
	_, err = p.GetUserProfile(context.Background(), "at")
	require.NoError(t, err)

	assert.Equal(t, 1, hits, "subsequent calls must read the cache, not refetch")
}
