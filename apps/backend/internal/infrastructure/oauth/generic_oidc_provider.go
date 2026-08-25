package oauth

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/opena2a-org/agent-identity-management/apps/backend/internal/domain"
)

// GenericOIDCProvider authenticates against any OpenID Connect provider by reading its
// discovery document, rather than by carrying that provider's endpoint URLs in Go source.
//
// The three providers beside this one (google, microsoft, okta) each hard-code three URLs
// built by fmt.Sprintf. That works, and it is the reason adopting a fourth IdP currently
// means writing a fourth file and shipping a release. Every OIDC-conformant provider already
// publishes those same three URLs at a well-known path, so this provider asks instead of
// assuming, and one type covers authentik, Keycloak, ZITADEL, Auth0, Entra ID and whatever
// comes next.
//
// Discovery happens once, in the constructor, which is why the constructor takes a context
// and returns an error while its siblings do neither. The tradeoff is deliberate and worth
// naming: startup now depends on the IdP being reachable. The alternative — discovering
// lazily — cannot work, because GetAuthURL returns a bare string with nowhere to put a
// network error, and a provider that silently returns "" on a failed fetch would redirect
// users to an empty URL with nothing in the logs to explain it. Failing loudly at
// construction is the better of the two. (This is also what coreos/go-oidc does.)
type GenericOIDCProvider struct {
	issuer       string
	clientID     string
	clientSecret string
	redirectURI  string
	scopes       string
	httpClient   *http.Client

	mu        sync.RWMutex
	metadata  oidcMetadata
	fetchedAt time.Time
}

// oidcMetadata is the subset of the OpenID Provider Metadata (OpenID Connect Discovery 1.0
// §3, RFC 8414 §2) that an authorization-code login actually needs. Fields we do not use are
// deliberately absent rather than parsed and ignored: a struct field is a claim of support.
type oidcMetadata struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
}

const (
	// discoveryTTL bounds how long a cached discovery document is trusted. Providers rotate
	// endpoints rarely, but "rarely" is not "never", and a process that runs for months
	// should not be pinned to what it read at boot.
	discoveryTTL = time.Hour

	// defaultOIDCScopes is the minimum that yields a usable profile. "openid" is required by
	// the spec; email and profile are what domain.OAuthProfile is made of.
	defaultOIDCScopes = "openid email profile"

	// oidcHTTPTimeout applies to every call this provider makes. The sibling providers use a
	// zero-valued &http.Client{}, which has NO timeout — a hung IdP holds the goroutine and
	// its request until the client gives up, which is never. Not repeating that here.
	oidcHTTPTimeout = 10 * time.Second
)

// NewGenericOIDCProvider validates the configuration, fetches the issuer's discovery
// document, and returns a provider bound to the endpoints it advertises.
//
// issuer is the exact issuer identifier, with no trailing slash and no well-known suffix —
// for authentik that is https://auth.example.com/application/o/<app-slug>/ as printed by the
// provider's own configuration page. scopes may be empty, in which case defaultOIDCScopes is
// used.
func NewGenericOIDCProvider(ctx context.Context, issuer, clientID, clientSecret, redirectURI, scopes string) (*GenericOIDCProvider, error) {
	issuer = strings.TrimSuffix(strings.TrimSpace(issuer), "/")

	switch {
	case issuer == "":
		return nil, fmt.Errorf("oidc: issuer is required")
	case clientID == "":
		return nil, fmt.Errorf("oidc: client ID is required")
	case redirectURI == "":
		return nil, fmt.Errorf("oidc: redirect URI is required")
	}

	if err := requireSecureURL(issuer, "issuer"); err != nil {
		return nil, err
	}

	if scopes == "" {
		scopes = defaultOIDCScopes
	}

	p := &GenericOIDCProvider{
		issuer:       issuer,
		clientID:     clientID,
		clientSecret: clientSecret,
		redirectURI:  redirectURI,
		scopes:       scopes,
		httpClient:   &http.Client{Timeout: oidcHTTPTimeout},
	}

	if _, err := p.discover(ctx); err != nil {
		return nil, err
	}

	return p, nil
}

// requireSecureURL rejects anything that is not HTTPS, with a carve-out for loopback.
//
// The carve-out exists because tests and local development run an IdP on 127.0.0.1 over
// plaintext, and it is scoped to loopback specifically rather than to a "dev mode" flag,
// because a flag can be set in production by accident and a loopback address cannot be
// reached from off the host. This mirrors the same reasoning in RFC 8252 §8.3.
func requireSecureURL(raw, field string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("oidc: %s is not a valid URL: %w", field, err)
	}

	switch u.Scheme {
	case "https":
		return nil
	case "http":
		host := u.Hostname()
		if host == "localhost" || net.ParseIP(host).IsLoopback() {
			return nil
		}
		return fmt.Errorf("oidc: %s must use HTTPS (got plaintext http://%s); "+
			"plaintext is permitted only for loopback", field, host)
	default:
		return fmt.Errorf("oidc: %s must use HTTPS, got scheme %q", field, u.Scheme)
	}
}

// discover returns cached metadata when it is still fresh, and otherwise fetches it.
func (p *GenericOIDCProvider) discover(ctx context.Context) (oidcMetadata, error) {
	p.mu.RLock()
	if !p.fetchedAt.IsZero() && time.Since(p.fetchedAt) < discoveryTTL {
		md := p.metadata
		p.mu.RUnlock()
		return md, nil
	}
	p.mu.RUnlock()

	md, err := p.fetchMetadata(ctx)
	if err != nil {
		// A refresh failure must not discard a document that is merely stale. The endpoints
		// almost certainly still work; the IdP was briefly unreachable. Throwing away good
		// metadata here would turn a blip into an outage of every login.
		p.mu.RLock()
		cached, ok := p.metadata, !p.fetchedAt.IsZero()
		p.mu.RUnlock()
		if ok {
			return cached, nil
		}
		return oidcMetadata{}, err
	}

	p.mu.Lock()
	p.metadata, p.fetchedAt = md, time.Now()
	p.mu.Unlock()

	return md, nil
}

func (p *GenericOIDCProvider) fetchMetadata(ctx context.Context) (oidcMetadata, error) {
	discoveryURL := p.issuer + "/.well-known/openid-configuration"

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discoveryURL, nil)
	if err != nil {
		return oidcMetadata{}, fmt.Errorf("oidc: failed to create discovery request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return oidcMetadata{}, fmt.Errorf("oidc: discovery request to %s failed: %w", discoveryURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return oidcMetadata{}, fmt.Errorf("oidc: discovery at %s returned %d: %s",
			discoveryURL, resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var md oidcMetadata
	if err := json.NewDecoder(resp.Body).Decode(&md); err != nil {
		return oidcMetadata{}, fmt.Errorf("oidc: failed to decode discovery document from %s: %w", discoveryURL, err)
	}

	// OpenID Connect Discovery 1.0 §4.3: "The issuer value returned MUST be identical to the
	// Issuer URL that was used as the prefix to /.well-known/openid-configuration."
	//
	// This check is the reason discovery is safe to do at all. Without it, anything that can
	// answer for the discovery path chooses the token and userinfo endpoints, and the
	// credentials of every user who logs in afterwards go wherever it says. It is one string
	// comparison and it is the difference between "asks the IdP where to go" and "asks the
	// network where to go".
	if strings.TrimSuffix(md.Issuer, "/") != p.issuer {
		return oidcMetadata{}, fmt.Errorf(
			"oidc: discovery document issuer mismatch: configured %q but document declares %q",
			p.issuer, md.Issuer)
	}

	if md.AuthorizationEndpoint == "" || md.TokenEndpoint == "" || md.UserinfoEndpoint == "" {
		return oidcMetadata{}, fmt.Errorf(
			"oidc: discovery document from %s is missing a required endpoint "+
				"(authorization=%q token=%q userinfo=%q)",
			discoveryURL, md.AuthorizationEndpoint, md.TokenEndpoint, md.UserinfoEndpoint)
	}

	// The issuer being HTTPS does not make the endpoints HTTPS — they are separate fields and
	// nothing but this check stops a document from pointing the token endpoint at plaintext.
	for _, e := range []struct{ field, value string }{
		{"authorization_endpoint", md.AuthorizationEndpoint},
		{"token_endpoint", md.TokenEndpoint},
		{"userinfo_endpoint", md.UserinfoEndpoint},
	} {
		if err := requireSecureURL(e.value, e.field); err != nil {
			return oidcMetadata{}, err
		}
	}

	return md, nil
}

// GetAuthURL builds the authorization-code redirect. It cannot fail, because the endpoints
// were resolved and validated in the constructor.
//
// state is passed through verbatim; generating it, storing it and comparing it on callback is
// the caller's job, exactly as with the sibling providers.
func (p *GenericOIDCProvider) GetAuthURL(state string) string {
	p.mu.RLock()
	authEndpoint := p.metadata.AuthorizationEndpoint
	p.mu.RUnlock()

	params := url.Values{}
	params.Add("client_id", p.clientID)
	params.Add("redirect_uri", p.redirectURI)
	params.Add("response_type", "code")
	params.Add("scope", p.scopes)
	params.Add("state", state)

	// An authorization endpoint is allowed to carry its own query string. Appending "?" to a
	// URL that already has one produces a second "?" and the parameters after it are silently
	// dropped by most servers — a login that fails with a valid-looking URL.
	separator := "?"
	if strings.Contains(authEndpoint, "?") {
		separator = "&"
	}

	return authEndpoint + separator + params.Encode()
}

// ExchangeCode trades an authorization code for tokens at the discovered token endpoint.
func (p *GenericOIDCProvider) ExchangeCode(ctx context.Context, code string) (accessToken, refreshToken string, expiresIn int, err error) {
	md, err := p.discover(ctx)
	if err != nil {
		return "", "", 0, err
	}

	data := url.Values{}
	data.Set("grant_type", "authorization_code")
	data.Set("code", code)
	data.Set("client_id", p.clientID)
	data.Set("redirect_uri", p.redirectURI)
	if p.clientSecret != "" {
		data.Set("client_secret", p.clientSecret)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, md.TokenEndpoint, strings.NewReader(data.Encode()))
	if err != nil {
		return "", "", 0, fmt.Errorf("oidc: failed to create token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return "", "", 0, fmt.Errorf("oidc: token request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		// Bounded read: an error body is a diagnostic, and an IdP having a bad day should not
		// be able to hand us an unbounded one to hold in memory.
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return "", "", 0, fmt.Errorf("oidc: token exchange failed with %d: %s",
			resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var tokenResp struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int    `json:"expires_in"`
		TokenType    string `json:"token_type"`
		IDToken      string `json:"id_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tokenResp); err != nil {
		return "", "", 0, fmt.Errorf("oidc: failed to decode token response: %w", err)
	}

	// A 200 with no access token is not success. Returning "" here would defer the failure to
	// the userinfo call, which would report "401 unauthorized" — an error about the wrong
	// thing, at the wrong layer, blaming the IdP for our own empty string.
	if tokenResp.AccessToken == "" {
		return "", "", 0, fmt.Errorf("oidc: token endpoint returned 200 with no access_token")
	}

	return tokenResp.AccessToken, tokenResp.RefreshToken, tokenResp.ExpiresIn, nil
}

// GetUserProfile reads the standard OIDC claims from the discovered userinfo endpoint.
func (p *GenericOIDCProvider) GetUserProfile(ctx context.Context, accessToken string) (*domain.OAuthProfile, error) {
	md, err := p.discover(ctx)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, md.UserinfoEndpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("oidc: failed to create userinfo request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("oidc: userinfo request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("oidc: userinfo failed with %d: %s",
			resp.StatusCode, strings.TrimSpace(string(body)))
	}

	// Decoded twice, on purpose. The struct is the contract this code relies on; the map
	// preserves everything else the provider sent, because RawProfile is the only place a
	// non-standard claim can survive — authentik's "groups" is the obvious example, and
	// hard-coding a field for it would make this provider specific to authentik again.
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("oidc: failed to read userinfo response: %w", err)
	}

	var claims struct {
		Sub               string `json:"sub"`
		Email             string `json:"email"`
		EmailVerified     bool   `json:"email_verified"`
		Name              string `json:"name"`
		GivenName         string `json:"given_name"`
		FamilyName        string `json:"family_name"`
		PreferredUsername string `json:"preferred_username"`
		Locale            string `json:"locale"`
		Picture           string `json:"picture"`
	}
	if err := json.Unmarshal(body, &claims); err != nil {
		return nil, fmt.Errorf("oidc: failed to decode userinfo response: %w", err)
	}

	// "sub" is the only claim OIDC guarantees, and it is the one this profile is keyed on. A
	// userinfo response without it cannot be attributed to a user, so it is an error rather
	// than a profile with an empty ID that would later collide with every other such profile.
	if claims.Sub == "" {
		return nil, fmt.Errorf("oidc: userinfo response contains no sub claim")
	}

	rawProfile := map[string]interface{}{}
	if err := json.Unmarshal(body, &rawProfile); err != nil {
		return nil, fmt.Errorf("oidc: failed to decode raw userinfo profile: %w", err)
	}

	// Not every IdP sends "name". authentik omits it when the user has no display name set,
	// and a profile whose FullName is empty renders as a blank row in the UI.
	fullName := claims.Name
	if fullName == "" {
		fullName = strings.TrimSpace(claims.GivenName + " " + claims.FamilyName)
	}
	if fullName == "" {
		fullName = claims.PreferredUsername
	}

	return &domain.OAuthProfile{
		ProviderUserID: claims.Sub,
		Email:          claims.Email,
		EmailVerified:  claims.EmailVerified,
		FirstName:      claims.GivenName,
		LastName:       claims.FamilyName,
		FullName:       fullName,
		PictureURL:     claims.Picture,
		Locale:         claims.Locale,
		RawProfile:     rawProfile,
	}, nil
}

// GetProviderName reports the protocol, not the product. Every IdP reached through this type
// stores "oidc"; which one it was is recorded by the issuer, not by this constant.
func (p *GenericOIDCProvider) GetProviderName() domain.OAuthProvider {
	return domain.OAuthProviderOIDC
}

// Issuer returns the validated issuer this provider is bound to. Callers need it to tell two
// GenericOIDCProviders apart, since GetProviderName returns "oidc" for both.
func (p *GenericOIDCProvider) Issuer() string {
	return p.issuer
}
