package oidc

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"go.laravel.com/auth/social"
	"go.laravel.com/session"
)

// maxResponse bounds what a provider's response may hold.
const maxResponse = 1 << 20

// Metadata is what a provider's discovery document says about it (OpenID
// Connect Discovery 3, Back-Channel Logout 2.1, RP-Initiated Logout 2.1).
type Metadata struct {
	Issuer                                     string   `json:"issuer"`
	AuthorizationEndpoint                      string   `json:"authorization_endpoint"`
	TokenEndpoint                              string   `json:"token_endpoint"`
	UserInfoEndpoint                           string   `json:"userinfo_endpoint,omitempty"`
	JWKSURI                                    string   `json:"jwks_uri,omitempty"`
	EndSessionEndpoint                         string   `json:"end_session_endpoint,omitempty"`
	RevocationEndpoint                         string   `json:"revocation_endpoint,omitempty"`
	ScopesSupported                            []string `json:"scopes_supported,omitempty"`
	IDTokenSigningAlgValuesSupported           []string `json:"id_token_signing_alg_values_supported,omitempty"`
	TokenEndpointAuthMethodsSupported          []string `json:"token_endpoint_auth_methods_supported,omitempty"`
	CodeChallengeMethodsSupported              []string `json:"code_challenge_methods_supported,omitempty"`
	BackchannelLogoutSupported                 bool     `json:"backchannel_logout_supported,omitempty"`
	BackchannelLogoutSessionSupported          bool     `json:"backchannel_logout_session_supported,omitempty"`
	AuthorizationResponseIssParameterSupported bool     `json:"authorization_response_iss_parameter_supported,omitempty"`
}

// Issuers are the OpenID Connect providers the application installed, by
// name. [From] returns them.
type Issuers struct {
	config   Config
	issuers  map[social.Provider]*Issuer
	sessions sessionStore
}

// sessionStore is where back-channel logout destroys sessions, found once
// the application's middleware is known.
type sessionStore struct {
	mu    sync.RWMutex
	store session.Store
}

func (s *sessionStore) get() session.Store {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.store
}

func (s *sessionStore) set(store session.Store) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.store = store
}

// Get returns the provider named name, or false when no OpenID Connect
// provider has that name.
func (i *Issuers) Get(name social.Provider) (*Issuer, bool) {
	issuer, ok := i.issuers[name]

	return issuer, ok
}

// All returns every provider, sorted by name.
func (i *Issuers) All() []*Issuer {
	all := make([]*Issuer, 0, len(i.issuers))
	for _, issuer := range i.issuers {
		all = append(all, issuer)
	}
	slices.SortFunc(all, func(a, b *Issuer) int { return strings.Compare(string(a.name), string(b.name)) })

	return all
}

// Config returns the package's settings.
func (i *Issuers) Config() Config {
	return i.config
}

// refresh discovers every provider again, as the oidc:discover tick does.
// One provider failing doesn't stop the others.
func (i *Issuers) refresh(ctx context.Context) error {
	var errs []error
	for _, issuer := range i.All() {
		if _, err := issuer.Discover(ctx); err != nil {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}

// Issuer is one OpenID Connect provider, with what discovery last found at
// its issuer and the keys it signs with.
type Issuer struct {
	name   social.Provider
	config ProviderConfig
	pkg    *Config
	// publicKey is ProviderConfig.JWTPublicKey, parsed.
	publicKey *signingKey
	// httpClient calls the provider with its timeouts and proxy.
	httpClient *http.Client

	mu           sync.RWMutex
	metadata     *Metadata
	discoveredAt time.Time
	keySet       []*signingKey
	keysURI      string
	keysAt       time.Time

	// discovering and fetching let one request at a time fetch the document
	// or the keys while the others wait for its result.
	discovering sync.Mutex
	fetching    sync.Mutex
}

func newIssuer(name social.Provider, provider ProviderConfig, pkg *Config) *Issuer {
	issuer := &Issuer{name: name, config: provider, pkg: pkg, httpClient: provider.newHTTPClient()}
	if provider.JWTPublicKey != "" {
		// Config.validate has checked that it parses.
		issuer.publicKey, _ = parsePublicKey(provider.JWTPublicKey)
	}

	return issuer
}

// Name returns the provider's name.
func (i *Issuer) Name() social.Provider {
	return i.name
}

// Config returns the provider's settings.
func (i *Issuer) Config() ProviderConfig {
	return i.config
}

// Metadata returns the provider's discovery document, fetching it when it
// hasn't been fetched yet or is older than [ProviderConfig.CacheTTL]. When a
// refresh fails, the document fetched before is used until a refresh
// succeeds.
func (i *Issuer) Metadata(ctx context.Context) (*Metadata, error) {
	i.mu.RLock()
	metadata, age := i.metadata, time.Since(i.discoveredAt)
	i.mu.RUnlock()
	if metadata != nil && age < i.config.CacheTTL {
		return metadata, nil
	}

	fresh, err := i.Discover(ctx)
	if err != nil && metadata != nil {
		slog.WarnContext(ctx, "oidc: couldn't refresh the discovery document; using the one fetched before", "provider", i.name, "error", err)

		return metadata, nil
	}

	return fresh, err
}

// Discover fetches the discovery document from
// {BaseURL}/.well-known/openid-configuration and keeps it, replacing what an
// earlier discovery found.
//
// It returns a [*social.ProviderError] when the issuer can't be reached, or
// its document can't be read or lacks a required endpoint.
func (i *Issuer) Discover(ctx context.Context) (*Metadata, error) {
	asked := time.Now()
	i.discovering.Lock()
	defer i.discovering.Unlock()

	// Another request may have discovered the provider while this one
	// waited.
	i.mu.RLock()
	metadata, at := i.metadata, i.discoveredAt
	i.mu.RUnlock()
	if metadata != nil && at.After(asked) {
		return metadata, nil
	}

	url := i.config.BaseURL + "/.well-known/openid-configuration"
	var found Metadata
	if err := i.getJSON(ctx, url, &found); err != nil {
		return nil, i.error("couldn't read the discovery document at %s: %v", url, err)
	}
	switch {
	case found.Issuer == "" && i.config.Issuer == "":
		return nil, i.error("the discovery document names no issuer: set the provider's issuer")
	case found.AuthorizationEndpoint == "" || found.TokenEndpoint == "":
		return nil, i.error("the discovery document has no authorization or token endpoint")
	case found.JWKSURI == "" && i.publicKey == nil && !i.config.SkipJWTVerification:
		return nil, i.error("the discovery document has no jwks_uri: set the provider's public key")
	}

	i.mu.Lock()
	defer i.mu.Unlock()
	i.metadata, i.discoveredAt = &found, time.Now()
	if i.keysURI != found.JWKSURI {
		// The provider moved its keys, so those fetched before are stale.
		i.keySet, i.keysURI, i.keysAt = nil, "", time.Time{}
	}

	return &found, nil
}

// keys returns the provider's keys that may have signed a token with kid and
// alg. The keys are fetched again once they're older than
// [ProviderConfig.CacheTTL], and when none of them fits or, with refetch,
// none verified the token, at most once per [Config.KeysRefetchInterval],
// since providers rotate their keys.
func (i *Issuer) keys(ctx context.Context, kid, alg string, refetch bool) ([]*signingKey, error) {
	i.mu.RLock()
	keys, at := i.keySet, i.keysAt
	i.mu.RUnlock()
	fresh := time.Since(at) < i.config.CacheTTL
	cached := findKeys(keys, kid, alg)
	switch {
	case len(cached) > 0 && fresh && !refetch:
		return cached, nil
	case fresh && time.Since(at) < i.pkg.KeysRefetchInterval:
		return cached, unknownKey(kid, len(cached))
	}

	i.fetching.Lock()
	defer i.fetching.Unlock()
	// Another request may have fetched the keys while this one waited.
	i.mu.RLock()
	keys, fetchedAt := i.keySet, i.keysAt
	i.mu.RUnlock()
	if fetchedAt.After(at) {
		found := findKeys(keys, kid, alg)
		if len(found) > 0 {
			return found, nil
		}
		if time.Since(fetchedAt) < i.pkg.KeysRefetchInterval {
			return nil, unknownKey(kid, 0)
		}
	}

	// Past their TTL, the keys are simply old; otherwise the provider may
	// have rotated them, so caches on the way mustn't answer.
	keys, err := i.fetchKeys(ctx, fresh)
	if err != nil && len(cached) > 0 {
		slog.WarnContext(ctx, "oidc: couldn't refresh the provider's keys; using those fetched before", "provider", i.name, "error", err)

		return cached, nil
	}
	if err != nil {
		return nil, err
	}
	if found := findKeys(keys, kid, alg); len(found) > 0 {
		return found, nil
	}

	return nil, unknownKey(kid, 0)
}

// unknownKey is the error for a token none of the provider's keys verify,
// given how many keys were tried.
func unknownKey(kid string, tried int) error {
	switch {
	case tried > 0:
		return errors.New("has an invalid signature")
	case kid == "":
		return errors.New("names no key, and the provider has none for its algorithm")
	}

	return fmt.Errorf("is signed by the key %q, which the provider doesn't publish", kid)
}

func (i *Issuer) fetchKeys(ctx context.Context, noCache bool) ([]*signingKey, error) {
	metadata, err := i.Metadata(ctx)
	if err != nil {
		return nil, err
	}
	if metadata.JWKSURI == "" {
		return nil, errors.New("couldn't be checked: the discovery document has no jwks_uri; set the provider's public key")
	}
	var header http.Header
	if noCache {
		header = http.Header{"Cache-Control": {"no-cache"}, "Pragma": {"no-cache"}}
	}
	body, err := i.get(ctx, metadata.JWKSURI, header)
	if err != nil {
		return nil, fmt.Errorf("couldn't be checked: couldn't read the keys at %s: %v", metadata.JWKSURI, err)
	}
	keys, err := parseJWKS(body)
	if err != nil {
		return nil, fmt.Errorf("couldn't be checked: the keys at %s are invalid: %v", metadata.JWKSURI, err)
	}

	i.mu.Lock()
	defer i.mu.Unlock()
	i.keySet, i.keysURI, i.keysAt = keys, metadata.JWKSURI, time.Now()

	return keys, nil
}

// verify decodes a compact JWS from the provider and checks its signature.
// When allowed isn't nil, the token's alg must be one of them.
func (i *Issuer) verify(ctx context.Context, token string, allowed []string) (*jws, error) {
	decoded, err := decodeJWS(token)
	if err != nil {
		return nil, err
	}
	if _, ok := algorithmsByName[decoded.header.Alg]; !ok {
		return nil, fmt.Errorf("is signed with %q, which isn't accepted", decoded.header.Alg)
	}
	if allowed != nil && !slices.Contains(allowed, decoded.header.Alg) {
		return nil, fmt.Errorf("is signed with %q, which isn't allowed: expected one of %v", decoded.header.Alg, allowed)
	}
	if i.publicKey != nil {
		if !i.publicKey.fits(decoded.header.Alg) {
			return nil, fmt.Errorf("is signed with %q, which the configured public key can't verify", decoded.header.Alg)
		}
		if err := decoded.verify(i.publicKey); err != nil {
			return nil, err
		}

		return decoded, nil
	}

	keys, err := i.keys(ctx, decoded.header.Kid, decoded.header.Alg, false)
	if err != nil {
		return nil, err
	}
	if err := decoded.verifyWithAny(keys); err != nil {
		if decoded.header.Kid != "" {
			return nil, err
		}
		// Without a kid, the key may be one the provider has rotated in.
		if keys, err = i.keys(ctx, "", decoded.header.Alg, true); err != nil {
			return nil, err
		}
		if err := decoded.verifyWithAny(keys); err != nil {
			return nil, err
		}
	}

	return decoded, nil
}

// algorithms are the algorithms the provider's ID tokens and logout tokens
// may be signed with: [ProviderConfig.JWTAlgorithm], else what the discovery
// document advertises, else RS256. The token's alg is only ever checked
// against them, never trusted to choose how it's verified.
func (i *Issuer) algorithms(metadata *Metadata) []string {
	algorithms := i.config.JWTAlgorithm
	if len(algorithms) == 0 {
		algorithms = metadata.IDTokenSigningAlgValuesSupported
	}
	algorithms = slices.DeleteFunc(slices.Clone(algorithms), func(alg string) bool { return alg == "" || strings.EqualFold(alg, "none") })
	if len(algorithms) == 0 {
		return []string{"RS256"}
	}

	return algorithms
}

// expectedIssuer is the iss claim the provider's tokens must have:
// [ProviderConfig.Issuer], or else the discovery document's issuer.
func (i *Issuer) expectedIssuer(metadata *Metadata) string {
	if i.config.Issuer != "" {
		return i.config.Issuer
	}

	return metadata.Issuer
}

// client returns the HTTP client that calls the provider:
// [ProviderConfig.HTTPClient], else [Config.HTTPClient], else one with the
// provider's timeouts and proxy.
func (i *Issuer) client() *http.Client {
	switch {
	case i.config.HTTPClient != nil:
		return i.config.HTTPClient
	case i.pkg.HTTPClient != nil:
		return i.pkg.HTTPClient
	}

	return i.httpClient
}

// newHTTPClient returns a client with the provider's timeouts and proxy.
func (p ProviderConfig) newHTTPClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = (&net.Dialer{Timeout: p.HTTPConnectTimeout, KeepAlive: 30 * time.Second}).DialContext
	transport.TLSHandshakeTimeout = p.HTTPConnectTimeout
	if p.Proxy != "" {
		// Config.validate has checked that it parses.
		proxy, _ := url.Parse(p.Proxy)
		transport.Proxy = http.ProxyURL(proxy)
	}

	return &http.Client{Transport: transport, Timeout: p.HTTPTimeout}
}

// get fetches url and returns its body, failing on a status other than 2xx.
func (i *Issuer) get(ctx context.Context, url string, header http.Header) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	for name, values := range header {
		req.Header[name] = values
	}
	if req.Header.Get("Accept") == "" {
		req.Header.Set("Accept", "application/json")
	}
	status, _, body, err := i.send(req)
	if err != nil {
		return nil, err
	}
	if status < 200 || status > 299 {
		return nil, fmt.Errorf("HTTP %d: %s", status, truncate(body))
	}

	return body, nil
}

func (i *Issuer) getJSON(ctx context.Context, url string, into any) error {
	body, err := i.get(ctx, url, nil)
	if err != nil {
		return err
	}

	return json.Unmarshal(body, into)
}

// send sends req and returns its status, headers, and up to maxResponse
// bytes of its body.
func (i *Issuer) send(req *http.Request) (int, http.Header, []byte, error) {
	res, err := i.client().Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer res.Body.Close()

	body, err := io.ReadAll(io.LimitReader(res.Body, maxResponse))

	return res.StatusCode, res.Header, body, err
}

// error returns a provider error, which responds with HTTP 502.
func (i *Issuer) error(format string, args ...any) error {
	return &social.ProviderError{Provider: i.name, Reason: fmt.Sprintf("%s: ", i.name) + fmt.Sprintf(format, args...)}
}

func truncate(body []byte) string {
	if len(body) > 200 {
		return string(body[:200]) + "..."
	}

	return string(body)
}

// Discover returns the discovery document of the provider named name, as
// [Issuer.Metadata] does. It returns an HTTP 404 [*web.Error] when no OpenID
// Connect provider has that name.
func Discover(ctx context.Context, name social.Provider) (*Metadata, error) {
	issuer, err := issuerOf(ctx, name)
	if err != nil {
		return nil, err
	}

	return issuer.Metadata(ctx)
}
