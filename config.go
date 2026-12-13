package oidc

import (
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"go.laravel.com/auth/social"
	"go.laravel.com/config"
	"go.laravel.com/session"
)

// DefaultScopes are what every login asks for unless the provider's Scopes
// replace them, which return the standard profile claims.
var DefaultScopes = []string{"openid", "email", "profile"}

// Config is the package's settings. Register reads them from the
// environment, then hands them to each function given to [New]:
//
//	oidc.New(func(cfg *oidc.Config) {
//		cfg.Providers["okta"] = oidc.ProviderConfig{
//			Issuer:   "https://example.okta.com",
//			ClientID: os.Getenv("OKTA_CLIENT_ID"),
//		}
//	})
type Config struct {
	// Kinds are the kinds of provider [ProviderConfig.Provider] may name,
	// the built-in [Kinds] unless changed. Add one for a provider of your
	// own shape.
	Kinds map[string]Kind
	// Providers are the OpenID Connect providers, by the name social login
	// and this package know each by. OIDC_PROVIDERS names them, separated by
	// commas, and each reads its settings from variables named after it: the
	// provider acme-id reads ACME_ID_BASE_URL, ACME_ID_CLIENT_ID, and so on.
	Providers map[social.Provider]ProviderConfig

	// KeysRefetchInterval is how soon after fetching a provider's keys a
	// token signed by a key they lack may fetch them again, 30 seconds unless
	// changed. Providers rotate their keys, but a burst of forged tokens with
	// made-up key IDs shouldn't make every request fetch them.
	KeysRefetchInterval time.Duration
	// DiscoveryTimeout bounds the discovery that Register runs for each
	// provider it adds to social login, 10 seconds unless changed.
	DiscoveryTimeout time.Duration

	// HTTPClient sends the requests to every provider without an
	// HTTPClient of its own, instead of a client with the provider's
	// timeouts and proxy.
	HTTPClient *http.Client
	// SessionStore is where back-channel logout destroys sessions. When nil,
	// it's the store of the StartSession middleware in the web group when
	// the package registers, which is SESSION_DRIVER's. Set it when the
	// application replaces StartSession with one of its own.
	SessionStore session.Store
}

// ProviderConfig is one OpenID Connect provider.
type ProviderConfig struct {
	// Provider names the provider's [Kind] in [Config.Kinds], such as
	// keycloak, whose defaults fill in what this config leaves unset. When
	// empty, BaseURL must be set. {PROVIDER}_PROVIDER sets it.
	Provider string
	// Tenant, ServerURL, Realm, Domain, and AuthServer are what a kind
	// builds the BaseURL from: a Keycloak ServerURL and Realm, or an Auth0
	// or Okta Domain, with an Okta AuthServer. {PROVIDER}_TENANT,
	// {PROVIDER}_SERVER_URL, {PROVIDER}_REALM, {PROVIDER}_DOMAIN, and
	// {PROVIDER}_AUTH_SERVER set them.
	Tenant     string
	ServerURL  string
	Realm      string
	Domain     string
	AuthServer string
	// BaseURL is the issuer's URL, such as https://id.example.com.
	// Discovery reads {BaseURL}/.well-known/openid-configuration.
	// {PROVIDER}_BASE_URL sets it.
	BaseURL string
	// Issuer overrides the iss claim tokens must have, which is otherwise
	// the discovery document's issuer. {PROVIDER}_ISSUER sets it. When
	// BaseURL is empty, Issuer is the BaseURL instead, as it was before
	// BaseURL existed.
	Issuer string
	// IssuerValidator compares the iss claim of the provider's tokens with
	// the expected issuer, exactly unless set.
	IssuerValidator IssuerValidator
	// ClientID is the client's ID at the provider. While it's empty, logins
	// fail with social.ErrNotConfigured. {PROVIDER}_CLIENT_ID sets it.
	ClientID string
	// ClientSecret is the client's secret, empty for a public client that
	// relies on PKCE alone. {PROVIDER}_CLIENT_SECRET sets it.
	ClientSecret string
	// RedirectURI is the callback URL registered with the provider. A path
	// resolves against APP_URL. When empty, it's /auth/{provider}/callback,
	// as for social login. {PROVIDER}_REDIRECT_URI sets it.
	RedirectURI string
	// Scopes replace openid, email, and profile as what every login asks
	// for, such as openid profile roles for a provider without the email
	// scope. openid is always asked for. {PROVIDER}_SCOPES sets them,
	// separated by whitespace or commas.
	Scopes []string
	// ExtraScopes are asked for on every login besides Scopes, even when
	// Scopes replace the defaults, for a scope the provider can't do without.
	ExtraScopes []string
	// SkipNonce sends no nonce with logins, so their callbacks check none.
	// {PROVIDER}_USE_NONCE=false sets it.
	SkipNonce bool
	// EmailClaims are the claims the user's email address is read from, the
	// first that holds one winning, email unless set.
	// {PROVIDER}_EMAIL_CLAIMS sets them, separated by whitespace or commas.
	EmailClaims []string
	// AcceptEmail reports whether an email claim's value may be the user's
	// email address, for claims without a fixed format, such as Entra ID's
	// preferred_username. When nil, any value is accepted.
	AcceptEmail func(value string) bool
	// RequireEmail refuses a login without an email address with
	// [ErrNoEmail]. {PROVIDER}_REQUIRE_EMAIL=true sets it.
	RequireEmail bool
	// UserInfo is when the user info endpoint's claims are merged into the
	// profile: by default only when the ID token has no email address.
	// {PROVIDER}_USER_INFO sets it: true for the default, always, or false
	// for never.
	UserInfo UserInfoMode
	// MapLogin changes a login once its claims are verified and mapped,
	// before [Callback] returns it, such as to take the profile's ID from
	// another claim. An error refuses the login, as a [*social.ProviderError]
	// unless it's a [*web.Error].
	MapLogin func(login *Login) error
	// PostLogoutRedirectURI is where the provider sends the browser after
	// [Logout], unless the logout names another place. A path resolves
	// against APP_URL, and the URL must be registered with the provider.
	// {PROVIDER}_POST_LOGOUT_REDIRECT_URI sets it.
	PostLogoutRedirectURI string
	// SkipJWTVerification leaves out the check of ID tokens' signatures,
	// for the rare provider that can't serve its keys. Every claim is still
	// checked, and the token comes straight from the token endpoint over
	// TLS (OpenID Connect Core 3.1.3.7 step 6), but back-channel logout
	// tokens, which arrive unasked, are always verified.
	// {PROVIDER}_VERIFY_JWT=false sets it.
	SkipJWTVerification bool
	// JWTAlgorithm pins the algorithms the provider's ID tokens and logout
	// tokens may be signed with, such as RS256. When empty, they're what the
	// discovery document advertises, or RS256. "none" and the HMAC
	// algorithms are never accepted. {PROVIDER}_JWT_ALGORITHM sets them,
	// separated by whitespace or commas.
	JWTAlgorithm []string
	// TokenAuthMethod is how the client authenticates at the token
	// endpoint: client_secret_basic or client_secret_post. When empty, the
	// first of those the provider advertises is used, preferring basic.
	// {PROVIDER}_TOKEN_AUTH_METHOD sets it.
	TokenAuthMethod string
	// JWTPublicKey is a PEM public key or certificate that verifies the
	// provider's tokens instead of the keys at its jwks_uri, for providers
	// that publish none. {PROVIDER}_JWT_PUBLIC_KEY sets it, or
	// {PROVIDER}_PUBLIC_KEY as before; "\n" may be written out.
	JWTPublicKey string
	// LogoutTokenReplayTTL is how long a back-channel logout token's jti is
	// remembered, so the token is refused if it comes again. When zero, it's
	// until the token expires, plus the clock skew and a minute, after which
	// the token is refused as expired. When negative, replays aren't
	// checked, for an application that checks them itself.
	// {PROVIDER}_LOGOUT_TOKEN_REPLAY_TTL sets it in seconds, 0 turning the
	// check off.
	LogoutTokenReplayTTL time.Duration
	// ClockSkew is how far the provider's clock may drift from the
	// application's when checking a token's iat, exp, nbf, and auth_time.
	// {PROVIDER}_CLOCK_SKEW sets it in seconds, or else OIDC_LEEWAY for every
	// provider; it's zero unless set.
	ClockSkew time.Duration
	// CacheTTL is how long the discovery document and the provider's keys
	// are used before they're fetched again, an hour unless set. A tick also
	// refreshes every provider's document this often in server processes and
	// queue workers. {PROVIDER}_CACHE_TTL sets it in seconds.
	CacheTTL time.Duration
	// HTTPTimeout bounds each request to the provider, 10 seconds unless
	// set, and HTTPConnectTimeout its connection, 5 seconds unless set.
	// {PROVIDER}_HTTP_TIMEOUT and {PROVIDER}_HTTP_CONNECT_TIMEOUT set them in
	// seconds.
	HTTPTimeout        time.Duration
	HTTPConnectTimeout time.Duration
	// Proxy is the URL of the proxy that requests to the provider go
	// through, such as http://proxy.internal:3128. When empty, the
	// HTTP_PROXY, HTTPS_PROXY, and NO_PROXY variables apply.
	// {PROVIDER}_PROXY sets it.
	Proxy string
	// HTTPClient sends the requests to the provider instead of a client
	// with its timeouts and proxy, such as for mutual TLS or a private CA.
	HTTPClient *http.Client
	// SkipSocialProvider leaves the provider out of social login, so
	// social.Redirect and social.User don't know it and Register doesn't
	// discover it at startup. {PROVIDER}_SOCIAL_PROVIDER=false sets it.
	SkipSocialProvider bool
}

// UserInfoMode is when a login consults the user info endpoint.
type UserInfoMode int

const (
	// UserInfoWithoutEmail consults it when the ID token has no email
	// address, so the claims of an ID token that has one are all verified.
	UserInfoWithoutEmail UserInfoMode = iota
	// UserInfoAlways consults it on every login, for claims the provider
	// only puts there.
	UserInfoAlways
	// UserInfoNever doesn't consult it, so the profile holds only the ID
	// token's claims.
	UserInfoNever
)

func parseUserInfoMode(value string) (UserInfoMode, error) {
	if strings.EqualFold(value, "always") {
		return UserInfoAlways, nil
	}
	switch strings.ToLower(value) {
	case "true", "1", "on", "yes":
		return UserInfoWithoutEmail, nil
	case "false", "0", "off", "no":
		return UserInfoNever, nil
	}

	return 0, errors.New("isn't true, false, or always")
}

// scopes returns the scopes every login asks for: Scopes, or the defaults,
// with openid first, and ExtraScopes.
func (p ProviderConfig) scopes() []string {
	scopes := slices.Clone(DefaultScopes)
	if len(p.Scopes) > 0 {
		scopes = addScopes([]string{"openid"}, p.Scopes)
	}

	return addScopes(scopes, p.ExtraScopes)
}

// addScopes appends the scopes in more that scopes lacks.
func addScopes(scopes, more []string) []string {
	for _, scope := range more {
		if scope = strings.TrimSpace(scope); scope != "" && !slices.Contains(scopes, scope) {
			scopes = append(scopes, scope)
		}
	}

	return scopes
}

// providerName is what a provider's name may hold, since it's a path
// segment and an environment variable prefix.
var providerName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)

// configFromEnv reads the settings from the environment.
func configFromEnv(env *config.Env) (Config, error) {
	cfg := Config{
		Kinds:               Kinds(),
		Providers:           map[social.Provider]ProviderConfig{},
		KeysRefetchInterval: 30 * time.Second,
		DiscoveryTimeout:    10 * time.Second,
	}

	// Names read the same variables when they differ only in case or in
	// dashes and underscores, such as acme-id and acme_id.
	leeway := env.Value("OIDC_LEEWAY", 0, parseSeconds)
	named := map[string]string{}
	for _, name := range splitList(env.String("OIDC_PROVIDERS", "")) {
		if !providerName.MatchString(name) {
			return cfg, fmt.Errorf("OIDC_PROVIDERS names %q, which isn't a provider name: use letters, digits, dashes, and underscores", name)
		}
		prefix := envPrefix(name)
		if other, ok := named[prefix]; ok {
			return cfg, fmt.Errorf("OIDC_PROVIDERS names %s and %s, which read the same %s_* variables: name each provider once", other, name, prefix)
		}
		named[prefix] = name
		cfg.Providers[social.Provider(name)] = ProviderConfig{
			Provider:              env.String(prefix+"_PROVIDER", ""),
			Tenant:                env.String(prefix+"_TENANT", ""),
			ServerURL:             env.String(prefix+"_SERVER_URL", ""),
			Realm:                 env.String(prefix+"_REALM", ""),
			Domain:                env.String(prefix+"_DOMAIN", ""),
			AuthServer:            env.String(prefix+"_AUTH_SERVER", ""),
			BaseURL:               env.String(prefix+"_BASE_URL", ""),
			Issuer:                env.String(prefix+"_ISSUER", ""),
			ClientID:              env.String(prefix+"_CLIENT_ID", ""),
			ClientSecret:          env.String(prefix+"_CLIENT_SECRET", ""),
			RedirectURI:           env.String(prefix+"_REDIRECT_URI", ""),
			Scopes:                splitList(env.String(prefix+"_SCOPES", "")),
			UserInfo:              env.Value(prefix+"_USER_INFO", UserInfoWithoutEmail, parseUserInfoMode),
			SkipNonce:             !env.Bool(prefix+"_USE_NONCE", true),
			EmailClaims:           splitList(env.String(prefix+"_EMAIL_CLAIMS", "")),
			RequireEmail:          env.Bool(prefix+"_REQUIRE_EMAIL", false),
			PostLogoutRedirectURI: env.String(prefix+"_POST_LOGOUT_REDIRECT_URI", ""),
			TokenAuthMethod:       env.String(prefix+"_TOKEN_AUTH_METHOD", ""),
			SkipJWTVerification:   !env.Bool(prefix+"_VERIFY_JWT", true),
			JWTAlgorithm:          splitList(env.String(prefix+"_JWT_ALGORITHM", "")),
			JWTPublicKey:          env.String(prefix+"_JWT_PUBLIC_KEY", env.String(prefix+"_PUBLIC_KEY", "")),
			SkipSocialProvider:    !env.Bool(prefix+"_SOCIAL_PROVIDER", true),
			LogoutTokenReplayTTL:  env.Value(prefix+"_LOGOUT_TOKEN_REPLAY_TTL", 0, parseReplayTTL),
			ClockSkew:             env.Value(prefix+"_CLOCK_SKEW", leeway, parseSeconds),
			CacheTTL:              env.Value(prefix+"_CACHE_TTL", 0, parseSeconds),
			HTTPTimeout:           env.Value(prefix+"_HTTP_TIMEOUT", 0, parseSeconds),
			HTTPConnectTimeout:    env.Value(prefix+"_HTTP_CONNECT_TIMEOUT", 0, parseSeconds),
			Proxy:                 env.String(prefix+"_PROXY", ""),
		}
	}

	return cfg, nil
}

// resolve completes each provider's settings once the application has
// changed them.
func (c *Config) resolve() error {
	for name, provider := range c.Providers {
		if provider.Provider != "" {
			kind, ok := c.Kinds[strings.ToLower(provider.Provider)]
			if !ok || kind == nil {
				names := slices.Sorted(maps.Keys(c.Kinds))

				return fmt.Errorf("the %s provider's kind %q isn't one of %s: set %s_PROVIDER to one", name, provider.Provider, strings.Join(names, ", "), envPrefix(string(name)))
			}
			provider = provider.withDefaults(kind.Defaults(provider))
		}
		c.Providers[name] = provider.resolve()
	}

	return nil
}

// resolve returns the provider's settings with what they imply filled in.
func (p ProviderConfig) resolve() ProviderConfig {
	if p.BaseURL == "" {
		// Before BaseURL, Issuer was where discovery began, and the
		// document's issuer was what tokens were checked against.
		p.BaseURL, p.Issuer = p.Issuer, ""
	}
	p.BaseURL = strings.TrimRight(p.BaseURL, "/")
	if p.CacheTTL <= 0 {
		p.CacheTTL = time.Hour
	}
	p.ClockSkew = max(p.ClockSkew, 0)
	if p.HTTPTimeout <= 0 {
		p.HTTPTimeout = 10 * time.Second
	}
	if p.HTTPConnectTimeout <= 0 {
		p.HTTPConnectTimeout = 5 * time.Second
	}

	return p
}

// validate checks the settings once the application has changed them.
func (c *Config) validate() error {
	for name, provider := range c.Providers {
		switch {
		case !providerName.MatchString(string(name)):
			return fmt.Errorf("the provider name %q isn't a name: use letters, digits, dashes, and underscores", name)
		case name == social.Google || name == social.GitHub || name == social.Microsoft:
			return fmt.Errorf("the provider name %s is Laravel's: give the OpenID Connect provider a name of its own", name)
		case provider.BaseURL == "":
			return fmt.Errorf("the %s provider has no BaseURL: set %s_BASE_URL", name, envPrefix(string(name)))
		case provider.TokenAuthMethod != "" && provider.TokenAuthMethod != "client_secret_basic" && provider.TokenAuthMethod != "client_secret_post":
			return fmt.Errorf("the %s provider's token auth method is %q: use client_secret_basic or client_secret_post", name, provider.TokenAuthMethod)
		}
		if err := checkBaseURL(provider.BaseURL); err != nil {
			return fmt.Errorf("the %s provider's base URL %v", name, err)
		}
		for _, alg := range provider.JWTAlgorithm {
			if _, ok := algorithmsByName[alg]; !ok {
				return fmt.Errorf("the %s provider's JWT algorithm %q isn't supported: use RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, ES512, or EdDSA", name, alg)
			}
		}
		if provider.Proxy != "" {
			if u, err := url.Parse(provider.Proxy); err != nil || u.Host == "" {
				return fmt.Errorf("the %s provider's proxy %q isn't a URL", name, provider.Proxy)
			}
		}
		if provider.JWTPublicKey != "" {
			if _, err := parsePublicKey(provider.JWTPublicKey); err != nil {
				return fmt.Errorf("the %s provider's public key %v", name, err)
			}
		}
	}

	return nil
}

// checkBaseURL refuses a base URL that isn't https, since every endpoint
// and key comes from its discovery document. Loopback hosts may use http, so
// a provider running locally works.
func checkBaseURL(base string) error {
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		return fmt.Errorf("%q isn't a URL", base)
	}
	host := strings.ToLower(u.Hostname())
	loopback := host == "localhost" || host == "127.0.0.1" || host == "::1" || strings.HasSuffix(host, ".localhost")
	if u.Scheme != "https" && (u.Scheme != "http" || !loopback) {
		return fmt.Errorf("%q must use https; only loopback hosts may use http", base)
	}

	return nil
}

// envPrefix is the prefix of a provider's variables: acme-id reads
// ACME_ID_*.
func envPrefix(name string) string {
	return strings.ReplaceAll(strings.ToUpper(name), "-", "_")
}

// parseSeconds reads a number of seconds, such as 30 or 2.5.
func parseSeconds(value string) (time.Duration, error) {
	seconds, err := strconv.ParseFloat(value, 64)
	if err != nil || seconds < 0 || math.IsInf(seconds, 0) {
		return 0, errors.New("isn't a number of seconds")
	}

	return time.Duration(seconds * float64(time.Second)), nil
}

// parseReplayTTL reads {PROVIDER}_LOGOUT_TOKEN_REPLAY_TTL, where 0 turns
// the replay check off.
func parseReplayTTL(value string) (time.Duration, error) {
	ttl, err := parseSeconds(value)
	if err == nil && ttl == 0 {
		return -1, nil
	}

	return ttl, err
}

// splitList splits a list separated by commas or whitespace.
func splitList(value string) []string {
	return strings.FieldsFunc(value, func(c rune) bool { return c == ',' || unicode.IsSpace(c) })
}
