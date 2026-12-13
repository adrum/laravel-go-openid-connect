package oidc

import (
	"cmp"
	"errors"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// A Kind knows the shape of one identity provider, so a provider of that
// kind is configured with friendlier settings, such as a Keycloak realm,
// instead of its base URL. [ProviderConfig.Provider] names the provider's
// kind in [Config.Kinds]: entra, keycloak, auth0, okta, google, or
// telegram, or one the application adds:
//
//	oidc.New(func(cfg *oidc.Config) {
//		cfg.Kinds["mycorp"] = oidc.KindFunc(func(p oidc.ProviderConfig) oidc.ProviderConfig {
//			return oidc.ProviderConfig{
//				BaseURL:   "https://sso.mycorp.example/tenants/" + cmp.Or(p.Tenant, "default"),
//				ClockSkew: 30 * time.Second,
//			}
//		})
//	})
type Kind interface {
	// Defaults returns the settings p implies, such as a BaseURL built from
	// p's Realm. Each setting p has itself wins over the one returned.
	Defaults(p ProviderConfig) ProviderConfig
}

// KindFunc is a function that is a [Kind].
type KindFunc func(p ProviderConfig) ProviderConfig

// Defaults calls f.
func (f KindFunc) Defaults(p ProviderConfig) ProviderConfig {
	return f(p)
}

// Kinds returns the built-in kinds, by the name [ProviderConfig.Provider]
// gives them.
func Kinds() map[string]Kind {
	return map[string]Kind{
		"entra":    Entra{},
		"keycloak": Keycloak{},
		"auth0":    Auth0{},
		"okta":     Okta{},
		"google":   Google{},
		"telegram": Telegram{},
	}
}

// Entra is Microsoft Entra ID. Its Tenant is a tenant ID, a verified domain,
// or one of the multi-tenant common, organizations, and consumers, common
// unless set. Entra multi-tenant issuers are templates, which
// [EntraIssuerValidator] fills in with each token's tenant.
//
// The user's email comes from preferred_username, and only when it's an
// email address, since that's a work or school account's UPN, whose domain
// the tenant has verified. There's deliberately no fallback to the email
// claim: any tenant's admin may set it to any address, which in a
// multi-tenant app lets one tenant sign in as another's users (nOAuth). Set
// EmailClaims to preferred_username and email to fall back anyway, such as
// in a single-tenant app that trusts its own directory, and key accounts by
// the profile's ID whatever the email's source.
type Entra struct{}

// Defaults returns the tenant's BaseURL, the Entra issuer validator, and
// preferred_username as the email claim.
func (Entra) Defaults(p ProviderConfig) ProviderConfig {
	return ProviderConfig{
		BaseURL:         "https://login.microsoftonline.com/" + cmp.Or(p.Tenant, "common") + "/v2.0",
		IssuerValidator: EntraIssuerValidator{},
		EmailClaims:     []string{"preferred_username"},
		// preferred_username may also be a phone number or a plain
		// username.
		AcceptEmail: func(value string) bool { return strings.Contains(value, "@") },
	}
}

// Keycloak is a Keycloak realm, whose issuer is {ServerURL}/realms/{Realm}.
type Keycloak struct{}

// Defaults returns the realm's BaseURL.
func (Keycloak) Defaults(p ProviderConfig) ProviderConfig {
	if p.ServerURL == "" || p.Realm == "" {
		return ProviderConfig{}
	}

	return ProviderConfig{BaseURL: strings.TrimRight(p.ServerURL, "/") + "/realms/" + p.Realm}
}

// Auth0 is an Auth0 tenant, whose issuer is its Domain. Auth0 registers
// regular web applications with client_secret_post.
type Auth0 struct{}

// Defaults returns the tenant's BaseURL and token auth method.
func (Auth0) Defaults(p ProviderConfig) ProviderConfig {
	defaults := ProviderConfig{TokenAuthMethod: "client_secret_post"}
	if p.Domain != "" {
		defaults.BaseURL = domainURL(p.Domain)
	}

	return defaults
}

// Okta is an Okta org, whose issuer is its Domain, or a custom
// authorization server in it, {Domain}/oauth2/{AuthServer}.
type Okta struct{}

// Defaults returns the authorization server's BaseURL.
func (Okta) Defaults(p ProviderConfig) ProviderConfig {
	if p.Domain == "" {
		return ProviderConfig{}
	}
	base := domainURL(p.Domain)
	if p.AuthServer != "" {
		base += "/oauth2/" + p.AuthServer
	}

	return ProviderConfig{BaseURL: base}
}

// Google is Google's accounts.google.com.
type Google struct{}

// Defaults returns Google's BaseURL.
func (Google) Defaults(ProviderConfig) ProviderConfig {
	return ProviderConfig{BaseURL: "https://accounts.google.com"}
}

// Telegram is Telegram Login. Telegram has no email scope, so logins ask
// for openid and profile, and always profile, since that's what brings the
// numeric user id that bots and Mini Apps know, the id claim. The profile's
// ID is that id, while the opaque sub stays in its Raw claims. Telegram
// serves no user info, as every claim is in the ID token.
//
// Telegram leaves the id out of tokens signed with EdDSA or ES256K, so keep
// the bot's signing algorithm at RS256 or ES256. Its ID tokens are valid for
// only 30 seconds, so keep the server's clock in sync or set a ClockSkew.
type Telegram struct{}

// Defaults returns Telegram's BaseURL, scopes, and user mapping.
func (Telegram) Defaults(ProviderConfig) ProviderConfig {
	return ProviderConfig{
		BaseURL:     "https://oauth.telegram.org",
		Scopes:      []string{"openid", "profile"},
		ExtraScopes: []string{"profile"},
		UserInfo:    UserInfoNever,
		MapLogin:    telegramLogin,
	}
}

// telegramLogin takes the profile's ID from the token's id claim, and
// refuses a token without one rather than keying the user by sub.
func telegramLogin(login *Login) error {
	var id string
	switch value := login.Claims["id"].(type) {
	case float64:
		if value >= 0 && value == math.Trunc(value) && value < 1<<53 {
			id = strconv.FormatFloat(value, 'f', -1, 64)
		}
	case string:
		if digits.MatchString(value) {
			id = value
		}
	}
	if id == "" {
		return errors.New("the ID token has no Telegram user id: it needs the profile scope and a bot signing its ID tokens with RS256 or ES256, since Telegram leaves it out of EdDSA and ES256K tokens")
	}
	login.Profile.ID = id

	return nil
}

var digits = regexp.MustCompile(`^[0-9]+$`)

var scheme = regexp.MustCompile(`(?i)^https?://`)

// domainURL is the https URL of a domain written with or without a scheme.
func domainURL(domain string) string {
	return "https://" + scheme.ReplaceAllString(strings.TrimRight(domain, "/"), "")
}

// withDefaults returns p with each setting it leaves unset taken from
// defaults.
func (p ProviderConfig) withDefaults(defaults ProviderConfig) ProviderConfig {
	orSlice := func(set, fallback []string) []string {
		if len(set) > 0 {
			return set
		}

		return fallback
	}
	orDuration := func(set, fallback time.Duration) time.Duration { return cmp.Or(set, fallback) }

	p.BaseURL = cmp.Or(p.BaseURL, defaults.BaseURL)
	p.Issuer = cmp.Or(p.Issuer, defaults.Issuer)
	if p.IssuerValidator == nil {
		p.IssuerValidator = defaults.IssuerValidator
	}
	p.Tenant = cmp.Or(p.Tenant, defaults.Tenant)
	p.ServerURL = cmp.Or(p.ServerURL, defaults.ServerURL)
	p.Realm = cmp.Or(p.Realm, defaults.Realm)
	p.Domain = cmp.Or(p.Domain, defaults.Domain)
	p.AuthServer = cmp.Or(p.AuthServer, defaults.AuthServer)
	p.ClientID = cmp.Or(p.ClientID, defaults.ClientID)
	p.ClientSecret = cmp.Or(p.ClientSecret, defaults.ClientSecret)
	p.RedirectURI = cmp.Or(p.RedirectURI, defaults.RedirectURI)
	p.Scopes = orSlice(p.Scopes, defaults.Scopes)
	p.ExtraScopes = orSlice(p.ExtraScopes, defaults.ExtraScopes)
	p.SkipNonce = p.SkipNonce || defaults.SkipNonce
	p.EmailClaims = orSlice(p.EmailClaims, defaults.EmailClaims)
	if p.AcceptEmail == nil {
		p.AcceptEmail = defaults.AcceptEmail
	}
	p.RequireEmail = p.RequireEmail || defaults.RequireEmail
	p.UserInfo = cmp.Or(p.UserInfo, defaults.UserInfo)
	if p.MapLogin == nil {
		p.MapLogin = defaults.MapLogin
	}
	p.PostLogoutRedirectURI = cmp.Or(p.PostLogoutRedirectURI, defaults.PostLogoutRedirectURI)
	p.SkipJWTVerification = p.SkipJWTVerification || defaults.SkipJWTVerification
	p.JWTAlgorithm = orSlice(p.JWTAlgorithm, defaults.JWTAlgorithm)
	p.TokenAuthMethod = cmp.Or(p.TokenAuthMethod, defaults.TokenAuthMethod)
	p.JWTPublicKey = cmp.Or(p.JWTPublicKey, defaults.JWTPublicKey)
	p.LogoutTokenReplayTTL = orDuration(p.LogoutTokenReplayTTL, defaults.LogoutTokenReplayTTL)
	p.ClockSkew = orDuration(p.ClockSkew, defaults.ClockSkew)
	p.CacheTTL = orDuration(p.CacheTTL, defaults.CacheTTL)
	p.HTTPTimeout = orDuration(p.HTTPTimeout, defaults.HTTPTimeout)
	p.HTTPConnectTimeout = orDuration(p.HTTPConnectTimeout, defaults.HTTPConnectTimeout)
	p.Proxy = cmp.Or(p.Proxy, defaults.Proxy)
	if p.HTTPClient == nil {
		p.HTTPClient = defaults.HTTPClient
	}
	p.SkipSocialProvider = p.SkipSocialProvider || defaults.SkipSocialProvider

	return p
}
