package oidc

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"go.laravel.com/auth/social"
	"go.laravel.com/config"
)

func TestProvidersReadTheirSettingsFromVariablesNamedAfterThem(t *testing.T) {
	cfg, err := configFromEnv(config.NewEnv(map[string]string{
		"OIDC_PROVIDERS":                   "acme-id, okta",
		"OIDC_LEEWAY":                      "30",
		"ACME_ID_CLOCK_SKEW":               "2.5",
		"ACME_ID_CACHE_TTL":                "600",
		"ACME_ID_HTTP_TIMEOUT":             "3",
		"ACME_ID_HTTP_CONNECT_TIMEOUT":     "0.5",
		"ACME_ID_PROXY":                    "http://proxy.internal:3128",
		"ACME_ID_BASE_URL":                 "https://id.example.com/",
		"ACME_ID_ISSUER":                   "https://issuer.example.com",
		"ACME_ID_CLIENT_ID":                "acme-client",
		"ACME_ID_CLIENT_SECRET":            "acme-secret",
		"ACME_ID_REDIRECT_URI":             "/login/acme",
		"ACME_ID_SCOPES":                   "roles,\topenid groups",
		"ACME_ID_POST_LOGOUT_REDIRECT_URI": "/goodbye",
		"ACME_ID_TOKEN_AUTH_METHOD":        "client_secret_post",
		"ACME_ID_JWT_ALGORITHM":            "RS256, ES256",
		"ACME_ID_EMAIL_CLAIMS":             "preferred_username email",
		"ACME_ID_REQUIRE_EMAIL":            "true",
		"OKTA_ISSUER":                      "https://example.okta.com",
		"OKTA_USER_INFO":                   "false",
		"OKTA_VERIFY_JWT":                  "false",
		"OKTA_LOGOUT_TOKEN_REPLAY_TTL":     "0",
		"OKTA_SOCIAL_PROVIDER":             "false",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.resolve(); err != nil {
		t.Fatal(err)
	}

	acme := cfg.Providers["acme-id"]
	if acme.BaseURL != "https://id.example.com" || acme.Issuer != "https://issuer.example.com" || acme.ClientID != "acme-client" || acme.ClientSecret != "acme-secret" ||
		acme.RedirectURI != "/login/acme" || acme.PostLogoutRedirectURI != "/goodbye" || acme.TokenAuthMethod != "client_secret_post" ||
		acme.UserInfo != UserInfoWithoutEmail || acme.SkipSocialProvider {
		t.Fatalf("acme-id is %+v", acme)
	}
	if got := acme.scopes(); !slices.Equal(got, []string{"openid", "roles", "groups"}) {
		t.Fatalf("acme-id's scopes are %v", got)
	}
	if got := cfg.Providers["okta"].scopes(); !slices.Equal(got, []string{"openid", "email", "profile"}) {
		t.Fatalf("okta's scopes are %v", got)
	}
	// Before BASE_URL, ISSUER was where discovery began.
	if okta := cfg.Providers["okta"]; okta.BaseURL != "https://example.okta.com" || okta.Issuer != "" || okta.UserInfo != UserInfoNever || !okta.SkipJWTVerification || cfg.Providers["acme-id"].SkipJWTVerification || !okta.SkipSocialProvider {
		t.Fatalf("okta is %+v", okta)
	}
	if acme.ClockSkew != 2500*time.Millisecond || acme.CacheTTL != 10*time.Minute {
		t.Fatalf("acme-id's clock skew is %v and cache TTL %v", acme.ClockSkew, acme.CacheTTL)
	}
	if !slices.Equal(acme.EmailClaims, []string{"preferred_username", "email"}) || !acme.RequireEmail || cfg.Providers["okta"].RequireEmail {
		t.Fatalf("acme-id's email claims are %v", acme.EmailClaims)
	}
	if !slices.Equal(acme.JWTAlgorithm, []string{"RS256", "ES256"}) {
		t.Fatalf("acme-id's algorithms are %v", acme.JWTAlgorithm)
	}
	if acme.HTTPTimeout != 3*time.Second || acme.HTTPConnectTimeout != 500*time.Millisecond || acme.Proxy != "http://proxy.internal:3128" {
		t.Fatalf("acme-id's HTTP settings are %+v", acme)
	}
	if client := acme.newHTTPClient(); client.Timeout != 3*time.Second || client.Transport.(*http.Transport).Proxy == nil {
		t.Fatalf("acme-id's client is %+v", client)
	}
	if okta := cfg.Providers["okta"]; okta.HTTPTimeout != 10*time.Second || okta.HTTPConnectTimeout != 5*time.Second {
		t.Fatalf("okta's HTTP settings are %+v", okta)
	}
	if okta := cfg.Providers["okta"]; okta.ClockSkew != 30*time.Second || okta.CacheTTL != time.Hour {
		t.Fatalf("okta's clock skew is %v and cache TTL %v", okta.ClockSkew, okta.CacheTTL)
	}
	if acme.LogoutTokenReplayTTL != 0 || cfg.Providers["okta"].LogoutTokenReplayTTL >= 0 {
		t.Fatalf("the replay TTLs are %v and %v", acme.LogoutTokenReplayTTL, cfg.Providers["okta"].LogoutTokenReplayTTL)
	}
	if cfg.KeysRefetchInterval != 30*time.Second {
		t.Fatalf("the settings are %+v", cfg)
	}
}

func TestAProviderWithoutABaseURLStopsTheApplication(t *testing.T) {
	cfg, err := configFromEnv(config.NewEnv(map[string]string{"OIDC_PROVIDERS": "acme"}))
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.resolve(); err != nil {
		t.Fatal(err)
	}
	if err := cfg.validate(); err == nil || !strings.Contains(err.Error(), "set ACME_BASE_URL") {
		t.Fatalf("the error is %v", err)
	}
	_, err = configFromEnv(config.NewEnv(map[string]string{"OIDC_PROVIDERS": "ac/me"}))
	if err == nil || !strings.Contains(err.Error(), "isn't a provider name") {
		t.Fatalf("the error is %v", err)
	}
}

func TestUserInfoModesParse(t *testing.T) {
	for value, want := range map[string]UserInfoMode{"true": UserInfoWithoutEmail, "ALWAYS": UserInfoAlways, "off": UserInfoNever} {
		if got, err := parseUserInfoMode(value); err != nil || got != want {
			t.Errorf("%s is %v, %v", value, got, err)
		}
	}
	if _, err := parseUserInfoMode("sometimes"); err == nil {
		t.Error("sometimes parsed")
	}
}

func TestAClockSkewThatIsntSecondsIsReported(t *testing.T) {
	env := config.NewEnv(map[string]string{"OIDC_PROVIDERS": "acme", "ACME_CLOCK_SKEW": "1m"})
	if _, err := configFromEnv(env); err != nil {
		t.Fatal(err)
	}
	if err := env.Err(); err == nil || !strings.Contains(err.Error(), "ACME_CLOCK_SKEW") {
		t.Fatalf("the error is %v", err)
	}
}

func TestProviderNamesThatReadTheSameVariablesStopTheApplication(t *testing.T) {
	for _, names := range []string{"acme-id, acme_id", "acme, ACME", "acme, acme"} {
		_, err := configFromEnv(config.NewEnv(map[string]string{"OIDC_PROVIDERS": names, "ACME_ID_BASE_URL": "https://id.example.com", "ACME_BASE_URL": "https://id.example.com"}))
		if err == nil || !strings.Contains(err.Error(), "read the same") {
			t.Errorf("%s: the error is %v", names, err)
		}
	}
}

func TestInvalidSettingsStopTheApplication(t *testing.T) {
	for name, test := range map[string]struct {
		name     social.Provider
		provider ProviderConfig
		reason   string
	}{
		"a name with a slash":  {"ac/me", ProviderConfig{BaseURL: "https://id.test"}, "isn't a name"},
		"Laravel's name":       {social.Google, ProviderConfig{BaseURL: "https://id.test"}, "is Laravel's"},
		"no base URL":          {"acme", ProviderConfig{}, "has no BaseURL"},
		"an http base URL":     {"acme", ProviderConfig{BaseURL: "http://id.test"}, "must use https"},
		"a base URL not a URL": {"acme", ProviderConfig{BaseURL: "id.test"}, "isn't a URL"},
		"an HMAC algorithm":    {"acme", ProviderConfig{BaseURL: "https://id.test", JWTAlgorithm: []string{"RS256", "HS256"}}, `algorithm "HS256" isn't supported`},
		"a proxy not a URL":    {"acme", ProviderConfig{BaseURL: "https://id.test", Proxy: "proxy"}, "proxy"},
		"another auth method":  {"acme", ProviderConfig{BaseURL: "https://id.test", TokenAuthMethod: "private_key_jwt"}, "token auth method"},
		"a public key not PEM": {"acme", ProviderConfig{BaseURL: "https://id.test", JWTPublicKey: "secret"}, "public key"},
	} {
		cfg := Config{Providers: map[social.Provider]ProviderConfig{test.name: test.provider}}
		if err := cfg.validate(); err == nil || !strings.Contains(err.Error(), test.reason) {
			t.Errorf("%s: the error is %v", name, err)
		}
	}
}

func TestLoopbackBaseURLsMayUseHTTP(t *testing.T) {
	for _, base := range []string{"http://localhost:8080", "http://127.0.0.1", "http://[::1]:9000", "http://keycloak.localhost", "https://id.example.com"} {
		if err := checkBaseURL(base); err != nil {
			t.Errorf("%s: %v", base, err)
		}
	}
	for _, base := range []string{"http://id.example.com", "http://127.0.0.2", "ftp://localhost", "http://localhost.example.com"} {
		if err := checkBaseURL(base); err == nil {
			t.Errorf("%s was accepted", base)
		}
	}
}

func TestZeroSettingsGetDefaults(t *testing.T) {
	cfg := Config{}
	cfg.defaults()
	if cfg.Providers == nil || cfg.DiscoveryTimeout != 10*time.Second {
		t.Fatalf("the settings are %+v", cfg)
	}
	cfg.Providers["acme"] = ProviderConfig{BaseURL: "https://id.test/", ClockSkew: -time.Second}
	if err := cfg.resolve(); err != nil {
		t.Fatal(err)
	}
	if acme := cfg.Providers["acme"]; acme.BaseURL != "https://id.test" || acme.CacheTTL != time.Hour || acme.ClockSkew != 0 {
		t.Fatalf("acme is %+v", acme)
	}
}
