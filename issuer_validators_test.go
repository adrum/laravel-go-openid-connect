package oidc_test

import (
	"strings"
	"testing"

	oidc "github.com/adrum/laravel-go-openid-connect"
	"github.com/adrum/laravel-go-openid-connect/oidctest"
)

func TestTheDefaultIssuerValidatorComparesExactly(t *testing.T) {
	validator := oidc.DefaultIssuerValidator{}
	for iss, want := range map[any]bool{
		"https://id.test":  true,
		"https://id.test/": false,
		"https://ID.test":  false,
		"":                 false,
		42.0:               false,
	} {
		if got := validator.ValidIssuer("https://id.test", map[string]any{"iss": iss}); got != want {
			t.Errorf("%v: got %v", iss, got)
		}
	}
	if validator.ValidIssuer("", map[string]any{}) {
		t.Error("a token without iss matched an empty issuer")
	}
}

func TestTheEntraIssuerValidatorPutsTheTenantInTheTemplate(t *testing.T) {
	validator := oidc.EntraIssuerValidator{}
	const tenant = "9188040d-6c67-4c5b-b112-36a304b66dad"
	for name, test := range map[string]struct {
		expected string
		claims   map[string]any
		want     bool
	}{
		"the template":              {"https://login.microsoftonline.com/{tenantid}/v2.0", map[string]any{"iss": "https://login.microsoftonline.com/" + tenant + "/v2.0", "tid": tenant}, true},
		"the template in camelCase": {"https://login.microsoftonline.com/{tenantId}/v2.0", map[string]any{"iss": "https://login.microsoftonline.com/" + tenant + "/v2.0", "tid": tenant}, true},
		"another tenant's iss":      {"https://login.microsoftonline.com/{tenantid}/v2.0", map[string]any{"iss": "https://login.microsoftonline.com/other/v2.0", "tid": tenant}, false},
		"no tid":                    {"https://login.microsoftonline.com/{tenantid}/v2.0", map[string]any{"iss": "https://login.microsoftonline.com/{tenantid}/v2.0"}, true},
		"a single tenant":           {"https://login.microsoftonline.com/" + tenant + "/v2.0", map[string]any{"iss": "https://login.microsoftonline.com/" + tenant + "/v2.0", "tid": "other"}, true},
		"a single tenant mismatch":  {"https://login.microsoftonline.com/" + tenant + "/v2.0", map[string]any{"iss": "https://login.microsoftonline.com/other/v2.0", "tid": "other"}, false},
	} {
		if got := validator.ValidIssuer(test.expected, test.claims); got != test.want {
			t.Errorf("%s: got %v", name, got)
		}
	}
}

func TestAProvidersIssuerValidatorChecksItsTokens(t *testing.T) {
	provider := oidctest.New(t)
	provider.ChangeIDTokens(func(c map[string]any) { c["iss"] = c["iss"].(string) + "/tenant-1" })
	prefixed := oidc.IssuerValidatorFunc(func(expected string, claims map[string]any) bool {
		iss, _ := claims["iss"].(string)

		return strings.HasPrefix(iss, expected)
	})
	app := newApp(t, provider, func(cfg *oidc.Config) {
		acme := cfg.Providers["acme"]
		acme.IssuerValidator = prefixed
		cfg.Providers["acme"] = acme
	})
	app.login().AssertOK()

	strict := newApp(t, provider, nil)
	assertProviderError(t, strict.login(), "was issued by")

	// A login's own validator wins.
	strict.callback.IssuerValidator = prefixed
	strict.login().AssertOK()
	app.callback.IssuerValidator = oidc.DefaultIssuerValidator{}
	assertProviderError(t, app.login(), "was issued by")
}

func TestAProvidersIssuerValidatorChecksLogoutTokens(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, func(cfg *oidc.Config) {
		acme := cfg.Providers["acme"]
		acme.IssuerValidator = oidc.IssuerValidatorFunc(func(string, map[string]any) bool { return false })
		cfg.Providers["acme"] = acme
	})

	assertDescription(t, app.backchannelLogout(provider.LogoutToken("user-1", "")).AssertBadRequest(), "was issued by")
}
