package oidc_test

import (
	"testing"

	"go.laravel.com/laraveltest"

	oidc "github.com/adrum/laravel-go-openid-connect"
	"github.com/adrum/laravel-go-openid-connect/oidctest"
)

func TestAKindOfTheApplicationsConfiguresAProvider(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, func(cfg *oidc.Config) {
		cfg.Kinds["fake"] = oidc.KindFunc(func(p oidc.ProviderConfig) oidc.ProviderConfig {
			return oidc.ProviderConfig{BaseURL: provider.Issuer, Scopes: []string{"openid", p.Tenant}}
		})
	}, laraveltest.Env(map[string]string{"ACME_BASE_URL": "", "ACME_PROVIDER": "fake", "ACME_TENANT": "profile"}))

	if got := app.redirect("/auth/acme/redirect").Get("scope"); got != "openid profile" {
		t.Fatalf("the scope is %q", got)
	}
	app.login().AssertOK()
}

func TestEntraMultiTenantTokensAreCheckedAgainstTheirTenant(t *testing.T) {
	const tenant = "9188040d-6c67-4c5b-b112-36a304b66dad"
	provider := oidctest.New(t, oidctest.WithUser(oidctest.User{
		Subject: "user-1", Email: "spoofed@fabrikam.example", PreferredUsername: "taylor@contoso.example",
	}))
	provider.ChangeDiscovery(func(d map[string]any) {
		d["issuer"] = provider.Issuer + "/{tenantid}/v2.0"
		delete(d, "authorization_response_iss_parameter_supported")
	})
	provider.ChangeIDTokens(func(c map[string]any) {
		c["iss"], c["tid"] = provider.Issuer+"/"+tenant+"/v2.0", tenant
	})
	app := newApp(t, provider, nil, laraveltest.Env(map[string]string{"ACME_PROVIDER": "entra"}))

	app.login().AssertOK().AssertJSONPath("email", "taylor@contoso.example").AssertJSONPath("email_verified", false)

	provider.ChangeIDTokens(func(c map[string]any) { c["tid"] = "another-tenant" })
	assertProviderError(t, app.login(), "was issued by")
}
