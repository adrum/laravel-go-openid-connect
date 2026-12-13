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
