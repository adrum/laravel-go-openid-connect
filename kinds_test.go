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

func TestTelegramUsersAreKnownByTheirTelegramID(t *testing.T) {
	provider := oidctest.New(t, oidctest.WithUser(oidctest.User{
		Subject: "opaque-sub", Name: "Taylor", PreferredUsername: "taylor", Picture: "https://t.me/i/taylor.jpg",
		Claims: map[string]any{"id": 123456789},
	}))
	app := newApp(t, provider, nil, laraveltest.Env(map[string]string{"ACME_PROVIDER": "telegram"}))

	if got := app.redirect("/auth/acme/redirect").Get("scope"); got != "openid profile" {
		t.Fatalf("the scope is %q", got)
	}
	app.login().AssertOK().
		AssertJSONPath("id", "123456789").
		AssertJSONPath("nickname", "taylor").
		AssertJSONPath("avatar", "https://t.me/i/taylor.jpg").
		AssertJSONPath("email", "").
		AssertJSONPath("raw.sub", "opaque-sub")
	if n := provider.Requests("/userinfo"); n != 0 {
		t.Fatalf("the user info endpoint had %d requests", n)
	}

	// Back-channel logout still names the user by sub.
	app.backchannelLogout(provider.LogoutToken("opaque-sub", "")).AssertOK()
	app.Get("/me").AssertUnauthorized()
}

func TestTelegramAlwaysAsksForTheProfileScope(t *testing.T) {
	provider := oidctest.New(t, oidctest.WithUser(oidctest.User{Subject: "s", Claims: map[string]any{"id": "42"}}))
	app := newApp(t, provider, nil, laraveltest.Env(map[string]string{"ACME_PROVIDER": "telegram", "ACME_SCOPES": "openid phone"}))

	if got := app.redirect("/auth/acme/redirect").Get("scope"); got != "openid phone profile" {
		t.Fatalf("the scope is %q", got)
	}
	app.login().AssertOK().AssertJSONPath("id", "42")
}

func TestTelegramTokensWithoutAnIDAreRefused(t *testing.T) {
	for name, id := range map[string]any{"no id": nil, "a fraction": 1.5, "letters": "abc", "a negative": -1} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			claims := map[string]any{}
			if id != nil {
				claims["id"] = id
			}
			provider := oidctest.New(t, oidctest.WithUser(oidctest.User{Subject: "s", Claims: claims}))
			app := newApp(t, provider, nil, laraveltest.Env(map[string]string{"ACME_PROVIDER": "telegram"}))

			assertProviderError(t, app.login(), "has no Telegram user id")
			app.Get("/me").AssertUnauthorized()
		})
	}
}
