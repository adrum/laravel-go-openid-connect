package oidc_test

import (
	"net/url"
	"testing"

	"go.laravel.com/auth/social"
	"go.laravel.com/laraveltest"

	"github.com/adrum/laravel-go-openid-connect/oidctest"
)

func TestALoginCanGoWithoutANonce(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, nil)

	query := app.redirect("/auth/acme/redirect?without_nonce=1")
	if query.Has("nonce") || query.Get("state") == "" || query.Get("code_challenge") == "" {
		t.Fatalf("the redirect is %v", query)
	}
	provider.Login(app.WithoutRedirects(), "/auth/acme/redirect?without_nonce=1").AssertOK().AssertJSONMissingPath("claims.nonce")
}

func TestNoncesCanBeTurnedOffForAProvider(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, nil, laraveltest.Env(map[string]string{"ACME_USE_NONCE": "false"}))

	if query := app.redirect("/auth/acme/redirect"); query.Has("nonce") {
		t.Fatalf("the redirect is %v", query)
	}
	// Whatever nonce the token has isn't checked.
	provider.ChangeIDTokens(func(c map[string]any) { c["nonce"] = "anything" })
	app.login().AssertOK()
}

func TestALoginCanGoWithoutPKCE(t *testing.T) {
	provider := oidctest.New(t, oidctest.WithPKCEOptional())
	app := newApp(t, provider, nil)

	query := app.redirect("/auth/acme/redirect?without_pkce=1")
	if query.Has("code_challenge") || query.Has("code_challenge_method") || query.Get("nonce") == "" {
		t.Fatalf("the redirect is %v", query)
	}
	provider.Login(app.WithoutRedirects(), "/auth/acme/redirect?without_pkce=1").AssertOK()
}

func TestAStatelessLoginChecksNoStateOrNonce(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, nil)
	app.callback.Stateless = true

	query := app.redirect("/auth/acme/redirect?stateless=1")
	if query.Has("state") || query.Has("nonce") || query.Get("code_challenge") == "" {
		t.Fatalf("the redirect is %v", query)
	}
	// The PKCE verifier still comes from the session.
	provider.Login(app.WithoutRedirects(), "/auth/acme/redirect?stateless=1").AssertOK().AssertJSONPath("id", "user-1")
}

func TestAStatelessLoginWithoutPKCENeedsNoSession(t *testing.T) {
	provider := oidctest.New(t, oidctest.WithPKCEOptional())
	app := newApp(t, provider, nil, laraveltest.Env(map[string]string{"ACME_REDIRECT_URI": "/bare/acme/callback"}))

	provider.Login(app.WithoutRedirects(), "/bare/acme/redirect").AssertOK().AssertJSONPath("id", "user-1")
}

func TestAStatelessPendingLoginDoesntPassAStatefulCallback(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, nil)
	browser := app.WithoutRedirects()
	location := browser.Get("/auth/acme/redirect?stateless=1").Header.Get("Location")
	callback, err := provider.Authorize(location)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(callback)

	browser.Get(u.RequestURI()).AssertForbidden().AssertError(social.ErrInvalidState)
}
