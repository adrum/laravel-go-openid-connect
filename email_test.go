package oidc_test

import (
	"strings"
	"testing"

	"go.laravel.com/laraveltest"

	oidc "github.com/adrum/laravel-go-openid-connect"
	"github.com/adrum/laravel-go-openid-connect/oidctest"
)

func TestTheEmailComesFromTheFirstEmailClaimThatHasOne(t *testing.T) {
	provider := oidctest.New(t, oidctest.WithUser(oidctest.User{
		Subject: "user-1", Email: "contact@example.com", EmailVerified: true, PreferredUsername: "taylor@corp.example.com",
	}))
	app := newApp(t, provider, nil, laraveltest.Env(map[string]string{"ACME_EMAIL_CLAIMS": "upn, preferred_username, email"}))

	// email_verified is about the email claim, not preferred_username.
	app.login().AssertOK().
		AssertJSONPath("email", "taylor@corp.example.com").
		AssertJSONPath("email_verified", false)

	fallback := newApp(t, provider, nil, laraveltest.Env(map[string]string{"ACME_EMAIL_CLAIMS": "upn,email"}))
	fallback.login().AssertOK().
		AssertJSONPath("email", "contact@example.com").
		AssertJSONPath("email_verified", true)
}

func TestAcceptEmailSkipsValuesThatArentEmails(t *testing.T) {
	provider := oidctest.New(t, oidctest.WithUser(oidctest.User{Subject: "user-1", PreferredUsername: "+15555550100", Email: "contact@example.com"}))
	app := newApp(t, provider, func(cfg *oidc.Config) {
		acme := cfg.Providers["acme"]
		acme.EmailClaims = []string{"preferred_username"}
		acme.AcceptEmail = func(value string) bool { return strings.Contains(value, "@") }
		cfg.Providers["acme"] = acme
	})

	app.login().AssertOK().AssertJSONPath("email", "")
}

func TestALoginWithoutAnEmailIsRefusedWhenOneIsRequired(t *testing.T) {
	provider := oidctest.New(t, oidctest.WithUser(oidctest.User{Subject: "user-1"}))
	app := newApp(t, provider, nil)
	app.login().AssertOK().AssertJSONPath("email", "")

	strict := newApp(t, provider, nil, laraveltest.Env(map[string]string{"ACME_REQUIRE_EMAIL": "true"}))
	strict.login().AssertForbidden().AssertError(oidc.ErrNoEmail)
	strict.Get("/me").AssertUnauthorized()
}
