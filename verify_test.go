package oidc_test

import (
	"strings"
	"testing"

	"go.laravel.com/laraveltest"

	"github.com/adrum/laravel-go-openid-connect/oidctest"
)

func TestIDTokenSignaturesCanBeLeftUnchecked(t *testing.T) {
	provider := oidctest.New(t)
	provider.ChangeDiscovery(func(d map[string]any) { delete(d, "jwks_uri") })
	provider.ReplaceIDTokens(func(token string) string { return token[:strings.LastIndex(token, ".")+1] + "c2lnbmF0dXJl" })
	app := newApp(t, provider, nil, laraveltest.Env(map[string]string{"ACME_VERIFY_JWT": "false"}))

	app.login().AssertOK().AssertJSONPath("id", "user-1")
	if n := provider.Requests("/jwks"); n != 0 {
		t.Fatalf("the keys were fetched %d times", n)
	}

	verifying := newApp(t, provider, nil)
	assertProviderError(t, verifying.Get("/auth/acme/redirect"), "no jwks_uri")
}

func TestUncheckedIDTokensStillHaveTheirClaimsChecked(t *testing.T) {
	for name, test := range map[string]struct {
		change func(c map[string]any)
		reason string
	}{
		"another audience": {func(c map[string]any) { c["aud"] = "other" }, "isn't meant for this application"},
		"another nonce":    {func(c map[string]any) { c["nonce"] = "replayed" }, "another nonce"},
		"another at_hash":  {func(c map[string]any) { c["at_hash"] = "AAAAAAAAAAAAAAAAAAAAAA" }, "at_hash"},
		"another issuer":   {func(c map[string]any) { c["iss"] = "https://evil.example.com" }, "was issued by"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			provider := oidctest.New(t)
			provider.ChangeIDTokens(test.change)
			app := newApp(t, provider, nil, laraveltest.Env(map[string]string{"ACME_VERIFY_JWT": "false"}))

			assertProviderError(t, app.login(), test.reason)
		})
	}
}

func TestLogoutTokensAreVerifiedEvenWhenIDTokensArent(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, nil, laraveltest.Env(map[string]string{"ACME_VERIFY_JWT": "false"}))
	token := provider.LogoutToken("user-1", "")

	assertDescription(t, app.backchannelLogout(token[:strings.LastIndex(token, ".")+1]+"c2lnbmF0dXJl").AssertBadRequest(), "invalid signature")
	app.backchannelLogout(token).AssertOK()
}
