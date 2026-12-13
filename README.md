# OpenID Connect for Laravel for Go

An OpenID Connect client (relying party) for [Laravel for Go](https://go.laravel.com)'s social login. Each provider you name is configured from its issuer's discovery document, and its logins are checked the way OpenID Connect asks:

- Discovery from `{base_url}/.well-known/openid-configuration`, cached with the keys for an hour, and built-in kinds for Entra ID, Keycloak, Auth0, Okta, Google and Telegram
- The authorization code flow with `state`, PKCE (`S256`) and a `nonce`, all kept in the session, each of which a login may go without
- ID tokens verified against the provider's JWKS: RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, ES512 and EdDSA, checked against an allow list rather than chosen by the token, with keys fetched again when the provider rotates them
- ID token checks: `iss` (with pluggable issuer validators), `aud`, `azp`, `exp`, `iat`, `nbf` (with clock skew), `nonce`, `at_hash`, `sub`, and `auth_time` when you ask for a `max_age`
- User info claims merged into the profile when the ID token has no email and their `sub` matches the ID token's, signed (`application/jwt`) or not
- RP-initiated logout through the provider's end session endpoint, with the login's ID token as `id_token_hint`
- Back-channel logout with signed logout tokens, checked for replays, that ends the matching local sessions
- Refreshing tokens, and token revocation (RFC 7009)
- `oidctest`, a fake provider for your tests

It's the Laravel for Go counterpart of [socialiteproviders/openidconnect](https://github.com/SocialiteProviders/OpenIDConnect), with the same settings as variables, and the Go sibling of [laravel-openid-connect](https://github.com/adrum/laravel-rust-openid-connect) for Laravel for Rust.

## Install

```shell
go get github.com/adrum/laravel-go-openid-connect
```

In `bootstrap/app.go`, install the package:

```go
import oidc "github.com/adrum/laravel-go-openid-connect"

Packages: []laravel.Package{
	oidc.New(),
},
```

## Configuration

Name your providers in `OIDC_PROVIDERS`. Each reads its settings from variables named after it, the way social login reads its clients (`acme-id` reads `ACME_ID_*`):

```ini
OIDC_PROVIDERS=acme

ACME_BASE_URL=https://id.example.com
ACME_CLIENT_ID=
ACME_CLIENT_SECRET=
```

| Variable | Default | |
| --- | --- | --- |
| `OIDC_PROVIDERS` | none | Provider names, separated by commas |
| `OIDC_LEEWAY` | `0` | The default `{PROVIDER}_CLOCK_SKEW` |
| `{PROVIDER}_PROVIDER` | none | The provider's kind, which derives settings (see [Built-in providers](#built-in-providers)) |
| `{PROVIDER}_TENANT`, `{PROVIDER}_SERVER_URL`, `{PROVIDER}_REALM`, `{PROVIDER}_DOMAIN`, `{PROVIDER}_AUTH_SERVER` | none | What the kind builds the base URL from |
| `{PROVIDER}_BASE_URL` | required unless the kind derives it | The issuer's URL; discovery is `{base_url}/.well-known/openid-configuration`. https is required, except for loopback hosts (`localhost`, `127.0.0.1`, `::1`, `*.localhost`). |
| `{PROVIDER}_ISSUER` | the discovery document's `issuer` | Overrides the `iss` claim tokens must have. Set alone, without a base URL, it's the base URL, as before `{PROVIDER}_BASE_URL` existed. |
| `{PROVIDER}_CLIENT_ID`, `{PROVIDER}_CLIENT_SECRET` | none | Without a client ID, logins fail with `social.ErrNotConfigured`. Without a secret, the client is public and relies on PKCE. |
| `{PROVIDER}_REDIRECT_URI` | `/auth/{provider}/callback` | A path resolves against `APP_URL` |
| `{PROVIDER}_SCOPES` | `openid email profile` | Replaces the defaults, separated by whitespace or commas. `openid` is always sent. |
| `{PROVIDER}_USE_NONCE` | `true` | Send a `nonce` with each login and check it in the ID token |
| `{PROVIDER}_EMAIL_CLAIMS` | `email` | The claims the email address is read from, the first that has one winning |
| `{PROVIDER}_REQUIRE_EMAIL` | `false` | Refuse a login without an email address with `oidc.ErrNoEmail` (HTTP 403) |
| `{PROVIDER}_USER_INFO` | `true` | Merge the user info endpoint's claims into the profile when the ID token has no email address; `always` to merge them on every login, `false` never |
| `{PROVIDER}_POST_LOGOUT_REDIRECT_URI` | none | Where the provider sends users after logout |
| `{PROVIDER}_TOKEN_AUTH_METHOD` | what the provider advertises, preferring basic | `client_secret_basic` or `client_secret_post` |
| `{PROVIDER}_VERIFY_JWT` | `true` | Verify ID token signatures. Turn off only for a provider that can't serve its keys; every claim is still checked, and back-channel logout tokens are always verified. |
| `{PROVIDER}_JWT_ALGORITHM` | what discovery advertises, else `RS256` | Pins the algorithms ID tokens and logout tokens may be signed with, such as `RS256` or `RS256,ES256` |
| `{PROVIDER}_JWT_PUBLIC_KEY` | none | A PEM public key or certificate that verifies tokens instead of the provider's JWKS. `\n` may be written out. `{PROVIDER}_PUBLIC_KEY` also works. |
| `{PROVIDER}_LOGOUT_TOKEN_REPLAY_TTL` | until the token's `exp`, plus the clock skew | Seconds a back-channel logout token's `jti` is remembered; `0` turns the replay check off |
| `{PROVIDER}_CLOCK_SKEW` | `OIDC_LEEWAY` | Seconds the provider's clock may drift from yours, for `exp`, `nbf`, `iat` and `auth_time` |
| `{PROVIDER}_CACHE_TTL` | `3600` | Seconds the discovery document and the keys are kept |
| `{PROVIDER}_HTTP_TIMEOUT`, `{PROVIDER}_HTTP_CONNECT_TIMEOUT` | `10`, `5` | Seconds a request to the provider, and its connection, may take |
| `{PROVIDER}_PROXY` | `HTTP_PROXY`, `HTTPS_PROXY` | The URL of a proxy for requests to the provider |
| `{PROVIDER}_SOCIAL_PROVIDER` | `true` | Add the provider to social login (see below) |

Register `https://your-app.test/auth/acme/callback` as the client's redirect URI with the provider. A provider without a base URL stops the application from starting.

You can also add or change providers in code:

```go
oidc.New(func(cfg *oidc.Config) {
	cfg.Providers["okta"] = oidc.ProviderConfig{
		BaseURL:      "https://example.okta.com",
		ClientID:     os.Getenv("OKTA_CLIENT_ID"),
		ClientSecret: os.Getenv("OKTA_CLIENT_SECRET"),
	}
	cfg.KeysRefetchInterval = time.Minute
})
```

`Config` also holds how soon an unknown key may fetch the keys again (30 seconds), and the session store back-channel logout destroys sessions in. For mutual TLS, a private CA or other transport needs, set an `*http.Client` as `ProviderConfig.HTTPClient`, or `Config.HTTPClient` for every provider; it replaces the timeouts and proxy.

### Built-in providers

`{PROVIDER}_PROVIDER` picks the provider's kind, which knows the URL shape of its identity provider, so you set a realm or domain instead of the base URL. Anything you set yourself wins over what the kind derives:

| Kind | Reads | Derives |
| --- | --- | --- |
| `entra` | `TENANT` (default `common`) | the base URL, the multi-tenant issuer check (`oidc.EntraIssuerValidator`), and the email from `preferred_username` |
| `keycloak` | `SERVER_URL`, `REALM` | the base URL `{server_url}/realms/{realm}` |
| `auth0` | `DOMAIN` | the base URL, and `client_secret_post` token authentication |
| `okta` | `DOMAIN`, `AUTH_SERVER` | the base URL, with `/oauth2/{auth_server}` when named |
| `google` | nothing | the base URL `https://accounts.google.com` |
| `telegram` | nothing | the base URL `https://oauth.telegram.org`, the scopes `openid profile`, the user's ID from the `id` claim, and no user info call |

```ini
OIDC_PROVIDERS=keycloak

KEYCLOAK_PROVIDER=keycloak
KEYCLOAK_SERVER_URL=https://id.example.com
KEYCLOAK_REALM=acme
KEYCLOAK_CLIENT_ID=
KEYCLOAK_CLIENT_SECRET=
```

#### Entra and email

Entra's `email` claim is the directory's contact address, which any tenant's admin can set to any address without verifying the domain. In a multi-tenant app, trusting it lets one tenant sign in as another's users ([nOAuth](https://www.descope.com/blog/post/noauth)). The login's identity is in `preferred_username` instead, a work or school account's UPN, whose domain the tenant has verified. So the `entra` kind reads the email from `preferred_username` alone, skipping values that aren't email addresses (it may be a phone number), and doesn't fall back to `email`. To fall back anyway, such as in a single-tenant app trusting its own directory, set `{PROVIDER}_EMAIL_CLAIMS=preferred_username,email`.

Whatever its source, treat the email as display data, and key accounts by the profile's `ID` (`sub`).

#### Telegram

To get Telegram's client ID and secret, open [@BotFather](https://t.me/BotFather)'s mini app, pick the bot, then Login Widget, and add the redirect URL to its Allowed URLs; see [Telegram Login](https://core.telegram.org/bots/telegram-login). The profile's `ID` is the numeric Telegram user ID that bots and Mini Apps know; the OpenID Connect `sub` is a different, opaque value, which stays in `Raw`. That ID comes with the `profile` scope, so `profile` is always asked for, and for the same reason the bot's signing algorithm (Login Widget → Advanced) must stay RS256 or ES256: Telegram leaves the ID out of EdDSA and ES256K tokens. Telegram's ID tokens are valid for only 30 seconds, so keep the server's clock in sync or set `{PROVIDER}_CLOCK_SKEW`.

For any other provider, leave out `{PROVIDER}_PROVIDER` and set `{PROVIDER}_BASE_URL`. The names `google`, `github` and `microsoft` are social login's, so name a provider of the `google` kind something else, such as `gmail`.

To encode a provider of your own shape, add an `oidc.Kind` to `Config.Kinds` and name it in `{PROVIDER}_PROVIDER`. Its `Defaults` returns the settings a provider's config implies:

```go
oidc.New(func(cfg *oidc.Config) {
	cfg.Kinds["mycorp"] = oidc.KindFunc(func(p oidc.ProviderConfig) oidc.ProviderConfig {
		return oidc.ProviderConfig{
			BaseURL:   "https://sso.mycorp.example/tenants/" + cmp.Or(p.Tenant, "default"),
			Scopes:    []string{"openid", "email", "mycorp:roles"},
			ClockSkew: 30 * time.Second,
		}
	})
})
```

Besides settings, a kind may set an `IssuerValidator`, `AcceptEmail` to skip email claim values that aren't email addresses, `ExtraScopes` that are always asked for, and `MapLogin` to change the login once its claims are verified, such as to take the profile's ID from another claim. The built-in kinds, such as `oidc.Keycloak`, are the examples.

## Usage

`oidc.Redirect` and `oidc.User` work like `social.Redirect` and `social.User`, and return the same `*social.Profile`:

```go
route.Get("/auth/{provider}/redirect", func(r *web.Request) *web.Response {
	return oidc.Redirect(r, social.Provider(r.PathValue("provider")))
})

route.Get("/auth/{provider}/callback", func(r *web.Request) *web.Response {
	profile, err := oidc.User(r, social.Provider(r.PathValue("provider")))
	if err != nil {
		return web.Fail(err)
	}
	// Find or create the user by profile.Provider and profile.ID, then sign
	// them in with auth.Login.
})
```

Both routes need the web middleware group, since the login's `state`, PKCE verifier and `nonce` are kept in the session. The profile has:

- `ID`: the user's `sub`
- `Name`, `Nickname` (`nickname`, else `preferred_username`) and `Avatar` (`picture`)
- `Email`, from the first of `{PROVIDER}_EMAIL_CLAIMS` that has one, and empty when the provider didn't grant one. `EmailVerified` is true only when it came from the `email` claim and the provider sends `email_verified: true`.
- `Raw`: the ID token's claims, such as `sid` or a custom `roles` claim, together with the user info claims when it was consulted. The user info endpoint never replaces the ID token's own claims (`iss`, `sub`, `aud`, `exp`, `nonce`, `sid` and so on).
- `Token`: the access and refresh tokens, and the scopes the provider granted

Look users up by `Provider` and `ID`, and link existing accounts only through `profile.VerifiedEmail()`.

`oidc.Callback` returns the profile together with the verified ID token, its claims alone, its `sid`, the `given_name`, `family_name`, `idp`, `role` and `groups` claims, and the token endpoint's whole response:

```go
login, err := oidc.Callback(r, "acme")
// login.Profile, login.IDToken, login.Claims, login.SID,
// login.GivenName, login.FamilyName, login.IDP, login.Role, login.Groups,
// login.TokenResponse
```

Access and refresh tokens are bearer credentials. If you store them, encrypt them at rest and keep them out of anything JavaScript can read.

`oidc.RedirectWith` asks for more scopes or adds parameters, and `MaxAge` makes the login check the ID token's `auth_time`:

```go
return oidc.RedirectWith(r, "acme", oidc.Options{
	Scopes: []string{"offline_access"},
	Params: url.Values{"prompt": {"login"}},
	MaxAge: 5 * time.Minute,
})
```

`User` returns `social.ErrDenied` when the user cancels at the provider, `social.ErrInvalidState` for a callback that doesn't match a pending login, `oidc.ErrNoEmail` when `{PROVIDER}_REQUIRE_EMAIL` is set and there's no email address, and a `*social.ProviderError` (HTTP 502) when the provider fails or anything it returns fails a check. `oidc.Discover(ctx, "acme")` returns the provider's discovery document.

### Stateless logins and PKCE

The login's `state`, PKCE verifier and `nonce` live in the session between the redirect and the callback. To go without some of them:

- `Options.Stateless` sends no `state` or `nonce`, and `CallbackOptions.Stateless` completes the login without checking them. That's safe for the code flow, whose code PKCE binds to the login, and PKCE still works when the request has a session.
- With no session at all, add `Options.WithoutPKCE`:

```go
return oidc.RedirectWith(r, "acme", oidc.Options{Stateless: true, WithoutPKCE: true})

profile, err := oidc.UserWith(r, "acme", oidc.CallbackOptions{Stateless: true})
```

`Options.WithoutNonce` leaves out the `nonce` alone, as `{PROVIDER}_USE_NONCE=false` does for every login.

### Issuer validators

Every token's `iss` must equal `{PROVIDER}_ISSUER`, or else the discovery document's `issuer`. For an issuer an exact comparison can't handle, set an `oidc.IssuerValidator`, which gets the expected issuer and all of the token's claims:

```go
acme.IssuerValidator = oidc.IssuerValidatorFunc(func(expected string, claims map[string]any) bool {
	iss, _ := claims["iss"].(string)
	return strings.HasPrefix(iss, "https://sso.example.com/")
})
```

It checks ID tokens, logout tokens, signed user info and the callback's `iss` parameter. `oidc.EntraIssuerValidator` puts the token's `tid` in place of the `{tenantid}` in an Entra multi-tenant issuer. `oidc.CallbackWith` and `oidc.UserWith` take a validator for one login in `oidc.CallbackOptions`.

### Social login

Each provider with a client ID is also added to social login under its name, so `social.Redirect`, `social.User` and `client.FakeSocial` work for it unchanged. That path reads the profile from the provider's user info endpoint with the access token, and **checks no ID token**: no signature, `nonce`, `aud` or lifetime. It's fine when sign-in is all you need and the provider is reached over TLS, but use `oidc.Redirect` and `oidc.User` to have logins checked, and for logout with an `id_token_hint` or back-channel logout.

Social login's providers have fixed endpoints, so the package discovers each provider when the application starts. A provider that can't be discovered then, or has no user info endpoint, is left out of social login with a warning until the application restarts; `oidc.Redirect` and `oidc.User` still work, since they discover the provider when they need it. Set `{PROVIDER}_SOCIAL_PROVIDER=false` to skip both. Social login sends the client secret in the form (`client_secret_post`).

## Refreshing tokens

`oidc.Refresh` trades a refresh token for new tokens at the provider's token endpoint:

```go
refreshed, err := oidc.Refresh(ctx, "acme", user.RefreshToken)
// refreshed.Token (Access, Refresh, ExpiresAt, Scopes), refreshed.IDToken, refreshed.Response
```

Keep the old refresh token when `refreshed.Token.Refresh` is empty, since not every provider rotates them. The ID token a refresh returns isn't verified.

## Logout

After a login through `oidc.User`, the session keeps the ID token. `oidc.Logout` sends the browser to the provider's end session endpoint with it as `id_token_hint`, along with `client_id` and `{PROVIDER}_POST_LOGOUT_REDIRECT_URI`. Build the response before logging the user out of your application, which empties the session:

```go
func Destroy(r *web.Request) *web.Response {
	res := oidc.Logout(r, "acme")
	if err := auth.Logout(r); err != nil {
		return web.Fail(err)
	}

	return res
}
```

The post-logout URI must be registered with the client. `oidc.Logout` also sends a random `state`, kept in the session even after `auth.Logout` empties it (by `oidc.TrackSessions`, in the web group). Check it where the provider sends the browser back; it's good for one check, so a replayed redirect fails:

```go
route.Get("/goodbye", func(r *web.Request) *web.Response {
	if !oidc.ValidLogoutState(r, "acme") {
		return web.Abort(403)
	}
	// ...
})
```

`oidc.LogoutWith` takes a `ReturnTo`, a `State` of your own, an explicit `IDTokenHint` (such as an ID token you stored, for a logout outside the login's session) and extra `Params`. A provider without an end session endpoint sends the browser straight to `ReturnTo` with the `state`, or to `/`. Inertia visits get a `409` with `X-Inertia-Location`, so the browser leaves with a full page load.

To revoke a token at the provider's revocation endpoint (RFC 7009), such as a stored refresh token when the user logs out, so it dies at once instead of waiting out its lifetime:

```go
if err := oidc.Revoke(r, "acme", user.RefreshToken, "refresh_token"); err != nil {
	r.Report(err) // best effort: don't block the logout on it
}
```

It returns an error when the provider has no revocation endpoint, can't be reached, or answers with anything but a 2xx. A conforming provider answers 200 even for a token already revoked.

## Back-channel logout

The package registers `POST /auth/{provider}/backchannel-logout`, without sessions or CSRF tokens. Register `https://your-app.test/auth/acme/backchannel-logout` with the provider as the client's back-channel logout URI, and turn on its session requirement so logout tokens carry a `sid`.

A logout token is refused with a `400` unless it's signed by the provider (always, even with `{PROVIDER}_VERIFY_JWT=false`), is for this client, has an `iat` and an `exp` that hasn't passed, carries the back-channel logout event, names a `sub` or a `sid`, has no `nonce`, and its `jti` hasn't been used. Each `jti` is remembered in the cache until the token expires, plus the clock skew and a minute, or for `{PROVIDER}_LOGOUT_TOKEN_REPLAY_TTL` seconds; use a shared store such as Redis or the database when you run more than one process. Set it to `0` to check replays yourself.

The package then ends the local sessions that logged in with that `sid`, or all the user's sessions when the token names only a `sub`. It finds them through the `oidc.TrackSessions` middleware, which it adds to the web group: after each request of a session that logged in through `oidc.User`, it remembers the session's ID in the cache under the login's `sid` and `sub`, and again when the ID changes, as `auth.Login` changes it.

- With a session store (`SESSION_DRIVER` of `database`, `redis`, `file` or `memory`), the sessions are destroyed in the store, the one of the `StartSession` middleware in the web group. Set `Config.SessionStore` if you replace that middleware.
- Cookie sessions live only in the browser, so the package remembers that the login ended, and `oidc.TrackSessions` ends the session on its next request, before the handler runs.

Then it dispatches `oidc.BackchannelLogout`, with the provider, `Subject`, `SID`, the IDs of the destroyed `Sessions` and the token's `Claims`. Listen for it to do more, such as rotating the user's remember token (a remember cookie would otherwise sign them in again) or revoking a refresh token you stored:

```go
laravel.Listen(func(ctx context.Context, logout oidc.BackchannelLogout) error {
	// Find the user by logout.Provider and logout.Subject...
	return nil
})
```

If ending the sessions or a listener fails, the endpoint answers `400` and forgets the `jti`, so the provider may send the token again.

## Testing

`oidctest` is a fake provider on an `httptest` server, with discovery, JWKS, authorization, token (refresh tokens included), user info, end session and revocation endpoints. Point the application at it with its `Env`, and log in through your routes with `Login`:

```go
import "github.com/adrum/laravel-go-openid-connect/oidctest"

func TestPeopleCanLogInWithAcme(t *testing.T) {
	provider := oidctest.New(t, oidctest.WithUser(oidctest.User{
		Subject:       "user-42",
		Email:         "taylor@example.com",
		EmailVerified: true,
	}))
	client := tests.New(t, laraveltest.Env(provider.Env("acme")))

	provider.Login(client.WithoutRedirects(), "/auth/acme/redirect").AssertRedirect("/dashboard")
	client.Get("/dashboard").AssertOK()
}
```

The provider checks the client, the redirect URI and PKCE like a real one; `oidctest.WithPKCEOptional` lets logins go without PKCE. `ChangeIDTokens`, `ChangeIDTokenHeaders`, `ChangeUserInfo` and `ChangeDiscovery` change what it sends, `RotateKeys` rotates its key, `LoginDenied` cancels at the provider, `LogoutToken` makes a signed back-channel logout token for your back-channel route, and `Requests`, `EndSessions` and `Revoked` say what the application asked of it. It signs with RS256 unless you pass `oidctest.WithAlgorithm`.

For routes that use `social.User`, `client.FakeSocial` works as for any provider.

## Compared with socialiteproviders/openidconnect

This package started from a [fork](https://github.com/adrum/socialite-provider-oidc) of the Socialite provider and has its settings, checks and opt-outs. What remains different:

- Providers are configured from variables, `OIDC_PROVIDERS` and `{PROVIDER}_*`, or `Config` in code, rather than `config/oidc.php`, and each is used by its name rather than an `oidc_` driver. Provider classes are `oidc.Kind`s, and `configDefaults()`, `getScopes()`, `acceptableEmail()` and `mapUserToObject()` overrides are a kind's settings, `ExtraScopes`, `AcceptEmail` and `MapLogin`.
- HMAC algorithms are never accepted, so `{PROVIDER}_JWT_PUBLIC_KEY` can't be a shared secret: anyone holding it could forge tokens.
- An ID token must have an `iat`, as OpenID Connect Core requires; the reference checks it only when present.
- User info never replaces the ID token's own claims (`iss`, `sub`, `aud`, `sid` and so on), only adds to them. `{PROVIDER}_USER_INFO` can also consult it on every login, or never.
- With no `token_endpoint_auth_methods_supported` in the discovery document, the client uses `client_secret_basic`, the default OpenID Connect Discovery names, where the reference uses `client_secret_post`. A client without a secret authenticates with PKCE alone.
- Logout with a provider that has no end session endpoint sends the browser straight to the post-logout URI, with the state, instead of failing. `oidc.Revoke` returns an error rather than `false`.
- Discovery documents and keys are cached in the process rather than the application's cache, and a token signed by a key the cached set lacks fetches the keys again at most once per `Config.KeysRefetchInterval` (30 seconds), so forged tokens can't make every request fetch them. `{PROVIDER}_CACHE_TTL=0` keeps the default hour rather than turning the cache off.
- `{PROVIDER}_PROXY` is one proxy URL, not a proxy per scheme, and in place of Guzzle options, `ProviderConfig.HTTPClient` replaces the client, its timeouts and proxy included.
- `Nickname` falls back to `preferred_username` when there's no `nickname` claim.
- Added: back-channel logout as a route that ends the matching local sessions without a table of your own, the session's ID token sent as `id_token_hint` without you storing it, the RFC 9207 `iss` callback parameter, signed user info, `auth_time` with `max_age`, `crit` and logout token `typ` checks, and `oidctest`.

## Why not social.SocialProvider alone

Social login hands an `social.OAuth2` provider's `User` function only the access token, refresh token, expiry and scopes, never the token endpoint's `id_token`, and its `RedirectWith` manages `state` and PKCE but sends no `nonce`. A provider registered with `app.SocialProvider` therefore can't verify an ID token, check that it was issued for this login, or learn the `sid` that back-channel logout needs. So this package runs the login itself in `oidc.Redirect` and `oidc.User`, and also registers each provider with social login for applications that only need sign-in. Should social login one day pass the ID token to its providers and manage a `nonce`, the provider it registers could do the same checks.

## License

MIT
