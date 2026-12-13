package oidc

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json/v2"
	"maps"
	"net/url"
	"sync"

	"go.laravel.com/auth/social"
	"go.laravel.com/date"
	"go.laravel.com/inertia"
	"go.laravel.com/urls"
	"go.laravel.com/web"
)

// LogoutOptions customizes the logout that [LogoutWith] starts at the
// provider.
type LogoutOptions struct {
	// ReturnTo is where the provider sends the browser afterward, instead of
	// [ProviderConfig.PostLogoutRedirectURI]. A path resolves against
	// APP_URL, and the URL must be registered with the provider.
	ReturnTo string
	// IDTokenHint is the ID token the provider issued at login, which proves
	// to it which client and user the logout is for. When empty, it's the ID
	// token of the session's login with the provider, if any. Without one, a
	// provider may ask the user to confirm and ignore ReturnTo.
	IDTokenHint string
	// State is passed back to the ReturnTo URL. When empty and the request
	// has a session, a random one is made. Either way, it's kept in the
	// session for [ValidLogoutState] to check once.
	State string
	// Params adds query parameters to the end session URL, such as
	// logout_hint or ui_locales.
	Params url.Values
}

// Logout sends the browser to the provider's end session endpoint
// (OpenID Connect RP-Initiated Logout), or straight to the post logout
// redirect URI, or /, when the provider has none. It sends the session's ID
// token as id_token_hint, and a state for [ValidLogoutState] to check where
// the provider sends the browser back. Build the response before logging
// the user out of the application, which empties the session:
//
//	func Destroy(r *web.Request) *web.Response {
//		res := oidc.Logout(r, "acme")
//		if err := auth.Logout(r); err != nil {
//			return web.Fail(err)
//		}
//
//		return res
//	}
//
// An Inertia visit gets HTTP 409 with X-Inertia-Location, so the browser
// leaves with a full page load. Logout fails with HTTP 404 for an unknown
// provider and a [*social.ProviderError] when the provider can't be
// discovered.
func Logout(r *web.Request, provider social.Provider) *web.Response {
	return LogoutWith(r, provider, LogoutOptions{})
}

// LogoutWith starts a logout at the provider like [Logout], with options.
func LogoutWith(r *web.Request, provider social.Provider, options LogoutOptions) *web.Response {
	issuer, err := issuerOf(r, provider)
	if err != nil {
		return web.Fail(err)
	}
	metadata, err := issuer.Metadata(r)
	if err != nil {
		return web.Fail(err)
	}

	returnTo := cmp.Or(options.ReturnTo, issuer.config.PostLogoutRedirectURI)
	if returnTo != "" {
		returnTo = urls.To(r, returnTo)
	}
	hint := options.IDTokenHint
	state := options.State
	if r.HasSession() {
		if login, ok := r.Session().Value[sessionLogin](loginKey); ok && login.Provider == provider {
			hint = cmp.Or(hint, login.IDToken)
			r.Session().Forget(loginKey)
		}
		state = cmp.Or(state, rand.Text())
		keepLogoutState(r, provider, state)
	}

	if metadata.EndSessionEndpoint == "" {
		if returnTo == "" {
			return inertia.Location(urls.To(r, "/"))
		}
		// The provider can't pass the state back, so it goes straight there.
		back, err := url.Parse(returnTo)
		if err != nil {
			return web.Fail(err)
		}
		if state != "" {
			query := back.Query()
			query.Set("state", state)
			back.RawQuery = query.Encode()
		}

		return inertia.Location(back.String())
	}
	end, err := url.Parse(metadata.EndSessionEndpoint)
	if err != nil {
		return web.Fail(issuer.error("the end session endpoint is invalid: %v", err))
	}
	query := end.Query()
	maps.Copy(query, options.Params)
	for name, value := range map[string]string{
		"client_id":                issuer.config.ClientID,
		"id_token_hint":            hint,
		"post_logout_redirect_uri": returnTo,
		"state":                    state,
	} {
		if value != "" {
			query.Set(name, value)
		}
	}
	end.RawQuery = query.Encode()

	return inertia.Location(end.String())
}

// Refreshed is what the provider's token endpoint returned for a refresh
// token.
type Refreshed struct {
	// Token holds the new access token, its expiry and scopes, and the new
	// refresh token when the provider rotates them; keep the old one when
	// Refresh is empty.
	Token social.Token
	// IDToken is the new ID token, if the provider sent one. It isn't
	// verified.
	IDToken string
	// Response is the token endpoint's whole response.
	Response map[string]any
}

// Refresh trades a refresh token, such as the one in a login's
// [social.Token], for new tokens at the provider's token endpoint:
//
//	refreshed, err := oidc.Refresh(ctx, "acme", user.RefreshToken)
//
// Refresh returns a [*social.ProviderError] when the provider refuses, and
// an HTTP 404 error for an unknown provider.
func Refresh(ctx context.Context, provider social.Provider, refreshToken string) (*Refreshed, error) {
	issuer, err := issuerOf(ctx, provider)
	if err != nil {
		return nil, err
	}
	metadata, err := issuer.Metadata(ctx)
	if err != nil {
		return nil, err
	}

	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}}
	status, body, err := issuer.postForm(ctx, metadata, metadata.TokenEndpoint, form)
	if err != nil {
		return nil, issuer.error("couldn't reach the token endpoint: %v", err)
	}
	if refusal := oauthError(body); refusal != "" {
		return nil, issuer.error("the provider refused the refresh token with HTTP %d and %s", status, refusal)
	}
	if status < 200 || status > 299 {
		return nil, issuer.error("the provider refused the refresh token with HTTP %d: %s", status, truncate(body))
	}
	var issued tokens
	if err := json.Unmarshal(body, &issued); err != nil || issued.AccessToken == "" || json.Unmarshal(body, &issued.raw) != nil {
		return nil, issuer.error("the token response is invalid: %s", truncate(body))
	}

	return &Refreshed{Token: issued.token(date.Now(ctx)), IDToken: issued.IDToken, Response: issued.raw}, nil
}

// logoutStateKey is the session key of the state of a logout at provider.
func logoutStateKey(provider social.Provider) string {
	return "_oidc.logout_state." + string(provider)
}

// logoutStates are the states [LogoutWith] kept during a request, which
// [TrackSessions] keeps in the session again after the handler, since
// logging the user out of the application empties it.
type logoutStates struct {
	mu     sync.Mutex
	states map[social.Provider]string
}

type logoutStatesKey struct{}

func keepLogoutState(r *web.Request, provider social.Provider, state string) {
	r.Session().Put(logoutStateKey(provider), state)
	if kept, ok := r.Value(logoutStatesKey{}).(*logoutStates); ok {
		kept.mu.Lock()
		defer kept.mu.Unlock()
		kept.states[provider] = state
	}
}

// ValidLogoutState reports whether the request, to the post logout redirect
// URI, carries the state of the session's last [Logout] at provider. The
// state is good for one check, so a replayed redirect fails:
//
//	route.Get("/goodbye", func(r *web.Request) *web.Response {
//		if !oidc.ValidLogoutState(r, "acme") {
//			return web.Abort(403)
//		}
//		...
//	})
func ValidLogoutState(r *web.Request, provider social.Provider) bool {
	if !r.HasSession() {
		return false
	}
	expected, _ := r.Session().Pull[string](logoutStateKey(provider))
	returned := r.URL.Query().Get("state")

	return expected != "" && subtle.ConstantTimeCompare([]byte(expected), []byte(returned)) == 1
}

// Revoke revokes an access or refresh token at the provider's revocation
// endpoint (RFC 7009), such as the refresh token in a [social.Token] when the
// user logs out. hint is access_token, refresh_token, or "".
//
// Revoke returns a [*social.ProviderError] when the provider has no
// revocation endpoint or refuses, and an HTTP 404 error for an unknown
// provider.
func Revoke(ctx context.Context, provider social.Provider, token, hint string) error {
	issuer, err := issuerOf(ctx, provider)
	if err != nil {
		return err
	}
	metadata, err := issuer.Metadata(ctx)
	if err != nil {
		return err
	}
	if metadata.RevocationEndpoint == "" {
		return issuer.error("the provider has no revocation endpoint")
	}

	form := url.Values{"token": {token}}
	if hint != "" {
		form.Set("token_type_hint", hint)
	}
	status, body, err := issuer.postForm(ctx, metadata, metadata.RevocationEndpoint, form)
	if err != nil {
		return issuer.error("couldn't reach the revocation endpoint: %v", err)
	}
	if status < 200 || status > 299 {
		return issuer.error("the provider refused to revoke the token with HTTP %d: %s", status, cmp.Or(oauthError(body), truncate(body)))
	}

	return nil
}
