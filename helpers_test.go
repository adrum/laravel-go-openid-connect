package oidc_test

import (
	"context"
	"maps"
	"net/url"
	"strings"
	"sync"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/auth/social"
	"go.laravel.com/config"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"
	"go.laravel.com/webtest"

	oidc "github.com/adrum/laravel-go-openid-connect"
	"github.com/adrum/laravel-go-openid-connect/oidctest"
)

// app is a host application with OpenID Connect logins.
type app struct {
	*laraveltest.Client
	provider *oidctest.Provider
	// logouts are the BackchannelLogout events dispatched.
	logouts *events
	// callback is what the callback route completes logins with.
	callback *oidc.CallbackOptions
}

type events struct {
	mu   sync.Mutex
	all  []oidc.BackchannelLogout
	fail error
}

func (e *events) list() []oidc.BackchannelLogout {
	e.mu.Lock()
	defer e.mu.Unlock()

	return append([]oidc.BackchannelLogout(nil), e.all...)
}

func (e *events) failWith(err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.fail = err
}

// newApp builds a host application whose provider acme is provider. Its
// routes:
//
//	GET /auth/{provider}/redirect, /auth/{provider}/callback   oidc's login, which
//	    puts the user's ID in the session and regenerates it as auth.Login does
//	GET /social/{provider}/redirect, /social/{provider}/callback   social login
//	GET /me   the session's user, or 401
//	GET /logout/{provider}   oidc.Logout, then the session ends
//	GET /goodbye/{provider}   200 when oidc.ValidLogoutState, or 403
//	GET /bare/{provider}/redirect, /bare/{provider}/callback   a stateless
//	    login without PKCE or a session
func newApp(t *testing.T, provider *oidctest.Provider, configure func(cfg *oidc.Config), with ...laraveltest.Option) *app {
	t.Helper()

	var changes []func(cfg *oidc.Config)
	if configure != nil {
		changes = append(changes, configure)
	}
	env := map[string]string{"SESSION_DRIVER": "memory"}
	maps.Copy(env, provider.Env("acme"))
	logouts := &events{}
	callback := &oidc.CallbackOptions{}

	client := laraveltest.New(t, laravel.Options{
		Packages: []laravel.Package{oidc.New(changes...)},
		Listeners: []laravel.Listener{laravel.Listen(func(_ context.Context, logout oidc.BackchannelLogout) error {
			logouts.mu.Lock()
			defer logouts.mu.Unlock()
			logouts.all = append(logouts.all, logout)

			return logouts.fail
		})},
		Routes: laravel.Routes{Bare: func(route *routing.Router, _ *config.Config) {
			route.Get("/bare/{provider}/redirect", func(r *web.Request) *web.Response {
				return oidc.RedirectWith(r, social.Provider(r.PathValue("provider")), oidc.Options{Stateless: true, WithoutPKCE: true})
			})
			route.Get("/bare/{provider}/callback", func(r *web.Request) *web.Response {
				profile, err := oidc.UserWith(r, social.Provider(r.PathValue("provider")), oidc.CallbackOptions{Stateless: true})
				if err != nil {
					return web.Fail(err)
				}

				return web.JSON(map[string]any{"id": profile.ID})
			})
		}, Web: func(route *routing.Router, _ *config.Config) {
			route.Get("/auth/{provider}/redirect", func(r *web.Request) *web.Response {
				options := oidc.Options{}
				if scope := r.URL.Query().Get("scope"); scope != "" {
					options.Scopes = []string{scope}
				}
				if maxAge := r.URL.Query().Get("max_age"); maxAge != "" {
					options.MaxAge = parseDuration(t, maxAge)
				}
				options.Stateless = r.URL.Query().Has("stateless")
				options.WithoutPKCE = r.URL.Query().Has("without_pkce")
				options.WithoutNonce = r.URL.Query().Has("without_nonce")

				return oidc.RedirectWith(r, social.Provider(r.PathValue("provider")), options)
			})
			route.Get("/auth/{provider}/callback", func(r *web.Request) *web.Response {
				login, err := oidc.CallbackWith(r, social.Provider(r.PathValue("provider")), *callback)
				if err != nil {
					return web.Fail(err)
				}
				r.Session().Regenerate()
				r.Session().Put("user", login.Profile.ID)

				return web.JSON(map[string]any{
					"id":             login.Profile.ID,
					"provider":       login.Profile.Provider,
					"name":           login.Profile.Name,
					"nickname":       login.Profile.Nickname,
					"email":          login.Profile.Email,
					"email_verified": login.Profile.EmailVerified,
					"avatar":         login.Profile.Avatar,
					"raw":            login.Profile.Raw,
					"access_token":   login.Profile.Token.Access,
					"refresh_token":  login.Profile.Token.Refresh,
					"expires":        !login.Profile.Token.ExpiresAt.IsZero(),
					"scopes":         login.Profile.Token.Scopes,
					"id_token":       login.IDToken,
					"claims":         login.Claims,
					"sid":            login.SID,
					"given_name":     login.GivenName,
					"family_name":    login.FamilyName,
					"idp":            login.IDP,
					"role":           login.Role,
					"groups":         login.Groups,
					"token_response": login.TokenResponse,
				})
			})
			route.Get("/social/{provider}/redirect", func(r *web.Request) *web.Response {
				return social.Redirect(r, social.Provider(r.PathValue("provider")))
			})
			route.Get("/social/{provider}/callback", func(r *web.Request) *web.Response {
				profile, err := social.User(r, social.Provider(r.PathValue("provider")))
				if err != nil {
					return web.Fail(err)
				}

				return web.JSON(map[string]any{"id": profile.ID, "email": profile.Email, "email_verified": profile.EmailVerified, "raw": profile.Raw})
			})
			route.Get("/me", func(r *web.Request) *web.Response {
				user, ok := r.Session().Value[string]("user")
				if !ok {
					return web.Abort(401)
				}

				return web.Text(user)
			})
			route.Get("/goodbye/{provider}", func(r *web.Request) *web.Response {
				if !oidc.ValidLogoutState(r, social.Provider(r.PathValue("provider"))) {
					return web.Abort(403)
				}

				return web.Text("Goodbye.")
			})
			route.Get("/logout/{provider}", func(r *web.Request) *web.Response {
				query := r.URL.Query()
				res := oidc.LogoutWith(r, social.Provider(r.PathValue("provider")), oidc.LogoutOptions{
					ReturnTo:    query.Get("return_to"),
					State:       query.Get("state"),
					IDTokenHint: query.Get("hint"),
				})
				r.Session().Invalidate()

				return res
			})
		}},
	}, append([]laraveltest.Option{laraveltest.Env(env)}, with...)...)

	return &app{Client: client, provider: provider, logouts: logouts, callback: callback}
}

// login logs in through the package's routes and returns the callback's
// response.
func (a *app) login() *webtest.Response {
	return a.provider.Login(a.WithoutRedirects(), "/auth/acme/redirect")
}

// redirect starts a login and returns the authorization URL's query.
func (a *app) redirect(path string) url.Values {
	location := a.WithoutRedirects().Get(path).AssertRedirectContains(a.provider.URL("/authorize")).Header.Get("Location")
	u, err := url.Parse(location)
	if err != nil {
		panic(err)
	}

	return u.Query()
}

// assertProviderError asserts res is a 502 whose cause says reason.
func assertProviderError(t *testing.T, res *webtest.Response, reason string) {
	t.Helper()

	res.AssertStatus(502)
	providerError, ok := res.Cause.(*social.ProviderError)
	if !ok {
		t.Fatalf("the response's cause is %v, not a *social.ProviderError", res.Cause)
	}
	if !strings.Contains(providerError.Reason, reason) {
		t.Fatalf("the provider error is %q, which doesn't say %q", providerError.Reason, reason)
	}
}
