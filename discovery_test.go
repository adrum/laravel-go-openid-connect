package oidc_test

import (
	"errors"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"go.laravel.com/laraveltest"

	oidc "github.com/adrum/laravel-go-openid-connect"
	"github.com/adrum/laravel-go-openid-connect/oidctest"
)

const discoveryPath = "/.well-known/openid-configuration"

// cacheFor sets acme's cache TTL.
func cacheFor(ttl time.Duration) func(cfg *oidc.Config) {
	return func(cfg *oidc.Config) {
		acme := cfg.Providers["acme"]
		acme.CacheTTL = ttl
		cfg.Providers["acme"] = acme
	}
}

func TestKeysAreFetchedAgainAfterTheCacheTTL(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, func(cfg *oidc.Config) {
		cacheFor(time.Nanosecond)(cfg)
		cfg.KeysRefetchInterval = time.Hour
	})
	app.login().AssertOK()
	app.login().AssertOK()

	if n := provider.Requests("/jwks"); n != 2 {
		t.Fatalf("the keys were fetched %d times", n)
	}
}

func TestStaleKeysAreUsedWhileTheyCantBeFetched(t *testing.T) {
	provider := oidctest.New(t)
	var failing atomic.Bool
	app := newApp(t, provider, func(cfg *oidc.Config) {
		cacheFor(time.Nanosecond)(cfg)
		cfg.HTTPClient = &http.Client{Transport: roundTripper(func(req *http.Request) (*http.Response, error) {
			if failing.Load() && req.URL.Path == "/jwks" {
				return nil, errors.New("the network is down")
			}

			return http.DefaultTransport.RoundTrip(req)
		})}
	})
	app.login().AssertOK()

	failing.Store(true)
	app.login().AssertOK()
}

type roundTripper func(req *http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestDiscoveryIsCachedBetweenLogins(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, nil)

	app.login().AssertOK()
	app.login().AssertOK()
	app.login().AssertOK()

	if n := provider.Requests(discoveryPath); n != 1 {
		t.Fatalf("the discovery document was fetched %d times", n)
	}
	if n := provider.Requests("/jwks"); n != 1 {
		t.Fatalf("logins fetched the keys %d times", n)
	}
}

func TestDiscoveryIsRefreshedAfterItsTTL(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, cacheFor(time.Nanosecond))
	before := provider.Requests(discoveryPath)

	app.login().AssertOK()
	app.login().AssertOK()

	if n := provider.Requests(discoveryPath) - before; n < 2 {
		t.Fatalf("logins fetched the discovery document %d times", n)
	}
}

func TestAFailedRefreshKeepsTheDocumentFetchedBefore(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, cacheFor(time.Nanosecond))
	app.login().AssertOK()

	provider.ChangeDiscovery(func(d map[string]any) { delete(d, "token_endpoint") })
	app.login().AssertOK()
}

func TestTheTickRefreshesDiscovery(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, nil)
	before := provider.Requests(discoveryPath)

	if err := app.Tick("oidc:discover"); err != nil {
		t.Fatal(err)
	}
	if n := provider.Requests(discoveryPath) - before; n != 1 {
		t.Fatalf("the tick fetched the discovery document %d times", n)
	}

	provider.ChangeDiscovery(func(d map[string]any) { delete(d, "token_endpoint") })
	if err := app.Tick("oidc:discover"); err == nil {
		t.Fatal("the tick didn't report the failed discovery")
	}
}

func TestTokensMustHaveTheDiscoveryDocumentsIssuer(t *testing.T) {
	provider := oidctest.New(t)
	provider.ChangeDiscovery(func(d map[string]any) {
		d["issuer"] = "https://evil.example.com"
		d["authorization_response_iss_parameter_supported"] = false
	})
	app := newApp(t, provider, nil)
	browser := app.WithoutRedirects()
	location := browser.Get("/auth/acme/redirect").Header.Get("Location")
	callback, err := provider.Authorize(location)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(callback)
	query := u.Query()
	query.Del("iss")
	u.RawQuery = query.Encode()

	assertProviderError(t, browser.Get(u.RequestURI()), `was issued by "`+provider.Issuer+`", not "https://evil.example.com"`)
}

func TestTheIssuerOverridesTheDiscoveryDocuments(t *testing.T) {
	provider := oidctest.New(t)
	provider.ChangeDiscovery(func(d map[string]any) { d["issuer"] = "https://login.example.com/{tenant}" })
	app := newApp(t, provider, nil, laraveltest.Env(map[string]string{"ACME_ISSUER": provider.Issuer}))

	app.login().AssertOK()

	provider.ChangeIDTokens(func(c map[string]any) { c["iss"] = "https://login.example.com/{tenant}" })
	assertProviderError(t, app.login(), "was issued by")
}

func TestTheIssuerAloneIsTheBaseURL(t *testing.T) {
	provider := oidctest.New(t)
	env := provider.Env("acme")
	app := newApp(t, provider, nil, laraveltest.Env(map[string]string{"ACME_BASE_URL": "", "ACME_ISSUER": env["ACME_BASE_URL"]}))

	app.login().AssertOK()
	if issuer, _ := oidc.From(app.Context()).Get("acme"); issuer.Config().BaseURL != provider.Issuer || issuer.Config().Issuer != "" {
		t.Fatalf("the provider is %+v", issuer.Config())
	}
}

func TestADiscoveryDocumentWithoutEndpointsIsRefused(t *testing.T) {
	provider := oidctest.New(t)
	provider.ChangeDiscovery(func(d map[string]any) { delete(d, "token_endpoint") })
	app := newApp(t, provider, nil)

	assertProviderError(t, app.Get("/auth/acme/redirect"), "no authorization or token endpoint")
}

func TestAnUnreachableIssuerFails(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, func(cfg *oidc.Config) {
		acme := cfg.Providers["acme"]
		acme.BaseURL = "http://127.0.0.1:1"
		cfg.Providers["acme"] = acme
		cfg.DiscoveryTimeout = time.Second
	})

	assertProviderError(t, app.Get("/auth/acme/redirect"), "couldn't read the discovery document")
}

func TestDiscoverReturnsTheMetadata(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, nil)

	metadata, err := oidc.Discover(app.Context(), "acme")
	if err != nil {
		t.Fatal(err)
	}
	if metadata.Issuer != provider.Issuer || metadata.EndSessionEndpoint != provider.URL("/logout") || !metadata.BackchannelLogoutSupported {
		t.Fatalf("the metadata is %+v", metadata)
	}
	if _, err := oidc.Discover(app.Context(), "nope"); err == nil {
		t.Fatal("an unknown provider was discovered")
	}
	issuer, ok := oidc.From(app.Context()).Get("acme")
	if !ok || issuer.Name() != "acme" || issuer.Config().ClientID != "client-id" || len(oidc.From(app.Context()).All()) != 1 {
		t.Fatal("the issuers don't hold the provider")
	}
}

func TestRotatedKeysAreFetchedAgain(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, func(cfg *oidc.Config) { cfg.KeysRefetchInterval = 0 })
	app.login().AssertOK()

	provider.RotateKeys()
	app.login().AssertOK()

	if n := provider.Requests("/jwks"); n != 2 {
		t.Fatalf("the keys were fetched %d times", n)
	}
}

func TestTokensWithoutAKidAreVerifiedByTheKeysThatFit(t *testing.T) {
	provider := oidctest.New(t)
	provider.ChangeIDTokenHeaders(func(h map[string]any) { delete(h, "kid") })
	var noCache atomic.Int64
	app := newApp(t, provider, func(cfg *oidc.Config) {
		cfg.KeysRefetchInterval = 0
		cfg.HTTPClient = &http.Client{Transport: roundTripper(func(req *http.Request) (*http.Response, error) {
			if req.URL.Path == "/jwks" && req.Header.Get("Cache-Control") == "no-cache" {
				noCache.Add(1)
			}

			return http.DefaultTransport.RoundTrip(req)
		})}
	})
	app.login().AssertOK()

	// The key was rotated, so the keys are fetched again past any cache.
	provider.RotateKeys()
	app.login().AssertOK()
	if n := provider.Requests("/jwks"); n != 2 || noCache.Load() != 1 {
		t.Fatalf("the keys were fetched %d times, %d past caches", n, noCache.Load())
	}
}

func TestUnknownKeysFetchTheKeysAtMostOncePerInterval(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, func(cfg *oidc.Config) { cfg.KeysRefetchInterval = time.Hour })
	app.login().AssertOK()

	provider.RotateKeys()
	assertProviderError(t, app.login(), "which the provider doesn't publish")
	assertProviderError(t, app.login(), "which the provider doesn't publish")

	if n := provider.Requests("/jwks"); n != 1 {
		t.Fatalf("the keys were fetched %d times", n)
	}
}

func TestMovedKeysAreFetchedFromTheirNewURL(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, func(cfg *oidc.Config) {
		cfg.KeysRefetchInterval = time.Hour
		cacheFor(time.Nanosecond)(cfg)
	})
	app.login().AssertOK()

	provider.ChangeDiscovery(func(d map[string]any) { d["jwks_uri"] = provider.URL("/jwks?v=2") })
	provider.RotateKeys()
	app.login().AssertOK()
}

func TestStartupDiscoveryIsSkippedWithoutSocialLogin(t *testing.T) {
	provider := oidctest.New(t)
	newApp(t, provider, nil, laraveltest.Env(map[string]string{"ACME_SOCIAL_PROVIDER": "false"}))

	if n := provider.Requests(discoveryPath); n != 0 {
		t.Fatalf("startup fetched the discovery document %d times", n)
	}
}
