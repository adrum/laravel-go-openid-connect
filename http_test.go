package oidc_test

import (
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"go.laravel.com/laraveltest"

	oidc "github.com/adrum/laravel-go-openid-connect"
	"github.com/adrum/laravel-go-openid-connect/oidctest"
)

func TestRequestsGoThroughTheConfiguredProxy(t *testing.T) {
	var proxied atomic.Int64
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxied.Add(1)
		r.RequestURI = ""
		res, err := http.DefaultTransport.RoundTrip(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)

			return
		}
		defer res.Body.Close()
		maps.Copy(w.Header(), res.Header)
		w.WriteHeader(res.StatusCode)
		_, _ = io.Copy(w, res.Body)
	}))
	t.Cleanup(proxy.Close)
	provider := oidctest.New(t)
	app := newApp(t, provider, nil, laraveltest.Env(map[string]string{"ACME_PROXY": proxy.URL}))

	app.login().AssertOK()
	if proxied.Load() == 0 {
		t.Fatal("no request went through the proxy")
	}
}

func TestASlowProviderTimesOut(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}))
	t.Cleanup(slow.Close)
	provider := oidctest.New(t)
	app := newApp(t, provider, nil, laraveltest.Env(map[string]string{
		"ACME_BASE_URL":        slow.URL,
		"ACME_HTTP_TIMEOUT":    "0.2",
		"ACME_SOCIAL_PROVIDER": "false",
	}))

	started := time.Now()
	assertProviderError(t, app.Get("/auth/acme/redirect"), "couldn't read the discovery document")
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("the request took %v", elapsed)
	}
}

func TestAProvidersOwnHTTPClientIsUsed(t *testing.T) {
	provider := oidctest.New(t)
	var sent atomic.Int64
	app := newApp(t, provider, func(cfg *oidc.Config) {
		acme := cfg.Providers["acme"]
		acme.HTTPClient = &http.Client{Transport: roundTripper(func(req *http.Request) (*http.Response, error) {
			sent.Add(1)

			return http.DefaultTransport.RoundTrip(req)
		})}
		cfg.Providers["acme"] = acme
	})

	app.login().AssertOK()
	if sent.Load() == 0 {
		t.Fatal("the provider's client sent no request")
	}
}
