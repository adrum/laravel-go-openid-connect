package oidc

import (
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"go.laravel.com/auth/social"
	"go.laravel.com/config"
)

func TestBuiltInKindsDeriveTheirSettings(t *testing.T) {
	for name, test := range map[string]struct {
		provider ProviderConfig
		want     ProviderConfig
	}{
		"entra's common tenant": {
			ProviderConfig{Provider: "entra"},
			ProviderConfig{BaseURL: "https://login.microsoftonline.com/common/v2.0"},
		},
		"an entra tenant": {
			ProviderConfig{Provider: "entra", Tenant: "contoso.onmicrosoft.com"},
			ProviderConfig{BaseURL: "https://login.microsoftonline.com/contoso.onmicrosoft.com/v2.0"},
		},
		"keycloak": {
			ProviderConfig{Provider: "keycloak", ServerURL: "https://id.example.com/", Realm: "acme"},
			ProviderConfig{BaseURL: "https://id.example.com/realms/acme"},
		},
		"keycloak without a realm": {
			ProviderConfig{Provider: "keycloak", ServerURL: "https://id.example.com", BaseURL: "https://other.example.com"},
			ProviderConfig{BaseURL: "https://other.example.com"},
		},
		"auth0": {
			ProviderConfig{Provider: "Auth0", Domain: "https://acme.us.auth0.com/"},
			ProviderConfig{BaseURL: "https://acme.us.auth0.com", TokenAuthMethod: "client_secret_post"},
		},
		"auth0 with basic auth": {
			ProviderConfig{Provider: "auth0", Domain: "acme.us.auth0.com", TokenAuthMethod: "client_secret_basic"},
			ProviderConfig{BaseURL: "https://acme.us.auth0.com", TokenAuthMethod: "client_secret_basic"},
		},
		"okta's org server": {
			ProviderConfig{Provider: "okta", Domain: "acme.okta.com"},
			ProviderConfig{BaseURL: "https://acme.okta.com"},
		},
		"okta's custom server": {
			ProviderConfig{Provider: "okta", Domain: "http://acme.okta.com", AuthServer: "default"},
			ProviderConfig{BaseURL: "https://acme.okta.com/oauth2/default"},
		},
		"google": {
			ProviderConfig{Provider: "google"},
			ProviderConfig{BaseURL: "https://accounts.google.com"},
		},
		"an explicit base URL wins": {
			ProviderConfig{Provider: "google", BaseURL: "https://accounts.google.test"},
			ProviderConfig{BaseURL: "https://accounts.google.test"},
		},
	} {
		cfg := Config{Kinds: Kinds(), Providers: map[social.Provider]ProviderConfig{"acme": test.provider}}
		if err := cfg.resolve(); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		got := cfg.Providers["acme"]
		if got.BaseURL != test.want.BaseURL || got.TokenAuthMethod != test.want.TokenAuthMethod {
			t.Errorf("%s: the base URL is %q and token auth method %q", name, got.BaseURL, got.TokenAuthMethod)
		}
	}
}

func TestAnUnknownKindStopsTheApplication(t *testing.T) {
	cfg := Config{Kinds: Kinds(), Providers: map[social.Provider]ProviderConfig{"acme": {Provider: "ping"}}}
	if err := cfg.resolve(); err == nil || !strings.Contains(err.Error(), `kind "ping" isn't one of auth0, entra, google, keycloak, okta`) {
		t.Fatalf("the error is %v", err)
	}
}

func TestKindsAreReadFromTheEnvironment(t *testing.T) {
	cfg, err := configFromEnv(config.NewEnv(map[string]string{
		"OIDC_PROVIDERS": "kc, ok, ms",
		"KC_PROVIDER":    "keycloak",
		"KC_SERVER_URL":  "https://id.example.com",
		"KC_REALM":       "acme",
		"OK_PROVIDER":    "okta",
		"OK_DOMAIN":      "acme.okta.com",
		"OK_AUTH_SERVER": "aus1",
		"MS_PROVIDER":    "mycorp",
		"MS_TENANT":      "contoso",
	}))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Kinds["mycorp"] = KindFunc(func(p ProviderConfig) ProviderConfig {
		return ProviderConfig{BaseURL: "https://sso.mycorp.example/" + p.Tenant, CacheTTL: time.Minute, HTTPTimeout: time.Second}
	})
	if err := cfg.resolve(); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[social.Provider]string{
		"kc": "https://id.example.com/realms/acme",
		"ok": "https://acme.okta.com/oauth2/aus1",
		"ms": "https://sso.mycorp.example/contoso",
	} {
		if got := cfg.Providers[name].BaseURL; got != want {
			t.Errorf("%s's base URL is %q, not %q", name, got, want)
		}
	}
	// A kind may set what the environment leaves unset.
	if ms := cfg.Providers["ms"]; ms.CacheTTL != time.Minute || ms.HTTPTimeout != time.Second || ms.HTTPConnectTimeout != 5*time.Second {
		t.Fatalf("ms is %+v", ms)
	}
}

func TestEntraReadsTheEmailFromItsUPNAlone(t *testing.T) {
	cfg := Config{Kinds: Kinds(), Providers: map[social.Provider]ProviderConfig{"entra": {Provider: "entra"}}}
	if err := cfg.resolve(); err != nil {
		t.Fatal(err)
	}
	entra := cfg.Providers["entra"]
	if _, ok := entra.IssuerValidator.(EntraIssuerValidator); !ok {
		t.Fatalf("the issuer validator is %T", entra.IssuerValidator)
	}
	for name, test := range map[string]struct {
		claims map[string]any
		want   string
	}{
		"a UPN":                    {map[string]any{"preferred_username": "taylor@contoso.com", "email": "spoofed@fabrikam.com"}, "taylor@contoso.com"},
		"a phone number and email": {map[string]any{"preferred_username": "+15555550100", "email": "spoofed@fabrikam.com"}, ""},
		"only an email":            {map[string]any{"email": "spoofed@fabrikam.com"}, ""},
	} {
		if got, _ := entra.email(test.claims); got != test.want {
			t.Errorf("%s: the email is %q, not %q", name, got, test.want)
		}
	}

	// Falling back to email is an explicit choice, and still skips phone numbers.
	cfg.Providers["entra"] = ProviderConfig{Provider: "entra", EmailClaims: []string{"preferred_username", "email"}}
	if err := cfg.resolve(); err != nil {
		t.Fatal(err)
	}
	if got, _ := cfg.Providers["entra"].email(map[string]any{"preferred_username": "+15555550100", "email": "taylor@contoso.com"}); got != "taylor@contoso.com" {
		t.Fatalf("the email is %q", got)
	}
}

// TestEveryDefaultIsUsed fails when a field of ProviderConfig is added
// without withDefaults filling it in.
func TestEveryDefaultIsUsed(t *testing.T) {
	var defaults ProviderConfig
	v := reflect.ValueOf(&defaults).Elem()
	for i := range v.NumField() {
		field := v.Field(i)
		switch field.Kind() {
		case reflect.String:
			field.SetString("x")
		case reflect.Bool:
			field.SetBool(true)
		case reflect.Int, reflect.Int64:
			field.SetInt(1)
		case reflect.Slice:
			field.Set(reflect.ValueOf([]string{"x"}))
		case reflect.Func:
			field.Set(reflect.MakeFunc(field.Type(), func([]reflect.Value) []reflect.Value {
				out := make([]reflect.Value, field.Type().NumOut())
				for j := range out {
					out[j] = reflect.Zero(field.Type().Out(j))
				}

				return out
			}))
		case reflect.Interface:
			field.Set(reflect.ValueOf(DefaultIssuerValidator{}))
		case reflect.Pointer:
			field.Set(reflect.ValueOf(&http.Client{}))
		default:
			t.Fatalf("set the %s field's default in this test", v.Type().Field(i).Name)
		}
	}

	merged := reflect.ValueOf(ProviderConfig{}.withDefaults(defaults))
	for i := range merged.NumField() {
		// The kind is what gave the defaults.
		if merged.Type().Field(i).Name != "Provider" && merged.Field(i).IsZero() {
			t.Errorf("withDefaults doesn't fill in %s", merged.Type().Field(i).Name)
		}
	}
}
