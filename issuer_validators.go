package oidc

import (
	"regexp"
)

// An IssuerValidator decides whether a token's iss claim names the issuer
// the application expects: [ProviderConfig.Issuer], or else the discovery
// document's issuer. It gets every claim of the token, so others can inform
// the decision. ID tokens, logout tokens, signed user info, and the
// callback's iss parameter are all checked with it.
//
// The default, [DefaultIssuerValidator], compares exactly, as OpenID
// Connect Core 3.1.3.7 asks. Set [ProviderConfig.IssuerValidator] for an
// issuer an exact comparison can't handle:
//
//	acme.IssuerValidator = oidc.IssuerValidatorFunc(func(expected string, claims map[string]any) bool {
//		iss, _ := claims["iss"].(string)
//		return strings.HasPrefix(iss, "https://sso.example.com/")
//	})
type IssuerValidator interface {
	ValidIssuer(expected string, claims map[string]any) bool
}

// IssuerValidatorFunc is a function that is an [IssuerValidator].
type IssuerValidatorFunc func(expected string, claims map[string]any) bool

// ValidIssuer calls f.
func (f IssuerValidatorFunc) ValidIssuer(expected string, claims map[string]any) bool {
	return f(expected, claims)
}

// DefaultIssuerValidator accepts a token whose iss equals the expected
// issuer exactly.
type DefaultIssuerValidator struct{}

// ValidIssuer reports whether claims' iss is expected.
func (DefaultIssuerValidator) ValidIssuer(expected string, claims map[string]any) bool {
	iss := text(claims, "iss")

	return iss != "" && iss == expected
}

// tenantPlaceholder is how Entra ID writes the tenant into a multi-tenant
// issuer, as {tenantid} or {tenantId}.
var tenantPlaceholder = regexp.MustCompile(`(?i)\{tenantid\}`)

// EntraIssuerValidator accepts Entra ID's tokens. A multi-tenant app's
// discovery document names its issuer as a template,
// https://login.microsoftonline.com/{tenantid}/v2.0, so the token's tid
// claim is put in its place before comparing exactly. An issuer without
// the placeholder, a single tenant's, is compared exactly.
type EntraIssuerValidator struct{}

// ValidIssuer reports whether claims' iss is expected, with the token's
// tenant in it.
func (EntraIssuerValidator) ValidIssuer(expected string, claims map[string]any) bool {
	if tid := text(claims, "tid"); tid != "" {
		expected = tenantPlaceholder.ReplaceAllLiteralString(expected, tid)
	}

	return DefaultIssuerValidator{}.ValidIssuer(expected, claims)
}

// issuerValidator returns the first validator that isn't nil, or
// [DefaultIssuerValidator].
func issuerValidator(validators ...IssuerValidator) IssuerValidator {
	for _, validator := range validators {
		if validator != nil {
			return validator
		}
	}

	return DefaultIssuerValidator{}
}
