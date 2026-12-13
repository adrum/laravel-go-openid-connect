package oidc

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.laravel.com/auth/social"
	"go.laravel.com/date"
	"go.laravel.com/inertia"
	"go.laravel.com/urls"
	"go.laravel.com/web"
)

// Options customizes the authorization redirect sent by [RedirectWith].
type Options struct {
	// Scopes are asked for besides the provider's, such as offline_access
	// for a refresh token.
	Scopes []string
	// Params adds query parameters to the authorization URL, such as prompt,
	// login_hint, or acr_values. [RedirectWith] panics if Params sets one the
	// login manages: client_id, redirect_uri, response_type, scope, state,
	// code_challenge, code_challenge_method, nonce, or max_age.
	Params url.Values
	// MaxAge asks the provider to authenticate the user again if they last
	// did so longer ago, and the login then checks the ID token's auth_time.
	// It's rounded to seconds, and zero doesn't send max_age; to always
	// authenticate again, set Params' prompt to login.
	MaxAge time.Duration
	// Stateless sends no state and no nonce, for a callback that
	// [CallbackOptions.Stateless] completes without checking them. That's
	// safe for the code flow, whose code PKCE binds to this login, but
	// PKCE's verifier still needs a session unless WithoutPKCE is set too.
	Stateless bool
	// WithoutPKCE sends no code challenge, for a provider that refuses
	// PKCE or a stateless login without a session.
	WithoutPKCE bool
	// WithoutNonce sends no nonce, so the callback checks none.
	// [ProviderConfig.SkipNonce] does this for every login.
	WithoutNonce bool
}

// reserved are the parameters the login sets on the authorization URL.
var reserved = []string{"client_id", "redirect_uri", "response_type", "scope", "state", "code_challenge", "code_challenge_method", "nonce", "max_age"}

// A pendingLogin is a login waiting for its callback, kept in the session.
type pendingLogin struct {
	State       string `json:"state"`
	Verifier    string `json:"verifier"`
	Nonce       string `json:"nonce"`
	CallbackURL string `json:"callback_url"`
	// MaxAge is Options.MaxAge in seconds, or 0.
	MaxAge int64 `json:"max_age,omitempty"`
}

func pendingKey(provider social.Provider) string {
	return "_oidc.pending." + string(provider)
}

// Redirect sends the user to the provider to log in, asking for the
// provider's scopes: openid, email, and profile unless configured. It keeps the
// login's state, PKCE verifier, and nonce in the session for [User]. On
// Inertia visits it responds with HTTP 409 and X-Inertia-Location, so the
// browser performs a full page visit to the provider.
//
// Redirect fails with HTTP 404 for an unknown provider,
// social.ErrNotConfigured while the provider has no client ID, and a
// [*social.ProviderError] when the provider can't be discovered. It panics
// if r has no session.
func Redirect(r *web.Request, provider social.Provider) *web.Response {
	return RedirectWith(r, provider, Options{})
}

// RedirectWith starts a login like [Redirect], adding the scopes and
// parameters in options:
//
//	return oidc.RedirectWith(r, "acme", oidc.Options{Params: url.Values{"prompt": {"login"}}})
//
// It panics if [Options.Params] sets a reserved parameter, or if r has no
// session and the login keeps a state, nonce, or PKCE verifier.
func RedirectWith(r *web.Request, provider social.Provider, options Options) *web.Response {
	for name := range options.Params {
		if slices.Contains(reserved, name) {
			panic(fmt.Sprintf("oidc: the login sets the %s parameter itself", name))
		}
	}
	issuer, err := issuerOf(r, provider)
	if err != nil {
		return web.Fail(err)
	}
	if err := issuer.configured(r); err != nil {
		return web.Fail(err)
	}
	metadata, err := issuer.Metadata(r)
	if err != nil {
		return web.Fail(err)
	}

	login := pendingLogin{
		CallbackURL: callbackURL(r, provider, issuer.config.RedirectURI),
		MaxAge:      int64(options.MaxAge.Round(time.Second) / time.Second),
	}
	if !options.Stateless {
		login.State = rand.Text()
		if !options.WithoutNonce && !issuer.config.SkipNonce {
			login.Nonce = rand.Text()
		}
	}
	if !options.WithoutPKCE {
		login.Verifier = rand.Text() + rand.Text()
	}
	pending := login.State != "" || login.Verifier != ""
	if pending && !r.HasSession() {
		panic("oidc: the login keeps its state, nonce, and PKCE verifier in the session, and the request has none: add the web middleware, or set Stateless and WithoutPKCE")
	}
	authorize, err := url.Parse(metadata.AuthorizationEndpoint)
	if err != nil {
		return web.Fail(issuer.error("the authorization endpoint is invalid: %v", err))
	}
	scopes := addScopes(issuer.config.scopes(), options.Scopes)

	// The endpoint may carry parameters of its own, which the login's join.
	query := authorize.Query()
	maps.Copy(query, options.Params)
	for name, value := range map[string]string{
		"client_id":     issuer.config.ClientID,
		"redirect_uri":  login.CallbackURL,
		"response_type": "code",
		"scope":         strings.Join(scopes, " "),
		"state":         login.State,
		"nonce":         login.Nonce,
	} {
		if value != "" {
			query.Set(name, value)
		}
	}
	if login.Verifier != "" {
		challenge := sha256.Sum256([]byte(login.Verifier))
		query.Set("code_challenge", base64.RawURLEncoding.EncodeToString(challenge[:]))
		query.Set("code_challenge_method", "S256")
	}
	if login.MaxAge > 0 {
		query.Set("max_age", strconv.FormatInt(login.MaxAge, 10))
	}
	authorize.RawQuery = query.Encode()

	if pending {
		r.Session().Put(pendingKey(provider), login)
	}

	return inertia.Location(authorize.String())
}

func callbackURL(r *web.Request, provider social.Provider, configured string) string {
	if configured != "" {
		return urls.To(r, configured)
	}

	return urls.To(r, "/auth/"+string(provider)+"/callback")
}

// Login is a completed login: the user's profile, and the verified ID token
// it came with.
type Login struct {
	// Profile is the user, as [User] returns it.
	Profile *social.Profile
	// IDToken is the ID token as the provider issued it, a signed JWT. Send
	// it back as the id_token_hint of a [LogoutWith] that runs in another
	// session than the login's, such as from a queued job.
	IDToken string
	// Claims are the ID token's claims alone, all verified, while
	// Profile.Raw also holds the user info endpoint's.
	Claims map[string]any
	// SID is the provider's session ID, the ID token's sid claim, which a
	// back-channel logout names. It's empty when the provider sends none.
	SID string
	// GivenName, FamilyName, and IDP are the given_name, family_name, and
	// idp claims.
	GivenName  string
	FamilyName string
	IDP        string
	// Role and Groups are the role and groups claims, each a list of
	// strings or a single one.
	Role   []string
	Groups []string
	// TokenResponse is the token endpoint's response, with id_token,
	// access_token, and any field the provider adds.
	TokenResponse map[string]any
}

// CallbackOptions customizes how [CallbackWith] completes a login.
type CallbackOptions struct {
	// Stateless completes a login that [Options.Stateless] started, without
	// checking a state or nonce. When the request has a session, the login's
	// PKCE verifier is still read from it.
	Stateless bool
	// IssuerValidator compares the iss claim of this login's tokens with
	// the expected issuer, instead of [ProviderConfig.IssuerValidator].
	IssuerValidator IssuerValidator
}

// User completes the login that [Redirect] started and returns the user's
// profile, as social.User does:
//
//   - ID is the user's sub, and Provider the provider's name.
//   - Name, Nickname (nickname, or else preferred_username), and Avatar
//     (picture) come from
//     the ID token's claims, updated with the user info endpoint's when the
//     ID token has no email address (see [ProviderConfig.UserInfo]) and its
//     sub matches.
//   - Email is the first of [ProviderConfig.EmailClaims] that holds one,
//     email unless set.
//   - EmailVerified is true only when Email came from the email claim and
//     the provider sends email_verified: true.
//   - Raw holds every claim, such as sid or a custom roles claim.
//   - Token holds the access and refresh tokens.
//
// Before it returns, User checks the callback's state against the session,
// exchanges the code with the PKCE verifier, and verifies the ID token: its
// signature against the provider's keys, its iss, aud, azp, exp, iat, nbf,
// nonce, at_hash, and, when [Options.MaxAge] was set, auth_time.
//
// User returns social.ErrDenied if the user cancelled at the provider,
// [ErrNoEmail] if the provider must and didn't send an email address,
// social.ErrInvalidState if the callback doesn't match a pending login in
// the session, social.ErrNotConfigured while the provider has no client ID,
// a [*social.ProviderError] if the provider fails or anything it returned
// fails a check, or an HTTP 404 error for an unknown provider. It panics if
// r has no session.
func User(r *web.Request, provider social.Provider) (*social.Profile, error) {
	return UserWith(r, provider, CallbackOptions{})
}

// UserWith completes a login like [User], with options.
func UserWith(r *web.Request, provider social.Provider, options CallbackOptions) (*social.Profile, error) {
	login, err := CallbackWith(r, provider, options)
	if err != nil {
		return nil, err
	}

	return login.Profile, nil
}

// Callback completes a login like [User], and also returns the verified ID
// token.
func Callback(r *web.Request, provider social.Provider) (*Login, error) {
	return CallbackWith(r, provider, CallbackOptions{})
}

// CallbackWith completes a login like [Callback], with options:
//
//	login, err := oidc.CallbackWith(r, "acme", oidc.CallbackOptions{IssuerValidator: myValidator})
func CallbackWith(r *web.Request, provider social.Provider, options CallbackOptions) (*Login, error) {
	issuer, err := issuerOf(r, provider)
	if err != nil {
		return nil, err
	}
	if err := issuer.configured(r); err != nil {
		return nil, err
	}
	metadata, err := issuer.Metadata(r)
	if err != nil {
		return nil, err
	}
	validator := issuerValidator(options.IssuerValidator, issuer.config.IssuerValidator)
	pending, code, err := issuer.callback(r, metadata, validator, options.Stateless)
	if err != nil {
		return nil, err
	}

	issued, err := issuer.exchange(r, metadata, pending, code)
	if err != nil {
		return nil, err
	}
	claims, err := issuer.verifyIDToken(r, metadata, issued, pending, validator)
	if err != nil {
		return nil, err
	}

	all := maps.Clone(claims)
	if issuer.config.consultsUserInfo(claims) && metadata.UserInfoEndpoint != "" {
		info, err := issuer.userInfo(r, metadata, issued.AccessToken, validator)
		if err != nil {
			return nil, err
		}
		if text(info, "sub") != text(claims, "sub") {
			return nil, issuer.error("the user info is for another user than the ID token")
		}
		mergeUserInfo(all, info)
	}

	now := date.Now(r)
	profile := issuer.config.profileOf(all)
	if issuer.config.RequireEmail && profile.Email == "" {
		return nil, ErrNoEmail
	}
	profile.Provider, profile.Token = provider, issued.token(now)
	login := &Login{
		Profile:       profile,
		IDToken:       issued.IDToken,
		Claims:        claims,
		SID:           text(claims, "sid"),
		GivenName:     text(all, "given_name"),
		FamilyName:    text(all, "family_name"),
		IDP:           text(all, "idp"),
		Role:          stringList(all, "role"),
		Groups:        stringList(all, "groups"),
		TokenResponse: issued.raw,
	}

	if mapLogin := issuer.config.MapLogin; mapLogin != nil {
		if err := mapLogin(login); err != nil {
			var webError *web.Error
			var providerError *social.ProviderError
			if errors.As(err, &webError) || errors.As(err, &providerError) {
				return nil, err
			}

			return nil, issuer.error("%v", err)
		}
	}

	if r.HasSession() {
		r.Session().Put(loginKey, sessionLogin{
			Provider: provider,
			// Back-channel logout names the user by sub, whatever the
			// profile's ID.
			Subject: text(claims, "sub"),
			SID:     login.SID,
			IDToken: login.IDToken,
			At:      now.Unix(),
		})
	}

	return login, nil
}

// callback checks the callback's state against the session's pending login,
// consumes the pending login once its state matches, and returns it with
// the callback's code.
func (i *Issuer) callback(r *web.Request, metadata *Metadata, validator IssuerValidator, stateless bool) (pendingLogin, string, error) {
	var login pendingLogin
	var ok bool
	if r.HasSession() {
		login, ok = r.Session().Value[pendingLogin](pendingKey(i.name))
	}
	query := r.URL.Query()
	switch {
	case stateless:
		// Neither state nor nonce is checked, so none must be.
		login.State, login.Nonce = "", ""
		if !ok {
			login.CallbackURL = callbackURL(r, i.name, i.config.RedirectURI)
		}
	case !ok || login.State == "" || subtle.ConstantTimeCompare([]byte(query.Get("state")), []byte(login.State)) != 1:
		return pendingLogin{}, "", social.ErrInvalidState
	}
	if ok {
		r.Session().Forget(pendingKey(i.name))
	}

	// RFC 9207: a callback naming another issuer came from a provider the
	// user was sent to by mistake, or by an attacker mixing providers up.
	switch iss, sent := query.Get("iss"), query.Has("iss"); {
	case sent && !validator.ValidIssuer(i.expectedIssuer(metadata), map[string]any{"iss": iss}):
		return pendingLogin{}, "", i.error("the callback names the issuer %q, not %q", iss, i.expectedIssuer(metadata))
	case !sent && metadata.AuthorizationResponseIssParameterSupported:
		return pendingLogin{}, "", i.error("the callback names no issuer, which the provider says it sends")
	}

	if reason := query.Get("error"); reason != "" {
		if reason == "access_denied" {
			return pendingLogin{}, "", social.ErrDenied
		}
		if description := query.Get("error_description"); description != "" {
			reason += ": " + description
		}

		return pendingLogin{}, "", i.error("the provider returned %s to the callback", reason)
	}
	code := query.Get("code")
	if code == "" {
		return pendingLogin{}, "", social.ErrInvalidState
	}

	return login, code, nil
}

// tokens is the token endpoint's response.
type tokens struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    any    `json:"expires_in"`
	Scope        string `json:"scope"`
	IDToken      string `json:"id_token"`
	// raw is the whole response.
	raw map[string]any
}

func (t *tokens) token(now time.Time) social.Token {
	token := social.Token{
		Access:  t.AccessToken,
		Refresh: t.RefreshToken,
		Scopes:  splitList(t.Scope),
	}
	var seconds int64
	switch expires := t.ExpiresIn.(type) {
	case float64:
		seconds = int64(expires)
	case string:
		// Some providers send a number in a string.
		seconds, _ = strconv.ParseInt(expires, 10, 64)
	}
	if seconds > 0 {
		token.ExpiresAt = now.Add(time.Duration(seconds) * time.Second)
	}

	return token
}

// exchange trades the callback's code for the provider's tokens.
func (i *Issuer) exchange(ctx context.Context, metadata *Metadata, login pendingLogin, code string) (*tokens, error) {
	form := url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {code},
		"redirect_uri": {login.CallbackURL},
	}
	if login.Verifier != "" {
		form.Set("code_verifier", login.Verifier)
	}
	status, body, err := i.postForm(ctx, metadata, metadata.TokenEndpoint, form)
	if err != nil {
		return nil, i.error("couldn't reach the token endpoint: %v", err)
	}
	if refusal := oauthError(body); refusal != "" {
		return nil, i.error("the provider refused the token exchange with HTTP %d and %s", status, refusal)
	}
	if status < 200 || status > 299 {
		return nil, i.error("the provider refused the token exchange with HTTP %d: %s", status, truncate(body))
	}

	var issued tokens
	if err := json.Unmarshal(body, &issued); err != nil || issued.AccessToken == "" || json.Unmarshal(body, &issued.raw) != nil {
		return nil, i.error("the token response is invalid: %s", truncate(body))
	}
	if issued.IDToken == "" {
		return nil, i.error("the token response has no ID token: ask for the openid scope")
	}

	return &issued, nil
}

// postForm posts form to endpoint with the client's credentials, as
// [ProviderConfig.TokenAuthMethod] or the provider's metadata says.
func (i *Issuer) postForm(ctx context.Context, metadata *Metadata, endpoint string, form url.Values) (int, []byte, error) {
	method := i.authMethod(metadata)
	switch method {
	case "client_secret_post":
		form.Set("client_id", i.config.ClientID)
		form.Set("client_secret", i.config.ClientSecret)
	case "none":
		form.Set("client_id", i.config.ClientID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if method == "client_secret_basic" {
		// RFC 6749 2.3.1: the ID and secret are form-encoded before they're
		// joined.
		req.SetBasicAuth(url.QueryEscape(i.config.ClientID), url.QueryEscape(i.config.ClientSecret))
	}
	status, _, body, err := i.send(req)

	return status, body, err
}

// authMethod returns how the client authenticates at the token endpoint.
func (i *Issuer) authMethod(metadata *Metadata) string {
	switch {
	case i.config.ClientSecret == "":
		return "none"
	case i.config.TokenAuthMethod != "":
		return i.config.TokenAuthMethod
	case len(metadata.TokenEndpointAuthMethodsSupported) == 0,
		slices.Contains(metadata.TokenEndpointAuthMethodsSupported, "client_secret_basic"):
		// Basic is the default when the provider names none (Discovery 3).
		return "client_secret_basic"
	case slices.Contains(metadata.TokenEndpointAuthMethodsSupported, "client_secret_post"):
		return "client_secret_post"
	}

	return "client_secret_basic"
}

// oauthError returns an OAuth error response's error and description, or ""
// when body isn't one.
func oauthError(body []byte) string {
	var refused struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	if json.Unmarshal(body, &refused) != nil || refused.Error == "" {
		return ""
	}
	if refused.Description != "" {
		return refused.Error + ": " + refused.Description
	}

	return refused.Error
}

// verifyIDToken checks the ID token as OpenID Connect Core 3.1.3.7 requires,
// and returns its claims.
func (i *Issuer) verifyIDToken(ctx context.Context, metadata *Metadata, issued *tokens, login pendingLogin, validator IssuerValidator) (map[string]any, error) {
	invalid := func(err error) error { return i.error("the ID token %v", err) }

	var token *jws
	var err error
	if i.config.SkipJWTVerification {
		// OpenID Connect Core 3.1.3.7 step 6: the token came straight from
		// the token endpoint over TLS, in answer to this login's code.
		token, err = decodeJWS(issued.IDToken)
	} else {
		token, err = i.verify(ctx, issued.IDToken, i.algorithms(metadata))
	}
	if err != nil {
		return nil, invalid(err)
	}
	claims := token.claims
	now := date.Now(ctx)
	check := claimsCheck{issuer: i.expectedIssuer(metadata), validator: validator, clientID: i.config.ClientID, now: now, leeway: i.config.ClockSkew, requireExp: true}
	if err := check.check(claims); err != nil {
		return nil, invalid(err)
	}
	if text(claims, "sub") == "" {
		return nil, invalid(errors.New("has no sub"))
	}
	if login.Nonce != "" && subtle.ConstantTimeCompare([]byte(text(claims, "nonce")), []byte(login.Nonce)) != 1 {
		return nil, invalid(errors.New("has another nonce than the login's"))
	}
	if login.MaxAge > 0 {
		authTime, ok := numericDate(claims, "auth_time")
		if !ok {
			return nil, invalid(errors.New("has no auth_time, though the login set a max_age"))
		}
		if authTime.Add(time.Duration(login.MaxAge)*time.Second + i.config.ClockSkew).Before(now) {
			return nil, invalid(errors.New("is for an authentication older than the login's max_age"))
		}
	}
	if err := checkTokenHash(claims, token.header.Alg, issued.AccessToken); err != nil {
		return nil, invalid(err)
	}

	return claims, nil
}

// userInfo fetches the user info endpoint's claims with the access token. A
// signed response (application/jwt) is verified like an ID token's
// signature, and its iss and aud checked when present (Core 5.3.2).
func (i *Issuer) userInfo(ctx context.Context, metadata *Metadata, accessToken string, validator IssuerValidator) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metadata.UserInfoEndpoint, nil)
	if err != nil {
		return nil, i.error("the user info endpoint is invalid: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json, application/jwt")
	status, header, body, err := i.send(req)
	if err != nil {
		return nil, i.error("couldn't reach the user info endpoint: %v", err)
	}
	if status < 200 || status > 299 {
		return nil, i.error("the user info endpoint answered with HTTP %d: %s", status, truncate(body))
	}

	var claims map[string]any
	if mediaType, _, _ := mime.ParseMediaType(header.Get("Content-Type")); mediaType == "application/jwt" {
		token, err := i.verify(ctx, strings.TrimSpace(string(body)), nil)
		if err != nil {
			return nil, i.error("the user info %v", err)
		}
		claims = token.claims
		if iss, ok := claims["iss"]; ok && !validator.ValidIssuer(i.expectedIssuer(metadata), claims) {
			return nil, i.error("the user info was issued by %v, not %q", iss, i.expectedIssuer(metadata))
		}
		if _, ok := claims["aud"]; ok && !slices.Contains(audiences(claims), i.config.ClientID) {
			return nil, i.error("the user info isn't meant for this application")
		}
	} else if err := json.Unmarshal(body, &claims); err != nil || claims == nil {
		return nil, i.error("the user info is invalid: %s", truncate(body))
	}
	if text(claims, "sub") == "" {
		return nil, i.error("the user info has no sub")
	}

	return claims, nil
}

// tokenClaims describe the ID token rather than the user. The user info
// endpoint never replaces them, since only the ID token's are verified.
var tokenClaims = []string{"iss", "sub", "aud", "azp", "exp", "iat", "nbf", "nonce", "auth_time", "sid", "at_hash", "c_hash", "acr", "amr", "jti"}

// mergeUserInfo adds the user info's claims to the ID token's, where
// they're fresher, keeping the token's own.
func mergeUserInfo(claims, info map[string]any) {
	for name, value := range info {
		if !slices.Contains(tokenClaims, name) {
			claims[name] = value
		}
	}
}

// consultsUserInfo reports whether a login whose ID token has claims
// consults the user info endpoint.
func (p ProviderConfig) consultsUserInfo(claims map[string]any) bool {
	switch p.UserInfo {
	case UserInfoAlways:
		return true
	case UserInfoNever:
		return false
	}
	email, _ := p.email(claims)

	return email == ""
}

// ErrNoEmail is the HTTP 403 error [User] returns when
// [ProviderConfig.RequireEmail] is set and the provider sent no email
// address.
var ErrNoEmail = &web.Error{Status: http.StatusForbidden, Message: "The provider didn't share your email address."}

// email returns the first of the provider's email claims that holds an
// acceptable email address, and that claim.
func (p ProviderConfig) email(claims map[string]any) (string, string) {
	names := p.EmailClaims
	if len(names) == 0 {
		names = []string{"email"}
	}
	for _, name := range names {
		value := text(claims, name)
		if value != "" && (p.AcceptEmail == nil || p.AcceptEmail(value)) {
			return value, name
		}
	}

	return "", ""
}

// profileOf maps the standard claims to a profile.
func (p ProviderConfig) profileOf(claims map[string]any) *social.Profile {
	email, claim := p.email(claims)
	// email_verified speaks only for the email claim.
	verified := claim == "email" && (claims["email_verified"] == true || claims["email_verified"] == "true")
	name := text(claims, "name")
	if name == "" {
		name = strings.TrimSpace(text(claims, "given_name") + " " + text(claims, "family_name"))
	}

	return &social.Profile{
		ID:            text(claims, "sub"),
		Name:          name,
		Nickname:      cmp.Or(text(claims, "nickname"), text(claims, "preferred_username")),
		Email:         email,
		EmailVerified: verified && email != "",
		Avatar:        text(claims, "picture"),
		Raw:           claims,
	}
}
