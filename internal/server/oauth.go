// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/gorilla/sessions"
	"github.com/markbates/goth"
	"github.com/openrundev/openrun/internal/passwd"
	"github.com/openrundev/openrun/internal/rbac"
	"github.com/openrundev/openrun/internal/system"
	"github.com/openrundev/openrun/internal/types"

	"github.com/markbates/goth/providers/amazon"
	"github.com/markbates/goth/providers/auth0"
	"github.com/markbates/goth/providers/azuread"
	"github.com/markbates/goth/providers/bitbucket"
	"github.com/markbates/goth/providers/digitalocean"
	"github.com/markbates/goth/providers/github"
	"github.com/markbates/goth/providers/gitlab"
	"github.com/markbates/goth/providers/google"
	"github.com/markbates/goth/providers/microsoftonline"
	"github.com/markbates/goth/providers/okta"
)

// OAuth and OIDC support using goth library. Standard OAuth flow, using
// KV-backed gorilla sessions so browser cookies only carry opaque session ids.
// Two unusual situations are handled:
// 1. The OAuth callback url is on domain a.com while the app is on b.com. The standard flow does not work since the callback api (on a.com) cannot
//  set cookies on b.com. This is handled by having a redirect api on b.com which sets the cookies
// 2. There could be multiple OpenRun server instances. The metadata database is used to save the session info after the user is authenticated.
//  This db entry is used in the redirect api to create the cookies, and then db entry is deleted.

// The flow is
// 1. At service startup, OAuthManager and all the providers are initialized
// 2. For apps using OAuth/OIDC, CheckAuth is called to check if the user is authenticated
// 3. CheckAuth verifies the session cookie to see if the user is authenticated. If yes, done
// 4. If the user is not authenticated, beginLogin function is called (on the app domain)
// 5. beginLogin creates a sessionid, a nonce and a login id. Saves entry in DB with sessionid as key and state map as value.
//    The state map includes the goth provider session (auth URL, OIDC nonce, PKCE verifier)
// 6. beginLogin sets the login cookie (named by the login id, holding the nonce). Calls the login API on the callback domain
// 7. Login API reads the state entry, sets the binding cookie on the callback domain and
//    redirects to the OAuth provider's login page, with sessionid in state
// 8. OAuth provider's login page redirects to the callback api on the callback domain, with sessionid in state
// 9. Callback api validates the sessionid and the binding cookie, completes the provider login, deletes that DB entry
//    and stores the state map with the user id and groups info under a new short-lived sessionid
//    (the pre-login sessionid is known to whoever started the flow)
// 10. Callback api redirects to the redirect API on the app domain, passing the new sessionid in the state parameter
// 11. redirect API validates the passed sessionid, nonce from DB statemap against nonce from the login cookie,
// 12. redirect stores the authenticated session, with the user id and groups info and deletes the DB entry
// 13. Redirects back to original app url, which will again call CheckAuth and find the authenticated cookie
//
// All the state of a pending login is keyed by that login (the state row and
// the two cookies, see login_cookie.go), never by the provider: a browser
// can have any number of logins in flight for one provider

const (
	PROVIDER_NAME_DELIMITER = "_"
	AUTH_KEY                = "authenticated"
	USER_KEY                = "user" // email/userid/nickname (for git email/nickname/userid)
	USER_ID_KEY             = "user_id"
	USER_EMAIL_KEY          = "email"
	USER_NICKNAME_KEY       = "nickname"
	PROVIDER_NAME_KEY       = "provider_name"
	GROUPS_KEY              = "groups"
	SESSION_INDEX_KEY       = "session_index"
	NONCE_KEY               = "nonce"
	REDIRECT_URL            = "redirect"
	REQUEST_ID_KEY          = "request_id" // SAML AuthnRequest ID, used to enforce InResponseTo
)

// preAuthSessionMaxAge (seconds) is the window a login handshake stays valid:
// the pre-auth nonce cookie and the keystore state row (the login page's state
// token, the OAuth/SAML relay state) both expire after it. It bounds how long a
// login page or IdP page can sit open before the submit is rejected as
// expired. One hour keeps that from being a nuisance while still keeping
// abandoned handshakes short-lived relative to the session lifetime: the state
// token is a random single-use key bound to the browser's nonce cookie, so a
// longer window does not widen the CSRF/fixation surface
const preAuthSessionMaxAge = 3600

// preAuthStateMaxAge is preAuthSessionMaxAge as a duration, for the keystore
// state row expiry
const preAuthStateMaxAge = preAuthSessionMaxAge * time.Second

// LOGIN_STATE_KEY holds the keystore key of the pre-login state of a login:
// in its completion row, and in the session the login created. It ties a
// duplicate callback of a completed login to the session of that login
const LOGIN_STATE_KEY = "login_state"

// completedLoginMaxAge is how long a duplicate of the callback of a
// completed login is sent back to the app (see completedLoginKey). The
// duplicate comes while the first navigation is still waiting for the app
// page, which can be an app that is starting
const completedLoginMaxAge = 5 * time.Minute

// OAuthManager manages the OAuth providers and their configurations (also OIDC)
type OAuthManager struct {
	*types.Logger
	config      *types.ServerConfig        // startup config: cookie store settings, initial providers
	getConfig   func() *types.ServerConfig // current (dynamic) config for per-request settings
	cookieStore sessions.Store
	db          KVStore
	// bindingKey keys the callback-domain binding cookie values, derived
	// from the session key in Setup
	bindingKey []byte

	// redirectHostAllowed gates the host of the post-login redirect at the
	// callback, see completionRedirectAllowed. Wired by NewServer
	redirectHostAllowed func(host string) bool
	// loginRate is the login start limiter shared with the other login
	// types, wired by NewServer
	loginRate *ipRateLimiter
	// providerStartRate applies the login start limit to the provider login
	// step, wired by NewServer
	providerStartRate *ipRateLimiter

	// providerMu guards providerConfigs, which is replaced when dynamic
	// config entries add/change/remove auth providers at runtime
	providerMu      sync.RWMutex
	providerConfigs map[string]*types.AuthConfig
	// providerCallbacks is the callback origin of the registered providers
	// whose entry sets its own callback_url; the others are on
	// security.callback_url
	providerCallbacks map[string]string
}

type OAuthAuthInfo struct {
	UserId      string
	Groups      []string
	UserSubject string
	UserEmail   string
}

func NewOAuthManager(logger *types.Logger, config *types.ServerConfig, db KVStore) *OAuthManager {
	return &OAuthManager{
		Logger:    logger,
		config:    config,
		getConfig: func() *types.ServerConfig { return config },
		db:        db,
	}
}

func genCookieName(provider string) string {
	return fmt.Sprintf("%s_%s", provider, types.OAUTH_SESSION_COOKIE)
}

func (s *OAuthManager) Setup(sessionKey []byte, sessionBlockKey []byte) error {
	cookieStore := NewKVSessionStore(s.db, sessionKey, sessionBlockKey)
	cookieStore.MaxAge(s.config.Security.SessionMaxAge)
	cookieStore.Options.Path = "/"
	cookieStore.Options.HttpOnly = true
	cookieStore.Options.Secure = s.config.Security.SessionHttpsOnly
	cookieStore.Options.SameSite = http.SameSiteLaxMode
	s.cookieStore = cookieStore

	s.bindingKey = bindingKeyFrom(sessionKey)

	// Static config errors fail server startup
	return s.registerProviders(s.config.Auth, s.config.Security.CallbackUrl, true)
}

// providerCallbackBase returns the origin the endpoints of one [auth.*] or
// [saml.*] entry are served on: the entry's callback_url when set, else the
// server-wide security.callback_url (already normalized at config load).
// The entry value is settable through a dynamic config update, so it is
// validated here: an http(s) origin without a path, query, fragment or
// credentials. A trailing slash is dropped, as for the server-wide value
func providerCallbackBase(entryUrl, serverUrl string) (string, error) {
	entryUrl = strings.TrimSuffix(strings.TrimSpace(entryUrl), "/")
	if entryUrl == "" {
		return serverUrl, nil
	}
	parsed, err := url.Parse(entryUrl)
	if err != nil {
		return "", fmt.Errorf("invalid callback_url %q: %w", entryUrl, err)
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" || parsed.Opaque != "" {
		return "", fmt.Errorf("invalid callback_url %q: expected an http(s) origin like https://login.example.com", entryUrl)
	}
	// The delimiters are checked on the string: an empty query or fragment
	// ("https://host?", "https://host#") parses to empty fields but would
	// stay in the origin and swallow the path appended to it
	if parsed.Path != "" || parsed.User != nil || strings.ContainsAny(entryUrl, "?#") {
		return "", fmt.Errorf("invalid callback_url %q: only the scheme, host and port can be set, not a path, query, fragment or credentials", entryUrl)
	}
	// Rebuilt from the parsed parts, so nothing but the origin is returned
	return parsed.Scheme + "://" + parsed.Host, nil
}

// maxStatePrefixLen bounds an entry's state_prefix: the state is sent in
// urls, and identity providers limit its length
const maxStatePrefixLen = 64

// providerRedirectURL returns the redirect URI sent to the identity provider
// for one [auth.*] entry: the entry's idp_redirect_url when set (a sign-in
// relay which forwards the browser to callbackUrl), else callbackUrl, the
// provider's own callback endpoint. The entry value is settable through a
// dynamic config update, so it is validated here: an https url (http for a
// loopback host only) without a query, fragment or credentials. The value
// is sent as it is written, the identity provider compares it exactly
func providerRedirectURL(idpRedirectUrl, callbackUrl string) (string, error) {
	idpRedirectUrl = strings.TrimSpace(idpRedirectUrl)
	if idpRedirectUrl == "" {
		return callbackUrl, nil
	}
	parsed, err := url.Parse(idpRedirectUrl)
	if err != nil {
		return "", fmt.Errorf("invalid idp_redirect_url %q: %w", idpRedirectUrl, err)
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" || parsed.Opaque != "" {
		return "", fmt.Errorf("invalid idp_redirect_url %q: expected an https url like https://login.example.com/callback", idpRedirectUrl)
	}
	if parsed.Scheme == "http" && !isLoopbackHost(parsed.Hostname()) {
		return "", fmt.Errorf("invalid idp_redirect_url %q: http is allowed for a loopback host only, use https", idpRedirectUrl)
	}
	// The delimiters are checked on the string, an empty query or fragment
	// parses to empty fields. The identity provider appends the code and
	// state as the query
	if parsed.User != nil || strings.ContainsAny(idpRedirectUrl, "?#") {
		return "", fmt.Errorf("invalid idp_redirect_url %q: a query, fragment or credentials cannot be set", idpRedirectUrl)
	}
	if strings.ContainsFunc(idpRedirectUrl, isSpaceOrControl) {
		return "", fmt.Errorf("invalid idp_redirect_url %q: contains white space or a control character", idpRedirectUrl)
	}
	return idpRedirectUrl, nil
}

// validateStatePrefix checks an entry's state_prefix: url-safe characters
// only, and a "." at the end. The state which follows it is base64url text,
// which has no ".", so the prefix always ends at the last "." of the state
func validateStatePrefix(prefix string) error {
	if prefix == "" {
		return nil
	}
	if len(prefix) > maxStatePrefixLen {
		return fmt.Errorf("invalid state_prefix %q: longer than %d characters", prefix, maxStatePrefixLen)
	}
	for _, c := range []byte(prefix) {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '.' && c != '_' && c != '-' {
			return fmt.Errorf("invalid state_prefix %q: only letters, digits, \".\", \"_\" and \"-\" can be used", prefix)
		}
	}
	if !strings.HasSuffix(prefix, ".") {
		return fmt.Errorf("invalid state_prefix %q: it has to end with \".\"", prefix)
	}
	return nil
}

// buildProvider creates the goth provider for one auth config entry, with
// its callback on the entry's callback_url, else on serverCallbackUrl (the
// security.callback_url)
func (s *OAuthManager) buildProvider(providerName string, auth types.AuthConfig, serverCallbackUrl string) (goth.Provider, error) {
	key := auth.Key
	secret := auth.Secret
	scopes := auth.Scopes

	if providerName == "" || key == "" {
		if providerName != "" && auth.ClientAuth != "" && auth.ClientAuth != oidcClientAuthSecret {
			// No secret is set with a client assertion
			return nil, fmt.Errorf("auth provider %s: key (the client id) must be set", providerName)
		}
		return nil, errAuthSecretRequired
	}

	callbackBase, err := providerCallbackBase(auth.CallbackUrl, serverCallbackUrl)
	if err != nil {
		return nil, fmt.Errorf("auth provider %s: %w", providerName, err)
	}

	// The callback endpoint of the provider on this server. It is what the
	// identity provider redirects to, unless the entry names a relay in
	// front of it (idp_redirect_url)
	callbackUrl, err := providerRedirectURL(auth.IdpRedirectUrl,
		callbackBase+types.INTERNAL_URL_PREFIX+"/auth/"+providerName+"/callback")
	if err != nil {
		return nil, fmt.Errorf("auth provider %s: %w", providerName, err)
	}
	if err := validateStatePrefix(auth.StatePrefix); err != nil {
		return nil, fmt.Errorf("auth provider %s: %w", providerName, err)
	}
	providerSplit := strings.SplitN(providerName, PROVIDER_NAME_DELIMITER, 2)
	providerType := providerSplit[0]

	// The secret is required unless an oidc entry authenticates to the
	// token endpoint with a client assertion (client_auth)
	assertion, err := newOIDCClientAssertion(providerType, auth)
	if err != nil {
		if errors.Is(err, errAuthSecretRequired) {
			return nil, err
		}
		return nil, fmt.Errorf("auth provider %s: %w", providerName, err)
	}

	if auth.TrustUnverifiedEmail && providerType != "oidc" {
		// The goth providers already trust an address without a claim
		// (emailVerifiedClaim), so the option would be silently meaningless
		return nil, fmt.Errorf("trust_unverified_email is supported for oidc providers only, not for %s", providerName)
	}
	if auth.IgnoreEmailVerifiedFalse && providerType != "oidc" {
		// The goth providers honor an explicit false with no way to opt out
		return nil, fmt.Errorf("ignore_email_verified_false is supported for oidc providers only, not for %s", providerName)
	}

	if auth.EmailClaim != "" {
		switch {
		case providerType != "oidc":
			// The named providers each have a fixed, known email source
			return nil, fmt.Errorf("email_claim is supported for oidc providers only, not for %s", providerName)
		case strings.ContainsFunc(auth.EmailClaim, isSpaceOrControl):
			// A typo like " upn " would name a claim no ID token carries,
			// and every login would silently fall back to the subject
			return nil, fmt.Errorf("auth provider %s: email_claim %q contains white space or a control character", providerName, auth.EmailClaim)
		case auth.EmailClaim == "email":
			// It would trust the email claim with no verification at all,
			// past an explicit false: the options for that claim are explicit
			return nil, fmt.Errorf("auth provider %s: email_claim cannot be \"email\", use trust_unverified_email to trust an email claim sent without a verification claim", providerName)
		case auth.TrustUnverifiedEmail || auth.IgnoreEmailVerifiedFalse:
			// Those decide on the email claim, which email_claim replaces
			return nil, fmt.Errorf("auth provider %s: email_claim cannot be combined with trust_unverified_email or ignore_email_verified_false, the email claim is not used when email_claim is set", providerName)
		}
	}

	if err := validateLogoutPrompt(providerType, auth.DiscoveryUrl, auth.LogoutPrompt); err != nil {
		return nil, fmt.Errorf("auth provider %s: %w", providerName, err)
	}

	var provider goth.Provider
	switch providerType {
	case "github":
		provider = github.New(key, secret, callbackUrl, scopes...)
	case "google": // google supports hosted domain option
		gp := google.New(key, secret, callbackUrl, scopes...)
		if auth.HostedDomain != "" {
			gp.SetHostedDomain(auth.HostedDomain)
		}
		provider = gp
	case "digitalocean":
		provider = digitalocean.New(key, secret, callbackUrl, scopes...)
	case "bitbucket":
		provider = bitbucket.New(key, secret, callbackUrl, scopes...)
	case "amazon":
		provider = amazon.New(key, secret, callbackUrl, scopes...)
	case "azuread": // azuread requires a resources array, setting nil for now
		provider = azuread.New(key, secret, callbackUrl, nil, scopes...)
	case "microsoftonline":
		provider = microsoftonline.New(key, secret, callbackUrl, scopes...)
	case "gitlab":
		provider = gitlab.New(key, secret, callbackUrl, scopes...)
	case "auth0": // auth0 requires a domain
		provider = auth0.New(key, secret, callbackUrl, auth.Domain, scopes...)
	case "okta": // okta requires an org url
		provider = okta.New(key, secret, auth.OrgUrl, callbackUrl, scopes...)
	case "oidc": // openidConnect requires a discovery url
		if auth.DiscoveryUrl == "" {
			return nil, fmt.Errorf("discovery_url is required for OIDC provider")
		}
		op, err := newOIDCProvider(key, secret, callbackUrl, auth.DiscoveryUrl, scopes, ssoAllowPrivateHosts(s.config), auth.TrustUnverifiedEmail, auth.IgnoreEmailVerifiedFalse, auth.EmailClaim, assertion)
		if err != nil {
			return nil, fmt.Errorf("failed to create OIDC provider: %w", err)
		}
		// At every startup and config reload, so the setting is not forgotten
		if auth.EmailClaim != "" {
			s.Warn().Str("provider", providerName).Str("email_claim", auth.EmailClaim).Msg(
				"provider takes the user's email identity from an ID token claim which carries no verification claim (email_claim): appropriate only for a single-tenant IdP whose admins own that attribute, and for an attribute which is unique to each user and is not reassigned")
		} else if auth.IgnoreEmailVerifiedFalse {
			s.Warn().Str("provider", providerName).Msg(
				"provider trusts the ID token email even when the identity provider marks it unverified (ignore_email_verified_false): appropriate for a single-tenant IdP only")
		} else if auth.TrustUnverifiedEmail {
			s.Warn().Str("provider", providerName).Msg(
				"provider trusts the ID token email without a verification claim (trust_unverified_email): appropriate for a single-tenant IdP only")
		}
		provider = op
	default:
		return nil, fmt.Errorf("unsupported auth provider: %s", providerName)
	}

	provider.SetName(providerName)
	return provider, nil
}

// registerProviders builds the goth providers for an auth config map and
// swaps them in as the full provider set. With failFast any bad entry is
// an error; otherwise a bad entry is logged and skipped. Persisted dynamic
// config loaded at startup can tolerate an unavailable provider.
func (s *OAuthManager) registerProviders(auth map[string]types.AuthConfig, callbackUrl string, failFast bool) error {
	publish, err := s.prepareProviders(auth, callbackUrl, failFast)
	if err != nil {
		return err
	}
	publish()
	return nil
}

// prepareProviders builds the provider set without changing registered
// auth. callbackUrl is the security.callback_url the providers call back
// to unless their entry sets its own callback_url (passed in: on a dynamic
// config change the new value is not yet the current config when the
// providers are rebuilt)
func (s *OAuthManager) prepareProviders(auth map[string]types.AuthConfig, callbackUrl string, failFast bool) (func(), error) {
	providerConfigs := make(map[string]*types.AuthConfig, len(auth))
	providerCallbacks := make(map[string]string, len(auth))
	providers := make([]goth.Provider, 0, len(auth))
	missingCallback := []string{}
	for providerName, authConfig := range auth {
		provider, err := s.buildProvider(providerName, authConfig, callbackUrl)
		if err != nil {
			if failFast {
				return nil, err
			}
			s.Error().Err(err).Msgf("error building oauth provider %s, provider disabled", providerName)
			continue
		}
		// Validated by buildProvider
		callbackBase, _ := providerCallbackBase(authConfig.CallbackUrl, callbackUrl)
		if callbackBase == "" {
			missingCallback = append(missingCallback, providerName)
		}
		providers = append(providers, provider)
		providerConfigs[providerName] = &authConfig
		if callbackBase != callbackUrl {
			providerCallbacks[providerName] = callbackBase
		}
	}

	if len(missingCallback) != 0 {
		slices.Sort(missingCallback)
		return nil, fmt.Errorf("security.callback_url must be set for enabling OAuth (or callback_url on each auth entry, missing on %s)",
			strings.Join(missingCallback, ", "))
	}

	return func() {
		s.providerMu.Lock()
		s.providerConfigs = providerConfigs
		s.providerCallbacks = providerCallbacks
		s.providerMu.Unlock()

		goth.ClearProviders()
		goth.UseProviders(providers...) // Register the providers with goth
	}, nil
}

// getProviderConfig returns the config for one registered provider, nil if
// the provider is not configured
func (s *OAuthManager) getProviderConfig(provider string) *types.AuthConfig {
	s.providerMu.RLock()
	defer s.providerMu.RUnlock()
	return s.providerConfigs[provider]
}

// statePrefix returns the state_prefix of one provider's entry, "" for none
func (s *OAuthManager) statePrefix(provider string) string {
	if providerConfig := s.getProviderConfig(provider); providerConfig != nil {
		return providerConfig.StatePrefix
	}
	return ""
}

// getProviderCallback returns the callback origin of one provider: its
// entry's callback_url, else security.callback_url. The login start has to
// be on the host the identity provider calls back to (the binding cookie
// is set there)
func (s *OAuthManager) getProviderCallback(provider string) string {
	s.providerMu.RLock()
	callback, ok := s.providerCallbacks[provider]
	s.providerMu.RUnlock()
	if ok {
		return callback
	}
	return s.getConfig().Security.CallbackUrl
}

func (s *OAuthManager) RegisterRoutes(csrfMiddleware *http.CrossOriginProtection, mux *chi.Mux) {
	mux.Get(types.INTERNAL_URL_PREFIX+"/auth/{provider}/login", s.providerLogin)

	mux.Get(types.INTERNAL_URL_PREFIX+"/auth/{provider}/callback", s.authCallback)

	mux.Get(types.INTERNAL_URL_PREFIX+"/auth/{provider}/redirect", s.redirect)

	mux.Method("POST", types.INTERNAL_URL_PREFIX+"/logout/{provider}", csrfMiddleware.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Set user as not authenticated in session
		providerName := chi.URLParam(r, "provider")
		cookieName := genCookieName(providerName)
		session, err := s.cookieStore.Get(r, cookieName)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		// Set user as unauthenticated in session
		wasSignedIn, _ := session.Values[AUTH_KEY].(bool)
		session.Values[AUTH_KEY] = false
		session.Options.MaxAge = -1
		if err := session.Save(r, w); err != nil {
			// Save deletes the server-side row before clearing the cookie; if it
			// fails the session is still valid, so do not report a clean logout.
			http.Error(w, "error clearing session: "+err.Error(), http.StatusInternalServerError)
			return
		}
		if wasSignedIn && s.logoutPrompt(providerName) != "" {
			setLogoutMarker(w, providerName, s.config.Security.SessionHttpsOnly)
		}
		http.Redirect(w, r, "/", http.StatusTemporaryRedirect)
	})))
}

func (s *OAuthManager) ValidateProviderName(provider string) bool {
	return s.getProviderConfig(provider) != nil
}

func (s *OAuthManager) ValidateAuthType(authType string) bool {
	authType = strings.TrimPrefix(authType, rbac.RBAC_AUTH_PREFIX)
	switch authType {
	case string(types.AppAuthnDefault), string(types.AppAuthnSystem), string(types.AppAuthnNone),
		string(types.AppAuthnBuiltin):
		// builtin is always a valid auth type: user entries can be added
		// dynamically after the app is created
		return true
	default:
		if authType == "cert" || strings.HasPrefix(authType, "cert_") {
			_, ok := s.getConfig().ClientAuth[authType]
			return ok
		}
		return s.ValidateProviderName(authType)
	}
}

func (s *OAuthManager) CheckAuth(w http.ResponseWriter, r *http.Request, appProvider string) (string, []string, error) {
	authInfo, err := s.CheckAuthInfo(w, r, appProvider)
	return authInfo.UserId, authInfo.Groups, err
}

// CheckAuthInfo checks the provider session for an app request; without a
// valid session the login flow is started, returning to the request URL
func (s *OAuthManager) CheckAuthInfo(w http.ResponseWriter, r *http.Request, appProvider string) (OAuthAuthInfo, error) {
	return s.checkAuthInfo(w, r, appProvider, system.GetRequestUrl(r, s.getConfig().Security.TrustedProxies))
}

// checkAuthInfo is CheckAuthInfo with an explicit post-login URL: the
// OAuth AS passes its config-built continue URL (oauth_federated.go), app
// requests pass the request URL (their host is validated by MatchApp)
func (s *OAuthManager) checkAuthInfo(w http.ResponseWriter, r *http.Request, appProvider, requestUrl string) (OAuthAuthInfo, error) {
	cookieName := genCookieName(appProvider)

	session, err := s.cookieStore.Get(r, cookieName)
	if err != nil {
		// An undecodable cookie, or one naming an expired or missing row:
		// the request is unauthenticated. The cookie is not cleared here
		// (a request which may not start a login must not change the
		// browser's cookies; the redirect of a completed login replaces
		// it)
		s.Warn().Err(err).Msg("failed to get session, starting login")
		s.startLogin(w, r, appProvider, requestUrl)
		return OAuthAuthInfo{}, nil
	}

	redirectCaller := false
	if auth, ok := session.Values[AUTH_KEY].(bool); !ok || !auth {
		s.Debug().Msg("no auth cookie, redirecting to login")
		redirectCaller = true
	}

	// Check if provider name matches the one in the session
	if providerName, ok := session.Values[PROVIDER_NAME_KEY].(string); !ok || providerName != appProvider {
		s.Warn().Msg("provider mismatch, redirecting to login")
		redirectCaller = true
	}

	if !redirectCaller && !sessionWithinAbsoluteLifetime(session, s.getConfig().Security.SessionAbsoluteMaxAge, time.Now()) {
		s.Debug().Msg("session past its absolute lifetime, redirecting to login")
		redirectCaller = true
	}

	if !redirectCaller && !sessionHostMatches(session, r) {
		s.Warn().Msg("session was issued for another host, redirecting to login")
		redirectCaller = true
	}

	if redirectCaller {
		// do the OAuth login flow
		s.startLogin(w, r, appProvider, requestUrl)
		return OAuthAuthInfo{}, nil
	}

	userId, ok := session.Values[USER_KEY].(string)
	if !ok || userId == "" {
		s.Warn().Msg("no user key in session")
		return OAuthAuthInfo{}, fmt.Errorf("no user key in session")
	}

	groups := make([]string, 0)
	if raw, ok := session.Values[GROUPS_KEY]; ok {
		if arr, ok := raw.([]string); ok {
			groups = arr
		} else if arr, ok := raw.([]any); ok {
			for _, v := range arr {
				if s, ok := v.(string); ok {
					groups = append(groups, s)
				}
			}
		}
	}

	userSubject, _ := sessionValueString(session, USER_ID_KEY)
	userEmail, _ := sessionValueString(session, USER_EMAIL_KEY)

	renewSession(s.Logger, w, r, session, s.getConfig().Security.SessionAbsoluteMaxAge) // sliding expiry

	return OAuthAuthInfo{
		UserId:      appProvider + ":" + userId,
		Groups:      groups,
		UserSubject: userSubject,
		UserEmail:   userEmail,
	}, nil
}

// startLogin starts the login flow for an app request without a usable
// session, when the request is one that may start a login (canStartLogin);
// any other request gets a 401 which changes nothing
func (s *OAuthManager) startLogin(w http.ResponseWriter, r *http.Request, providerName, redirectUrl string) {
	if !canStartLogin(r) {
		s.Debug().Msg("background request without a session, not starting login")
		denyLoginStart(w)
		return
	}
	s.beginLogin(w, r, providerName, redirectUrl)
}

// loginCookiePath is the path of the redirect endpoint of a provider, which
// the login cookies of its logins are scoped to
func oauthLoginCookiePath(providerName string) string {
	return types.INTERNAL_URL_PREFIX + "/auth/" + providerName + "/redirect"
}

// oauthBindingCookiePath is the path of the callback endpoint of a provider,
// which the binding cookies of its logins are scoped to
func oauthBindingCookiePath(providerName string) string {
	return types.INTERNAL_URL_PREFIX + "/auth/" + providerName + "/callback"
}

// beginLogin starts a login: it stores the state row of the login and sets
// its login cookie, then sends the browser to the provider login step on the
// callback domain. The provider session cookie is not read or written: a
// login start changes nothing another login (or an existing session of
// another tab) depends on
func (s *OAuthManager) beginLogin(w http.ResponseWriter, r *http.Request, providerName, redirectUrl string) {
	if !loginStartAllowed(s.loginRate, s.getConfig(), r) {
		tooManyLoginStarts(w)
		return
	}
	provider, err := goth.GetProvider(providerName)
	if err != nil {
		http.Error(w, fmt.Sprintf("provider %s not configured", providerName), http.StatusInternalServerError)
		return
	}
	sessionId, nonce, err := passwd.GenerateSessionNonce()
	if err != nil {
		http.Error(w, "error generating session nonce: "+err.Error(), http.StatusInternalServerError)
		return
	}
	loginID, err := newLoginID()
	if err != nil {
		http.Error(w, "error generating login id: "+err.Error(), http.StatusInternalServerError)
		return
	}
	sessionId = types.OAUTH_SESSION_KV_PREFIX + sessionId
	// The state is the session id, encoded in base64, after the routing
	// prefix of the provider if its entry sets one (state_prefix)
	state := s.statePrefix(providerName) + base64.URLEncoding.EncodeToString([]byte(sessionId))

	// The provider session (the auth URL with the state, and for OIDC the
	// nonce and PKCE verifier) is created here and kept in the state row, so
	// the provider login step is a read: reloading it sends the same request
	// to the provider, and the callback finds the session of its own login
	// by state. BeginAuth only builds the URL, it does not call the provider
	providerSession, err := provider.BeginAuth(state)
	if err != nil {
		s.Error().Err(err).Str("provider", providerName).Msg("error starting provider login")
		http.Error(w, "error starting provider login", http.StatusInternalServerError)
		return
	}

	stateMap := make(map[string]any)
	stateMap[AUTH_KEY] = false
	stateMap[PROVIDER_NAME_KEY] = providerName
	stateMap[REDIRECT_URL] = redirectUrl
	stateMap[NONCE_KEY] = nonce
	stateMap[LOGIN_ID_KEY] = loginID
	stateMap[PROVIDER_SESSION_KEY] = providerSession.Marshal()
	// The first login after a sign-out in this browser asks the provider
	// for a screen, see logout_prompt.go
	signedOut := hasLogoutMarker(r, providerName)
	if signedOut {
		if prompt := s.logoutPrompt(providerName); prompt != "" {
			stateMap[LOGIN_PROMPT_KEY] = prompt
		}
	}

	// Store the state map in the database with the session id as the key
	expireAt := time.Now().Add(preAuthStateMaxAge)
	err = s.db.StoreKV(r.Context(), sessionId, stateMap, &expireAt)
	if err != nil {
		http.Error(w, "error storing state: "+err.Error(), http.StatusInternalServerError)
		return
	}

	// The login cookie with the nonce (this is on the app domain, not the callback domain)
	cookieName, _ := loginCookieName(loginID)
	setPerLoginCookie(w, cookieName, nonce, oauthLoginCookiePath(providerName), s.config.Security.SessionHttpsOnly)
	// The marker is used up by the login it starts, not by a completed one:
	// if the provider refuses the prompt (it then shows an error page of its
	// own and never returns here), the next login is a plain one
	if signedOut {
		clearLogoutMarker(w, providerName, s.config.Security.SessionHttpsOnly)
	}

	authUrl := fmt.Sprintf("%s%s/auth/%s/login?state=%s", s.getProviderCallback(providerName), types.INTERNAL_URL_PREFIX, providerName, state)

	if r.Header.Get("HX-Request") == "true" {
		w.Header().Set("HX-Redirect", authUrl)
	} else {
		http.Redirect(w, r, authUrl, http.StatusFound)
	}
}

// logoutPrompt returns the prompt parameter for the first login with the
// provider after a sign-out, "" for none
func (s *OAuthManager) logoutPrompt(providerName string) string {
	providerConfig := s.getProviderConfig(providerName)
	if providerConfig == nil {
		return ""
	}
	providerType, _, _ := strings.Cut(providerName, PROVIDER_NAME_DELIMITER)
	return logoutPromptFor(providerType, providerConfig.DiscoveryUrl, providerConfig.LogoutPrompt)
}

// pendingLoginState returns the pre-login entry (stored by beginLogin, not
// yet authenticated) the state names for the request's provider
func (s *OAuthManager) pendingLoginState(r *http.Request, state string) (string, map[string]any, bool) {
	sessionId, ok := s.loginStateKey(chi.URLParam(r, "provider"), state)
	if !ok {
		return "", nil, false
	}
	stateMap, err := s.db.FetchKV(r.Context(), sessionId)
	if err != nil {
		return "", nil, false
	}
	auth, ok := stateValueBool(stateMap, AUTH_KEY)
	provider, _ := stateValueString(stateMap, PROVIDER_NAME_KEY)
	if !ok || auth || provider != chi.URLParam(r, "provider") {
		return "", nil, false
	}
	return sessionId, stateMap, true
}

// loginStateKey returns the keystore key a state of the provider names,
// false for a state this server did not issue for it
func (s *OAuthManager) loginStateKey(providerName, state string) (string, bool) {
	// The routing prefix of the provider (state_prefix) is not part of the
	// key. A state without the configured prefix is unknown; one with a
	// prefix for a provider which has none fails the decoding below
	if prefix := s.statePrefix(providerName); prefix != "" {
		var hasPrefix bool
		if state, hasPrefix = strings.CutPrefix(state, prefix); !hasPrefix {
			return "", false
		}
	}
	sessionId, err := base64.URLEncoding.DecodeString(state)
	// The state is a keystore key: only a pre-login row of this flow may be
	// read and consumed through it, never a row of another namespace
	if err != nil || !strings.HasPrefix(string(sessionId), types.OAUTH_SESSION_KV_PREFIX) {
		return "", false
	}
	return string(sessionId), true
}

// completedLoginKey is the keystore key of the marker of a completed login,
// for the key of its pre-login state. The callback leaves the marker when it
// completes a login, for completedLoginMaxAge.
//
// A browser can send the callback of one login twice: the provider's page
// stays on screen until the app page answers, and a second click there (or
// a script of the provider's page) navigates to the callback again, which
// cancels the first navigation. The login is completed by then, so the
// second callback finds no pending state. With the marker it is sent to the
// redirect endpoint on the app domain (completedLoginRedirect), which
// returns the browser to the page the login was started for
func completedLoginKey(sessionId string) string {
	return types.OAUTH_LOGIN_DONE_KV_PREFIX + strings.TrimPrefix(sessionId, types.OAUTH_SESSION_KV_PREFIX)
}

// refused logs why a step of a login was refused. The steps answer an
// anonymous caller with a 400 which says little, the reason is here
func (s *OAuthManager) refused(r *http.Request, providerName, step, reason string) {
	s.Info().Str("provider", providerName).Str("step", step).Str("reason", reason).
		Str("request_id", system.GetContextRequestId(r.Context())).Msg("login step refused")
}

// loginFlowFallback returns the root of the host of a post-login url which
// names a login endpoint of this server, "" for any other url. A login is
// started for an app page, never for one of these endpoints: returning to
// the callback would only replay a state which is used up
func loginFlowFallback(redirectUrl string) string {
	parsed, err := url.Parse(redirectUrl)
	if err != nil {
		return ""
	}
	cleaned := path.Clean("/" + parsed.Path)
	if !strings.HasPrefix(cleaned, types.INTERNAL_URL_PREFIX+"/auth/") && !strings.HasPrefix(cleaned, types.INTERNAL_URL_PREFIX+"/sso/") {
		return ""
	}
	return parsed.Scheme + "://" + parsed.Host + "/"
}

// returnToApp sends the browser of a completed login to the page the login
// was started for, and logs the path it is sent to
func (s *OAuthManager) returnToApp(w http.ResponseWriter, r *http.Request, providerName, step, target string) {
	// Only the path is logged: the query of the target can hold credentials
	// (the code and state of a callback url, a token of the app's own)
	logPath := func(rawUrl string) string {
		parsed, err := url.Parse(rawUrl)
		if err != nil {
			return ""
		}
		return truncateForLog(parsed.EscapedPath())
	}
	if fallback := loginFlowFallback(target); fallback != "" {
		s.Warn().Str("provider", providerName).Str("step", step).Str("redirect_path", logPath(target)).
			Str("request_id", system.GetContextRequestId(r.Context())).Msg("post-login redirect names a login endpoint, returning to the root of the app instead")
		target = fallback
	}
	locationPath := logPath(target)
	s.Info().Str("provider", providerName).Str("step", step).Str("location_path", locationPath).
		Str("request_id", system.GetContextRequestId(r.Context())).Msg("login completed, returning to the app")
	http.Redirect(w, r, target, http.StatusFound)
}

// providerLogin is the provider login step, on the callback domain: it sets
// the binding cookie of the login and redirects to the provider's login
// page. It only reads the state row of a pending login created by
// beginLogin, an unauthenticated caller cannot allocate anything through it.
// Reloading the url repeats the same redirect and cookie. The login start
// limit applies with its own budget, so a normal login (which also passed
// beginLogin) is not counted twice
func (s *OAuthManager) providerLogin(w http.ResponseWriter, r *http.Request) {
	if !loginStartAllowed(s.providerStartRate, s.getConfig(), r) {
		tooManyLoginStarts(w)
		return
	}
	providerName := chi.URLParam(r, "provider")
	state := r.URL.Query().Get("state")
	_, stateMap, ok := s.pendingLoginState(r, state)
	if !ok {
		loginRetryPage(w, http.StatusBadRequest, loginStateUnknownMessage, "")
		return
	}
	authUrl, err := providerAuthURL(providerName, stateMap)
	if err != nil {
		// A row without a provider session is a login started before an
		// upgrade, or the provider was removed since
		s.Warn().Err(err).Str("provider", providerName).Msg("no provider session for the login state")
		redirectUrl, _ := stateValueString(stateMap, REDIRECT_URL)
		loginRetryPage(w, http.StatusBadRequest, loginStateUnknownMessage, retryLinkWithoutQuery(redirectUrl, s.redirectHostAllowed))
		return
	}
	if prompt, ok := stateValueString(stateMap, LOGIN_PROMPT_KEY); ok {
		authUrl = withLoginPrompt(authUrl, prompt)
	}
	setPerLoginCookie(w, bindingCookieName(state), bindingCookieValue(s.bindingKey, providerName, state),
		oauthBindingCookiePath(providerName), s.config.Security.SessionHttpsOnly)
	http.Redirect(w, r, authUrl, http.StatusTemporaryRedirect)
}

// providerAuthURL returns the provider login url of the provider session
// stored in a pre-login state row
func providerAuthURL(providerName string, stateMap map[string]any) (string, error) {
	provider, err := goth.GetProvider(providerName)
	if err != nil {
		return "", err
	}
	marshaled, ok := stateValueString(stateMap, PROVIDER_SESSION_KEY)
	if !ok || marshaled == "" {
		return "", errors.New("login state has no provider session")
	}
	providerSession, err := provider.UnmarshalSession(marshaled)
	if err != nil {
		return "", err
	}
	return providerSession.GetAuthURL()
}

// completeProviderAuth completes the provider login of a callback: the
// provider session stored for this login is authorized with the callback's
// parameters (the code exchange) and the user is fetched. The tokens stay in
// memory, they are not stored. A variable so tests can stand in for the
// identity provider
var completeProviderAuth = func(providerName, marshaledSession string, params url.Values) (goth.User, error) {
	provider, err := goth.GetProvider(providerName)
	if err != nil {
		return goth.User{}, err
	}
	if marshaledSession == "" {
		return goth.User{}, errors.New("login state has no provider session")
	}
	providerSession, err := provider.UnmarshalSession(marshaledSession)
	if err != nil {
		return goth.User{}, err
	}
	if _, err = providerSession.Authorize(provider, params); err != nil {
		return goth.User{}, err
	}
	return provider.FetchUser(providerSession)
}

// truncateForLog bounds a value an anonymous caller chose before it is logged
func truncateForLog(value string) string {
	const maxLen = 200
	if len(value) <= maxLen {
		return value
	}
	// Cut on a character boundary
	end := maxLen
	for end > 0 && !utf8.RuneStart(value[end]) {
		end--
	}
	return value[:end] + "..."
}

func (s *OAuthManager) authCallback(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	if state == "" {
		http.Error(w, "state is required", http.StatusBadRequest)
		return
	}
	providerName := chi.URLParam(r, "provider")

	// The login is looked up by its own state: a callback which fails (an
	// unknown, expired or already completed state, a wrong browser, an error
	// at the provider) touches nothing of another login in flight.
	//
	// A callback which fails gets a page instead of a bare error: the url
	// stays in the tab, the history and a restored session, and reloading it
	// can only fail again. The page links back to the app where it is known
	requestId := system.GetContextRequestId(r.Context())
	sessionId, stateMap, ok := s.pendingLoginState(r, state)
	if !ok {
		if s.replayedCallback(w, r, providerName, state) {
			return
		}
		loginRetryPage(w, http.StatusBadRequest, loginStateUnknownMessage, "")
		return
	}
	// The link of the retry pages is the app url without its query. The
	// binding cookie checked below shows that the caller went through the
	// provider login step with this state, which anyone holding the state
	// can do: it does not show that the caller is the browser which started
	// the login, only the login cookie on the app domain does. No caller of
	// this endpoint gets the parameters of the original request
	redirectUrl, _ := stateValueString(stateMap, REDIRECT_URL)
	retryUrl := retryLinkWithoutQuery(redirectUrl, s.redirectHostAllowed)

	// The callback completes only in a browser which went through the
	// provider login step for this state. The session is bound to the
	// browser which started the login by the redirect endpoint (the login
	// cookie); this check stops a callback url opened elsewhere before the
	// code is exchanged
	if !perLoginCookieMatches(r, bindingCookieName(state), bindingCookieValue(s.bindingKey, providerName, state)) {
		s.refused(r, providerName, "callback", "binding_cookie_missing")
		loginRetryPage(w, http.StatusBadRequest, loginStateOtherBrowserMessage, retryUrl)
		return
	}

	// An error response of the provider (the user denied the consent, the
	// provider's session ended): there is no code to exchange
	if providerError := r.URL.Query().Get("error"); providerError != "" && r.URL.Query().Get("code") == "" {
		s.Warn().Str("provider", providerName).Str("request_id", requestId).
			Str("error", truncateForLog(providerError)).
			Str("error_description", truncateForLog(r.URL.Query().Get("error_description"))).
			Msg("identity provider returned an error to the callback")
		loginRetryPage(w, http.StatusBadRequest, loginProviderDeniedMessage, retryUrl)
		return
	}

	marshaledSession, _ := stateValueString(stateMap, PROVIDER_SESSION_KEY)
	user, err := completeProviderAuth(providerName, marshaledSession, r.URL.Query())
	if err != nil {
		// The provider's error can echo its token endpoint response: logged,
		// not returned to the anonymous caller
		s.Warn().Err(err).Str("provider", providerName).Str("request_id", requestId).Msg("failed to complete user auth")
		loginRetryPage(w, http.StatusInternalServerError, loginProviderFailedMessage, retryUrl)
		return
	}

	providerConfig := s.getProviderConfig(providerName)
	if providerConfig == nil {
		http.Error(w, fmt.Sprintf("provider %s not configured", providerName), http.StatusInternalServerError)
		return
	}

	// Enforce the hosted-domain restriction whenever it is configured, not only
	// for the google provider. Providers that emit the "hd" claim (Google, or
	// OIDC in front of Google Workspace) are checked against it; for any other
	// provider the claim is absent, so a configured hosted_domain fails closed
	// instead of being silently ignored.
	if providerConfig.HostedDomain != "" {
		hostedDomain, _ := user.RawData["hd"].(string)
		if hostedDomain != providerConfig.HostedDomain {
			http.Error(w, fmt.Sprintf("user does not belong to the required hosted domain. Found %q, expected %q",
				hostedDomain, providerConfig.HostedDomain), http.StatusForbidden)
			return
		}
	}

	stateMap[USER_ID_KEY] = user.UserID
	stateMap[USER_NICKNAME_KEY] = user.NickName
	// Only trust the email as an identity when the IdP vouches for it:
	// otherwise a user on a permissive IdP could assert an arbitrary address
	// (e.g. someone else's) and match RBAC grants for it. The OIDC adapter
	// (oidc.go) applies the policy itself (per-source verdicts, xms_edov,
	// trust_unverified_email, ignore_email_verified_false, email_claim) and its Email is final: its merged raw claims
	// cannot be re-evaluated here, since a userinfo true overwrites an ID
	// token false in them. The goth providers are gated on the claim here.
	// An address that was dropped is logged with the adapter's reason: the
	// user is then identified by subject, which an operator with
	// email-keyed grants would otherwise only see as access denied
	emailDropped, _ := user.RawData[oidcEmailDroppedKey].(string)
	delete(user.RawData, oidcEmailDroppedKey)
	email := ""
	if azureEmail, isAzure := azureVerifiedEmail(providerName, user); isAzure {
		email = azureEmail
	} else if strings.HasPrefix(providerName, "oidc") || emailVerifiedClaim(user.RawData) {
		email = user.Email
	}
	if email != "" {
		stateMap[USER_EMAIL_KEY] = email
	} else if rawEmail, _ := user.RawData["email"].(string); rawEmail != "" || emailDropped != "" {
		event := s.Warn().Str("provider", providerName).Str("subject", user.UserID)
		switch emailDropped {
		case oidcEmailDroppedAbsent:
			event.Msg("the identity provider sent no email verification claim: the user is identified by subject, grants keyed by the email will not match. " +
				"For a single-tenant IdP set trust_unverified_email on the auth entry; for Microsoft Entra ID add the xms_edov optional claim to the app registration")
		case oidcEmailDroppedFalse:
			event.Msg("the identity provider marks the email as unverified: the user is identified by subject, grants keyed by the email will not match. " +
				"Fix the verification status at the identity provider (Keycloak: Trust Email on the federation provider; Cognito: the email_verified attribute mapping). " +
				"For a single-tenant IdP that marks every email unverified (Okta, for an Okta Integration Network app) set ignore_email_verified_false on the auth entry")
		case oidcEmailDroppedMalformed:
			event.Interface("email_verified", user.RawData["email_verified"]).Interface("xms_edov", user.RawData["xms_edov"]).Msg(
				"the identity provider sent an email verification claim that is neither true nor false: the user is identified by subject, grants keyed by the email will not match")
		case oidcEmailDroppedClaimAbsent:
			event.Str("email_claim", providerConfig.EmailClaim).Msg("the ID token does not carry the claim named by email_claim: the user is identified by subject, grants keyed by the email will not match. " +
				"Check that the identity provider adds the claim to the ID token (Microsoft Entra ID: the upn optional claim on the app registration)")
		case oidcEmailDroppedClaimInvalid:
			event.Str("email_claim", providerConfig.EmailClaim).Msg("the value of the claim named by email_claim is not an address (a guest #EXT# principal name, or a value which is not one bare address): " +
				"the user is identified by subject, grants keyed by the email will not match")
		case oidcEmailDroppedEdov:
			event.Str("email_claim", providerConfig.EmailClaim).Msg("the identity provider sent xms_edov false (a guest account, or an email on a domain the tenant has not verified), so the claim named by email_claim is not used: " +
				"the user is identified by subject, grants keyed by the email will not match")
		case oidcEmailDroppedMismatch:
			event.Msg("the userinfo email differs from the ID token email and carries no verification claim of its own: the user is identified by subject, grants keyed by the email will not match")
		default:
			event.Msg("the identity provider's email claim is not marked verified: the user is identified by subject, grants keyed by the email will not match")
		}
	}

	lookupKeys := []string{USER_EMAIL_KEY, USER_ID_KEY, USER_NICKNAME_KEY}
	if strings.HasPrefix(providerName, "git") {
		// For git providers, prefer nickname over userid as it is more meaningful
		lookupKeys = []string{USER_EMAIL_KEY, USER_NICKNAME_KEY, USER_ID_KEY}
	}
	userId := ""
	for _, key := range lookupKeys {
		var ok bool
		userId, ok = stateMap[key].(string)
		if ok && userId != "" {
			break
		}
	}

	if userId == "" {
		s.Warn().Msg("user id could not be found")
		http.Error(w, errors.New("user id could not be found").Error(), http.StatusInternalServerError)
		return
	}

	// Get groups from user.RawData
	groups := make([]string, 0)
	if raw, ok := user.RawData["groups"]; ok {
		if arr, ok := raw.([]any); ok {
			for _, v := range arr {
				if s, ok := v.(string); ok {
					groups = append(groups, s)
				}
			}
		}
	}
	s.Trace().Str("user_id", user.UserID).Str("email", user.Email).Str("nickname", user.NickName).
		Str("provider_name", providerName).Msgf("authenticated user with groups %+v", groups)

	// Only a newly verified IdP login refreshes durable groups; reading an old
	// browser session must not extend the snapshot's freshness.
	verifiedEmail, _ := stateMap[USER_EMAIL_KEY].(string) // set above only when the IdP did not mark it unverified
	if err := observeFederatedIdentity(r.Context(), s.db, providerName, user.UserID, userId, verifiedEmail, groups); err != nil {
		s.Error().Err(err).Msg("error recording authenticated identity")
		http.Error(w, "error recording authenticated identity", http.StatusInternalServerError)
		return
	}

	// A row without a usable redirect url has no app to link back to
	// (retryUrl is empty for it)
	redirectUrl, ok = stateValueString(stateMap, REDIRECT_URL)
	if !ok {
		loginRetryPage(w, http.StatusBadRequest, "error matching session state", retryUrl)
		return
	}
	redirectParsed, err := url.Parse(redirectUrl)
	if err != nil {
		http.Error(w, "error parsing relay: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if !completionRedirectAllowed(redirectParsed, s.redirectHostAllowed) {
		s.Warn().Str("redirect", redirectUrl).Msg("login redirect names a host this server does not serve")
		loginRetryPage(w, http.StatusBadRequest, "error matching session state, redirect host not served", retryUrl)
		return
	}

	// Mark the state authenticated under a NEW key. The pre-login state token
	// is visible to whoever initiated the flow (it is in the login URL that
	// beginLogin redirects to), so it must not stay valid once the IdP has
	// vouched for a user: an attacker could start a login (keeping the
	// app-domain nonce cookie), hand the login URL to a victim and, after the
	// victim authenticates, call redirect with the known state to mint a
	// session under the victim's identity. The fresh completion token is only
	// ever sent to the browser that completed the IdP step, and redirect
	// additionally requires the nonce cookie of the browser that initiated the
	// flow - in the legitimate flow the same browser holds both. Consuming the
	// old key first is the atomic gate: a replayed or concurrent callback for
	// the same state cannot mint a second completion token
	completeId, err := s.rotateLoginState(r, sessionId, stateMap, userId, groups)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if completeId == "" {
		// A duplicate of the callback (a double submit at the provider, a
		// reload) which lost to the one that completed the login
		s.refused(r, providerName, "callback", "state_already_used")
		loginRetryPage(w, http.StatusBadRequest, loginAlreadyCompletedMessage, retryUrl)
		return
	}
	// The binding cookie of the (pre-login) state is done with
	clearPerLoginCookie(w, bindingCookieName(state), oauthBindingCookiePath(providerName), s.config.Security.SessionHttpsOnly)
	completeState := base64.URLEncoding.EncodeToString([]byte(completeId))

	// Redirect to the auth/redirect url on the original app domain, so that the required cookie can be set on the app domain
	redirectAppDomain := redirectParsed.Scheme + "://" + redirectParsed.Host + types.INTERNAL_URL_PREFIX + "/auth/" + providerName + "/redirect?state=" + completeState
	http.Redirect(w, r, redirectAppDomain, http.StatusFound)
}

// replayedCallback handles a callback whose state names no pending login.
// When the state is the one of a login this server completed a moment ago
// (completedLoginKey) the browser is sent to the redirect endpoint on the
// app domain, which returns it to the app, and true is returned. Otherwise
// the reason is logged and the caller answers
func (s *OAuthManager) replayedCallback(w http.ResponseWriter, r *http.Request, providerName, state string) bool {
	sessionId, ok := s.loginStateKey(providerName, state)
	if !ok {
		s.refused(r, providerName, "callback", "state_invalid")
		return false
	}
	done, err := s.db.FetchKV(r.Context(), completedLoginKey(sessionId))
	if err != nil {
		// Never issued, expired, issued for another provider, or completed
		// longer ago than completedLoginMaxAge
		s.refused(r, providerName, "callback", "state_unknown")
		return false
	}
	redirectUrl, _ := stateValueString(done, REDIRECT_URL)
	redirectParsed, err := url.Parse(redirectUrl)
	if provider, _ := stateValueString(done, PROVIDER_NAME_KEY); provider != providerName {
		s.refused(r, providerName, "callback", "provider_mismatch")
		return false
	}
	if err != nil || !completionRedirectAllowed(redirectParsed, s.redirectHostAllowed) {
		s.refused(r, providerName, "callback", "redirect_host_not_served")
		return false
	}
	s.Info().Str("provider", providerName).Str("request_id", system.GetContextRequestId(r.Context())).
		Msg("duplicate callback of a completed login, returning the browser to the app")
	// The state is used up and names nothing but the marker by now. The
	// redirect endpoint decides on the app domain, where the cookies of the
	// login are, what this browser gets
	http.Redirect(w, r, redirectParsed.Scheme+"://"+redirectParsed.Host+oauthLoginCookiePath(providerName)+
		"?done="+url.QueryEscape(state), http.StatusFound)
	return true
}

// completedLoginRedirect is the redirect endpoint for a duplicate callback
// of a completed login (replayedCallback): it returns the browser to the
// page the login was started for. No session is minted here. The browser of
// the login is known by the session the login created, or by its login
// cookie when the response which set the session never reached it (the page
// then starts a new login); any other caller holding the state gets the
// page without the parameters of the original request, like the link of the
// callback's retry pages. The marker is used once, so a browser which keeps
// replaying the callback cannot loop
func (s *OAuthManager) completedLoginRedirect(w http.ResponseWriter, r *http.Request, providerName, state string) {
	const step = "redirect_completed"
	sessionId, ok := s.loginStateKey(providerName, state)
	if !ok {
		s.refused(r, providerName, step, "state_invalid")
		loginRetryPage(w, http.StatusBadRequest, loginStateUnknownMessage, "")
		return
	}
	done, err := s.db.FetchKV(r.Context(), completedLoginKey(sessionId))
	if err != nil {
		s.refused(r, providerName, step, "state_unknown")
		loginRetryPage(w, http.StatusBadRequest, loginStateUnknownMessage, "")
		return
	}
	redirectUrl, _ := stateValueString(done, REDIRECT_URL)
	if provider, _ := stateValueString(done, PROVIDER_NAME_KEY); provider != providerName {
		s.refused(r, providerName, step, "provider_mismatch")
		loginRetryPage(w, http.StatusBadRequest, loginStateUnknownMessage, "")
		return
	}
	// Empty when the host is not one this server serves (a domain removed
	// since the login): no browser is sent there, whatever it holds
	target := retryLinkWithoutQuery(redirectUrl, s.redirectHostAllowed)
	if target != "" {
		if _, loginCookie := checkLoginCookie(r, done); loginCookie || s.sessionOfLogin(r, providerName, sessionId) {
			target = redirectUrl
		}
	}
	consumed, err := s.db.DeleteKVIfPresent(r.Context(), completedLoginKey(sessionId))
	if err != nil {
		http.Error(w, "error deleting state: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if !consumed || target == "" {
		reason := "state_already_used"
		if consumed {
			reason = "redirect_host_not_served"
		}
		s.refused(r, providerName, step, reason)
		loginRetryPage(w, http.StatusBadRequest, loginAlreadyCompletedMessage, target)
		return
	}
	s.returnToApp(w, r, providerName, step, target)
}

// sessionOfLogin reports whether the request carries the authenticated
// session which the login of the pre-login state key created
func (s *OAuthManager) sessionOfLogin(r *http.Request, providerName, sessionId string) bool {
	session, err := s.cookieStore.Get(r, genCookieName(providerName))
	if err != nil || session == nil {
		return false
	}
	auth, _ := session.Values[AUTH_KEY].(bool)
	provider, _ := session.Values[PROVIDER_NAME_KEY].(string)
	loginState, _ := session.Values[LOGIN_STATE_KEY].(string)
	return auth && provider == providerName && sessionHostMatches(session, r) &&
		subtle.ConstantTimeCompare([]byte(loginState), []byte(sessionId)) == 1
}

// completionRedirectAllowed reports whether a stored post-login redirect may
// be the destination of the completion token: an http(s) URL on a host this
// server serves. The redirect is recorded from a request URL when the login
// starts, so a Host header the initiator chose must not become the place
// the token (and with it the victim's session) is sent to. hostAllowed is
// the server's served-host check; nil (a manager built without a server, in
// tests) accepts any host
func completionRedirectAllowed(redirectParsed *url.URL, hostAllowed func(string) bool) bool {
	if (redirectParsed.Scheme != "http" && redirectParsed.Scheme != "https") || redirectParsed.Host == "" {
		return false
	}
	return hostAllowed == nil || hostAllowed(redirectParsed.Hostname())
}

// rotateLoginState atomically consumes the pre-login state entry and stores the
// authenticated state (user id and groups added) under a fresh random key with
// a short expiry, returning the new key. It returns "" with a nil error when
// the pre-login entry was already consumed (replayed or concurrent callback)
func (s *OAuthManager) rotateLoginState(r *http.Request, sessionId string, stateMap map[string]any, userId string, groups []string) (string, error) {
	consumed, err := s.db.DeleteKVIfPresent(r.Context(), sessionId)
	if err != nil {
		return "", fmt.Errorf("error updating state: %w", err)
	}
	if !consumed {
		return "", nil
	}
	completeKey, err := passwd.GenerateRandomKey(24)
	if err != nil {
		return "", fmt.Errorf("error generating state: %w", err)
	}
	completeId := types.OAUTH_SESSION_KV_PREFIX + base64.URLEncoding.EncodeToString(completeKey)
	// Left for a duplicate of this callback, see completedLoginKey. Without
	// it the duplicate gets the retry page, the login itself is not affected
	doneExpireAt := time.Now().Add(completedLoginMaxAge)
	if err := s.db.StoreKV(r.Context(), completedLoginKey(sessionId), map[string]any{
		PROVIDER_NAME_KEY: stateMap[PROVIDER_NAME_KEY],
		REDIRECT_URL:      stateMap[REDIRECT_URL],
		NONCE_KEY:         stateMap[NONCE_KEY],
		LOGIN_ID_KEY:      stateMap[LOGIN_ID_KEY],
	}, &doneExpireAt); err != nil {
		s.Warn().Err(err).Msg("error storing the completed login marker")
	}
	stateMap[AUTH_KEY] = true
	stateMap[USER_KEY] = userId
	stateMap[GROUPS_KEY] = groups
	stateMap[LOGIN_STATE_KEY] = sessionId
	// The provider session (PKCE verifier, OIDC nonce) is done with
	delete(stateMap, PROVIDER_SESSION_KEY)
	expireAt := time.Now().Add(completeTokenMaxAge)
	if err := s.db.StoreKV(r.Context(), completeId, stateMap, &expireAt); err != nil {
		return "", fmt.Errorf("error storing state: %w", err)
	}
	return completeId, nil
}

// emailVerifiedClaim reports whether the IdP's email claim can be trusted as an
// identity. The claim is absent for providers that do not emit it (e.g. GitHub,
// whose API emails are already verified), in which case we keep the prior
// behavior of trusting the email; it is only dropped when explicitly false.
// The OIDC adapter is stricter (oidcEmailVerified: absent is unverified) and
// applies its policy before the user reaches here, by leaving Email empty
func emailVerifiedClaim(raw map[string]any) bool {
	// OIDC userinfo/id_token: email_verified; Google's v2 userinfo
	// endpoint (the goth google provider): verified_email
	v, ok := raw["email_verified"]
	if !ok {
		v, ok = raw["verified_email"]
	}
	if !ok {
		return true
	}
	switch t := v.(type) {
	case bool:
		return t
	case string:
		return strings.EqualFold(t, "true")
	default:
		return false
	}
}

// azureVerifiedEmail returns the email identity for the azuread and
// microsoftonline providers, and false for any other provider. Both read the
// Graph "mail" attribute, which is free text set by the tenant admin and is
// not verified against domain ownership: with a multi-tenant app registration,
// a user of another tenant whose mail is set to an address of this
// organisation would otherwise log in as that address and match its grants.
// The userPrincipalName is bound to a domain the tenant has verified, so the
// email is taken from it when it is an address: a mail attribute that differs
// from it is not trusted. A guest (B2B) principal name (user_domain#EXT#@tenant)
// gives no email: its local part is free text, so the address it encodes is
// not verified either. Such a user is identified by the principal name
func azureVerifiedEmail(providerName string, user goth.User) (string, bool) {
	var upn string
	// Named instances (azuread_corp) are the same provider type, split the
	// way buildProvider does
	providerType, _, _ := strings.Cut(providerName, PROVIDER_NAME_DELIMITER)
	switch providerType {
	case "azuread":
		upn = user.UserID // the azuread provider reports the principal name as the user id
	case "microsoftonline":
		upn, _ = user.RawData["userPrincipalName"].(string)
	default:
		return "", false
	}
	return principalNameEmail(upn), true
}

// principalNameEmail returns the principal name when it is usable as an
// email identity, or "": a guest (B2B) name (user_domain#EXT#@tenant) and a
// value that is not an address give none
func principalNameEmail(upn string) string {
	if strings.Contains(strings.ToUpper(upn), "#EXT#") || !strings.Contains(upn, "@") {
		return ""
	}
	return upn
}

// redirect completes a login on the app domain: for the browser presenting
// the login cookie of the completion token's login, it stores the
// authenticated session and returns to the page the login was started for.
//
// A failed check changes no cookie and no row: this is a GET any site can
// navigate to, so it must not be able to log the user out or to cancel a
// login in flight
func (s *OAuthManager) redirect(w http.ResponseWriter, r *http.Request) {
	const step = "redirect"
	providerName := chi.URLParam(r, "provider")
	if done := r.URL.Query().Get("done"); done != "" {
		s.completedLoginRedirect(w, r, providerName, done)
		return
	}
	state := r.URL.Query().Get("state")
	if state == "" {
		http.Error(w, "state is required", http.StatusBadRequest)
		return
	}
	sessionIdBytes, err := base64.URLEncoding.DecodeString(state)
	if err != nil {
		s.refused(r, providerName, step, "state_invalid")
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	sessionId := string(sessionIdBytes)
	if !strings.HasPrefix(sessionId, types.OAUTH_SESSION_KV_PREFIX) {
		s.refused(r, providerName, step, "state_invalid")
		http.Error(w, "error matching session state", http.StatusBadRequest)
		return
	}

	// Get the state map, validate state, delete the entry from database, set the session values
	// in the cookie and then redirect to original url
	stateMap, err := s.db.FetchKV(r.Context(), sessionId)
	if err != nil {
		// Never issued, expired, or used by an earlier request
		s.refused(r, providerName, step, "state_unknown")
		loginRetryPage(w, http.StatusBadRequest, loginStateUnknownMessage, "")
		return
	}

	auth, ok := stateValueBool(stateMap, AUTH_KEY)
	if !ok || !auth {
		s.refused(r, providerName, step, "state_not_completed")
		http.Error(w, "error matching session, expected auth to be true", http.StatusBadRequest)
		return
	}
	stateProviderName, ok := stateValueString(stateMap, PROVIDER_NAME_KEY)
	if !ok || stateProviderName != providerName {
		s.refused(r, providerName, step, "provider_mismatch")
		http.Error(w, "error matching session state", http.StatusBadRequest)
		return
	}
	// The redirect url of the row was checked by the callback
	// (completionRedirectAllowed) before the completion token was issued
	redirectUrl, ok := stateValueString(stateMap, REDIRECT_URL)
	if !ok {
		s.refused(r, providerName, step, "state_incomplete")
		http.Error(w, "error matching session state", http.StatusBadRequest)
		return
	}
	userID, ok := stateValueString(stateMap, USER_KEY)
	if !ok {
		s.refused(r, providerName, step, "state_incomplete")
		http.Error(w, "error matching session state", http.StatusBadRequest)
		return
	}
	groups, ok := stateValueStringSlice(stateMap, GROUPS_KEY)
	if !ok {
		s.refused(r, providerName, step, "state_incomplete")
		http.Error(w, "error matching session state", http.StatusBadRequest)
		return
	}

	// The browser has to hold the login cookie of this login, with the nonce
	// of the row: the completion token alone does not mint a session
	loginCookie, ok := checkLoginCookie(r, stateMap)
	if !ok {
		s.refused(r, providerName, step, "login_cookie_missing")
		loginCookieMissing(w, redirectUrl, s.redirectHostAllowed)
		return
	}

	// Consume the single-use state entry only after the caller has proven (via the
	// login cookie) that it owns this login, so a leaked state token alone cannot
	// delete another user's in-flight login state.
	consumed, err := s.db.DeleteKVIfPresent(r.Context(), sessionId)
	if err != nil {
		http.Error(w, "error deleting state: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if !consumed {
		// The login cookie matched: this is the browser of the login
		s.refused(r, providerName, step, "state_already_used")
		loginRetryPage(w, http.StatusBadRequest, loginAlreadyCompletedMessage, redirectUrl)
		return
	}

	// The authenticated session is always a new one, with a new id
	session, ok := newAuthenticatedSession(w, r, s.cookieStore, s.db, genCookieName(providerName))
	if !ok {
		return
	}
	session.Values[AUTH_KEY] = true
	session.Values[USER_KEY] = userID
	session.Values[PROVIDER_NAME_KEY] = providerName
	session.Values[GROUPS_KEY] = groups
	if userSubject, ok := stateValueString(stateMap, USER_ID_KEY); ok {
		session.Values[USER_ID_KEY] = userSubject
	}
	if userEmail, ok := stateValueString(stateMap, USER_EMAIL_KEY); ok {
		session.Values[USER_EMAIL_KEY] = userEmail
	}
	if loginState, ok := stateValueString(stateMap, LOGIN_STATE_KEY); ok {
		session.Values[LOGIN_STATE_KEY] = loginState
	}
	markSessionLogin(session, s.getConfig().Security.SessionAbsoluteMaxAge, redirectUrl)
	if err = session.Save(r, w); err != nil {
		http.Error(w, "error saving session: "+err.Error(), http.StatusInternalServerError)
		return
	}
	clearPerLoginCookie(w, loginCookie, oauthLoginCookiePath(providerName), s.config.Security.SessionHttpsOnly)
	s.returnToApp(w, r, providerName, step, redirectUrl)
}
