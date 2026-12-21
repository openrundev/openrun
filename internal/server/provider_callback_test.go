// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/gorilla/sessions"
	"github.com/markbates/goth"
	"github.com/markbates/goth/providers/github"
	"github.com/openrundev/openrun/internal/testutil"
	"github.com/openrundev/openrun/internal/types"
)

func TestProviderCallbackBase(t *testing.T) {
	const server = "https://old.example.com"
	for _, tc := range []struct {
		entry, want string
	}{
		{"", server},
		{"   ", server},
		{"https://new.example.com", "https://new.example.com"},
		{" https://new.example.com/ ", "https://new.example.com"},
		{"https://new.example.com:25223", "https://new.example.com:25223"},
		{"http://localhost:25222", "http://localhost:25222"},
		{"https://[::1]:8443", "https://[::1]:8443"},
		{"HTTPS://new.example.com", "https://new.example.com"},
	} {
		got, err := providerCallbackBase(tc.entry, server)
		if err != nil || got != tc.want {
			t.Errorf("providerCallbackBase(%q) = %q, %v, want %q", tc.entry, got, err, tc.want)
		}
	}

	for _, invalid := range []string{
		"new.example.com",                  // no scheme
		"ftp://new.example.com",            // not http(s)
		"https://",                         // no host
		"https://:8443",                    // no host
		"https://new.example.com/base",     // path
		"https://new.example.com//",        // path after the trailing slash trim
		"https://new.example.com?x=1",      // query
		"https://new.example.com?",         // empty query
		"https://new.example.com#frag",     // fragment
		"https://new.example.com#",         // empty fragment
		"https://new.example.com/#",        // empty fragment after a slash
		"https://new.example.com?#",        // empty query and fragment
		"https://user:pw@new.example.com",  // credentials
		"https://new.example.com:notaport", // bad port
		"mailto:admin@example.com",         // opaque
	} {
		if got, err := providerCallbackBase(invalid, server); err == nil {
			t.Errorf("providerCallbackBase(%q) = %q, want an error", invalid, got)
		} else if !strings.Contains(err.Error(), "callback_url") {
			t.Errorf("providerCallbackBase(%q) error %q does not name callback_url", invalid, err)
		}
	}
}

func newProviderCallbackOAuthManager(config *types.ServerConfig) *OAuthManager {
	return NewOAuthManager(testutil.TestLogger(), config, NewInmemoryKVStore())
}

// An entry's callback_url moves that provider only: its redirect URI and the
// login start (where the binding cookie is set) are on the entry's
// origin, the other providers stay on security.callback_url
func TestOAuthPerProviderCallbackUrl(t *testing.T) {
	config := &types.ServerConfig{
		Security: types.SecurityConfig{CallbackUrl: "https://old.example.com", SessionMaxAge: 3600},
		Auth: map[string]types.AuthConfig{
			"github_stay": {Key: "k", Secret: "s"},
			"github_move": {Key: "k", Secret: "s", CallbackUrl: "https://new.example.com/"},
		},
	}
	manager := newProviderCallbackOAuthManager(config)
	testutil.AssertNoError(t, manager.Setup([]byte("test-session-key-32bytes-long!!!"), []byte("test-session-block-32bytes-key!!")))

	for name, origin := range map[string]string{
		"github_stay": "https://old.example.com",
		"github_move": "https://new.example.com",
	} {
		provider, err := goth.GetProvider(name)
		testutil.AssertNoError(t, err)
		testutil.AssertEqualsString(t, name+" redirect uri",
			origin+"/_openrun/auth/"+name+"/callback", provider.(*github.Provider).CallbackURL)

		w := httptest.NewRecorder()
		manager.beginLogin(w, httptest.NewRequest(http.MethodGet, "https://app.example.com/", nil), name, "https://app.example.com/")
		testutil.AssertEqualsInt(t, "status code", http.StatusFound, w.Code)
		location := w.Header().Get("Location")
		if !strings.HasPrefix(location, origin+"/_openrun/auth/"+name+"/login?state=") {
			t.Errorf("%s login start is %s, want it on %s", name, location, origin)
		}
	}

	// The dynamic update path: dropping the key moves the provider back
	publish, err := manager.prepareProviders(map[string]types.AuthConfig{
		"github_move": {Key: "k", Secret: "s"},
	}, "https://old.example.com", true)
	testutil.AssertNoError(t, err)
	publish()
	provider, err := goth.GetProvider("github_move")
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsString(t, "redirect uri after the key is dropped",
		"https://old.example.com/_openrun/auth/github_move/callback", provider.(*github.Provider).CallbackURL)
	testutil.AssertEqualsString(t, "login origin after the key is dropped",
		"https://old.example.com", manager.getProviderCallback("github_move"))
	if _, err := goth.GetProvider("github_stay"); err == nil {
		t.Error("github_stay should be gone after the provider set was replaced")
	}
}

func TestOAuthPerProviderCallbackUrlErrors(t *testing.T) {
	manager := newProviderCallbackOAuthManager(&types.ServerConfig{})

	// No security.callback_url: fine when every entry has its own
	publish, err := manager.prepareProviders(map[string]types.AuthConfig{
		"github_a": {Key: "k", Secret: "s", CallbackUrl: "https://a.example.com"},
		"github_b": {Key: "k", Secret: "s", CallbackUrl: "https://b.example.com"},
	}, "", true)
	testutil.AssertNoError(t, err)
	if publish == nil {
		t.Fatal("expected a publish function")
	}

	// ... and an error naming the entries without one, also when not failing fast
	for _, failFast := range []bool{true, false} {
		_, err = manager.prepareProviders(map[string]types.AuthConfig{
			"github_a": {Key: "k", Secret: "s", CallbackUrl: "https://a.example.com"},
			"github_c": {Key: "k", Secret: "s"},
			"github_b": {Key: "k", Secret: "s"},
		}, "", failFast)
		if err == nil || !strings.Contains(err.Error(), "security.callback_url must be set for enabling OAuth") ||
			!strings.Contains(err.Error(), "missing on github_b, github_c") {
			t.Errorf("failFast %v: unexpected error %v", failFast, err)
		}
	}

	// A malformed entry value is refused (a dynamic update fails fast)
	_, err = manager.prepareProviders(map[string]types.AuthConfig{
		"github_a": {Key: "k", Secret: "s", CallbackUrl: "https://a.example.com/login"},
	}, "https://old.example.com", true)
	if err == nil || !strings.Contains(err.Error(), "github_a") || !strings.Contains(err.Error(), "invalid callback_url") {
		t.Errorf("unexpected error %v", err)
	}

	// At startup the bad entry is disabled and the others are registered
	publish, err = manager.prepareProviders(map[string]types.AuthConfig{
		"github_a": {Key: "k", Secret: "s", CallbackUrl: "new.example.com"},
		"github_b": {Key: "k", Secret: "s"},
	}, "https://old.example.com", false)
	testutil.AssertNoError(t, err)
	publish()
	if manager.ValidateProviderName("github_a") || !manager.ValidateProviderName("github_b") {
		t.Error("expected github_a disabled and github_b registered")
	}
}

// For SAML the callback origin is the ACS and SLO location and the SP entity
// ID (audience): all three move with the entry's callback_url
func TestSAMLPerProviderCallbackUrl(t *testing.T) {
	idpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		w.Write([]byte(TestMetadataXML)) //nolint:errcheck
	}))
	defer idpServer.Close()

	config := &types.ServerConfig{
		Security: types.SecurityConfig{CallbackUrl: "https://old.example.com", SSOAllowPrivateHosts: true},
		SAML: map[string]types.SAMLConfig{
			"stay": {MetadataURL: idpServer.URL},
			"move": {MetadataURL: idpServer.URL, CallbackUrl: "https://new.example.com/"},
		},
	}
	cookieStore := sessions.NewCookieStore([]byte("test-key-12345678901234567890123456"))
	manager := NewSAMLManager(testutil.TestLogger(), config, cookieStore, NewInmemoryKVStore())
	testutil.AssertNoError(t, manager.Setup(context.Background()))

	for name, origin := range map[string]string{
		"saml_stay": "https://old.example.com",
		"saml_move": "https://new.example.com",
	} {
		sp := manager.getProvider(name)
		if sp == nil {
			t.Fatalf("provider %s not registered", name)
		}
		base := origin + "/_openrun/sso/" + name
		testutil.AssertEqualsString(t, name+" acs", base+"/acs", sp.AssertionConsumerServiceURL)
		testutil.AssertEqualsString(t, name+" slo", base+"/slo", sp.ServiceProviderSLOURL)
		testutil.AssertEqualsString(t, name+" entity id", base+"/metadata", sp.ServiceProviderIssuer)
		testutil.AssertEqualsString(t, name+" audience", base+"/metadata", sp.AudienceURI)
	}

	// No security.callback_url: fine when every entry has its own
	publish, err := manager.prepareProviders(context.Background(), map[string]types.SAMLConfig{
		"move": {MetadataURL: idpServer.URL, CallbackUrl: "https://new.example.com"},
	}, "", true)
	testutil.AssertNoError(t, err)
	publish()
	testutil.AssertEqualsString(t, "acs without a server wide value",
		"https://new.example.com/_openrun/sso/saml_move/acs", manager.getProvider("saml_move").AssertionConsumerServiceURL)

	// ... and an error naming the entries without one
	_, err = manager.prepareProviders(context.Background(), map[string]types.SAMLConfig{
		"move": {MetadataURL: idpServer.URL, CallbackUrl: "https://new.example.com"},
		"stay": {MetadataURL: idpServer.URL},
	}, "", true)
	if err == nil || !strings.Contains(err.Error(), "security.callback_url must be set for enabling SAML") ||
		!strings.Contains(err.Error(), "missing on stay") {
		t.Errorf("unexpected error %v", err)
	}

	// A malformed entry value is refused before the metadata is fetched
	_, err = manager.prepareProviders(context.Background(), map[string]types.SAMLConfig{
		"move": {MetadataURL: "https://idp.invalid/metadata", CallbackUrl: "https://new.example.com/sso"},
	}, "https://old.example.com", true)
	if err == nil || !strings.Contains(err.Error(), "saml_move") || !strings.Contains(err.Error(), "invalid callback_url") {
		t.Errorf("unexpected error %v", err)
	}
}

// The host of an entry's callback_url is served and can get a certificate,
// like the host of security.callback_url
func TestCertDomainAllowedProviderCallback(t *testing.T) {
	config := &types.ServerConfig{}
	config.System.DefaultDomain = "example.com"
	config.Security.CallbackUrl = "https://old.example.com"
	config.Auth = map[string]types.AuthConfig{
		"oidc_a":   {Key: "k", Secret: "s", CallbackUrl: "https://login-a.example.com:25223/"},
		"oidc_b":   {Key: "k", Secret: "s"},
		"oidc_bad": {Key: "k", Secret: "s", CallbackUrl: "https://bad.example.com/path"},
	}
	config.SAML = map[string]types.SAMLConfig{
		"c": {CallbackUrl: "https://login-c.example.com"},
	}
	s := &Server{staticConfig: config}
	s.apps = &AppStore{allDomains: map[string]bool{}}

	for name, want := range map[string]bool{
		"old.example.com":     true,
		"login-a.example.com": true,
		"LOGIN-C.example.com": true,
		"bad.example.com":     false, // the entry is invalid, its provider is not registered
		"login-b.example.com": false,
	} {
		got, err := s.certDomainAllowed(name)
		testutil.AssertNoError(t, err)
		if got != want {
			t.Errorf("certDomainAllowed(%q) = %v, want %v", name, got, want)
		}
		if got := s.servedHost(name); got != want {
			t.Errorf("servedHost(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestProviderRedirectURL(t *testing.T) {
	const callback = "https://run.example.com/_openrun/auth/oidc_acme/callback"
	for _, tc := range []struct {
		entry, want string
	}{
		{"", callback},
		{"   ", callback},
		{"https://login.example.com/callback", "https://login.example.com/callback"},
		{" https://login.example.com/callback ", "https://login.example.com/callback"},
		{"https://login.example.com", "https://login.example.com"},
		{"https://login.example.com/", "https://login.example.com/"}, // sent as written
		{"https://login.example.com:8443/a/b", "https://login.example.com:8443/a/b"},
		{"http://localhost:8080/callback", "http://localhost:8080/callback"},
		{"http://127.0.0.1:8080/callback", "http://127.0.0.1:8080/callback"},
		{"http://[::1]:8080/callback", "http://[::1]:8080/callback"},
	} {
		got, err := providerRedirectURL(tc.entry, callback)
		if err != nil || got != tc.want {
			t.Errorf("providerRedirectURL(%q) = %q, %v, want %q", tc.entry, got, err, tc.want)
		}
	}

	for _, invalid := range []string{
		"login.example.com/callback",            // no scheme
		"ftp://login.example.com/callback",      // not http(s)
		"https://",                              // no host
		"http://login.example.com/callback",     // http for a host which is not loopback
		"http://localhost.example.com/callback", // not loopback
		"https://login.example.com/callback?x=1",
		"https://login.example.com/callback?",
		"https://login.example.com/callback#frag",
		"https://login.example.com/callback#",
		"https://user:pw@login.example.com/callback",
		"https://login.example.com/call back",
		"mailto:admin@example.com",
	} {
		if got, err := providerRedirectURL(invalid, callback); err == nil {
			t.Errorf("providerRedirectURL(%q) = %q, want an error", invalid, got)
		} else if !strings.Contains(err.Error(), "idp_redirect_url") {
			t.Errorf("providerRedirectURL(%q) error %q does not name idp_redirect_url", invalid, err)
		}
	}
}

func TestValidateStatePrefix(t *testing.T) {
	for _, valid := range []string{"", ".", "prod.", "prod-1.oidc_acme.", strings.Repeat("a", maxStatePrefixLen-1) + "."} {
		if err := validateStatePrefix(valid); err != nil {
			t.Errorf("validateStatePrefix(%q) = %v, want no error", valid, err)
		}
	}
	for _, invalid := range []string{
		"prod",   // no "." at the end
		"prod.x", // no "." at the end
		"prod .", "prod=.", "prod/.", "prod+.", "prod%2e.", "prod~.", "pröd.", " prod.",
		strings.Repeat("a", maxStatePrefixLen) + ".",
	} {
		if err := validateStatePrefix(invalid); err == nil {
			t.Errorf("validateStatePrefix(%q) = nil, want an error", invalid)
		} else if !strings.Contains(err.Error(), "state_prefix") {
			t.Errorf("validateStatePrefix(%q) error %q does not name state_prefix", invalid, err)
		}
	}
}

// relayLoginState starts a login with the provider and returns the state of
// its login start url
func relayLoginState(t *testing.T, manager *OAuthManager, name string) string {
	t.Helper()
	w := httptest.NewRecorder()
	manager.beginLogin(w, httptest.NewRequest(http.MethodGet, "https://app.example.com/", nil), name, "https://app.example.com/")
	testutil.AssertEqualsInt(t, "status code", http.StatusFound, w.Code)
	location, err := url.Parse(w.Header().Get("Location"))
	testutil.AssertNoError(t, err)
	if want := "/_openrun/auth/" + name + "/login"; location.Host != "run.example.com" || location.Path != want {
		t.Fatalf("%s login start is %s, want it on run.example.com%s", name, location, want)
	}
	return location.Query().Get("state")
}

// providerRequest is a request to an endpoint of the provider, with the
// provider url parameter set as the router does
func providerRequest(name, target string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, target, nil)
	routeCtx := chi.NewRouteContext()
	routeCtx.URLParams.Add("provider", name)
	return r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, routeCtx))
}

// An entry's idp_redirect_url replaces the redirect URI sent to the identity
// provider only: the login step and the callback stay on the callback
// origin. Its state_prefix is in front of the state everywhere outside the
// server, and a state without it is unknown. Entries without the keys are
// unchanged
func TestOAuthIdpRedirectUrlAndStatePrefix(t *testing.T) {
	const relay = "https://login.example.com/callback"
	const prefix = "prod.github_relay."
	config := &types.ServerConfig{
		Security: types.SecurityConfig{CallbackUrl: "https://run.example.com", SessionMaxAge: 3600},
		Auth: map[string]types.AuthConfig{
			"github_plain": {Key: "k", Secret: "s"},
			"github_relay": {Key: "k", Secret: "s", IdpRedirectUrl: relay, StatePrefix: prefix},
		},
	}
	manager := newProviderCallbackOAuthManager(config)
	testutil.AssertNoError(t, manager.Setup([]byte("test-session-key-32bytes-long!!!"), []byte("test-session-block-32bytes-key!!")))

	plain, err := goth.GetProvider("github_plain")
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsString(t, "plain redirect uri",
		"https://run.example.com/_openrun/auth/github_plain/callback", plain.(*github.Provider).CallbackURL)
	relayed, err := goth.GetProvider("github_relay")
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsString(t, "relay redirect uri", relay, relayed.(*github.Provider).CallbackURL)
	// The relay host is not one this server serves or gets a certificate for
	config.System.DefaultDomain = "example.com"
	server := &Server{staticConfig: config}
	server.apps = &AppStore{allDomains: map[string]bool{}}
	allowed, err := server.certDomainAllowed("login.example.com")
	testutil.AssertNoError(t, err)
	if allowed || server.servedHost("login.example.com") {
		t.Error("the idp_redirect_url host is served or accepted for certificates")
	}

	// No prefix: the state is the encoded session id, as before
	plainState := relayLoginState(t, manager, "github_plain")
	decoded, err := base64.URLEncoding.DecodeString(plainState)
	if err != nil || !strings.HasPrefix(string(decoded), types.OAUTH_SESSION_KV_PREFIX) {
		t.Fatalf("state of a provider without state_prefix is %q", plainState)
	}
	if _, _, ok := manager.pendingLoginState(providerRequest("github_plain", "/"), plainState); !ok {
		t.Error("the state of a provider without state_prefix is not found")
	}
	if _, _, ok := manager.pendingLoginState(providerRequest("github_plain", "/"), prefix+plainState); ok {
		t.Error("a prefixed state is accepted for a provider without state_prefix")
	}

	// With a prefix: it is in the state, which has no other "."
	state := relayLoginState(t, manager, "github_relay")
	rest, ok := strings.CutPrefix(state, prefix)
	if !ok || strings.Contains(rest, ".") {
		t.Fatalf("state %q, want it to start with %q and to have no other \".\"", state, prefix)
	}
	sessionId, stateMap, ok := manager.pendingLoginState(providerRequest("github_relay", "/"), state)
	if !ok || !strings.HasPrefix(sessionId, types.OAUTH_SESSION_KV_PREFIX) {
		t.Fatalf("the prefixed state is not found (session id %q)", sessionId)
	}
	// The identity provider gets the relay as the redirect uri and the
	// prefixed state
	authUrl, err := providerAuthURL("github_relay", stateMap)
	testutil.AssertNoError(t, err)
	parsed, err := url.Parse(authUrl)
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsString(t, "redirect_uri at the provider", relay, parsed.Query().Get("redirect_uri"))
	testutil.AssertEqualsString(t, "state at the provider", state, parsed.Query().Get("state"))

	for name, bad := range map[string]string{
		"no prefix":            rest,
		"another prefix":       "dev.github_relay." + rest,
		"prefix twice":         prefix + state,
		"prefix only":          prefix,
		"prefix of plain used": prefix + plainState, // the row of another provider
	} {
		if _, _, ok := manager.pendingLoginState(providerRequest("github_relay", "/"), bad); ok {
			t.Errorf("%s: state %q is accepted", name, bad)
		}
	}

	// The provider login step sets the binding cookie for the state as it
	// is sent, and redirects to the provider
	w := httptest.NewRecorder()
	manager.providerLogin(w, providerRequest("github_relay", "/_openrun/auth/github_relay/login?state="+url.QueryEscape(state)))
	testutil.AssertEqualsInt(t, "provider login status", http.StatusTemporaryRedirect, w.Code)
	testutil.AssertEqualsString(t, "provider login redirect", authUrl, w.Header().Get("Location"))
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != bindingCookieName(state) ||
		cookies[0].Value != bindingCookieValue(manager.bindingKey, "github_relay", state) {
		t.Errorf("binding cookie of the prefixed state not set: %v", cookies)
	}
	w = httptest.NewRecorder()
	manager.providerLogin(w, providerRequest("github_relay", "/_openrun/auth/github_relay/login?state="+url.QueryEscape(rest)))
	testutil.AssertEqualsInt(t, "provider login without the prefix", http.StatusBadRequest, w.Code)

	// The callback, as the relay forwards it: refused without the prefix
	// (the binding cookie is of the state as sent), completed with it
	originalComplete := completeProviderAuth
	completeProviderAuth = func(string, string, url.Values) (goth.User, error) {
		return goth.User{UserID: "subject", NickName: "user"}, nil
	}
	t.Cleanup(func() { completeProviderAuth = originalComplete })
	callback := func(callbackState string) *httptest.ResponseRecorder {
		r := providerRequest("github_relay", "/_openrun/auth/github_relay/callback?code=c&state="+url.QueryEscape(callbackState))
		r.AddCookie(cookies[0])
		w := httptest.NewRecorder()
		manager.authCallback(w, r)
		return w
	}
	testutil.AssertEqualsInt(t, "callback without the prefix", http.StatusBadRequest, callback(rest).Code)
	w = callback(state)
	testutil.AssertEqualsInt(t, "callback status", http.StatusFound, w.Code)
	completion, err := url.Parse(w.Header().Get("Location"))
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsString(t, "completion host", "app.example.com", completion.Host)
	testutil.AssertEqualsString(t, "completion path", types.INTERNAL_URL_PREFIX+"/auth/github_relay/redirect", completion.Path)
	// The login is used up: a replay gets no completion token, it is sent
	// to the app domain with the spent state, prefix included
	w = callback(state)
	testutil.AssertEqualsInt(t, "callback replay", http.StatusFound, w.Code)
	testutil.AssertEqualsString(t, "callback replay target",
		"https://app.example.com"+types.INTERNAL_URL_PREFIX+"/auth/github_relay/redirect?done="+url.QueryEscape(state), w.Header().Get("Location"))

	// Bad values are config errors
	for _, bad := range []types.AuthConfig{
		{Key: "k", Secret: "s", IdpRedirectUrl: "http://login.example.com/callback"},
		{Key: "k", Secret: "s", StatePrefix: "prod"},
	} {
		if _, err := manager.prepareProviders(map[string]types.AuthConfig{"github_bad": bad}, "https://run.example.com", true); err == nil ||
			!strings.Contains(err.Error(), "github_bad") {
			t.Errorf("entry %+v: error %v, want one naming the provider", bad, err)
		}
	}
	// The callback origin is still needed, the login step is served there
	if _, err := manager.prepareProviders(map[string]types.AuthConfig{
		"github_relay": {Key: "k", Secret: "s", IdpRedirectUrl: relay},
	}, "", true); err == nil {
		t.Error("idp_redirect_url without a callback origin should be an error")
	}
}
