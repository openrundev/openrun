// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/markbates/goth"
	"github.com/openrundev/openrun/internal/testutil"
	"github.com/openrundev/openrun/internal/types"
)

func TestLogoutPromptFor(t *testing.T) {
	const googleDiscovery = "https://accounts.google.com/.well-known/openid-configuration"
	const oktaDiscovery = "https://example.okta.com/.well-known/openid-configuration"
	for _, tc := range []struct{ providerType, discovery, configured, want string }{
		{"google", "", "", "select_account"},
		{"github", "", "", "select_account"},
		{"oidc", oktaDiscovery, "", "login"},
		// Google through an oidc entry: it refuses prompt=login
		{"oidc", googleDiscovery, "", "select_account"},
		{"oidc", "https://ACCOUNTS.GOOGLE.COM/.well-known/openid-configuration", "", "select_account"},
		{"oidc", "https://accounts.google.com.evil.example/.well-known/openid-configuration", "", "login"},
		{"okta", "", "", "login"},
		{"auth0", "", "", "login"},
		{"azuread", "", "", "login"},
		{"microsoftonline", "", "", "login"},
		{"gitlab", "", "", ""},
		{"bitbucket", "", "", ""},
		{"google", "", "none", ""},
		{"oidc", oktaDiscovery, "none", ""},
		{"oidc", googleDiscovery, "none", ""},
		{"oidc", oktaDiscovery, "select_account", "select_account"},
		{"gitlab", "", "login", "login"},
	} {
		testutil.AssertEqualsString(t, tc.providerType+"/"+tc.discovery+"/"+tc.configured, tc.want,
			logoutPromptFor(tc.providerType, tc.discovery, tc.configured))
	}
	for _, value := range []string{"", "login", "select_account", "none"} {
		testutil.AssertNoError(t, validateLogoutPrompt("oidc", oktaDiscovery, value))
	}
	for _, value := range []string{"consent", "Login", "true", " login"} {
		if validateLogoutPrompt("oidc", oktaDiscovery, value) == nil {
			t.Fatalf("logout_prompt %q accepted", value)
		}
	}
	// A value Google answers with its own error page is refused in the config
	for _, tc := range []struct{ providerType, discovery string }{{"google", ""}, {"oidc", googleDiscovery}} {
		if err := validateLogoutPrompt(tc.providerType, tc.discovery, "login"); err == nil || !strings.Contains(err.Error(), "not accepted by Google") {
			t.Fatalf("logout_prompt login for %s: %v", tc.providerType, err)
		}
		testutil.AssertNoError(t, validateLogoutPrompt(tc.providerType, tc.discovery, "select_account"))
	}
}

// An auth entry with an unknown logout_prompt is rejected when the providers
// are built
func TestLogoutPromptConfigValidated(t *testing.T) {
	manager, _ := newOAuthSessionTestManager(t)
	_, err := manager.buildProvider("github", types.AuthConfig{Key: "k", Secret: "s", LogoutPrompt: "always"}, "https://callback.example.com")
	if err == nil || !strings.Contains(err.Error(), "invalid logout_prompt") {
		t.Fatalf("expected an invalid logout_prompt error, got %v", err)
	}
	_, err = manager.buildProvider("google_sl", types.AuthConfig{Key: "k", Secret: "s", LogoutPrompt: "login"}, "https://callback.example.com")
	if err == nil || !strings.Contains(err.Error(), "not accepted by Google") {
		t.Fatalf("expected logout_prompt login to be refused for google, got %v", err)
	}
	_, err = manager.buildProvider("github", types.AuthConfig{Key: "k", Secret: "s", LogoutPrompt: "none"}, "https://callback.example.com")
	testutil.AssertNoError(t, err)
}

// The default follows the provider type of a named entry
func TestLogoutPromptOfNamedEntries(t *testing.T) {
	manager, _ := newOAuthSessionTestManager(t)
	manager.providerConfigs = map[string]*types.AuthConfig{
		"google_sl":   {},
		"oidc_okta":   {DiscoveryUrl: "https://example.okta.com/.well-known/openid-configuration"},
		"oidc_google": {DiscoveryUrl: "https://accounts.google.com/.well-known/openid-configuration"},
		"okta_prod":   {LogoutPrompt: "none"},
		"gitlab_a_b":  {},
	}
	for name, want := range map[string]string{
		"google_sl": "select_account", "oidc_okta": "login", "oidc_google": "select_account",
		"okta_prod": "", "gitlab_a_b": "", "not_configured": "",
	} {
		testutil.AssertEqualsString(t, name, want, manager.logoutPrompt(name))
	}
}

func TestWithLoginPrompt(t *testing.T) {
	for _, tc := range []struct{ name, authUrl, prompt, want string }{
		{"added", "https://idp.example.com/authorize?client_id=c&state=s", "login",
			"https://idp.example.com/authorize?client_id=c&prompt=login&state=s"},
		{"replaces the provider's own", "https://idp.example.com/authorize?prompt=consent&state=s", "select_account",
			"https://idp.example.com/authorize?prompt=select_account&state=s"},
		{"no prompt", "https://idp.example.com/authorize?state=s", "", "https://idp.example.com/authorize?state=s"},
		{"not a prompt this server sends", "https://idp.example.com/authorize?state=s", "none&x=1", "https://idp.example.com/authorize?state=s"},
	} {
		testutil.AssertEqualsString(t, tc.name, tc.want, withLoginPrompt(tc.authUrl, tc.prompt))
	}
}

// The marker cookies are not forwarded to apps
func TestLogoutMarkerNotForwarded(t *testing.T) {
	marker := logoutMarkerName("github")
	if !strings.HasPrefix(marker, types.LOGOUT_MARKER_COOKIE_PREFIX) || marker == logoutMarkerName("google") {
		t.Fatalf("unexpected marker names %q %q", marker, logoutMarkerName("google"))
	}
	header, changed := stripOpenRunCookieHeader("app=1; " + marker + "=1; other=2")
	testutil.AssertEqualsBool(t, "changed", true, changed)
	testutil.AssertEqualsString(t, "forwarded cookies", "app=1; other=2", header)
}

// logoutPromptFlow drives the logins of one browser on one app host
type logoutPromptFlow struct {
	t       *testing.T
	manager *OAuthManager
	cookies map[string]*http.Cookie // the browser's cookies, of both domains
	// provider is the one the next login is with
	provider string
}

func (f *logoutPromptFlow) request(method, target string) *http.Request {
	r := httptest.NewRequest(method, target, nil)
	r.Header.Set("Accept", "text/html")
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("provider", f.provider)
	r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx))
	for _, c := range f.cookies {
		r.AddCookie(c)
	}
	return r
}

// keep applies a response's cookies to the browser
func (f *logoutPromptFlow) keep(w *httptest.ResponseRecorder) {
	for _, c := range w.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(f.cookies, c.Name)
		} else {
			f.cookies[c.Name] = c
		}
	}
}

// start opens the app without a session and follows the login up to the
// request sent to the identity provider. It returns the prompt parameter of
// that request and the state of the login
func (f *logoutPromptFlow) start() (prompt, state string) {
	f.t.Helper()
	w := httptest.NewRecorder()
	info, err := f.manager.CheckAuthInfo(w, f.request(http.MethodGet, "https://app.example.com/page"), f.provider)
	if err != nil || info.UserId != "" || w.Code != http.StatusFound {
		f.t.Fatalf("login not started: %v %q %d", err, info.UserId, w.Code)
	}
	f.keep(w)
	loginURL, _ := url.Parse(w.Header().Get("Location"))
	state = loginURL.Query().Get("state")

	w = httptest.NewRecorder()
	f.manager.providerLogin(w, f.request(http.MethodGet, loginURL.String()))
	if w.Code != http.StatusTemporaryRedirect {
		f.t.Fatalf("provider login step: %d %s", w.Code, w.Body.String())
	}
	f.keep(w)
	providerURL, _ := url.Parse(w.Header().Get("Location"))
	// A reload of the step sends the same request to the provider
	again := httptest.NewRecorder()
	f.manager.providerLogin(again, f.request(http.MethodGet, loginURL.String()))
	testutil.AssertEqualsString(f.t, "provider url on reload", w.Header().Get("Location"), again.Header().Get("Location"))
	return providerURL.Query().Get("prompt"), state
}

// login opens the app without a session and completes the login. It returns
// the prompt parameter of the request sent to the identity provider
func (f *logoutPromptFlow) login() string {
	f.t.Helper()
	prompt, state := f.start()
	w := httptest.NewRecorder()
	f.manager.authCallback(w, f.request(http.MethodGet, "https://callback.example.com/auth/"+f.provider+"/callback?code=c&state="+state))
	if w.Code != http.StatusFound {
		f.t.Fatalf("callback: %d %s", w.Code, w.Body.String())
	}
	f.keep(w)
	completeURL, _ := url.Parse(w.Header().Get("Location"))

	w = httptest.NewRecorder()
	f.manager.redirect(w, f.request(http.MethodGet, completeURL.String()))
	if w.Code != http.StatusFound {
		f.t.Fatalf("redirect: %d %s", w.Code, w.Body.String())
	}
	f.keep(w)
	if f.signedInUser() == "" {
		f.t.Fatal("not signed in after the login")
	}
	return prompt
}

func (f *logoutPromptFlow) signedInUser() string {
	f.t.Helper()
	info, err := f.manager.CheckAuthInfo(httptest.NewRecorder(), f.request(http.MethodGet, "https://app.example.com/page"), f.provider)
	testutil.AssertNoError(f.t, err)
	return info.UserId
}

func (f *logoutPromptFlow) hasMarker() bool {
	_, ok := f.cookies[logoutMarkerName(f.provider)]
	return ok
}

func newLogoutPromptFlow(t *testing.T) (*logoutPromptFlow, *FormLoginManager) {
	t.Helper()
	manager, db := newOAuthSessionTestManager(t)
	original := completeProviderAuth
	completeProviderAuth = func(string, string, url.Values) (goth.User, error) {
		return goth.User{UserID: "subject", Email: "user@example.com", RawData: map[string]any{}}, nil
	}
	t.Cleanup(func() { completeProviderAuth = original })
	formLogin, err := NewFormLoginManager(testutil.TestLogger(), func() *types.ServerConfig { return manager.config },
		manager.cookieStore, db, nil, nil, false)
	testutil.AssertNoError(t, err)
	return &logoutPromptFlow{t: t, manager: manager, cookies: map[string]*http.Cookie{}, provider: "github"}, formLogin
}

// The first login after a sign-out asks the identity provider for a screen;
// the logins before it and after it do not (openrundev/openrun#125)
func TestLogoutPromptAfterSignOut(t *testing.T) {
	flow, formLogin := newLogoutPromptFlow(t)

	testutil.AssertEqualsString(t, "prompt of a first login", "", flow.login())
	testutil.AssertEqualsBool(t, "marker after a login", false, flow.hasMarker())

	// Sign out through the logout page
	w := httptest.NewRecorder()
	formLogin.logoutSubmit(w, flow.request(http.MethodPost, "https://app.example.com/_openrun/logout"))
	testutil.AssertEqualsInt(t, "logout status", http.StatusSeeOther, w.Code)
	flow.keep(w)
	testutil.AssertEqualsString(t, "signed in after the sign-out", "", flow.signedInUser())
	marker := flow.cookies[logoutMarkerName("github")]
	if marker == nil || marker.Path != "/" || !marker.HttpOnly || marker.MaxAge != logoutMarkerMaxAge || marker.SameSite != http.SameSiteLaxMode {
		t.Fatalf("sign-out marker not set as expected: %+v", marker)
	}

	// A sign-out with no session left changes nothing
	w = httptest.NewRecorder()
	formLogin.logoutSubmit(w, flow.request(http.MethodPost, "https://app.example.com/_openrun/logout"))
	testutil.AssertEqualsInt(t, "second logout status", http.StatusSeeOther, w.Code)
	if cookieWithPrefix(w.Result().Cookies(), types.LOGOUT_MARKER_COOKIE_PREFIX) != nil {
		t.Fatalf("a sign-out without a session touched the marker: %v", w.Result().Cookies())
	}
	testutil.AssertEqualsBool(t, "marker kept", true, flow.hasMarker())

	testutil.AssertEqualsString(t, "prompt of the login after the sign-out", "select_account", flow.login())
	testutil.AssertEqualsBool(t, "marker after that login", false, flow.hasMarker())

	// The session ends some other way (it expired): the next login is silent
	delete(flow.cookies, genCookieName("github"))
	testutil.AssertEqualsString(t, "prompt of a later login", "", flow.login())
}

// The provider's logout route leaves the marker too, and logout_prompt
// selects the prompt or turns it off
func TestLogoutPromptSetting(t *testing.T) {
	for _, tc := range []struct{ setting, want string }{
		{"", "select_account"},
		{"login", "login"},
		{"none", ""},
	} {
		t.Run("logout_prompt "+tc.setting, func(t *testing.T) {
			flow, _ := newLogoutPromptFlow(t)
			// The setting of the registered provider (as after a config load)
			flow.manager.providerConfigs["github"].LogoutPrompt = tc.setting
			flow.login()

			mux := chi.NewRouter()
			flow.manager.RegisterRoutes(http.NewCrossOriginProtection(), mux)
			r := flow.request(http.MethodPost, "https://app.example.com/_openrun/logout/github")
			r.Header.Set("Sec-Fetch-Site", "same-origin")
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, r)
			testutil.AssertEqualsInt(t, "logout status", http.StatusTemporaryRedirect, w.Code)
			flow.keep(w)
			testutil.AssertEqualsString(t, "signed in after the sign-out", "", flow.signedInUser())
			// No marker for a provider which is not asked for a screen
			testutil.AssertEqualsBool(t, "marker set", tc.want != "", flow.hasMarker())

			testutil.AssertEqualsString(t, "prompt", tc.want, flow.login())
			testutil.AssertEqualsBool(t, "marker after the login", false, flow.hasMarker())
		})
	}
}

// A sign-out from a form login or a SAML session leaves no marker: only the
// OAuth providers have a prompt to ask for
func TestLogoutMarkerOnlyForOAuthSessions(t *testing.T) {
	flow, formLogin := newLogoutPromptFlow(t)
	setup := httptest.NewRecorder()
	setupReq := httptest.NewRequest(http.MethodGet, "https://app.example.com/", nil)
	for name, provider := range map[string]string{
		"system_openrun_session":    "system",
		"okta_openrun_saml_session": "okta",
		// A session whose provider is not the one its cookie is named after
		"other_openrun_session": "github",
	} {
		session, err := flow.manager.cookieStore.Get(setupReq, name)
		testutil.AssertNoError(t, err)
		session.Values[AUTH_KEY] = true
		session.Values[PROVIDER_NAME_KEY] = provider
		session.Values[USER_KEY] = "user"
		testutil.AssertNoError(t, session.Save(setupReq, setup))
	}
	flow.keep(setup)
	w := httptest.NewRecorder()
	formLogin.logoutSubmit(w, flow.request(http.MethodPost, "https://app.example.com/_openrun/logout"))
	testutil.AssertEqualsInt(t, "logout status", http.StatusSeeOther, w.Code)
	if cookieWithPrefix(w.Result().Cookies(), types.LOGOUT_MARKER_COOKIE_PREFIX) != nil {
		t.Fatalf("marker set for a session which is not an OAuth one: %v", w.Result().Cookies())
	}
}

// The marker applies to one login: it is used up when that login starts. A
// provider which refuses the prompt shows an error page of its own and does
// not return to the callback, so the next login has to be a plain one
func TestLogoutPromptUsedByOneLogin(t *testing.T) {
	flow, formLogin := newLogoutPromptFlow(t)
	flow.login()
	w := httptest.NewRecorder()
	formLogin.logoutSubmit(w, flow.request(http.MethodPost, "https://app.example.com/_openrun/logout"))
	flow.keep(w)
	testutil.AssertEqualsBool(t, "marker after the sign-out", true, flow.hasMarker())

	// A background request without a session starts no login: marker kept
	background := flow.request(http.MethodGet, "https://app.example.com/api/data")
	background.Header.Set("Accept", "application/json")
	background.Header.Set("Sec-Fetch-Mode", "cors")
	background.Header.Set("Sec-Fetch-Dest", "empty")
	w = httptest.NewRecorder()
	_, err := flow.manager.CheckAuthInfo(w, background, "github")
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsInt(t, "background request status", http.StatusUnauthorized, w.Code)
	if cookieWithPrefix(w.Result().Cookies(), types.LOGOUT_MARKER_COOKIE_PREFIX) != nil {
		t.Fatalf("a request which starts no login used the marker: %v", w.Result().Cookies())
	}

	// The login after the sign-out is started and never returns
	prompt, state := flow.start()
	testutil.AssertEqualsString(t, "prompt of the login after the sign-out", "select_account", prompt)
	testutil.AssertEqualsBool(t, "marker once the login is started", false, flow.hasMarker())
	// Its own provider login step still sends the prompt on a reload
	w = httptest.NewRecorder()
	flow.manager.providerLogin(w, flow.request(http.MethodGet, "https://callback.example.com/auth/github/login?state="+state))
	providerURL, _ := url.Parse(w.Header().Get("Location"))
	testutil.AssertEqualsString(t, "prompt on a reload of the step", "select_account", providerURL.Query().Get("prompt"))

	// The next login sends no prompt, and completes
	testutil.AssertEqualsString(t, "prompt of the next login", "", flow.login())
}

// With sessions of two providers on a host, a sign-out leaves a marker for
// each, and a login with one provider uses only its own
func TestLogoutPromptPerProvider(t *testing.T) {
	flow, formLogin := newLogoutPromptFlow(t)
	testutil.AssertNoError(t, flow.manager.registerProviders(map[string]types.AuthConfig{
		"github":      {Key: "test-key", Secret: "test-secret"},
		"github_team": {Key: "test-key", Secret: "test-secret", LogoutPrompt: "login"},
	}, "https://callback.example.com", true))
	for _, provider := range []string{"github", "github_team"} {
		flow.provider = provider
		flow.login()
	}
	w := httptest.NewRecorder()
	formLogin.logoutSubmit(w, flow.request(http.MethodPost, "https://app.example.com/_openrun/logout"))
	testutil.AssertEqualsInt(t, "logout status", http.StatusSeeOther, w.Code)
	flow.keep(w)
	for _, provider := range []string{"github", "github_team"} {
		flow.provider = provider
		testutil.AssertEqualsString(t, "signed in to "+provider, "", flow.signedInUser())
		testutil.AssertEqualsBool(t, "marker of "+provider, true, flow.hasMarker())
	}

	flow.provider = "github_team"
	testutil.AssertEqualsString(t, "prompt of github_team", "login", flow.login())
	testutil.AssertEqualsBool(t, "marker of github_team after its login", false, flow.hasMarker())
	flow.provider = "github"
	testutil.AssertEqualsBool(t, "marker of github after the other login", true, flow.hasMarker())
	testutil.AssertEqualsString(t, "prompt of github", "select_account", flow.login())
}

// failSessionDeleteKV fails the deletion of the session rows of one cookie
type failSessionDeleteKV struct {
	*InmemoryKVStore
	cookieName string
}

func (f *failSessionDeleteKV) DeleteKV(ctx context.Context, key string) error {
	if strings.HasPrefix(key, kvSessionKey(f.cookieName, "")) {
		return errors.New("simulated delete failure")
	}
	return f.InmemoryKVStore.DeleteKV(ctx, key)
}

// A sign-out which clears the OAuth session but fails on another one reports
// the failure and still leaves the marker: the retry no longer has the OAuth
// session to tell the provider from
func TestLogoutMarkerOnPartialFailure(t *testing.T) {
	db := &failSessionDeleteKV{InmemoryKVStore: NewInmemoryKVStore(), cookieName: "system_openrun_session"}
	store := NewKVSessionStore(db, []byte("test-session-key-32bytes-long!!!"), []byte("test-session-block-32bytes-key!!"))
	store.Options.Secure = false
	formLogin, err := NewFormLoginManager(types.NewLogger(&types.LogConfig{Level: "ERROR"}),
		func() *types.ServerConfig { return &types.ServerConfig{} }, store, db, nil, nil, false)
	testutil.AssertNoError(t, err)

	setupReq := httptest.NewRequest(http.MethodGet, "https://app.example.com/", nil)
	setup := httptest.NewRecorder()
	// The session which fails is cleared first
	for _, name := range []string{"system_openrun_session", "github_prod_openrun_session"} {
		session, err := store.Get(setupReq, name)
		testutil.AssertNoError(t, err)
		session.Values[AUTH_KEY] = true
		session.Values[PROVIDER_NAME_KEY] = strings.TrimSuffix(name, "_openrun_session")
		session.Values[USER_KEY] = "user"
		testutil.AssertNoError(t, session.Save(setupReq, setup))
	}
	r := httptest.NewRequest(http.MethodPost, "https://app.example.com/_openrun/logout", nil)
	for _, c := range setup.Result().Cookies() {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	formLogin.logoutSubmit(w, r)
	testutil.AssertEqualsInt(t, "logout status", http.StatusInternalServerError, w.Code)
	marker := cookieWithPrefix(w.Result().Cookies(), types.LOGOUT_MARKER_COOKIE_PREFIX)
	if marker == nil || marker.Name != logoutMarkerName("github_prod") || marker.MaxAge <= 0 {
		t.Fatalf("no marker for the OAuth session which was cleared: %v", w.Result().Cookies())
	}
	// A new request with the same cookies (a request caches its sessions)
	after := httptest.NewRequest(http.MethodGet, "https://app.example.com/_openrun/logout", nil)
	for _, c := range setup.Result().Cookies() {
		after.AddCookie(c)
	}
	identities := formLogin.signedInIdentities(after)
	if len(identities) != 1 || identities[0] != "system:user" {
		t.Fatalf("sessions left after the partial sign-out: %v", identities)
	}
}
