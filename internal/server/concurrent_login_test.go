// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/markbates/goth"
	saml2 "github.com/russellhaering/gosaml2"
	"golang.org/x/oauth2"

	"github.com/openrundev/openrun/internal/testutil"
	"github.com/openrundev/openrun/internal/types"
)

// Tests for openrundev/openrun#122: a browser with several logins in flight
// for one provider (two tabs, a restored browser session, a double click).
// Each login has its own state row and cookies, so every one of them
// completes whatever the order, and a failed one affects only itself.

// fakeIdP is a goth provider standing in for the identity provider. Like the
// OIDC adapter its session carries a per-login secret (the PKCE verifier)
// created by BeginAuth, which the token exchange needs: a callback completed
// with the provider session of another login fails
type fakeIdP struct {
	name     string
	logins   int
	verifier map[string]string // code -> verifier of the login the code was issued for
}

type fakeIdPSession struct {
	AuthURL  string
	Verifier string
	Subject  string
}

func (p *fakeIdP) Name() string                { return p.name }
func (p *fakeIdP) SetName(name string)         { p.name = name }
func (p *fakeIdP) Debug(bool)                  {}
func (p *fakeIdP) RefreshTokenAvailable() bool { return false }
func (p *fakeIdP) RefreshToken(string) (*oauth2.Token, error) {
	return nil, errors.New("not supported")
}
func (s *fakeIdPSession) GetAuthURL() (string, error) { return s.AuthURL, nil }
func (s *fakeIdPSession) Marshal() string             { b, _ := json.Marshal(s); return string(b) }
func (p *fakeIdP) UnmarshalSession(data string) (goth.Session, error) {
	var session fakeIdPSession
	if err := json.Unmarshal([]byte(data), &session); err != nil {
		return nil, err
	}
	return &session, nil
}

func (p *fakeIdP) BeginAuth(state string) (goth.Session, error) {
	p.logins++
	verifier := "verifier-" + strings.Repeat("x", p.logins)
	return &fakeIdPSession{AuthURL: "https://idp.example.com/authorize?state=" + url.QueryEscape(state), Verifier: verifier}, nil
}

// signIn is the user signing in at the identity provider for the login with
// the given provider session: it returns the code of the callback
func (p *fakeIdP) signIn(t *testing.T, marshaledSession, subject string) string {
	t.Helper()
	session, err := p.UnmarshalSession(marshaledSession)
	testutil.AssertNoError(t, err)
	verifier := session.(*fakeIdPSession).Verifier
	code := "code-" + verifier + "-" + subject
	p.verifier[code] = verifier + "/" + subject
	return code
}

func (s *fakeIdPSession) Authorize(provider goth.Provider, params goth.Params) (string, error) {
	issued, ok := provider.(*fakeIdP).verifier[params.Get("code")]
	verifier, subject, _ := strings.Cut(issued, "/")
	if !ok || verifier != s.Verifier {
		return "", errors.New("code was not issued for this login")
	}
	s.Subject = subject
	return "token", nil
}

func (p *fakeIdP) FetchUser(session goth.Session) (goth.User, error) {
	subject := session.(*fakeIdPSession).Subject
	if subject == "" {
		return goth.User{}, errors.New("not authorized")
	}
	return goth.User{UserID: subject, Email: subject + "@example.com", RawData: map[string]any{}}, nil
}

// testBrowser is a browser with a cookie jar, which scopes the cookies by
// host and path as a browser does
type testBrowser struct {
	t   *testing.T
	jar http.CookieJar
}

func newTestBrowser(t *testing.T) *testBrowser {
	jar, err := cookiejar.New(nil)
	testutil.AssertNoError(t, err)
	return &testBrowser{t: t, jar: jar}
}

// navigate sends a top level navigation to the handler with the jar's
// cookies for the url, and stores the cookies of the response
func (b *testBrowser) navigate(handler http.HandlerFunc, target string) *httptest.ResponseRecorder {
	b.t.Helper()
	targetURL, err := url.Parse(target)
	testutil.AssertNoError(b.t, err)
	r := navigationRequest(target, b.jar.Cookies(targetURL))
	w := httptest.NewRecorder()
	handler(w, r)
	b.jar.SetCookies(targetURL, w.Result().Cookies())
	return w
}

type oauthTab struct {
	appURL, state, code string
	started             *httptest.ResponseRecorder
}

// concurrentOAuthFixture is an OAuth manager with the fake identity
// provider registered as github, its routes, and the app handler
func concurrentOAuthFixture(t *testing.T) (*OAuthManager, *InmemoryKVStore, *fakeIdP, http.HandlerFunc, http.HandlerFunc) {
	t.Helper()
	manager, db := newOAuthSessionTestManager(t)
	idp := &fakeIdP{name: "github", verifier: map[string]string{}}
	goth.UseProviders(idp) // replaces the github provider Setup registered
	mux := chi.NewRouter()
	manager.RegisterRoutes(http.NewCrossOriginProtection(), mux)
	app := func(w http.ResponseWriter, r *http.Request) {
		info, err := manager.CheckAuthInfo(w, r, "github")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if info.UserId != "" {
			w.Header().Set("X-User", info.UserId)
		}
	}
	return manager, db, idp, mux.ServeHTTP, app
}

func countRows(db *InmemoryKVStore, prefix string) int {
	rows := 0
	for key := range db.store {
		if strings.HasPrefix(key, prefix) {
			rows++
		}
	}
	return rows
}

// startOAuthTab opens the app in a new tab without a session and follows the
// redirects up to the identity provider, where the user signs in. It returns
// before the browser follows the callback
func startOAuthTab(t *testing.T, browser *testBrowser, db *InmemoryKVStore, idp *fakeIdP, routes, app http.HandlerFunc, appURL, subject string) *oauthTab {
	t.Helper()
	w := browser.navigate(app, appURL)
	testutil.AssertEqualsInt(t, "login redirect", http.StatusFound, w.Code)
	loginURL := w.Header().Get("Location")
	testutil.AssertStringContains(t, loginURL, "https://callback.example.com/_openrun/auth/github/login?state=")
	stateID, state := loginStateOf(t, db, loginURL)
	tab := &oauthTab{appURL: appURL, state: base64.URLEncoding.EncodeToString([]byte(stateID)), started: w}

	w = browser.navigate(routes, loginURL)
	testutil.AssertEqualsInt(t, "provider redirect", http.StatusTemporaryRedirect, w.Code)
	testutil.AssertStringContains(t, w.Header().Get("Location"), "https://idp.example.com/authorize?state=")
	tab.code = idp.signIn(t, state[PROVIDER_SESSION_KEY].(string), subject)
	return tab
}

// finishOAuthTab follows the provider's callback and the redirect back to
// the app, and returns the final app response
func finishOAuthTab(t *testing.T, browser *testBrowser, routes, app http.HandlerFunc, tab *oauthTab) *httptest.ResponseRecorder {
	t.Helper()
	w := browser.navigate(routes, "https://callback.example.com/_openrun/auth/github/callback?code="+tab.code+"&state="+url.QueryEscape(tab.state))
	if w.Code != http.StatusFound {
		t.Fatalf("callback for %s: %d %s", tab.appURL, w.Code, w.Body.String())
	}
	testutil.AssertStringContains(t, w.Header().Get("Location"), "https://app.example.com/_openrun/auth/github/redirect?state=")
	w = browser.navigate(routes, w.Header().Get("Location"))
	if w.Code != http.StatusFound {
		t.Fatalf("redirect for %s: %d %s", tab.appURL, w.Code, w.Body.String())
	}
	testutil.AssertEqualsString(t, "returns to the page the tab opened", tab.appURL, w.Header().Get("Location"))
	return browser.navigate(app, tab.appURL)
}

func TestOAuthConcurrentLoginsAllComplete(t *testing.T) {
	const urlA, urlB, urlC = "https://app.example.com/a", "https://app.example.com/b?x=1", "https://app.example.com/c"
	for _, tc := range []struct {
		name  string
		order []int // the order in which the tabs return from the identity provider
	}{
		{"first tab returns first (the sequence of the issue)", []int{0, 1, 2}},
		{"last tab returns first", []int{2, 1, 0}},
		{"interleaved", []int{1, 2, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, db, idp, routes, app := concurrentOAuthFixture(t)
			browser := newTestBrowser(t)

			// All the tabs start their login before any of them returns
			tabs := []*oauthTab{}
			for _, appURL := range []string{urlA, urlB, urlC} {
				tabs = append(tabs, startOAuthTab(t, browser, db, idp, routes, app, appURL, "jane"))
			}
			testutil.AssertEqualsInt(t, "one state row per login", 3, countRows(db, types.OAUTH_SESSION_KV_PREFIX))
			testutil.AssertEqualsInt(t, "no session row before a login completes", 0, countRows(db, types.HTTP_SESSION_KV_PREFIX))

			for _, i := range tc.order {
				w := finishOAuthTab(t, browser, routes, app, tabs[i])
				testutil.AssertEqualsInt(t, "app response", http.StatusOK, w.Code)
				testutil.AssertEqualsString(t, "signed in user", "github:jane@example.com", w.Header().Get("X-User"))
			}
			testutil.AssertEqualsInt(t, "state rows left", 0, countRows(db, types.OAUTH_SESSION_KV_PREFIX))

			// Every tab is signed in, and the per-login cookies are gone
			for _, tab := range tabs {
				w := browser.navigate(app, tab.appURL)
				testutil.AssertEqualsString(t, "signed in user", "github:jane@example.com", w.Header().Get("X-User"))
			}
			for _, endpoint := range []string{"https://app.example.com/_openrun/auth/github/redirect", "https://callback.example.com/_openrun/auth/github/callback"} {
				endpointURL, _ := url.Parse(endpoint)
				for _, cookie := range browser.jar.Cookies(endpointURL) {
					if strings.HasPrefix(cookie.Name, types.LOGIN_COOKIE_PREFIX) || strings.HasPrefix(cookie.Name, types.LOGIN_BINDING_COOKIE_PREFIX) {
						t.Fatalf("per-login cookie %s left after its login completed", cookie.Name)
					}
				}
			}
		})
	}
}

// A login which fails or is abandoned affects only itself
func TestOAuthFailedLoginLeavesOtherLoginsAlone(t *testing.T) {
	_, db, idp, routes, app := concurrentOAuthFixture(t)
	browser := newTestBrowser(t)
	tabA := startOAuthTab(t, browser, db, idp, routes, app, "https://app.example.com/a", "jane")
	tabB := startOAuthTab(t, browser, db, idp, routes, app, "https://app.example.com/b", "jane")
	tabC := startOAuthTab(t, browser, db, idp, routes, app, "https://app.example.com/c", "jane")

	// Tab A returns with a code the provider rejects, twice; a callback with
	// the code of tab B under the state of tab A is rejected as well (the
	// code was issued for the provider session of tab B)
	for _, code := range []string{"bogus", "bogus", tabB.code} {
		w := browser.navigate(routes, "https://callback.example.com/_openrun/auth/github/callback?code="+code+"&state="+url.QueryEscape(tabA.state))
		testutil.AssertEqualsInt(t, "failed callback", http.StatusInternalServerError, w.Code)
		if len(w.Result().Cookies()) != 0 {
			t.Fatalf("failed callback changed cookies: %v", w.Result().Cookies())
		}
	}
	testutil.AssertEqualsInt(t, "state rows", 3, countRows(db, types.OAUTH_SESSION_KV_PREFIX))

	// Tab C is abandoned at the identity provider. Tab B completes
	w := finishOAuthTab(t, browser, routes, app, tabB)
	testutil.AssertEqualsString(t, "signed in user", "github:jane@example.com", w.Header().Get("X-User"))
	// and tab A can still complete with its own code
	w = finishOAuthTab(t, browser, routes, app, tabA)
	testutil.AssertEqualsString(t, "signed in user", "github:jane@example.com", w.Header().Get("X-User"))
	_ = tabC
	testutil.AssertEqualsInt(t, "the abandoned login's row is left to expire", 1, countRows(db, types.OAUTH_SESSION_KV_PREFIX))
}

// The callback completes only in a browser which went through the provider
// login step for its state, and the redirect only in the browser which
// started the login
func TestOAuthLoginBoundToBrowser(t *testing.T) {
	_, db, idp, routes, app := concurrentOAuthFixture(t)
	browser, other := newTestBrowser(t), newTestBrowser(t)
	tab := startOAuthTab(t, browser, db, idp, routes, app, "https://app.example.com/a", "jane")
	// The other browser has a login of its own in flight: its cookies are
	// for another state
	otherTab := startOAuthTab(t, other, db, idp, routes, app, "https://app.example.com/a", "mallory")
	callbackURL := "https://callback.example.com/_openrun/auth/github/callback?code=" + tab.code + "&state=" + url.QueryEscape(tab.state)

	// The callback url opened in the other browser: refused before the code
	// is exchanged, the login stays pending
	w := other.navigate(routes, callbackURL)
	testutil.AssertEqualsInt(t, "callback in another browser", http.StatusBadRequest, w.Code)
	if _, pending := idp.verifier[tab.code]; !pending {
		t.Fatal("test setup: code consumed")
	}
	testutil.AssertEqualsInt(t, "state rows", 2, countRows(db, types.OAUTH_SESSION_KV_PREFIX))

	// The callback in the right browser, then its redirect url opened in the
	// other browser: no session, and the completion token stays usable
	w = browser.navigate(routes, callbackURL)
	testutil.AssertEqualsInt(t, "callback", http.StatusFound, w.Code)
	redirectURL := w.Header().Get("Location")
	w = other.navigate(routes, redirectURL)
	testutil.AssertEqualsInt(t, "redirect in another browser", http.StatusBadRequest, w.Code)
	testutil.AssertStringContains(t, w.Body.String(), `<a href="https://app.example.com/a" rel="noreferrer">`)
	// The url of this page carries the still valid completion token: it
	// must not reach the app in the Referer of the link
	testutil.AssertEqualsString(t, "referrer policy", "no-referrer", w.Header().Get("Referrer-Policy"))
	if len(w.Result().Cookies()) != 0 {
		t.Fatalf("refused redirect set cookies: %v", w.Result().Cookies())
	}
	if w := other.navigate(app, "https://app.example.com/a"); w.Header().Get("X-User") != "" {
		t.Fatalf("the other browser got a session: %s", w.Header().Get("X-User"))
	}

	w = browser.navigate(routes, redirectURL)
	testutil.AssertEqualsInt(t, "redirect", http.StatusFound, w.Code)
	w = browser.navigate(app, "https://app.example.com/a")
	testutil.AssertEqualsString(t, "signed in user", "github:jane@example.com", w.Header().Get("X-User"))

	// The other browser's own login is unaffected
	w = finishOAuthTab(t, other, routes, app, otherTab)
	testutil.AssertEqualsString(t, "signed in user", "github:mallory@example.com", w.Header().Get("X-User"))
}

// The session of a completed login is always a new one. The session of a tab
// which signed in a moment earlier stays valid for the requests that tab
// already sent; a row which is not an authenticated session is removed
func TestOAuthCompletedLoginSessionRows(t *testing.T) {
	manager, db, idp, routes, app := concurrentOAuthFixture(t)
	browser := newTestBrowser(t)
	appURL, _ := url.Parse("https://app.example.com/a")

	// The browser holds a session cookie naming a row which is not an
	// authenticated session
	stale := oauthStaleSessionCookie(t, manager)
	staleID := sessionIDOf(t, manager, stale)
	browser.jar.SetCookies(appURL, []*http.Cookie{{Name: stale.Name, Value: stale.Value, Path: "/"}})
	testutil.AssertEqualsInt(t, "session rows", 1, countRows(db, types.HTTP_SESSION_KV_PREFIX))

	tabA := startOAuthTab(t, browser, db, idp, routes, app, "https://app.example.com/a", "jane")
	tabB := startOAuthTab(t, browser, db, idp, routes, app, "https://app.example.com/b", "jane")
	sessionCookie := func() *http.Cookie {
		t.Helper()
		return providerCookie(t, browser.jar.Cookies(appURL), genCookieName("github"))
	}
	if sessionCookie().Value != stale.Value {
		t.Fatal("a login start must not touch the session cookie")
	}

	finishOAuthTab(t, browser, routes, app, tabA)
	first := sessionCookie()
	firstID := sessionIDOf(t, manager, first)
	if firstID == staleID {
		t.Fatal("the completed login continued the session id the browser presented")
	}
	if _, ok := db.store[kvSessionKey(stale.Name, staleID)]; ok {
		t.Fatal("the unauthenticated row the cookie named was not removed")
	}

	finishOAuthTab(t, browser, routes, app, tabB)
	secondID := sessionIDOf(t, manager, sessionCookie())
	if secondID == firstID {
		t.Fatal("the second login must get a session id of its own")
	}
	// A request the first tab sent before the second login completed
	w := httptest.NewRecorder()
	app(w, navigationRequest("https://app.example.com/a", []*http.Cookie{first}))
	testutil.AssertEqualsString(t, "first tab's session still valid", "github:jane@example.com", w.Header().Get("X-User"))
}

// Two SAML logins in flight in one browser both complete: the redirect
// checks the login cookie of its own login
func TestSAMLConcurrentLoginsAllComplete(t *testing.T) {
	const provider = "saml_okta"
	db := NewInmemoryKVStore()
	store := NewKVSessionStore(db, []byte("test-key-12345678901234567890123456"))
	manager := NewSAMLManager(testutil.TestLogger(), &types.ServerConfig{}, store, db)
	manager.providers = map[string]*saml2.SAMLServiceProvider{provider: {}}
	manager.providerConfigs = map[string]*types.SAMLConfig{provider: {}}
	mux := chi.NewRouter()
	manager.RegisterRoutes(mux)
	app := func(w http.ResponseWriter, r *http.Request) {
		userID, _, err := manager.CheckSAMLAuth(w, r, provider)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if userID != "" {
			w.Header().Set("X-User", userID)
		}
	}
	browser := newTestBrowser(t)

	// start opens a tab; the ACS (covered by
	// TestSAMLManager_SignedAssertionReplayAndLogoutValidation) then turns
	// the pre-login row into the completion row. Returns the redirect url
	// the ACS sends the browser to
	start := func(appURL string) string {
		t.Helper()
		w := browser.navigate(app, appURL)
		testutil.AssertEqualsInt(t, "login redirect", http.StatusFound, w.Code)
		idpURL, err := url.Parse(w.Header().Get("Location"))
		testutil.AssertNoError(t, err)
		relay, err := base64.URLEncoding.DecodeString(idpURL.Query().Get("RelayState"))
		testutil.AssertNoError(t, err)
		state, err := db.FetchKV(t.Context(), string(relay))
		testutil.AssertNoError(t, err)
		testutil.AssertNoError(t, db.DeleteKV(t.Context(), string(relay)))
		completeID := string(relay) + "-complete"
		state[AUTH_KEY], state[USER_KEY], state[GROUPS_KEY], state[SESSION_INDEX_KEY] = true, "alice@example.com", []any{"dev"}, "idx-1"
		expireAt := time.Now().Add(time.Minute)
		testutil.AssertNoError(t, db.StoreKV(t.Context(), completeID, state, &expireAt))
		return "https://app.example.com" + types.INTERNAL_URL_PREFIX + "/sso/" + provider + "/redirect?relay=" +
			base64.URLEncoding.EncodeToString([]byte(completeID))
	}
	urls := []string{"https://app.example.com/a", "https://app.example.com/b", "https://app.example.com/c"}
	redirects := []string{}
	for _, appURL := range urls {
		redirects = append(redirects, start(appURL))
	}
	// The tabs return in another order than they started
	for _, i := range []int{1, 0, 2} {
		w := browser.navigate(mux.ServeHTTP, redirects[i])
		if w.Code != http.StatusFound {
			t.Fatalf("redirect of tab %d: %d %s", i, w.Code, w.Body.String())
		}
		testutil.AssertEqualsString(t, "returns to the page the tab opened", urls[i], w.Header().Get("Location"))
		w = browser.navigate(app, urls[i])
		testutil.AssertEqualsString(t, "signed in user", provider+":alice@example.com", w.Header().Get("X-User"))
	}
	testutil.AssertEqualsInt(t, "state rows left", 0, countRows(db, types.SAML_SESSION_KV_PREFIX))
}

// The page of a refused redirect sends no referrer, cannot be framed, and
// links only to an absolute http(s) url on a served host, without the query
// of the original request
func TestLoginCookieMissingPage(t *testing.T) {
	for _, tc := range []struct {
		name, redirect, link string
	}{
		{"app url, query dropped", "https://app.example.com/a?x=1&y=2#frag", `<a href="https://app.example.com/a" rel="noreferrer">`},
		{"encoded path kept", "https://app.example.com/a%2Fb?x=1", `<a href="https://app.example.com/a%2Fb" rel="noreferrer">`},
		{"markup in the url", `https://app.example.com/"><script>alert(1)</script>`, `<a href="https://app.example.com/%22%3E%3Cscript%3Ealert%281%29%3C/script%3E" rel="noreferrer">`},
		{"host not served", "https://other.example.com/a", ""},
		{"script url", "javascript:alert(1)", ""},
		{"data url", "data:text/html,<script>alert(1)</script>", ""},
		{"relative url", "/a", ""},
		{"no host", "https:///a", ""},
		{"empty", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			loginCookieMissing(w, tc.redirect, func(host string) bool { return host == "app.example.com" })
			testutil.AssertEqualsInt(t, "status", http.StatusBadRequest, w.Code)
			for header, want := range map[string]string{
				"Referrer-Policy":         "no-referrer",
				"X-Frame-Options":         "DENY",
				"X-Content-Type-Options":  "nosniff",
				"Cache-Control":           "no-store",
				"Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
			} {
				testutil.AssertEqualsString(t, header, want, w.Header().Get(header))
			}
			body := w.Body.String()
			testutil.AssertStringContains(t, body, "started in another browser or has expired")
			if tc.link == "" {
				if strings.Contains(body, "<a ") || strings.Contains(body, "<script") {
					t.Fatalf("no link expected for %q: %s", tc.redirect, body)
				}
				return
			}
			testutil.AssertStringContains(t, body, tc.link)
			if strings.Contains(body, "<script") {
				t.Fatalf("unescaped markup: %s", body)
			}
		})
	}
}

// A browser can send the callback of a login twice (a second click on the
// provider's page while the app page is still loading). The duplicate finds
// the login completed: it is returned to the page the login was started
// for, once, instead of getting an error (openrundev/openrun#130)
func TestOAuthDuplicateCallbackReturnsToApp(t *testing.T) {
	const appURL = "https://app.example.com/a?doc=1"
	const doneURL = "https://app.example.com/_openrun/auth/github/redirect?done="
	callbackOf := func(tab *oauthTab) string {
		return "https://callback.example.com/_openrun/auth/github/callback?code=" + tab.code + "&state=" + url.QueryEscape(tab.state)
	}

	t.Run("after the session was set", func(t *testing.T) {
		_, db, idp, routes, app := concurrentOAuthFixture(t)
		browser := newTestBrowser(t)
		tab := startOAuthTab(t, browser, db, idp, routes, app, appURL, "jane")
		w := finishOAuthTab(t, browser, routes, app, tab)
		testutil.AssertEqualsString(t, "signed in user", "github:jane@example.com", w.Header().Get("X-User"))

		w = browser.navigate(routes, callbackOf(tab))
		testutil.AssertEqualsInt(t, "duplicate callback", http.StatusFound, w.Code)
		testutil.AssertEqualsString(t, "to the app domain", doneURL+url.QueryEscape(tab.state), w.Header().Get("Location"))
		w = browser.navigate(routes, w.Header().Get("Location"))
		testutil.AssertEqualsInt(t, "completed redirect", http.StatusFound, w.Code)
		testutil.AssertEqualsString(t, "the page the login was started for", appURL, w.Header().Get("Location"))
		if len(w.Result().Cookies()) != 0 {
			t.Fatalf("the completed redirect set cookies: %v", w.Result().Cookies())
		}
		w = browser.navigate(app, appURL)
		testutil.AssertEqualsString(t, "still signed in", "github:jane@example.com", w.Header().Get("X-User"))

		// Once: a browser which keeps replaying the callback gets the page
		w = browser.navigate(routes, callbackOf(tab))
		assertRetryPage(t, w, "this login has expired or was already completed", "")
		w = browser.navigate(routes, doneURL+url.QueryEscape(tab.state))
		assertRetryPage(t, w, "this login has expired or was already completed", "")
	})

	// The first navigation was cancelled before the redirect endpoint
	// answered: the browser still holds the login cookie, and no session
	t.Run("before the session was set", func(t *testing.T) {
		_, db, idp, routes, app := concurrentOAuthFixture(t)
		browser := newTestBrowser(t)
		tab := startOAuthTab(t, browser, db, idp, routes, app, appURL, "jane")
		w := browser.navigate(routes, callbackOf(tab))
		testutil.AssertEqualsInt(t, "callback", http.StatusFound, w.Code)

		w = browser.navigate(routes, callbackOf(tab))
		testutil.AssertEqualsInt(t, "duplicate callback", http.StatusFound, w.Code)
		w = browser.navigate(routes, w.Header().Get("Location"))
		testutil.AssertEqualsInt(t, "completed redirect", http.StatusFound, w.Code)
		testutil.AssertEqualsString(t, "the page the login was started for", appURL, w.Header().Get("Location"))
		// No session was minted: the page starts a new login
		w = browser.navigate(app, appURL)
		testutil.AssertEqualsString(t, "not signed in", "", w.Header().Get("X-User"))
		testutil.AssertEqualsInt(t, "new login", http.StatusFound, w.Code)
	})

	// Someone else holding the state: no session, and not the parameters of
	// the original request
	t.Run("another browser", func(t *testing.T) {
		_, db, idp, routes, app := concurrentOAuthFixture(t)
		browser, other := newTestBrowser(t), newTestBrowser(t)
		tab := startOAuthTab(t, browser, db, idp, routes, app, appURL, "jane")
		finishOAuthTab(t, browser, routes, app, tab)
		// The other browser has a session of its own with the provider
		otherTab := startOAuthTab(t, other, db, idp, routes, app, "https://app.example.com/b", "mallory")
		finishOAuthTab(t, other, routes, app, otherTab)

		w := other.navigate(routes, callbackOf(tab))
		testutil.AssertEqualsInt(t, "duplicate callback", http.StatusFound, w.Code)
		w = other.navigate(routes, w.Header().Get("Location"))
		testutil.AssertEqualsInt(t, "completed redirect", http.StatusFound, w.Code)
		testutil.AssertEqualsString(t, "without the query", "https://app.example.com/a", w.Header().Get("Location"))
		w = other.navigate(app, appURL)
		testutil.AssertEqualsString(t, "own session only", "github:mallory@example.com", w.Header().Get("X-User"))
	})
}

func TestLoginFlowFallback(t *testing.T) {
	for _, tc := range []struct{ redirect, want string }{
		{"https://app.example.com/a/b?x=1", ""},
		{"https://app.example.com/", ""},
		{"https://app.example.com/_openrun/oauth/authorize?x=1", ""},
		{"https://app.example.com/_openrun/auth/github/callback?code=c&state=s", "https://app.example.com/"},
		{"https://app.example.com//_openrun/auth/github/redirect?state=s", "https://app.example.com/"},
		{"https://app.example.com/_openrun/sso/saml_okta/acs", "https://app.example.com/"},
	} {
		testutil.AssertEqualsString(t, tc.redirect, tc.want, loginFlowFallback(tc.redirect))
	}
}

// The host of a completed login is checked again when its duplicate callback
// is returned to the app: the browser of the login is not sent to a host
// this server stopped serving
func TestOAuthDuplicateCallbackHostNoLongerServed(t *testing.T) {
	manager, db, idp, routes, app := concurrentOAuthFixture(t)
	browser := newTestBrowser(t)
	tab := startOAuthTab(t, browser, db, idp, routes, app, "https://app.example.com/a?doc=1", "jane")
	finishOAuthTab(t, browser, routes, app, tab)

	manager.redirectHostAllowed = func(string) bool { return false }
	w := browser.navigate(routes, "https://app.example.com/_openrun/auth/github/redirect?done="+url.QueryEscape(tab.state))
	assertRetryPage(t, w, "login already completed", "")
	testutil.AssertEqualsString(t, "no redirect", "", w.Header().Get("Location"))
}
