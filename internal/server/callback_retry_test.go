// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/gorilla/sessions"
	"github.com/markbates/goth"
	"github.com/openrundev/openrun/internal/testutil"
	"github.com/openrundev/openrun/internal/types"
)

// A callback which cannot complete its login answers with a page which links
// back to the app where the app is known, instead of a bare error which a
// reload can only repeat (openrundev/openrun#123)
func TestOAuthCallbackRetryPage(t *testing.T) {
	const redirectURL = "https://app.example.com/dashboard?token=secret#frag"
	const pathLink = `<a href="https://app.example.com/dashboard" rel="noreferrer">`
	sessionID := types.OAUTH_SESSION_KV_PREFIX + "pending-login"
	state := base64.URLEncoding.EncodeToString([]byte(sessionID))

	for _, tc := range []struct {
		name        string
		stored      bool   // the pre-login row exists
		redirect    string // the row's redirect url
		binding     bool   // the browser holds the binding cookie
		query       string // added to the callback url
		providerErr error
		hostAllowed func(string) bool
		status      int
		message     string
		link        string // "" for no link
		exchanged   bool   // the code exchange was attempted
	}{
		{name: "state not stored", binding: true, status: http.StatusBadRequest,
			message: "this login has expired or was already completed"},
		{name: "no binding cookie", stored: true, redirect: redirectURL, status: http.StatusBadRequest,
			message: "started in another browser or has expired", link: pathLink},
		{name: "no binding cookie, host not served", stored: true, redirect: redirectURL,
			hostAllowed: func(string) bool { return false }, status: http.StatusBadRequest,
			message: "started in another browser or has expired"},
		{name: "no binding cookie, script url", stored: true, redirect: "javascript:alert(1)", status: http.StatusBadRequest,
			message: "started in another browser or has expired"},
		{name: "provider error response", stored: true, redirect: redirectURL, binding: true,
			query: "&error=access_denied&error_description=user+denied", status: http.StatusBadRequest,
			message: "The identity provider did not complete the login.", link: pathLink},
		{name: "provider error response, host not served", stored: true, redirect: redirectURL, binding: true,
			query: "&error=access_denied", hostAllowed: func(string) bool { return false }, status: http.StatusBadRequest,
			message: "The identity provider did not complete the login."},
		{name: "code exchange fails", stored: true, redirect: redirectURL, binding: true, query: "&code=abc",
			providerErr: errors.New("oauth2: cannot fetch token: 503 secret-response-body"), status: http.StatusInternalServerError,
			message: "login with the identity provider failed", link: pathLink, exchanged: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			manager, db := newOAuthSessionTestManager(t)
			manager.redirectHostAllowed = tc.hostAllowed
			exchanged := false
			originalComplete := completeProviderAuth
			completeProviderAuth = func(string, string, url.Values) (goth.User, error) {
				exchanged = true
				return goth.User{}, tc.providerErr
			}
			t.Cleanup(func() { completeProviderAuth = originalComplete })
			if tc.stored {
				expireAt := time.Now().Add(preAuthStateMaxAge)
				testutil.AssertNoError(t, db.StoreKV(t.Context(), sessionID, map[string]any{
					AUTH_KEY: false, PROVIDER_NAME_KEY: "github", REDIRECT_URL: tc.redirect, NONCE_KEY: "nonce",
					LOGIN_ID_KEY: testLoginID, PROVIDER_SESSION_KEY: "provider-session",
				}, &expireAt))
			}
			r := oauthProviderRequest("/auth/github/callback?state=" + state + tc.query)
			if tc.binding {
				r.AddCookie(oauthBindingCookie(manager, "github", state))
			}
			w := httptest.NewRecorder()
			manager.authCallback(w, r)

			testutil.AssertEqualsInt(t, "status", tc.status, w.Code)
			testutil.AssertEqualsString(t, "no redirect", "", w.Header().Get("Location"))
			testutil.AssertEqualsString(t, "referrer policy", "no-referrer", w.Header().Get("Referrer-Policy"))
			testutil.AssertEqualsString(t, "cache control", "no-store", w.Header().Get("Cache-Control"))
			testutil.AssertEqualsBool(t, "code exchange attempted", tc.exchanged, exchanged)
			body := w.Body.String()
			testutil.AssertStringContains(t, body, tc.message)
			if strings.Contains(body, "secret-response-body") {
				t.Fatalf("the provider's error was returned to the caller: %s", body)
			}
			// The binding cookie can be obtained by anyone holding the state
			// (the provider login step), so no response has the parameters
			// of the original request
			if strings.Contains(body, "token=secret") {
				t.Fatalf("the query of the app url was returned to the caller: %s", body)
			}
			if tc.link == "" {
				if strings.Contains(body, "<a ") {
					t.Fatalf("no link expected: %s", body)
				}
			} else {
				testutil.AssertStringContains(t, body, tc.link)
			}
			if len(w.Result().Cookies()) != 0 {
				t.Fatalf("a failed callback set cookies: %v", w.Result().Cookies())
			}
			// A failed callback consumes nothing: the row of a pending login
			// is still there for the browser which holds its cookies
			_, err := db.FetchKV(t.Context(), sessionID)
			testutil.AssertEqualsBool(t, "state row present", tc.stored, err == nil)
		})
	}
}

func TestRetryLinkWithoutQuery(t *testing.T) {
	served := func(host string) bool { return host == "app.example.com" }
	for _, tc := range []struct{ name, redirect, want string }{
		{"query and fragment dropped", "https://app.example.com/a/b?x=1#y", "https://app.example.com/a/b"},
		{"encoded slash kept", "https://app.example.com/child%2Fitem?token=secret", "https://app.example.com/child%2Fitem"},
		{"encoded path kept", "https://app.example.com/a%20b/%3Fq?x=1", "https://app.example.com/a%20b/%3Fq"},
		{"empty query dropped", "https://app.example.com/a?", "https://app.example.com/a"},
		{"port kept", "https://app.example.com:8443/a", "https://app.example.com:8443/a"},
		{"userinfo dropped", "https://user:pass@app.example.com/a", "https://app.example.com/a"},
		{"host not served", "https://evil.example.com/a", ""},
		{"script url", "javascript:alert(1)", ""},
		{"relative", "/a", ""},
		{"empty", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testutil.AssertEqualsString(t, "link", tc.want, retryLinkWithoutQuery(tc.redirect, served))
		})
	}
}

func TestTruncateForLog(t *testing.T) {
	testutil.AssertEqualsString(t, "short", "access_denied", truncateForLog("access_denied"))
	testutil.AssertEqualsInt(t, "long", 203, len(truncateForLog(strings.Repeat("a", 5000))))
	// 199 bytes, then a two byte character across the limit: cut before it
	testutil.AssertEqualsString(t, "character boundary", strings.Repeat("a", 199)+"...",
		truncateForLog(strings.Repeat("a", 199)+strings.Repeat("é", 10)))
}

// lostRaceKV is a keystore in which every atomic consume is lost to a
// concurrent request: the row was read, and is gone when it is deleted
type lostRaceKV struct{ KVStore }

func (lostRaceKV) DeleteKVIfPresent(context.Context, string) (bool, error) { return false, nil }

const retryTestRedirect = "https://app.example.com/dashboard?token=secret"
const retryTestPathLink = `<a href="https://app.example.com/dashboard" rel="noreferrer">`
const retryTestFullLink = `<a href="https://app.example.com/dashboard?token=secret" rel="noreferrer">`

// assertRetryPage checks a retry page: its status and message, and its link
// ("" for none)
func assertRetryPage(t *testing.T, w *httptest.ResponseRecorder, message, link string) {
	t.Helper()
	body := w.Body.String()
	testutil.AssertEqualsInt(t, "status", http.StatusBadRequest, w.Code)
	testutil.AssertEqualsString(t, "content type", "text/html; charset=utf-8", w.Header().Get("Content-Type"))
	testutil.AssertEqualsString(t, "referrer policy", "no-referrer", w.Header().Get("Referrer-Policy"))
	testutil.AssertStringContains(t, body, message)
	if link == "" {
		if strings.Contains(body, "<a ") {
			t.Fatalf("no link expected: %s", body)
		}
		return
	}
	testutil.AssertStringContains(t, body, link)
}

// The provider login step answers a state it cannot use with the retry page
func TestOAuthProviderLoginRetryPage(t *testing.T) {
	sessionID := types.OAUTH_SESSION_KV_PREFIX + "pending-login"
	state := base64.URLEncoding.EncodeToString([]byte(sessionID))

	t.Run("state not stored", func(t *testing.T) {
		manager, _ := newOAuthSessionTestManager(t)
		w := httptest.NewRecorder()
		manager.providerLogin(w, oauthProviderRequest("/auth/github/login?state="+state))
		assertRetryPage(t, w, "this login has expired or was already completed", "")
	})
	// A login started before an upgrade: the caller holds only the state, so
	// the link is the one without the query
	t.Run("row without a provider session", func(t *testing.T) {
		manager, db := newOAuthSessionTestManager(t)
		expireAt := time.Now().Add(preAuthStateMaxAge)
		testutil.AssertNoError(t, db.StoreKV(t.Context(), sessionID, map[string]any{
			AUTH_KEY: false, PROVIDER_NAME_KEY: "github", REDIRECT_URL: retryTestRedirect, NONCE_KEY: "nonce", LOGIN_ID_KEY: testLoginID,
		}, &expireAt))
		w := httptest.NewRecorder()
		manager.providerLogin(w, oauthProviderRequest("/auth/github/login?state="+state))
		assertRetryPage(t, w, "this login has expired or was already completed", retryTestPathLink)
		if cookieWithPrefix(w.Result().Cookies(), types.LOGIN_BINDING_COOKIE_PREFIX) != nil {
			t.Fatal("a refused provider login step set the binding cookie")
		}
	})
}

// A callback which loses the consume of its state to a concurrent duplicate
// gets the retry page, with the link without the query
func TestOAuthCallbackLostRaceRetryPage(t *testing.T) {
	sessionID := types.OAUTH_SESSION_KV_PREFIX + "pending-login"
	state := base64.URLEncoding.EncodeToString([]byte(sessionID))
	manager, db := newOAuthSessionTestManager(t)
	originalComplete := completeProviderAuth
	completeProviderAuth = func(string, string, url.Values) (goth.User, error) {
		return goth.User{UserID: "subject", NickName: "user"}, nil
	}
	t.Cleanup(func() { completeProviderAuth = originalComplete })
	expireAt := time.Now().Add(preAuthStateMaxAge)
	testutil.AssertNoError(t, db.StoreKV(t.Context(), sessionID, map[string]any{
		AUTH_KEY: false, PROVIDER_NAME_KEY: "github", REDIRECT_URL: retryTestRedirect, NONCE_KEY: "nonce",
		LOGIN_ID_KEY: testLoginID, PROVIDER_SESSION_KEY: "provider-session",
	}, &expireAt))
	manager.db = lostRaceKV{db}
	w := httptest.NewRecorder()
	manager.authCallback(w, oauthCallbackRequest(manager, state))
	assertRetryPage(t, w, "login already completed", retryTestPathLink)
}

// The redirect endpoints answer a completion token which is unknown, or
// which a concurrent request consumed, with the retry page. The second is
// reached only with the login cookie, so it links to the full app url
func TestRedirectRetryPage(t *testing.T) {
	const nonce = "browser-nonce"
	completion := func(provider string) map[string]any {
		return map[string]any{
			AUTH_KEY: true, PROVIDER_NAME_KEY: provider, REDIRECT_URL: retryTestRedirect, NONCE_KEY: nonce,
			USER_KEY: "user", GROUPS_KEY: []any{}, SESSION_INDEX_KEY: "index", LOGIN_ID_KEY: testLoginID,
		}
	}
	for _, flow := range []struct {
		name, prefix, provider string
		// serve returns the redirect endpoint of a manager on the keystore
		serve func(t *testing.T, db KVStore) func(state string, w *httptest.ResponseRecorder, r func(target string) *http.Request)
	}{
		{"oauth", types.OAUTH_SESSION_KV_PREFIX, "github", func(t *testing.T, db KVStore) func(string, *httptest.ResponseRecorder, func(string) *http.Request) {
			manager, _ := newOAuthSessionTestManager(t)
			manager.db = db
			return func(state string, w *httptest.ResponseRecorder, r func(string) *http.Request) {
				manager.redirect(w, r("/auth/github/redirect?state="+state))
			}
		}},
		{"saml", types.SAML_SESSION_KV_PREFIX, "saml_okta", func(t *testing.T, db KVStore) func(string, *httptest.ResponseRecorder, func(string) *http.Request) {
			manager := NewSAMLManager(testutil.TestLogger(), &types.ServerConfig{},
				sessions.NewCookieStore([]byte("test-key-12345678901234567890123456")), db)
			mux := chi.NewRouter()
			manager.RegisterRoutes(mux)
			return func(state string, w *httptest.ResponseRecorder, r func(string) *http.Request) {
				mux.ServeHTTP(w, r("/_openrun/sso/saml_okta/redirect?relay="+state))
			}
		}},
	} {
		sessionID := flow.prefix + "completion-token"
		state := base64.URLEncoding.EncodeToString([]byte(sessionID))
		request := func(target string) *http.Request {
			r := httptest.NewRequest(http.MethodGet, target, nil)
			rctx := chi.NewRouteContext()
			rctx.URLParams.Add("provider", flow.provider)
			r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx))
			r.AddCookie(testLoginCookie(nonce))
			return r
		}
		t.Run(flow.name+" token not stored", func(t *testing.T) {
			w := httptest.NewRecorder()
			flow.serve(t, NewInmemoryKVStore())(state, w, request)
			assertRetryPage(t, w, "this login has expired or was already completed", "")
		})
		t.Run(flow.name+" token consumed by a concurrent request", func(t *testing.T) {
			db := NewInmemoryKVStore()
			expireAt := time.Now().Add(time.Minute)
			testutil.AssertNoError(t, db.StoreKV(t.Context(), sessionID, completion(flow.provider), &expireAt))
			w := httptest.NewRecorder()
			flow.serve(t, lostRaceKV{db})(state, w, request)
			assertRetryPage(t, w, "login already completed", retryTestFullLink)
			if len(w.Result().Cookies()) != 0 {
				t.Fatalf("a refused redirect set cookies: %v", w.Result().Cookies())
			}
		})
	}
}
