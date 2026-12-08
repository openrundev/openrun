// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"html"
	"net/http"
	"net/url"

	"github.com/gorilla/sessions"
	"github.com/openrundev/openrun/internal/passwd"
	"github.com/openrundev/openrun/internal/types"
)

// Per-login cookies for the OAuth and SAML flows.
//
// A browser can have several logins in flight for one provider (two tabs, a
// restored browser session, a double click). Each login therefore keeps its
// own state: the keystore row keyed by the state, and one cookie per domain
// named after that login. Nothing is shared between two logins, so a login
// start, a failed callback or a completed login never changes the state of
// another one. The provider session cookie is written only when a login
// completes.
//
//   - The login cookie is set on the app domain by the login start and holds
//     the nonce of the state row. The redirect endpoint mints a session only
//     for the browser which presents it: this is what binds a login to the
//     browser that started it.
//   - The binding cookie is set on the callback domain by the OAuth provider
//     login step and checked by the callback, so that a callback url opened
//     in another browser is refused before the code is exchanged.
//
// Both are scoped to the path of the endpoint which checks them, they are
// not sent with app requests. Neither has a keystore row

const (
	// LOGIN_ID_KEY is the state row entry naming the login cookie. It is not
	// a secret: the cookie value (the nonce) is
	LOGIN_ID_KEY = "login_id"
	// PROVIDER_SESSION_KEY is the state row entry holding the marshaled goth
	// session of an OAuth login (the auth URL, the OIDC nonce and the PKCE
	// verifier). It stays in the pre-login row, it is not carried to the
	// completion row
	PROVIDER_SESSION_KEY = "provider_session"

	loginIDBytes = 8
)

// newLoginID returns the random id naming the login cookie of one login
func newLoginID() (string, error) {
	id, err := passwd.GenerateRandomKey(loginIDBytes)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(id), nil
}

// loginCookieName returns the name of the login cookie for a login id read
// from a state row, false if the id is not one newLoginID creates (the id
// becomes part of a cookie name)
func loginCookieName(loginID string) (string, bool) {
	if len(loginID) != base64.RawURLEncoding.EncodedLen(loginIDBytes) {
		return "", false
	}
	for _, c := range []byte(loginID) {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return "", false
		}
	}
	return types.LOGIN_COOKIE_PREFIX + loginID, true
}

// bindingCookieName returns the name of the callback-domain cookie for a
// state token. The name is derived from the state, so the provider login
// step needs no keystore write and a reload sets the same cookie again
func bindingCookieName(state string) string {
	sum := sha256.Sum256([]byte(state))
	return types.LOGIN_BINDING_COOKIE_PREFIX + hex.EncodeToString(sum[:8])
}

// bindingKeyFrom derives the key of the binding cookie values from the
// session key, which all the server instances share
func bindingKeyFrom(sessionKey []byte) []byte {
	mac := hmac.New(sha256.New, sessionKey)
	mac.Write([]byte("openrun login callback binding"))
	return mac.Sum(nil)
}

// bindingCookieValue returns the value of the binding cookie for a state
// token of a provider. Only the server can compute it; a browser gets it by
// going through the provider login step with that state
func bindingCookieValue(key []byte, provider, state string) string {
	mac := hmac.New(sha256.New, key)
	// The length keeps the provider and the state apart
	mac.Write(fmt.Appendf(nil, "%d:%s:%s", len(provider), provider, state))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// setPerLoginCookie sets a login or binding cookie, scoped to the path of
// the one endpoint which checks it
func setPerLoginCookie(w http.ResponseWriter, name, value, path string, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     path,
		MaxAge:   preAuthSessionMaxAge,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}

// clearPerLoginCookie removes a login or binding cookie after its login
// completed; one of an abandoned login expires on its own
func clearPerLoginCookie(w http.ResponseWriter, name, path string, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     path,
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}

// perLoginCookieMatches reports whether the request carries the named cookie
// with the expected value
func perLoginCookieMatches(r *http.Request, name, expected string) bool {
	if expected == "" {
		return false
	}
	cookie, err := r.Cookie(name)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(expected)) == 1
}

// checkLoginCookie verifies that the browser calling a redirect endpoint is
// the one which started the login of a completion row: it has to present
// the login cookie named by the row with the row's nonce. Returns the cookie
// name, to clear it once the login completed
func checkLoginCookie(r *http.Request, stateMap map[string]any) (string, bool) {
	loginID, _ := stateValueString(stateMap, LOGIN_ID_KEY)
	cookieName, ok := loginCookieName(loginID)
	if !ok {
		return "", false
	}
	nonce, _ := stateValueString(stateMap, NONCE_KEY)
	return cookieName, perLoginCookieMatches(r, cookieName, nonce)
}

// loginCookieMissing writes the response of a redirect endpoint whose
// completion token is valid but which did not get the login cookie (another
// browser, cookies cleared or blocked, or a login older than the cookie
// lifetime). The page links to the page the login was started for, which
// starts a new login; it is not followed automatically, so a browser which
// keeps losing the cookie cannot loop.
//
// The link is the app url without its query (retryLinkWithoutQuery). The
// completion token goes to whoever completed the provider step for the
// state, which is not always the browser that started the login: someone
// holding a pending state of another browser can complete it with an account
// of their own. Without the login cookie the caller does not get the
// parameters of the original request.
//
// The completion token in this page's url is still valid (a refused redirect
// consumes nothing), so the page sends no referrer: following the link must
// not hand the token to the app in a Referer header
func loginCookieMissing(w http.ResponseWriter, redirectUrl string, hostAllowed func(string) bool) {
	loginRetryPage(w, http.StatusBadRequest, loginStateOtherBrowserMessage, retryLinkWithoutQuery(redirectUrl, hostAllowed))
}

// loginRetryPage writes the response of a login step which cannot complete
// its login: a short page with the reason and, when redirectUrl is an
// absolute http(s) url, a link to it. The url is the page the login was
// started for, opening it starts a new login. The link is not followed
// automatically, so a browser which keeps failing the same way (cookies
// blocked, a provider which keeps returning an error) cannot loop.
//
// The url of the failed step can hold a token which is still valid, so the
// page sends no referrer: following the link must not hand the token to the
// app in a Referer header
func loginRetryPage(w http.ResponseWriter, status int, message, redirectUrl string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	link := ""
	if parsed, err := url.Parse(redirectUrl); err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Host != "" {
		link = `<p><a href="` + html.EscapeString(redirectUrl) + `" rel="noreferrer">Start the login again</a></p>`
	}
	fmt.Fprint(w, `<!DOCTYPE html><html><head><meta charset="utf-8"><title>Login not completed</title></head><body>`+ //nolint:errcheck
		`<p>`+html.EscapeString(message)+`</p>`+
		link+`</body></html>`)
}

// Messages of the callback's retry pages. The ones for a state mismatch keep
// the text of the plain response they replace
const (
	loginStateUnknownMessage = "error matching session state: this login has expired or was already completed. " +
		"Open the application again to start a new login."
	loginStateOtherBrowserMessage = "error matching session state: this login was started in another browser or has expired."
	loginAlreadyCompletedMessage  = "error matching session state, login already completed"
	loginProviderDeniedMessage    = "The identity provider did not complete the login."
	loginProviderFailedMessage    = "login with the identity provider failed"
)

// retryLinkWithoutQuery returns the page a login was started for without its
// query, fragment and user information, "" if it is not a url this server
// may link to. It is the link shown to a caller which presented a pending
// state on the callback domain, which may not be the browser that started
// the login: it gets the way back to the app, not the parameters of the
// original request. The path is kept as it was written (an encoded slash
// stays encoded, it can name another resource of the app)
func retryLinkWithoutQuery(redirectUrl string, hostAllowed func(string) bool) string {
	parsed, err := url.Parse(redirectUrl)
	if err != nil || !completionRedirectAllowed(parsed, hostAllowed) {
		return ""
	}
	parsed.User = nil
	parsed.RawQuery, parsed.ForceQuery = "", false
	parsed.Fragment, parsed.RawFragment = "", ""
	return parsed.String()
}

// kvSessionKey is the keystore key of a KVSessionStore session row
func kvSessionKey(cookieName, sessionID string) string {
	return types.HTTP_SESSION_KV_PREFIX + cookieName + ":" + sessionID
}

// newAuthenticatedSession returns the provider session a completed login
// writes its values into: always a new session with a new id and no values,
// whatever the browser's cookie held before (a fixated or stale session is
// never continued).
//
// The row the cookie named before is deleted, unless it is an authenticated
// session: that is the session of another tab which completed its login a
// moment ago, and requests that tab already sent must still succeed. It
// expires on its own
func newAuthenticatedSession(w http.ResponseWriter, r *http.Request, store sessions.Store, db KVStore, cookieName string) (*sessions.Session, bool) {
	session, ok := freshPreAuthSession(w, r, store, cookieName)
	if !ok {
		return nil, false
	}
	if auth, _ := session.Values[AUTH_KEY].(bool); !auth && session.ID != "" {
		// Best effort: the row has an expiry of its own
		_, _ = db.DeleteKVIfPresent(r.Context(), kvSessionKey(cookieName, session.ID))
	}
	session.ID = ""
	session.IsNew = true
	session.Values = make(map[any]any)
	return session, true
}
