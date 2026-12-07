// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"net/http"

	"github.com/openrundev/openrun/internal/types"
)

// testLoginID is the login id of state rows created directly by tests (a
// login started through beginLogin has a random one)
const testLoginID = "testlogin01"

// testLoginCookie is the app-domain login cookie the browser which started
// the testLoginID login holds
func testLoginCookie(nonce string) *http.Cookie {
	return &http.Cookie{Name: types.LOGIN_COOKIE_PREFIX + testLoginID, Value: nonce}
}

// oauthBindingCookie is the callback-domain cookie of a browser which went
// through the provider login step with the state
func oauthBindingCookie(manager *OAuthManager, provider, state string) *http.Cookie {
	return &http.Cookie{Name: bindingCookieName(state), Value: bindingCookieValue(manager.bindingKey, provider, state)}
}

// oauthCallbackRequest is the provider's callback for a state, in a browser
// which went through the github provider login step with it
func oauthCallbackRequest(manager *OAuthManager, state string) *http.Request {
	r := oauthProviderRequest("/auth/github/callback?state=" + state)
	r.AddCookie(oauthBindingCookie(manager, "github", state))
	return r
}

// cookieWithPrefix returns the cookie with the name prefix from a response's
// cookies, nil if there is none
func cookieWithPrefix(cookies []*http.Cookie, prefix string) *http.Cookie {
	for _, cookie := range cookies {
		if len(cookie.Name) >= len(prefix) && cookie.Name[:len(prefix)] == prefix {
			return cookie
		}
	}
	return nil
}
