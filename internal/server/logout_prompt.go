// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/openrundev/openrun/internal/types"
)

// A prompt at the identity provider for the first login after a sign-out.
//
// Signing out ends the OpenRun session, not the session the browser has at
// the identity provider. Without more, opening the app again sends the
// browser to the provider, which answers at once, and the user is signed in
// again without seeing a screen: the sign-out looks like it did nothing
// (openrundev/openrun#125).
//
// A sign-out therefore leaves a marker cookie on the app domain, one per
// provider signed out of. A login started while the marker is there adds a
// prompt parameter to its authorization request, so the provider shows its
// login page or account chooser. Every other login stays silent.
//
// The marker is cleared by the login start which uses it, so it applies to
// one login. A provider which does not accept the prompt answers with an
// error page of its own and does not return to the callback: were the
// marker kept until a login completes, every later login would send the
// same prompt and fail the same way until the cookie expired. The price is
// that a login which is abandoned at the provider's screen is followed by a
// silent one.
//
// This is for the user's benefit, it enforces nothing: the marker is a
// cookie the browser holds and the prompt is a request to the provider.
// Whether the user has to authenticate again is the provider's decision

const (
	// LOGIN_PROMPT_KEY is the state row entry with the prompt parameter of a
	// login started after a sign-out
	LOGIN_PROMPT_KEY = "login_prompt"

	logoutPromptLogin         = "login"
	logoutPromptSelectAccount = "select_account"
	logoutPromptNone          = "none"

	// logoutMarkerMaxAge bounds the marker of a browser which does not sign
	// in again
	logoutMarkerMaxAge = 30 * 24 * 3600
)

// validateLogoutPrompt checks the logout_prompt setting of an auth entry.
// A value the provider is known to refuse is rejected here: the provider
// answers it with an error page of its own instead of returning to the
// callback, so the login after each sign-out would fail
func validateLogoutPrompt(providerType, discoveryUrl, value string) error {
	switch value {
	case "", logoutPromptSelectAccount, logoutPromptNone:
		return nil
	case logoutPromptLogin:
		if isGoogleProvider(providerType, discoveryUrl) {
			return fmt.Errorf("logout_prompt %q is not accepted by Google, use %q or %q", value,
				logoutPromptSelectAccount, logoutPromptNone)
		}
		return nil
	}
	return fmt.Errorf("invalid logout_prompt %q, expected %q, %q or %q", value,
		logoutPromptLogin, logoutPromptSelectAccount, logoutPromptNone)
}

// isGoogleProvider reports whether an auth entry signs in with Google: the
// google provider type, or an oidc entry whose discovery document is
// Google's. Google has the account chooser, it refuses prompt=login
func isGoogleProvider(providerType, discoveryUrl string) bool {
	if providerType == "google" {
		return true
	}
	if providerType != "oidc" {
		return false
	}
	parsed, err := url.Parse(discoveryUrl)
	return err == nil && strings.EqualFold(parsed.Hostname(), "accounts.google.com")
}

// logoutPromptFor returns the prompt parameter for the first login with a
// provider after a sign-out, "" for none. The default depends on the
// provider: the account chooser where the provider documents that value and
// not "login" (Google, also through an oidc entry, and GitHub), the login
// page for the other OpenID Connect providers, and nothing for a provider
// with no such parameter
func logoutPromptFor(providerType, discoveryUrl, configured string) string {
	switch configured {
	case logoutPromptNone:
		return ""
	case logoutPromptLogin, logoutPromptSelectAccount:
		return configured
	}
	if isGoogleProvider(providerType, discoveryUrl) {
		return logoutPromptSelectAccount
	}
	switch providerType {
	case "github":
		return logoutPromptSelectAccount
	case "oidc", "okta", "auth0", "azuread", "microsoftonline":
		return logoutPromptLogin
	}
	return ""
}

// logoutMarkerName returns the name of the marker cookie of a provider. The
// provider name is hashed: it comes from the config and becomes part of a
// cookie name
func logoutMarkerName(providerName string) string {
	sum := sha256.Sum256([]byte(providerName))
	return types.LOGOUT_MARKER_COOKIE_PREFIX + hex.EncodeToString(sum[:8])
}

// setLogoutMarker records, in the browser, a sign-out from a provider. The
// cookie is for the whole host: a login can start from any app path. It is
// not forwarded to apps (isOpenRunCookieName)
func setLogoutMarker(w http.ResponseWriter, providerName string, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     logoutMarkerName(providerName),
		Value:    "1",
		Path:     "/",
		MaxAge:   logoutMarkerMaxAge,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}

// clearLogoutMarker removes the marker of a provider, when a login which
// uses it is started
func clearLogoutMarker(w http.ResponseWriter, providerName string, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     logoutMarkerName(providerName),
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}

// hasLogoutMarker reports whether the browser signed out from the provider
// and has not started a login with it since
func hasLogoutMarker(r *http.Request, providerName string) bool {
	_, err := r.Cookie(logoutMarkerName(providerName))
	return err == nil
}

// withLoginPrompt returns the provider's authorization url with the prompt
// parameter of a login started after a sign-out. A value which is not one
// of the prompts this server sends leaves the url as it is
func withLoginPrompt(authUrl, prompt string) string {
	if prompt != logoutPromptLogin && prompt != logoutPromptSelectAccount {
		return authUrl
	}
	parsed, err := url.Parse(authUrl)
	if err != nil {
		return authUrl
	}
	query := parsed.Query()
	query.Set("prompt", prompt)
	parsed.RawQuery = query.Encode()
	return parsed.String()
}
