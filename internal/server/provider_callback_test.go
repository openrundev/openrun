// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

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
// login start (where the gothic handshake cookie is set) are on the entry's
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
