// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/openrundev/openrun/internal/system"
	"github.com/openrundev/openrun/internal/types"
)

func TestParseGitAuthDomains(t *testing.T) {
	valid := map[string]gitAuthDomain{
		"github.com":            {host: "github.com"},
		" GitHub.COM. ":         {host: "github.com"},
		"*.example.com":         {host: "example.com", wildcard: true},
		"git.example.com:8443":  {host: "git.example.com", port: 8443},
		"*.example.com:8443":    {host: "example.com", wildcard: true, port: 8443},
		"[::1]":                 {host: "::1"},
		"[::1]:8443":            {host: "::1", port: 8443},
		"10.0.0.5":              {host: "10.0.0.5"},
		"localhost":             {host: "localhost"},
		"xn--bcher-kva.example": {host: "xn--bcher-kva.example"},
	}
	for entry, want := range valid {
		got, err := parseGitAuthDomains([]string{entry})
		if err != nil {
			t.Errorf("%q: unexpected error %v", entry, err)
			continue
		}
		if got[0] != want {
			t.Errorf("%q: got %+v, want %+v", entry, got[0], want)
		}
	}

	invalid := []string{
		"", "  ", "https://github.com", "github.com/org", "git@github.com", "*", "*.", "git*.example.com",
		"*.*.example.com", "github.com:", "github.com:abc", "github.com:0", "github.com:70000", "::1", "[::1",
		"[::1]x", "[::1]:", "a b.com",
		// Entries which would be accepted but never match
		"*.[::1]", "*.10.0.0.5", ".example.com", "*..example.com", "github.com..", "git..example.com",
		"github.com?x", "github.com#x", "github.com\\x", "github.com\nx", "git\x00hub.com", "[::1%eth0]",
	}
	for _, entry := range invalid {
		if _, err := parseGitAuthDomains([]string{"github.com", entry}); err == nil {
			t.Errorf("%q: expected an error", entry)
		} else if !strings.Contains(err.Error(), gitAuthDomainsKey) {
			t.Errorf("%q: error does not name the setting: %v", entry, err)
		}
	}
}

func TestGitAuthHostAllowed(t *testing.T) {
	allowed := []string{"github.com", "*.corp.example.com", "git.example.com:8443", "[::1]:9000"}
	tests := []struct {
		repo string
		want bool
	}{
		{"https://github.com/org/repo", true},
		{"https://GitHub.com/org/repo", true},
		{"https://github.com./org/repo", true},
		{"https://github.com:443/org/repo", true},
		{"http://github.com/org/repo", true},
		{"git@github.com:org/repo.git", true},
		{"ssh://git@github.com/org/repo.git", true},
		{"ssh://git@github.com:22/org/repo.git", true},
		{"https://github.com:8443/org/repo", false},
		{"http://github.com:8080/org/repo", false},
		{"ssh://git@github.com:2222/org/repo.git", false},
		{"https://gitlab.com/org/repo", false},
		{"https://evil.com/github.com/repo", false},
		{"https://github.com.evil.com/org/repo", false},
		{"https://evilgithub.com/org/repo", false},
		{"https://github.com@evil.com/org/repo", false},
		{"https://github.com:pass@evil.com/org/repo", false},
		{"https://evil.com#@github.com/org/repo", false},
		{"https://evil.com?github.com/org/repo", false},
		{"git@evil.com:github.com/repo.git", false},
		{"https://api.github.com/org/repo", false},
		// Subdomain wildcard: any depth, not the apex
		{"https://git.corp.example.com/org/repo", true},
		{"https://a.b.corp.example.com/org/repo", true},
		{"https://corp.example.com/org/repo", false},
		{"https://xcorp.example.com/org/repo", false},
		{"https://git.corp.example.com:8443/org/repo", false},
		// An entry with a port matches only that port
		{"https://git.example.com:8443/org/repo", true},
		{"https://git.example.com/org/repo", false},
		{"https://[::1]:9000/org/repo", true},
		{"https://[::1]/org/repo", false},
		// Malformed hosts are not matched, the wildcard needs a non empty label
		{"https://.corp.example.com/org/repo", false},
		{"git@evil.com@.corp.example.com:org/repo.git", false},
		{"git@evil.com@git.corp.example.com:org/repo.git", false},
		{"https://git..corp.example.com/org/repo", false},
		// A protocol without a known default port does not match a portless entry
		{"foo://github.com/org/repo", false},
		{"foo://git.example.com:8443/org/repo", true},
	}
	for _, tc := range tests {
		got, host, err := gitAuthHostAllowed(allowed, tc.repo)
		if err != nil {
			t.Errorf("%s: unexpected error %v", tc.repo, err)
			continue
		}
		if got != tc.want {
			t.Errorf("%s: allowed = %t, want %t (host %q)", tc.repo, got, tc.want, host)
		}
	}

	// An empty list allows every host, the behavior before the setting
	for _, repo := range []string{"https://evil.com/org/repo", "git@evil.com:org/repo.git"} {
		if ok, _, err := gitAuthHostAllowed(nil, repo); err != nil || !ok {
			t.Errorf("%s: empty list must allow, got %t %v", repo, ok, err)
		}
	}

	// A repo on the server's disk gets no credentials over the network
	if ok, _, err := gitAuthHostAllowed(allowed, "file:///srv/git/repo.git"); err != nil || !ok {
		t.Errorf("file repo: got %t %v", ok, err)
	}
	if _, _, err := gitAuthHostAllowed([]string{"https://github.com"}, "https://github.com/org/repo"); err == nil {
		t.Errorf("a malformed list must be an error, not allow")
	}

	// The host in messages keeps the ipv6 brackets with a port
	if _, host, _ := gitAuthHostAllowed(allowed, "https://[::1]:9001/org/repo"); host != "[::1]:9001" {
		t.Errorf("ipv6 host description = %q", host)
	}
	if _, host, _ := gitAuthHostAllowed(allowed, "https://gitlab.com:8443/org/repo"); host != "gitlab.com:8443" {
		t.Errorf("host description = %q", host)
	}
}

// A redirect from a listed host to the same host on another port (or to a
// subdomain) keeps the Authorization header in net/http. The git client's
// redirect check has to drop it
func TestGitAuthNotSentOnRedirect(t *testing.T) {
	target := newGitAuthRecorder(t)
	var mu sync.Mutex
	originAuths := 0
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if r.Header.Get("Authorization") != "" {
			originAuths++
		}
		mu.Unlock()
		http.Redirect(w, r, target.URL+r.URL.RequestURI(), http.StatusFound)
	}))
	t.Cleanup(origin.Close)
	originUrl, err := url.Parse(origin.URL)
	if err != nil {
		t.Fatal(err)
	}

	server := gitAuthTestServer([]string{originUrl.Host}, "pat")
	cache := &RepoCache{server: server, rootDir: t.TempDir(), cache: map[Repo]CacheDir{}, shaCache: map[Repo]string{}}
	if _, err := cache.GetSha(context.Background(), origin.URL+"/org/repo", "main", "pat"); err == nil {
		t.Fatalf("expected an error, the redirect target is not a git repo")
	}
	if originAuths == 0 {
		t.Errorf("the listed host did not get the credential")
	}
	reqs, auths := target.counts()
	if reqs == 0 {
		t.Errorf("the redirect was not followed")
	}
	if auths != 0 {
		t.Errorf("the redirect target on another port got the credential in %d requests", auths)
	}

	same, _ := url.Parse("https://github.com/a")
	for other, want := range map[string]bool{
		"https://github.com/b": true, "https://GitHub.com:443/b": true, "https://github.com:8443/b": false,
		"https://sub.github.com/b": false, "http://github.com/b": false, "https://evil.com/b": false,
	} {
		otherUrl, _ := url.Parse(other)
		if got := sameGitHostPort(otherUrl, same); got != want {
			t.Errorf("sameGitHostPort(%s) = %t, want %t", other, got, want)
		}
	}
}

// gitAuthRecorder is a http server which records the Authorization header
// of each request and answers 404, like the recorder of GHSA-xw8g-3qhj-j38w
type gitAuthRecorder struct {
	*httptest.Server
	mu       sync.Mutex
	requests int
	auths    []string
}

func newGitAuthRecorder(t *testing.T) *gitAuthRecorder {
	rec := &gitAuthRecorder{}
	rec.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.mu.Lock()
		rec.requests++
		if auth := r.Header.Get("Authorization"); auth != "" {
			rec.auths = append(rec.auths, auth)
		}
		rec.mu.Unlock()
		http.NotFound(w, r)
	}))
	t.Cleanup(rec.Close)
	return rec
}

func (r *gitAuthRecorder) counts() (int, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.requests, len(r.auths)
}

func gitAuthTestServer(allowed []string, defaultAuth string) *Server {
	return &Server{
		Logger: types.NewLogger(&types.LogConfig{Level: "ERROR"}),
		staticConfig: &types.ServerConfig{
			Security: types.SecurityConfig{DefaultGitAuth: defaultAuth, GitAuthAllowedDomains: allowed},
			GitAuth: map[string]types.GitAuthEntry{
				"pat": {UserID: "example-user", Password: "FAKE-PAT-not-a-real-token"},
			},
		},
	}
}

func TestGitAuthAllowedDomainsCredentialSend(t *testing.T) {
	rec := newGitAuthRecorder(t)
	recUrl, err := url.Parse(rec.URL)
	if err != nil {
		t.Fatal(err)
	}
	source := rec.URL + "/org/repo"
	ctx := context.Background()

	run := func(name string, server *Server, gitAuth string, op string) (int, int, error) {
		t.Helper()
		beforeReq, beforeAuth := rec.counts()
		cache := &RepoCache{server: server, rootDir: t.TempDir(), cache: map[Repo]CacheDir{}, shaCache: map[Repo]string{}}
		var err error
		if op == "sha" {
			_, err = cache.GetSha(ctx, source, "main", gitAuth)
		} else {
			_, _, _, _, err = cache.CheckoutRepo(ctx, source, "main", "", gitAuth, false)
		}
		if err == nil {
			t.Fatalf("%s: the recorder is not a git repo, expected an error", name)
		}
		afterReq, afterAuth := rec.counts()
		return afterReq - beforeReq, afterAuth - beforeAuth, err
	}

	for _, op := range []string{"sha", "checkout"} {
		// No list: the credential goes to any host, as before the setting
		if reqs, auths, _ := run("empty list", gitAuthTestServer(nil, "pat"), "", op); reqs == 0 || auths == 0 {
			t.Errorf("%s empty list: requests %d with credentials %d, want both > 0", op, reqs, auths)
		}

		// The recorder host and port is listed: the credential is sent
		if reqs, auths, _ := run("listed", gitAuthTestServer([]string{recUrl.Host}, "pat"), "pat", op); reqs == 0 || auths == 0 {
			t.Errorf("%s listed host: requests %d with credentials %d, want both > 0", op, reqs, auths)
		}

		// Not listed, default git auth: fetched without the credential
		if reqs, auths, _ := run("default", gitAuthTestServer([]string{"github.com"}, "pat"), "", op); reqs == 0 || auths != 0 {
			t.Errorf("%s unlisted host with default auth: requests %d with credentials %d, want an anonymous request", op, reqs, auths)
		}

		// The host is listed without the recorder's port: only the default port matches
		if reqs, auths, _ := run("port", gitAuthTestServer([]string{recUrl.Hostname()}, "pat"), "", op); reqs == 0 || auths != 0 {
			t.Errorf("%s listed host on another port: requests %d with credentials %d, want an anonymous request", op, reqs, auths)
		}

		// Not listed, git auth named: refused before any request
		reqs, auths, err := run("named", gitAuthTestServer([]string{"github.com"}, "pat"), "pat", op)
		if reqs != 0 || auths != 0 {
			t.Errorf("%s unlisted host with named auth: requests %d with credentials %d, want none", op, reqs, auths)
		}
		if !strings.Contains(err.Error(), gitAuthDomainsKey) || !strings.Contains(err.Error(), recUrl.Host) {
			t.Errorf("%s unlisted host with named auth: error does not name the setting and host: %v", op, err)
		}
		if strings.Contains(err.Error(), "FAKE-PAT") {
			t.Errorf("%s error contains the credential: %v", op, err)
		}
	}
}

func TestCreateAuthMethodChecksDomain(t *testing.T) {
	cache := &RepoCache{server: gitAuthTestServer([]string{"github.com"}, "")}
	if _, err := cache.createAuthMethod("pat", "https://github.com/org/repo"); err != nil {
		t.Errorf("listed host: %v", err)
	}
	for _, repo := range []string{"https://evil.com/org/repo", "git@evil.com:org/repo.git", "http://github.com:8080/org/repo"} {
		if auth, err := cache.createAuthMethod("pat", repo); err == nil {
			t.Errorf("%s: expected an error, got %v", repo, auth)
		}
	}
	// A builder git repo on the server's disk is not a network host
	if _, err := cache.createAuthMethod("pat", "file:///srv/git/repo.git"); err != nil {
		t.Errorf("file repo: %v", err)
	}
}

func TestResolveSourceGitAuth(t *testing.T) {
	server := gitAuthTestServer([]string{"github.com"}, "pat")
	server.staticConfig.GitAuth["key"] = types.GitAuthEntry{PrivateKey: "not-a-real-key"}

	name, repo, folder, err := server.resolveSourceGitAuth("github.com/org/repo/app", "")
	if err != nil || name != "pat" || repo != "https://github.com/org/repo" || folder != "app/" {
		t.Errorf("listed host, default: %q %q %q %v", name, repo, folder, err)
	}
	name, repo, _, err = server.resolveSourceGitAuth("gitlab.com/org/repo/app", "")
	if err != nil || name != "" || repo != "https://gitlab.com/org/repo" {
		t.Errorf("unlisted host, default: %q %q %v", name, repo, err)
	}
	if _, _, _, err = server.resolveSourceGitAuth("gitlab.com/org/repo/app", "pat"); err == nil {
		t.Errorf("unlisted host, named: expected an error")
	}

	// A malformed list is an error, not a silent anonymous fetch
	broken := gitAuthTestServer([]string{"https://github.com"}, "pat")
	if _, _, _, err = broken.resolveSourceGitAuth("github.com/org/repo/app", ""); err == nil ||
		!strings.Contains(err.Error(), "invalid "+gitAuthDomainsKey) {
		t.Errorf("malformed list with default auth: got %v", err)
	}

	// A dropped ssh default must not leave the url in its git@ form
	server.staticConfig.Security.DefaultGitAuth = "key"
	name, repo, _, err = server.resolveSourceGitAuth("github.com/org/repo/app", "")
	if err != nil || name != "key" || repo != "git@github.com:org/repo.git" {
		t.Errorf("listed host, ssh default: %q %q %v", name, repo, err)
	}
	name, repo, _, err = server.resolveSourceGitAuth("gitlab.com/org/repo/app", "")
	if err != nil || name != "" || repo != "https://gitlab.com/org/repo" {
		t.Errorf("unlisted host, ssh default: %q %q %v", name, repo, err)
	}
}

func TestNewServerRejectsMalformedGitAuthDomains(t *testing.T) {
	t.Setenv("OPENRUN_HOME", t.TempDir())
	config, err := system.NewServerConfigEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	config.Security.GitAuthAllowedDomains = []string{"github.com", "https://gitlab.com"}
	if _, err := NewServer(config); err == nil || !strings.Contains(err.Error(), "invalid "+gitAuthDomainsKey) {
		t.Fatalf("expected the malformed list to be refused, got %v", err)
	}
}
