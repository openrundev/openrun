// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/go-git/go-git/v5/plumbing/transport"
	gitclient "github.com/go-git/go-git/v5/plumbing/transport/client"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
	"github.com/openrundev/openrun/internal/types"
)

// gitAuthDomainsKey is the config key of the git credential host allowlist
const gitAuthDomainsKey = "security.git_auth_allowed_domains"

// gitAuthDomain is one parsed security.git_auth_allowed_domains entry
type gitAuthDomain struct {
	host     string // lower case, without the *. prefix and without ipv6 brackets
	wildcard bool   // *.host: any subdomain of host, not host itself
	port     int    // 0 matches only the default port of the protocol
}

// parseGitAuthDomains parses the security.git_auth_allowed_domains entries.
// An entry is a host name (github.com), a subdomain wildcard
// (*.example.com) or either with a port (git.example.com:8443). A scheme,
// path or user is refused: an entry which silently never matched (or
// matched something else) would be a misconfigured security setting
func parseGitAuthDomains(entries []string) ([]gitAuthDomain, error) {
	domains := make([]gitAuthDomain, 0, len(entries))
	for _, entry := range entries {
		domain, err := parseGitAuthDomain(entry)
		if err != nil {
			return nil, fmt.Errorf("invalid %s entry %q: %w", gitAuthDomainsKey, entry, err)
		}
		domains = append(domains, domain)
	}
	return domains, nil
}

func parseGitAuthDomain(entry string) (gitAuthDomain, error) {
	value := strings.ToLower(strings.TrimSpace(entry))
	if value == "" {
		return gitAuthDomain{}, fmt.Errorf("entry is empty")
	}
	if strings.ContainsAny(value, "/@ \t") {
		return gitAuthDomain{}, fmt.Errorf("expected a host name like github.com, *.example.com or git.example.com:8443, without scheme, user or path")
	}

	domain := gitAuthDomain{}
	if rest, ok := strings.CutPrefix(value, "*."); ok {
		domain.wildcard = true
		value = rest
	}

	host, port := value, ""
	if strings.HasPrefix(value, "[") {
		// Bracketed ipv6 address, with an optional port
		end := strings.Index(value, "]")
		if end < 0 {
			return gitAuthDomain{}, fmt.Errorf("missing ] in ipv6 address")
		}
		host = value[1:end]
		rest := value[end+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return gitAuthDomain{}, fmt.Errorf("unexpected text after ]")
			}
			port = rest[1:]
			if port == "" {
				return gitAuthDomain{}, fmt.Errorf("port is empty")
			}
		}
	} else if strings.Count(value, ":") == 1 {
		host, port, _ = strings.Cut(value, ":")
		if port == "" {
			return gitAuthDomain{}, fmt.Errorf("port is empty")
		}
	} else if strings.Contains(value, ":") {
		return gitAuthDomain{}, fmt.Errorf("an ipv6 address has to be in brackets, like [::1]")
	}

	if port != "" {
		portNum, err := strconv.Atoi(port)
		if err != nil || portNum <= 0 || portNum > 65535 {
			return gitAuthDomain{}, fmt.Errorf("invalid port %q", port)
		}
		domain.port = portNum
	}

	host = strings.TrimSuffix(host, ".")
	if strings.Contains(host, "*") {
		return gitAuthDomain{}, fmt.Errorf("a wildcard is allowed only as a leading \"*.\" label")
	}
	isIP, ok := validGitHost(host)
	if !ok {
		return gitAuthDomain{}, fmt.Errorf("invalid host name %q", host)
	}
	if isIP && domain.wildcard {
		return gitAuthDomain{}, fmt.Errorf("a wildcard cannot be used with an ip address")
	}
	domain.host = host
	return domain, nil
}

// validGitHost reports whether host (lower case, without ipv6 brackets or a
// trailing dot) is an ip address or a well formed host name: dot separated
// non empty labels of letters, digits, - and _. Anything else (an empty
// label as in .example.com, or an @ which the git library's scp url parser
// lets through) is neither matched against the list nor accepted in it
func validGitHost(host string) (isIP bool, ok bool) {
	if net.ParseIP(host) != nil {
		return true, true
	}
	if host == "" {
		return false, false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" {
			return false, false
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return false, false
			}
		}
	}
	return false, true
}

// gitDefaultPort is the port a git url of the protocol uses when it has none
func gitDefaultPort(protocol string) int {
	switch protocol {
	case "https":
		return 443
	case "http":
		return 80
	case "ssh":
		return 22
	case "git":
		return 9418
	}
	return 0
}

// gitAuthHostAllowed reports whether the git credentials can be used for the
// repo url, with the host (and non default port) checked for use in
// messages. An empty allowlist allows every host. The url is parsed with the
// git library's own endpoint parser, the one which picks the host the
// credential is sent to, so the two cannot disagree about a crafted url
func gitAuthHostAllowed(allowed []string, repoUrl string) (bool, string, error) {
	if len(allowed) == 0 {
		return true, "", nil
	}
	domains, err := parseGitAuthDomains(allowed)
	if err != nil {
		return false, "", err
	}
	endpoint, err := transport.NewEndpoint(repoUrl)
	if err != nil {
		return false, "", fmt.Errorf("invalid git url %q: %w", repoUrl, err)
	}
	if endpoint.Protocol == "file" {
		// A repo on the server's disk: nothing is sent over the network
		return true, "", nil
	}

	host := strings.ToLower(endpoint.Host)
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	host = strings.TrimSuffix(host, ".")
	defaultPort := gitDefaultPort(endpoint.Protocol)
	port := endpoint.Port
	if port == 0 {
		port = defaultPort
	}
	// A protocol without a known default port never matches a portless entry
	isDefaultPort := defaultPort != 0 && port == defaultPort

	hostDesc := host
	if !isDefaultPort && port != 0 {
		hostDesc = net.JoinHostPort(host, strconv.Itoa(port))
	}
	if _, valid := validGitHost(host); !valid {
		return false, hostDesc, nil
	}

	for _, domain := range domains {
		if domain.wildcard {
			if len(host) <= len(domain.host)+1 || !strings.HasSuffix(host, "."+domain.host) {
				continue
			}
		} else if host != domain.host {
			continue
		}
		if domain.port == 0 && isDefaultPort || domain.port != 0 && domain.port == port {
			return true, hostDesc, nil
		}
	}
	return false, hostDesc, nil
}

// checkGitAuthDomain returns an error when the git auth entry cannot be used
// for the repo url because the repo host is not in
// security.git_auth_allowed_domains. No check is done when the list is empty
func (s *Server) checkGitAuthDomain(gitAuth, repoUrl string) error {
	ok, host, err := gitAuthHostAllowed(s.Config().Security.GitAuthAllowedDomains, repoUrl)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("git auth %q cannot be used for host %q: the host is not in %s in the server config",
			gitAuth, host, gitAuthDomainsKey)
	}
	return nil
}

// resolveSourceGitAuth picks the git auth entry for an app source url and
// parses the url for it. gitAuth is the entry named for the source, empty
// to use security.default_git_auth. When the repo host is not in
// security.git_auth_allowed_domains, a named entry is an error, while the
// default entry is dropped and the source is fetched without credentials:
// the default applies to every source, including public repos on other
// hosts, which have to keep working. The returned name is empty when no
// credentials are to be used
func (s *Server) resolveSourceGitAuth(sourceUrl, gitAuth string) (name, repo, folder string, err error) {
	explicit := gitAuth != ""
	if !explicit {
		gitAuth = s.Config().Security.DefaultGitAuth
	}
	authEntry, err := s.loadGitKey(gitAuth)
	if err != nil {
		return "", "", "", err
	}
	repo, folder, err = parseGitUrl(sourceUrl, authEntry.usingSSH)
	if err != nil {
		return "", "", "", err
	}
	if gitAuth == "" {
		return "", repo, folder, nil
	}

	// A malformed list or url is an error for the default entry as well:
	// only a host which is not in the list drops it
	allowed, _, err := gitAuthHostAllowed(s.Config().Security.GitAuthAllowedDomains, repo)
	if err != nil {
		return "", "", "", err
	}
	if !allowed {
		if explicit {
			return "", "", "", s.checkGitAuthDomain(gitAuth, repo)
		}
		s.Info().Str("repo", repo).Str("git_auth", gitAuth).
			Msgf("Not using default git auth, the repo host is not in %s", gitAuthDomainsKey)
		// Without the entry the url is not rewritten to its ssh form
		repo, folder, err = parseGitUrl(sourceUrl, false)
		if err != nil {
			return "", "", "", err
		}
		return "", repo, folder, nil
	}
	return gitAuth, repo, folder, nil
}

// gitRedirectDropAuth is the redirect check of the git http client. The git
// library follows a redirect of the first request of a fetch, and net/http
// keeps the Authorization header when the target is a subdomain of the
// original host or the same host on another port. Such a target is not
// necessarily in security.git_auth_allowed_domains (a portless entry covers
// the default port only, a host entry does not cover its subdomains), so the
// credential is dropped unless the host and port stay the same. The git
// library does the same for the later requests of the fetch
func gitRedirectDropAuth(req *http.Request, via []*http.Request) error {
	if len(via) > 0 && !sameGitHostPort(req.URL, via[0].URL) {
		req.Header.Del("Authorization")
	}
	return nil
}

func sameGitHostPort(a, b *url.URL) bool {
	port := func(u *url.URL) string {
		if u.Port() != "" {
			return u.Port()
		}
		return strconv.Itoa(gitDefaultPort(strings.ToLower(u.Scheme)))
	}
	return strings.EqualFold(a.Hostname(), b.Hostname()) && port(a) == port(b)
}

func init() {
	// Same client as the git library's default, with the redirect check added
	gitHttpClient := githttp.NewClient(&http.Client{
		Transport:     http.DefaultTransport,
		CheckRedirect: gitRedirectDropAuth,
	})
	gitclient.InstallProtocol("http", gitHttpClient)
	gitclient.InstallProtocol("https", gitHttpClient)
}

// warnGitAuthUnrestricted logs, once at runtime, that a password or token git auth
// entry is used while security.git_auth_allowed_domains is empty
func (s *Server) warnGitAuthUnrestricted(gitAuth string) {
	s.gitAuthWarnOnce.Do(func() {
		s.Warn().Str("git_auth", gitAuth).Msg(gitAuthUnrestrictedWarning)
	})
}

const gitAuthUnrestrictedWarning = "A git_auth entry with a password or access token is configured and " +
	gitAuthDomainsKey + " is empty: the credential is sent to the host of any git url an app, sync or apply names. " +
	"Set " + gitAuthDomainsKey + " (for example [\"github.com\"]) to limit the hosts"

// gitAuthSendsPassword reports whether a git auth entry authenticates with a
// user id and password (or access token) sent to the git host, rather than
// with an ssh key
func gitAuthSendsPassword(entry types.GitAuthEntry) bool {
	return entry.PrivateKey == "" && entry.KeyFilePath == "" && entry.Password != ""
}
