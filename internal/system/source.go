// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package system

import (
	"strings"
	"unicode"
)

// GitScpPrefix starts a git url in the scp-like ssh form, git@host:path
const GitScpPrefix = "git@"

// IsScpGitUrl reports whether repo is a well formed scp-like git repo url,
// git@host:path (the repo alone, without a folder within the checkout). Only
// that form reaches a remote: the git library opens every string which is
// neither scheme://... nor user@host:path as a path on the local disk, after
// resolving parent components. So a value like git@x/../../srv/repo.git is a
// disk path, not a git url. The rules mirror (and are no looser than) the
// library's scp-like match: a host without path separators, whitespace or
// control characters before the first colon, and a path after it without
// control characters (a newline ends the library's match). Spaces in the
// path are valid
func IsScpGitUrl(repo string) bool {
	rest, ok := strings.CutPrefix(repo, GitScpPrefix)
	if !ok {
		return false
	}
	host, path, ok := strings.Cut(rest, ":")
	if !ok || host == "" || path == "" {
		return false
	}
	if strings.ContainsAny(host, `/\`) || path[0] == '\\' || strings.HasPrefix(path, "//") {
		// git@host://... is read by the library as a (bad) scheme url
		return false
	}
	for _, r := range host {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	for _, r := range path {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// scpGitRepo returns the repo part of a git@ source url, dropping the folder
// within the checkout: the part before the // separator, else the first two
// path components (git@host:org/repo). The folder is never passed to the git
// library, so it is not subject to the repo url rules. Matches the split done
// at checkout (parseGitUrl in the server), which checks the repo again
func scpGitRepo(url string) string {
	if repo, _, ok := strings.Cut(url, "//"); ok {
		return repo
	}
	split := strings.SplitN(url, "/", 3)
	if len(split) == 3 {
		return split[0] + "/" + split[1]
	}
	return strings.TrimSuffix(url, "/")
}

// IsGit returns true if the sourceURL is a git URL
func IsGit(url string) bool {
	if url == "" {
		return false
	}
	if url[0] == '/' || url[0] == '.' || url[0] == '~' {
		return false
	}
	if strings.HasPrefix(url, GitScpPrefix) {
		// Anything else starting with git@ would be opened by the git
		// library as a local path, it is not a git url
		return IsScpGitUrl(scpGitRepo(url))
	}
	if strings.HasPrefix(url, "https://") || strings.HasPrefix(url, "http://") {
		return true // Git URL
	}
	split := strings.Split(url, "/")
	if !strings.Contains(split[0], ".") {
		return false // No dot in the first part, assume not a git URL
	}

	if len(split) < 3 {
		return false // Not enough parts to be a git URL
	}
	return true
}
