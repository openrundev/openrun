// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package system

import "testing"

func TestIsGit(t *testing.T) {
	tests := map[string]bool{
		// Valid git sources
		"github.com/org/repo":                      true,
		"github.com/org/repo/folder":               true,
		"https://github.com/org/repo":              true,
		"http://git.example.com/org/repo//folder":  true,
		"git@github.com:org/repo":                  true,
		"git@github.com:org/repo.git":              true,
		"git@github.com:org/repo.git/folder/sub":   true,
		"git@gitlab.com:group/sub/repo.git//app":   true,
		"git@git.example.com:2222:org/repo.git":    true,
		"git@localhost:org/repo":                   true,
		"git@github.com:org/repo/../../etc/passwd": true, // remote path, the folder rules apply later

		// The folder within the checkout is not part of the repo url, and
		// spaces are valid in the repo path (still a remote for the library)
		"git@github.com:org/repo.git//My App":        true,
		"git@github.com:org/repo.git/My App/sub dir": true,
		"git@github.com:org/repo.git//a\tb":          true,
		"git@git.example.com:My Org/repo.git":        true,
		"git@host:a b/../../../srv/private.git":      true,

		// Disk paths
		"":             false,
		"/srv/app":     false,
		"./app":        false,
		"~/app":        false,
		"app":          false,
		"apps/app":     false,
		"github.com/x": false,

		// git@ values the git library would open as a local path
		"git@":                                     false,
		"git@x":                                    false,
		"git@x/":                                   false,
		"git@x/../../srv/git/private.git//":        false,
		"git@x/../../srv/git/private.git":          false,
		"git@x/y:z/../../../srv/git/private.git":   false,
		"git@github.com/org/repo.git":              false,
		"git@:org/repo":                            false,
		"git@host:":                                false,
		"git@host:\\..\\..\\srv\\repo":             false,
		"git@x\\..\\..:srv/repo":                   false,
		"git@a b:x/../../../srv/git/private.git":   false,
		"git@host:a\n/../../../srv/private.git":    false,
		"git@ho\tst:org/repo":                      false,
		"git@host:org/repo\x00":                    false,
		"git@host://org/repo":                      false,
		"git@host:///../../srv/p.git":              false,
		"git@x/../../srv/My Repo.git//My App":      false,
		"git@a b:org/repo.git//My App":             false,
		"git@host\n:x/../../../srv/git/priv.git//": false,
	}
	for url, want := range tests {
		if got := IsGit(url); got != want {
			t.Errorf("IsGit(%q) = %v, want %v", url, got, want)
		}
	}
}
