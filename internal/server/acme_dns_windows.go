// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package server

import (
	"fmt"
	"os"
	"path/filepath"
)

// checkDNSScriptPath checks that the DNS challenge script is a regular file
// and returns its path with symlinks resolved. The Unix ownership and mode
// checks are not done on Windows: protecting the script and its folder with
// ACLs is left to the admin. The hash of the script is still checked before
// each run
func checkDNSScriptPath(path string) (string, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("not a regular file")
	}
	return resolved, nil
}

// dnsScriptBaseEnv is the env the script gets in addition to the
// dns_challenge_env entries and the OPENRUN_DNS_ variables. cmd.exe and most
// programs need the system variables
func dnsScriptBaseEnv() []string {
	var env []string
	for _, name := range []string{"PATH", "PATHEXT", "SystemRoot", "SystemDrive", "ComSpec", "TEMP", "TMP", "USERPROFILE"} {
		if value := os.Getenv(name); value != "" {
			env = append(env, name+"="+value)
		}
	}
	return env
}
