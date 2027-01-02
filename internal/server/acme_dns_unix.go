// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package server

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// checkDNSScriptPath checks that the DNS challenge script cannot be changed
// by anyone other than root and the user running the server, and returns its
// path with symlinks resolved. The script and every directory above it have
// to be owned by root or the server user and must not be writable by group
// or others. A directory which is writable by others is accepted if it has
// the sticky bit (entries can be replaced by their owner only) or is on a
// read only mount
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
	if err := unix.Access(resolved, unix.X_OK); err != nil {
		return "", fmt.Errorf("not executable by the user running the server")
	}
	if err := checkDNSScriptOwner(resolved, info); err != nil {
		return "", err
	}
	if info.Mode().Perm()&0o022 != 0 {
		return "", fmt.Errorf("writable by group or others (mode %04o), remove the write permission", info.Mode().Perm())
	}

	// The directories of the resolved file, and of the configured path when
	// that is a symlink: the link could be pointed at another file
	if err := checkDNSScriptDirs(filepath.Dir(resolved)); err != nil {
		return "", err
	}
	if configuredDir := filepath.Dir(path); configuredDir != filepath.Dir(resolved) {
		if err := checkDNSScriptDirs(configuredDir); err != nil {
			return "", err
		}
	}
	return resolved, nil
}

// checkDNSScriptDirs checks the directory and all the directories above it
func checkDNSScriptDirs(dir string) error {
	for ; ; dir = filepath.Dir(dir) {
		dirInfo, err := os.Stat(dir)
		if err != nil {
			return err
		}
		if err := checkDNSScriptOwner(dir, dirInfo); err != nil {
			return err
		}
		if dirInfo.Mode().Perm()&0o022 != 0 && dirInfo.Mode()&fs.ModeSticky == 0 && !readOnlyMount(dir) {
			return fmt.Errorf("directory %s is writable by group or others (mode %04o), the script could be replaced",
				dir, dirInfo.Mode().Perm())
		}
		if dir == filepath.Dir(dir) {
			return nil
		}
	}
}

func checkDNSScriptOwner(path string, info fs.FileInfo) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("cannot get the owner of %s", path)
	}
	if stat.Uid != 0 && int(stat.Uid) != os.Geteuid() {
		return fmt.Errorf("%s is owned by uid %d, it has to be owned by root or the user running the server (uid %d)",
			path, stat.Uid, os.Geteuid())
	}
	return nil
}

// dnsScriptBaseEnv is the env the script gets in addition to the
// dns_challenge_env entries and the OPENRUN_DNS_ variables
func dnsScriptBaseEnv() []string {
	pathEnv := os.Getenv("PATH")
	if pathEnv == "" {
		pathEnv = "/usr/local/bin:/usr/bin:/bin"
	}
	env := []string{"PATH=" + pathEnv}
	if home := os.Getenv("HOME"); home != "" {
		env = append(env, "HOME="+home)
	}
	return env
}
