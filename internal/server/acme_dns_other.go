// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package server

import (
	"os"
	"os/exec"
)

// readOnlyMount is checked on Linux only
func readOnlyMount(string) bool {
	return false
}

// useDNSScriptFile does nothing on systems without /proc/self/fd: the script
// path is executed after its hash was checked
func useDNSScriptFile(*exec.Cmd, *os.File) {}
