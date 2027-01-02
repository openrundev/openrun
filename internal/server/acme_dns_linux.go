// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package server

import (
	"os"
	"os/exec"

	"golang.org/x/sys/unix"
)

// readOnlyMount reports whether the path is on a read only mount, like a
// Kubernetes ConfigMap volume
func readOnlyMount(path string) bool {
	var stat unix.Statfs_t
	if err := unix.Statfs(path, &stat); err != nil {
		return false
	}
	return stat.Flags&unix.ST_RDONLY != 0
}

const procSelfFd = "/proc/self/fd"

// useDNSScriptFile makes the command execute the open script file, which is
// the one whose hash was checked, in place of the path. The file is passed
// to the child as fd 3 and executed through /proc/self/fd. For a script with
// an interpreter line, the interpreter opens the same fd
func useDNSScriptFile(cmd *exec.Cmd, scriptFile *os.File) {
	if _, err := os.Stat(procSelfFd); err != nil {
		return // no /proc, the path is executed
	}
	cmd.ExtraFiles = []*os.File{scriptFile}
	cmd.Path = procSelfFd + "/3"
}
