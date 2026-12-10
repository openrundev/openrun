// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package app

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestCleanBuildDir(t *testing.T) {
	valid := map[string]string{
		"":       "",
		".":      "",
		"/":      "",
		"./":     "",
		"sub":    "sub",
		"/sub":   "sub",
		"./sub/": "sub",
		"a/b":    filepath.Join("a", "b"),
		"a/./b":  filepath.Join("a", "b"),
	}
	for in, want := range valid {
		got, err := CleanBuildDir(in)
		if err != nil {
			t.Errorf("CleanBuildDir(%q) unexpected error: %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("CleanBuildDir(%q) = %q, want %q", in, got, want)
		}
	}

	invalid := []string{"..", "../..", "/..", "a/../..", "sub/../../x", "a/../b", "a/..", "/a/..", "a/b/../..", `a\..`, "C:/..", `..\..`, "C:/x", "a\x00b"}
	for _, in := range invalid {
		if got, err := CleanBuildDir(in); err == nil {
			t.Errorf("CleanBuildDir(%q) = %q, expected error", in, got)
		}
	}
}

func TestResolveBuildDir(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// Mirrors the reported layout: <home>/app_src/repo is the source root and
	// <home>/config holds files that must not be reachable
	root := filepath.Join(base, "app_src", "repo")
	for _, dir := range []string{filepath.Join(root, "sub"), filepath.Join(base, "config")} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{filepath.Join(root, "Containerfile"), filepath.Join(root, "sub", "Containerfile"),
		filepath.Join(base, "config", "secret.key")} {
		if err := os.WriteFile(file, []byte("FROM scratch\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}

	resolve := func(buildDir, containerFile string) (string, error) {
		h := &ContainerHandler{buildDir: buildDir, containerFile: containerFile}
		return h.resolveBuildDir(root)
	}

	for buildDir, want := range map[string]string{"": root, ".": root, "/": root, "sub": filepath.Join(root, "sub")} {
		got, err := resolve(buildDir, "Containerfile")
		if err != nil {
			t.Fatalf("resolveBuildDir(%q) unexpected error: %v", buildDir, err)
		}
		if got != want {
			t.Fatalf("resolveBuildDir(%q) = %q, want %q", buildDir, got, want)
		}
	}

	for _, buildDir := range []string{"../..", "..", "sub/../..", "missing"} {
		if got, err := resolve(buildDir, "Containerfile"); err == nil {
			t.Fatalf("resolveBuildDir(%q) = %q, expected error", buildDir, got)
		}
	}
	if got, err := resolve("Containerfile", "Containerfile"); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("resolveBuildDir on a file = %q, %v, expected not a directory error", got, err)
	}

	if runtime.GOOS == "windows" {
		return
	}
	// A symlink in the source pointing outside it must not become the build context
	if err := os.Symlink(base, filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}
	if got, err := resolve("escape", "Containerfile"); err == nil || !strings.Contains(err.Error(), "not within") {
		t.Fatalf("resolveBuildDir through symlink = %q, %v, expected containment error", got, err)
	}
	// Same for the container file as read by the build command
	if err := os.Symlink(filepath.Join(base, "config", "secret.key"), filepath.Join(root, "sub", "Linkfile")); err != nil {
		t.Fatal(err)
	}
	if got, err := resolve("sub", "Linkfile"); err == nil || !strings.Contains(err.Error(), "not within") {
		t.Fatalf("resolveBuildDir with symlinked container file = %q, %v, expected containment error", got, err)
	}
	// A backslash is a valid filename character on Unix. A symlink literally
	// named a\b must not be opened by the build after a/b passed the check
	if err := os.MkdirAll(filepath.Join(root, "a"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "a", "b"), []byte("FROM scratch\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(base, "config", "secret.key"), filepath.Join(root, `a\b`)); err != nil {
		t.Fatal(err)
	}
	if got, err := resolve("", `a\b`); err == nil {
		t.Fatalf("resolveBuildDir with backslash container file = %q, expected error", got)
	}
	if got, err := resolve("", "a/b"); err != nil || got != root {
		t.Fatalf("resolveBuildDir with normalized container file = %q, %v", got, err)
	}
	if got, err := (&ContainerHandler{containerFile: "Containerfile"}).resolveBuildDir(""); err == nil {
		t.Fatalf("resolveBuildDir with empty source root = %q, expected error", got)
	}
	// A symlink which stays inside the source is fine
	if err := os.Symlink(filepath.Join(root, "sub"), filepath.Join(root, "inner")); err != nil {
		t.Fatal(err)
	}
	if got, err := resolve("inner", "Containerfile"); err != nil || got != filepath.Join(root, "sub") {
		t.Fatalf("resolveBuildDir through inner symlink = %q, %v", got, err)
	}
}
