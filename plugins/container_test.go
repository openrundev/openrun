// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package plugins

import (
	"context"
	"strings"
	"testing"

	sdk "github.com/openrundev/openrun/pkg/plugin"
)

func TestContainerConfigBuildDir(t *testing.T) {
	t.Parallel()

	config := func(buildDir string) (any, error) {
		call := &sdk.Call{Function: "config", Kwargs: []sdk.Kwarg{{Name: "build_dir", Value: buildDir}}}
		return (&containerModule{}).Config(context.Background(), call)
	}

	for in, want := range map[string]string{"": "", "/": "", ".": "", "sub": "sub", "/sub": "sub"} {
		ret, err := config(in)
		if err != nil {
			t.Fatalf("config(build_dir=%q) unexpected error: %v", in, err)
		}
		got := ret.(*sdk.Struct).Fields["build_dir"]
		if got != want {
			t.Fatalf("config(build_dir=%q) build_dir = %v, want %q", in, got, want)
		}
	}

	for _, in := range []string{"..", "../..", "a/..", "sub/../../x", `..\..`} {
		if _, err := config(in); err == nil || !strings.Contains(err.Error(), "invalid build_dir") {
			t.Fatalf("config(build_dir=%q) error = %v, expected invalid build_dir", in, err)
		}
	}
}

func TestValidateDevSettingsRejectsUnknownKeys(t *testing.T) {
	t.Parallel()

	unknown := map[string]any{"envFiles": nil}
	if err := validateDevSettings(unknown); err == nil || !strings.Contains(err.Error(), "invalid dev_settings key") {
		t.Fatalf("unknown key error = %v", err)
	}
}
