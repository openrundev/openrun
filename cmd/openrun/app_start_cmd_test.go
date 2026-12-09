// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openrundev/openrun/internal/types"
	"github.com/urfave/cli/v2"
)

// runAppStartCli runs "openrun app start <args>" against a server answering
// with the given status and document; it returns stdout, the query of the
// request the command sent and the error
func runAppStartCli(t *testing.T, status int, doc string, args ...string) (string, string, error) {
	t.Helper()
	query := ""
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/_openrun/app/start" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		query = r.URL.RawQuery
		writeJSONResponse(w, status, doc)
	}))
	defer ts.Close()

	clientConfig := &types.ClientConfig{}
	clientConfig.ServerUri = ts.URL
	clientConfig.Client.ApiKey = "orun_pat_test" // no keychain lookup
	var stdout bytes.Buffer
	app := cli.NewApp()
	app.Writer = &stdout
	app.ExitErrHandler = func(*cli.Context, error) {}
	app.Commands = []*cli.Command{initAppCommand(nil, clientConfig)}
	err := app.Run(normalizeInterspersedFlags(app, append([]string{"openrun", "app", "start"}, args...)))
	return stdout.String(), query, err
}

func TestAppStartCommand(t *testing.T) {
	const started = `{"app_path":"/myapp","id":"app_prd_1","version":3,"container":{"name":"clc-app_prd_1-abc","state":"running","address":"127.0.0.1:32768"}}`

	stdout, query, err := runAppStartCli(t, http.StatusOK, started, "/myapp")
	if err != nil {
		t.Fatal(err)
	}
	assertEq(t, "text", "App /myapp started, version 3: container clc-app_prd_1-abc is running at 127.0.0.1:32768.\n", stdout)
	assertEq(t, "query", "appPath=%2Fmyapp&stage=false&timeout=0", query)

	stdout, query, err = runAppStartCli(t, http.StatusOK, started, "--stage", "--timeout", "60", "--format", "json", "/myapp")
	if err != nil {
		t.Fatal(err)
	}
	assertEq(t, "query", "appPath=%2Fmyapp&stage=true&timeout=60", query)
	if !strings.Contains(stdout, `"address": "127.0.0.1:32768"`) || !strings.Contains(stdout, `"state": "running"`) {
		t.Fatalf("json output: %s", stdout)
	}

	stdout, _, err = runAppStartCli(t, http.StatusOK, started, "--format", "{{.container.address}}", "/myapp")
	if err != nil {
		t.Fatal(err)
	}
	assertEq(t, "template", "127.0.0.1:32768\n", stdout)

	stdout, _, err = runAppStartCli(t, http.StatusOK, `{"app_path":"/plain","id":"app_prd_2","version":1}`, "/plain")
	if err != nil {
		t.Fatal(err)
	}
	assertEq(t, "no container", "App /plain started, version 1 (no container).\n", stdout)

	_, _, err = runAppStartCli(t, http.StatusGatewayTimeout, `{"code":504,"message":"app /myapp did not start within 60 seconds"}`, "/myapp")
	if err == nil || !strings.Contains(err.Error(), "did not start within 60 seconds") {
		t.Fatalf("timeout error: %v", err)
	}

	for _, args := range [][]string{{}, {"/a", "/b"}, {"--timeout", "-1", "/myapp"}} {
		if _, query, err := runAppStartCli(t, http.StatusOK, started, args...); err == nil || query != "" {
			t.Fatalf("args %v: err %v, request sent: %q", args, err, query)
		}
	}
}
