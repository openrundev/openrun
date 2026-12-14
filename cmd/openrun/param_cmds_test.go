// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openrundev/openrun/internal/types"
	"github.com/urfave/cli/v2"
)

// runParamUpdateCli runs "openrun param update <args>", returning the query
// and body of the request the command sent and the error
func runParamUpdateCli(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	var query, body string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/_openrun/update_param" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		data, _ := io.ReadAll(r.Body)
		query, body = r.URL.RawQuery, string(data)
		writeJSONResponse(w, http.StatusOK, `{"dry_run":false,"staged_update_results":[],"promote_results":[]}`)
	}))
	defer ts.Close()

	clientConfig := &types.ClientConfig{}
	clientConfig.ServerUri = ts.URL
	clientConfig.Client.ApiKey = "orun_pat_test" // no keychain lookup
	app := cli.NewApp()
	app.Writer = io.Discard
	app.ExitErrHandler = func(*cli.Context, error) {}
	app.Commands = []*cli.Command{initParamCommand(nil, clientConfig)}
	err := app.Run(normalizeInterspersedFlags(app, append([]string{"openrun", "param", "update"}, args...)))
	return query, body, err
}

// The param value is sent in the request body: the url is logged by the server
func TestParamUpdateSendsValueInBody(t *testing.T) {
	query, body, err := runParamUpdateCli(t, "--promote", "API_KEY", "s3cret", "/myapp")
	if err != nil {
		t.Fatal(err)
	}
	assertEq(t, "query", "appPathGlob=%2Fmyapp&dryRun=false&promote=true", query)
	assertEq(t, "body", `{"param_name":"API_KEY","param_value":"s3cret"}`, body)

	valueFile := filepath.Join(t.TempDir(), "key.txt")
	if err := os.WriteFile(valueFile, []byte("from file\n"), 0600); err != nil {
		t.Fatal(err)
	}
	query, body, err = runParamUpdateCli(t, "--value-file", valueFile, "API_KEY", "/myapp")
	if err != nil {
		t.Fatal(err)
	}
	assertEq(t, "query", "appPathGlob=%2Fmyapp&dryRun=false&promote=false", query)
	assertEq(t, "body", `{"param_name":"API_KEY","param_value":"from file"}`, body)

	for _, args := range [][]string{
		{"API_KEY", "/myapp"},
		{"--value-file", valueFile, "API_KEY", "s3cret", "/myapp"},
		{"--value-file", filepath.Join(t.TempDir(), "missing"), "API_KEY", "/myapp"},
	} {
		if _, _, err := runParamUpdateCli(t, args...); err == nil {
			t.Errorf("%v: expected an error", args)
		}
	}
}

func TestReadParamValue(t *testing.T) {
	for in, want := range map[string]string{"s3cret": "s3cret", "s3cret\n": "s3cret", "s3cret\r\n": "s3cret", "a\nb\n\n": "a\nb\n", " x ": " x "} {
		got, err := readParamValue("-", strings.NewReader(in))
		if err != nil || got != want {
			t.Errorf("readParamValue(%q) = %q, %v, want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "\n"} {
		if _, err := readParamValue("-", strings.NewReader(in)); err == nil || !strings.Contains(err.Error(), "stdin is empty") {
			t.Errorf("readParamValue(%q): err = %v, want the empty value error", in, err)
		}
	}
}
