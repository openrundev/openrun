// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openrundev/openrun/internal/types"
	"github.com/rs/zerolog"
)

// The update param API reads the name and value from the request body, so a
// secret value is not in the url. The query parameters older clients send
// are still accepted
func TestUpdateParamHandlerReadsBody(t *testing.T) {
	server, closeDB := newSecretAccessTestServer(t)
	defer closeDB()
	_, _, ctx := newApplyTestServer(t)
	if _, err := server.CreateApp(ctx, "/paramapp", DeployOptions{}, &types.CreateAppRequest{SourceUrl: writeSecretAccessTestApp(t, "")}); err != nil {
		t.Fatalf("create app: %v", err)
	}
	handler := &Handler{Logger: server.Logger, server: server}
	stagedParams := func() map[string]string {
		t.Helper()
		resp, err := server.GetAppApi(ctx, "/paramapp", true)
		if err != nil {
			t.Fatalf("get app: %v", err)
		}
		return resp.AppEntry.Metadata.ParamValues
	}
	update := func(query, body string) error {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/_openrun/update_param?"+query, strings.NewReader(body))
		_, err := handler.updateParam(req.WithContext(ctx))
		return err
	}

	if err := update("appPathGlob=/paramapp", `{"param_name":"API_KEY","param_value":"s3cret"}`); err != nil {
		t.Fatalf("update from body: %v", err)
	}
	if got := stagedParams()["API_KEY"]; got != "s3cret" {
		t.Fatalf("API_KEY = %q, want the body value", got)
	}

	// The body wins over the query, an empty body value sets an empty value
	if err := update("appPathGlob=/paramapp&paramName=API_KEY&paramValue=fromquery", `{"param_name":"API_KEY","param_value":""}`); err != nil {
		t.Fatalf("update with body and query: %v", err)
	}
	if got, ok := stagedParams()["API_KEY"]; got != "" || !ok {
		t.Fatalf("API_KEY = %q (set %v), want an empty value", got, ok)
	}

	// Older clients: query parameters and no body
	if err := update("appPathGlob=/paramapp&paramName=PORT&paramValue=9000", ""); err != nil {
		t.Fatalf("update from query: %v", err)
	}
	if got := stagedParams()["PORT"]; got != "9000" {
		t.Fatalf("PORT = %q, want the query value", got)
	}

	if err := update("appPathGlob=/paramapp", `{"param_name":"API_KEY","param_value":"-"}`); err != nil {
		t.Fatalf("delete from body: %v", err)
	}
	if _, ok := stagedParams()["API_KEY"]; ok {
		t.Fatalf("API_KEY is still set after the delete")
	}

	for _, tc := range []struct{ query, body string }{
		{"appPathGlob=/paramapp", `{"param_value":"x"}`}, // no name
		{"appPathGlob=/paramapp", `{"param_name":`},      // invalid json
		{"paramName=a&paramValue=b", ""},                 // no app
	} {
		if code := requestErrorCode(t, update(tc.query, tc.body)); code != http.StatusBadRequest {
			t.Errorf("%s %s: status %d, want 400", tc.query, tc.body, code)
		}
	}
}

// Credentials sent as query parameters are not written to the access log
func TestAccessLogRedactsSensitiveQuery(t *testing.T) {
	server := newBenchServer("example.com")
	var buf bytes.Buffer
	logger := zerolog.New(&buf)
	server.accessLogger = &logger
	handler := server.handleStatus("")(server.accessLogMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})))

	for _, target := range []string{
		"/_openrun/update_param?paramName=API_KEY&paramValue=s3cret&appPathGlob=%2Fapp",
		"/_openrun/auth/callback?code=s3cret&state=abc",
	} {
		buf.Reset()
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, target, nil))
		if strings.Contains(buf.String(), "s3cret") || !strings.Contains(buf.String(), "REDACTED") {
			t.Errorf("%s: access log entry has the value: %s", target, buf.String())
		}
	}
	buf.Reset()
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/app?page=2&q=a%20b", nil))
	if !strings.Contains(buf.String(), `"url":"/app?page=2&q=a%20b"`) {
		t.Errorf("other query parameters are not logged as sent: %s", buf.String())
	}
}
