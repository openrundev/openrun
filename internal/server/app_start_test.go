// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openrundev/openrun/internal/system"
	"github.com/openrundev/openrun/internal/testutil"
	"github.com/openrundev/openrun/internal/types"
)

// start_app initializes the app for a caller who may use it (issue #126: an
// admin script has no other way to start an app behind a login)
func TestStartApp(t *testing.T) {
	server, _ := newActionsTestServer(t)
	createActionsTestApp(t, server, "/apps/ops", "builtin", "")
	pathDomain := types.AppPathDomain{Path: "/apps/ops"}
	admin := system.WithTrustedOperation(t.Context())
	loaded := func(pathDomain types.AppPathDomain) bool {
		application, err := server.apps.GetApp(pathDomain)
		return err == nil && application.IsLoaded()
	}

	// Callers who may not use the app do not start it
	_, err := server.StartApp(userApiCtx(t, server, "builtin:bob"), "/apps/ops", false, 0)
	testutil.AssertEqualsInt(t, "no grant", http.StatusForbidden, requestErrorCode(t, err))
	_, err = server.StartApp(userApiCtx(t, server, "okta:dave"), "/apps/ops", false, 0)
	testutil.AssertEqualsInt(t, "other login provider", http.StatusForbidden, requestErrorCode(t, err))
	testutil.AssertEqualsBool(t, "started by a refused call", false, loaded(pathDomain))

	_, err = server.StartApp(admin, "/apps/missing", false, 0)
	testutil.AssertEqualsInt(t, "unknown app", http.StatusNotFound, requestErrorCode(t, err))
	_, err = server.StartApp(admin, "", false, 0)
	testutil.AssertEqualsInt(t, "no app path", http.StatusBadRequest, requestErrorCode(t, err))

	before := time.Now().Unix()
	resp, err := server.StartApp(admin, "/apps/ops", false, 0)
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsString(t, "app path", "/apps/ops", resp.AppPath)
	testutil.AssertEqualsBool(t, "prod id", true, strings.HasPrefix(string(resp.Id), types.ID_PREFIX_APP_PROD))
	testutil.AssertEqualsInt(t, "version", 1, resp.Version)
	if resp.Container != nil {
		t.Fatalf("an app without a container reported one: %+v", resp.Container)
	}
	testutil.AssertEqualsBool(t, "started", true, loaded(pathDomain))
	application, err := server.apps.GetApp(pathDomain)
	testutil.AssertNoError(t, err)
	if application.LastActivity() < before {
		t.Fatalf("the start did not record activity: %d", application.LastActivity())
	}

	// A running app is left as it is: the same instance serves
	_, err = server.StartApp(userApiCtx(t, server, "builtin:carol"), "/apps/ops", false, 0)
	testutil.AssertNoError(t, err)
	again, err := server.apps.GetApp(pathDomain)
	testutil.AssertNoError(t, err)
	if again != application {
		t.Fatal("starting a running app replaced its instance")
	}

	// The staging instance is started on its own
	resp, err = server.StartApp(admin, "/apps/ops", true, 0)
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsBool(t, "stage id", true, strings.HasPrefix(string(resp.Id), types.ID_PREFIX_APP_STAGE))
	stagePathDomain, err := parseAppPath(resp.AppPath)
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsBool(t, "stage started", true, loaded(stagePathDomain))
}

// A start which outlasts the timeout fails the call, not the start: the app
// keeps starting and a later call finds it running
func TestStartAppTimeout(t *testing.T) {
	server, _ := newActionsTestServer(t)
	createActionsTestApp(t, server, "/apps/ops", "builtin", "")
	admin := system.WithTrustedOperation(t.Context())

	release := make(chan struct{})
	server.appLoadHook = func(types.AppPathDomain) { <-release }
	_, err := server.StartApp(admin, "/apps/ops", false, 50*time.Millisecond)
	testutil.AssertEqualsInt(t, "timed out", http.StatusGatewayTimeout, requestErrorCode(t, err))
	testutil.AssertStringContains(t, err.Error(), "still starting")

	close(release)
	resp, err := server.StartApp(admin, "/apps/ops", false, 0)
	testutil.AssertNoError(t, err)
	testutil.AssertEqualsString(t, "app path", "/apps/ops", resp.AppPath)
	server.appLoadHook = nil
}

func TestStartAppHandlerArgs(t *testing.T) {
	server, _ := newActionsTestServer(t)
	handler := &Handler{Logger: server.Logger, server: server}
	for _, query := range []string{"appPath=/apps/ops&timeout=abc", "appPath=/apps/ops&timeout=-1", "appPath=/apps/ops&stage=maybe"} {
		_, err := handler.startApp(httptest.NewRequest(http.MethodPost, "/_openrun/app/start?"+query, nil))
		testutil.AssertEqualsInt(t, query, http.StatusBadRequest, requestErrorCode(t, err))
	}
}
