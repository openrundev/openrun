// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	appcore "github.com/openrundev/openrun/internal/app"
	"github.com/openrundev/openrun/internal/system"
	"github.com/openrundev/openrun/internal/testutil"
	"github.com/openrundev/openrun/internal/types"
)

// countingInit returns an init function which hands out served and counts
// its calls: a call stands for the app's container being started
func countingInit(served *appcore.App, err error) (appInitFunc, *int) {
	calls := 0
	return func(context.Context) (*appcore.App, error) {
		calls++
		return served, err
	}, &calls
}

// preflightApp is an app whose handler answers a CORS preflight without the
// app definition being loaded
func preflightApp(authType types.AppAuthnType) *appcore.App {
	application := newAuthRedirectTestApp(authType)
	application.AppConfig.Security.DisableCSRFProtection = true
	application.AppConfig.CORS.AllowOrigin = "*"
	return application
}

// A request refused by authentication must not initialize the app (issue
// #121: unauthenticated requests woke apps stopped by the idle shutdown)
func TestRefusedRequestDoesNotInitializeApp(t *testing.T) {
	t.Parallel()

	t.Run("no client certificate", func(t *testing.T) {
		server := newAuthRedirectTestServer("localhost", false)
		application := newAuthRedirectTestApp("cert_test1")
		initApp, calls := countingInit(application, nil)
		rec := httptest.NewRecorder()
		server.authenticateAndServeApp(rec, httptest.NewRequest(http.MethodGet, "http://localhost/myapp", nil), application, initApp)
		if rec.Code != http.StatusUnauthorized || *calls != 0 {
			t.Fatalf("got status %d, init calls %d: %s", rec.Code, *calls, rec.Body.String())
		}
	})

	t.Run("wrong password", func(t *testing.T) {
		server := newAuthRedirectTestServer("localhost", false)
		application := newAuthRedirectTestApp(types.AppAuthnSystem)
		initApp, calls := countingInit(application, nil)
		req := httptest.NewRequest(http.MethodGet, "http://localhost/myapp", nil)
		req.SetBasicAuth("admin", "wrong")
		rec := httptest.NewRecorder()
		server.authenticateAndServeApp(rec, req, application, initApp)
		if rec.Code != http.StatusUnauthorized || *calls != 0 {
			t.Fatalf("got status %d, init calls %d: %s", rec.Code, *calls, rec.Body.String())
		}
	})

	t.Run("auth required", func(t *testing.T) {
		server := newAuthRedirectTestServer("localhost", false)
		server.staticConfig.Security.AuthRequired = true
		application := newAuthRedirectTestApp(types.AppAuthnNone)
		initApp, calls := countingInit(application, nil)
		rec := httptest.NewRecorder()
		server.authenticateAndServeApp(rec, httptest.NewRequest(http.MethodGet, "http://localhost/myapp", nil), application, initApp)
		if rec.Code != http.StatusUnauthorized || *calls != 0 {
			t.Fatalf("got status %d, init calls %d: %s", rec.Code, *calls, rec.Body.String())
		}
	})

	t.Run("mcp region without token", func(t *testing.T) {
		server := newAuthRedirectTestServer("localhost", false)
		application := newAuthRedirectTestApp(types.AppAuthnSystem)
		application.Metadata.MCP = &types.MCPConfig{Path: "/mcp"}
		initApp, calls := countingInit(application, nil)
		req := httptest.NewRequest(http.MethodPost, "http://localhost/myapp/mcp", nil)
		req.SetBasicAuth("admin", "wrong") // the region takes bearer credentials only
		rec := httptest.NewRecorder()
		server.authenticateAndServeApp(rec, req, application, initApp)
		if *calls != 0 || (rec.Code != http.StatusUnauthorized && rec.Code != http.StatusNotFound) {
			t.Fatalf("got status %d, init calls %d: %s", rec.Code, *calls, rec.Body.String())
		}
	})

	// A CORS preflight carries no credential: it is answered by the server,
	// also for an app with cors settings of its own, without initializing
	// the app
	t.Run("mcp region preflight", func(t *testing.T) {
		server := newAuthRedirectTestServer("localhost", false)
		application := preflightApp(types.AppAuthnSystem)
		application.Metadata.MCP = &types.MCPConfig{Path: "/mcp", AllowedOrigins: []string{"https://client.example.com"}}
		initApp, calls := countingInit(application, nil)
		req := httptest.NewRequest(http.MethodOptions, "https://localhost/myapp/mcp", nil)
		req.Header.Set("Origin", "https://client.example.com")
		req.Header.Set("Access-Control-Request-Method", "POST")
		rec := httptest.NewRecorder()
		server.authenticateAndServeApp(rec, req, application, initApp)
		if rec.Code != http.StatusNoContent || *calls != 0 {
			t.Fatalf("got status %d, init calls %d: %s", rec.Code, *calls, rec.Body.String())
		}
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://client.example.com" {
			t.Fatalf("unexpected Access-Control-Allow-Origin %q", got)
		}
		if got := rec.Header().Get("Access-Control-Allow-Methods"); got != "GET, POST, DELETE" {
			t.Fatalf("unexpected Access-Control-Allow-Methods %q", got)
		}
	})
}

// A request refused by the app:access check must not initialize the app, one
// which is granted access does
func TestUnauthorizedRequestDoesNotInitializeApp(t *testing.T) {
	server, db, _ := newSyncRBACTestServer(t)
	defer db.Close()
	application := preflightApp(types.AppAuthnNone)
	application.Path = "/main"
	application.UserID = "main-owner"

	for _, tc := range []struct {
		name      string
		grant     types.RBACPermission
		want      int
		wantCalls int
	}{
		{"no access grant", types.PermissionPreview, http.StatusForbidden, 0},
		{"access grant", types.PermissionAccess, http.StatusNoContent, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server.apps.idToInfo = map[types.AppId]types.AppInfo{}
			if err := server.rbacManager.UpdateRBACConfig(&types.RBACConfig{
				Roles:  map[string][]types.RBACPermission{"role": {tc.grant}},
				Grants: []types.RBACGrant{{Users: []string{types.ANONYMOUS_USER}, Roles: []string{"role"}, Targets: []string{"/main"}}},
			}); err != nil {
				t.Fatal(err)
			}
			initApp, calls := countingInit(application, nil)
			rec := httptest.NewRecorder()
			server.authenticateAndServeApp(rec, httptest.NewRequest(http.MethodOptions, "http://localhost/main", nil), application, initApp)
			if rec.Code != tc.want || *calls != tc.wantCalls {
				t.Fatalf("got status %d, init calls %d, want %d and %d: %s", rec.Code, *calls, tc.want, tc.wantCalls, rec.Body.String())
			}
		})
	}
}

func TestAllowedRequestInitializesApp(t *testing.T) {
	t.Parallel()
	serve := func(application *appcore.App, initApp appInitFunc) *httptest.ResponseRecorder {
		server := newAuthRedirectTestServer("localhost", false)
		rec := httptest.NewRecorder()
		server.authenticateAndServeApp(rec, httptest.NewRequest(http.MethodOptions, "http://localhost/myapp", nil), application, initApp)
		return rec
	}

	t.Run("served", func(t *testing.T) {
		application := preflightApp(types.AppAuthnNone)
		initApp, calls := countingInit(application, nil)
		if rec := serve(application, initApp); rec.Code != http.StatusNoContent || *calls != 1 {
			t.Fatalf("got status %d, init calls %d: %s", rec.Code, *calls, rec.Body.String())
		}
	})

	t.Run("deploy in progress", func(t *testing.T) {
		initApp, _ := countingInit(nil, ErrDeployInProgress)
		if rec := serve(preflightApp(types.AppAuthnNone), initApp); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("got status %d: %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("init error", func(t *testing.T) {
		initApp, _ := countingInit(nil, errors.New("container failed"))
		if rec := serve(preflightApp(types.AppAuthnNone), initApp); rec.Code != http.StatusInternalServerError {
			t.Fatalf("got status %d: %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("replaced by an instance with the same auth", func(t *testing.T) {
		initApp, calls := countingInit(preflightApp(types.AppAuthnNone), nil)
		if rec := serve(preflightApp(types.AppAuthnNone), initApp); rec.Code != http.StatusNoContent || *calls != 1 {
			t.Fatalf("got status %d, init calls %d: %s", rec.Code, *calls, rec.Body.String())
		}
	})

	t.Run("replaced by an instance with other auth", func(t *testing.T) {
		// The request passed the checks of an auth none app, the app which
		// would serve it now asks for a login
		initApp, _ := countingInit(preflightApp(types.AppAuthnSystem), nil)
		if rec := serve(preflightApp(types.AppAuthnNone), initApp); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("got status %d: %s", rec.Code, rec.Body.String())
		}
	})
}

// The case of a version stored without actions (App.StoredNoActions, no
// implicit endpoint) needs an App built by NewApp: see TestAppStateBeforeLoad
func TestStoredMCPRegion(t *testing.T) {
	t.Parallel()
	explicit := &types.MCPConfig{Path: "/api/mcp"}
	for _, tc := range []struct {
		name      string
		isDev     bool
		mcp       *types.MCPConfig
		actions   []types.ActionDef
		path      string
		wantMCP   *types.MCPConfig
		wantKnown bool
	}{
		{"explicit document, in region", false, explicit, nil, "/myapp/api/mcp/x", explicit, true},
		{"explicit document, outside region", false, explicit, nil, "/myapp/mcp", nil, true},
		{"disable document", false, &types.MCPConfig{Disable: true}, nil, "/myapp/mcp", nil, true},
		{"no document, outside implicit path", false, nil, nil, "/myapp/page", nil, true},
		{"no document, sibling of implicit path", false, nil, nil, "/myapp/mcpx", nil, true},
		{"no document, implicit path, actions unknown", false, nil, nil, "/myapp/mcp", nil, false},
		{"no document, implicit path, has actions", false, nil, []types.ActionDef{{Path: "/run"}}, "/myapp/mcp/x", nil, false},
		{"dev app", true, explicit, nil, "/myapp/page", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			application := newAuthRedirectTestApp(types.AppAuthnSystem)
			application.IsDev = tc.isDev
			application.Metadata.MCP = tc.mcp
			application.Metadata.DefinitionActions = tc.actions // not read: a load writes it
			mcp, known := storedMCPRegion(application, tc.path)
			if mcp != tc.wantMCP || known != tc.wantKnown {
				t.Fatalf("got %v known %t, want %v known %t", mcp, known, tc.wantMCP, tc.wantKnown)
			}
		})
	}
}

// The audit settings of the app definition are stored with the version at
// create and at reload, so that a new instance of the app has them before it
// is loaded: a request refused before the app is initialized (a POST denied
// by forward auth, after an idle shutdown) is audited with the url redacted
func TestDefinitionAuditStoredWithVersion(t *testing.T) {
	server, _ := newActionsTestServer(t)
	ctx := system.WithTrustedOperation(t.Context())
	appStar := func(redact string) string {
		return `app = ace.app("audited", routes=[ace.api("/", handler=lambda req: "ok")],
	settings={"app_config": {"audit": {"redact_url": ` + redact + `}}})
`
	}
	dir := t.TempDir()
	testutil.AssertNoError(t, os.WriteFile(filepath.Join(dir, "app.star"), []byte(appStar("True")), 0600))
	_, err := server.CreateApp(ctx, "/apps/audited", DeployOptions{Approve: true}, &types.CreateAppRequest{SourceUrl: dir, AppAuthn: "builtin"})
	testutil.AssertNoError(t, err)

	pathDomain := types.AppPathDomain{Path: "/apps/audited"}
	freshRedact := func() bool {
		t.Helper()
		server.apps.ResetAllAppCache()
		application, err := server.GetApp(ctx, pathDomain, false)
		testutil.AssertNoError(t, err)
		if application.IsLoaded() {
			t.Fatal("the app was loaded")
		}
		return application.AuditConfig().RedactUrl
	}
	if !freshRedact() {
		t.Fatal("created: a new instance does not redact before its load")
	}

	testutil.AssertNoError(t, os.WriteFile(filepath.Join(dir, "app.star"), []byte(appStar("False")), 0600))
	_, err = server.ReloadApps(ctx, "/apps/audited", DeployOptions{Approve: true, Promote: true, ForceReload: true}, GitRef{})
	testutil.AssertNoError(t, err)
	if freshRedact() {
		t.Fatal("reloaded: a new instance still redacts")
	}
}

// Whether an app without an MCP document gets the implicit actions endpoint
// at /mcp is stored with the version: a request there without a token is
// refused without initializing a new instance of the app, and an app whose
// own action is at that path keeps its normal authentication
func TestImplicitMCPStoredWithVersion(t *testing.T) {
	server, _ := newActionsTestServer(t)
	ctx := system.WithTrustedOperation(t.Context())
	create := func(name, actionPath string) *appcore.App {
		t.Helper()
		dir := t.TempDir()
		appStar := "def handler(dry_run, args):\n\treturn ace.result('ok')\n\n" +
			"app = ace.app('" + name + "', actions=[ace.action('One', '" + actionPath + "', handler)])\n"
		testutil.AssertNoError(t, os.WriteFile(filepath.Join(dir, "app.star"), []byte(appStar), 0600))
		_, err := server.CreateApp(ctx, "/apps/"+name, DeployOptions{Approve: true}, &types.CreateAppRequest{SourceUrl: dir, AppAuthn: "builtin"})
		testutil.AssertNoError(t, err)
		server.apps.ResetAllAppCache()
		application, err := server.GetApp(ctx, types.AppPathDomain{Path: "/apps/" + name}, false)
		testutil.AssertNoError(t, err)
		if application.IsLoaded() {
			t.Fatal("the app was loaded")
		}
		return application
	}

	withEndpoint := create("tools", "/one")
	if mounted, known := withEndpoint.StoredImplicitMCP(); !mounted || !known {
		t.Fatalf("app with actions: mounted %t, known %t", mounted, known)
	}
	mcp, known := storedMCPRegion(withEndpoint, "/apps/tools/mcp")
	if mcp == nil || !known || !mcp.ServesActions() {
		t.Fatalf("app with actions: region %v, known %t", mcp, known)
	}
	if mcp, known := storedMCPRegion(withEndpoint, "/apps/tools/one"); mcp != nil || !known {
		t.Fatalf("app with actions, action path: region %v, known %t", mcp, known)
	}
	initApp, calls := countingInit(withEndpoint, nil)
	rec := httptest.NewRecorder()
	server.authenticateAndServeApp(rec, httptest.NewRequest(http.MethodPost, "http://localhost/apps/tools/mcp", nil), withEndpoint, initApp)
	if *calls != 0 || (rec.Code != http.StatusUnauthorized && rec.Code != http.StatusNotFound) {
		t.Fatalf("got status %d, init calls %d: %s", rec.Code, *calls, rec.Body.String())
	}

	pathTaken := create("taken", "/mcp")
	if mounted, known := pathTaken.StoredImplicitMCP(); mounted || !known {
		t.Fatalf("action at the endpoint path: mounted %t, known %t", mounted, known)
	}
	if mcp, known := storedMCPRegion(pathTaken, "/apps/taken/mcp"); mcp != nil || !known {
		t.Fatalf("action at the endpoint path: region %v, known %t", mcp, known)
	}
}

// An app definition which sets no audit settings is stored as such, not as
// unknown: a new instance of the app does not redact the url before its load
func TestDefinitionWithoutAuditSettingsStored(t *testing.T) {
	server, _ := newActionsTestServer(t)
	ctx := system.WithTrustedOperation(t.Context())
	dir := t.TempDir()
	testutil.AssertNoError(t, os.WriteFile(filepath.Join(dir, "app.star"),
		[]byte(`app = ace.app("plain", routes=[ace.api("/", handler=lambda req: "ok")])`+"\n"), 0600))
	_, err := server.CreateApp(ctx, "/apps/plain", DeployOptions{Approve: true}, &types.CreateAppRequest{SourceUrl: dir, AppAuthn: "builtin"})
	testutil.AssertNoError(t, err)

	server.apps.ResetAllAppCache()
	application, err := server.GetApp(ctx, types.AppPathDomain{Path: "/apps/plain"}, false)
	testutil.AssertNoError(t, err)
	if application.IsLoaded() {
		t.Fatal("the app was loaded")
	}
	if application.Metadata.DefinitionAudit == nil {
		t.Fatal("the audit settings of the definition were not stored")
	}
	if application.AuditConfig().RedactUrl {
		t.Fatal("a new instance redacts the url, the definition does not ask for it")
	}
	if mounted, known := application.StoredImplicitMCP(); mounted || !known {
		t.Fatalf("implicit mcp: mounted %t, known %t", mounted, known)
	}
}

// The state stored from an app definition can depend on a param. A param
// update loads the definition with the new value (no container is started)
// and stores the state again: a new instance of the app has the audit
// settings and the MCP endpoint of the updated definition before its load
func TestDefinitionStateAfterParamUpdate(t *testing.T) {
	server, _ := newActionsTestServer(t)
	ctx := system.WithTrustedOperation(t.Context())
	dir := t.TempDir()
	testutil.AssertNoError(t, os.WriteFile(filepath.Join(dir, "params.star"),
		[]byte(`param("redact", type=BOOLEAN, default=False)
param("tools", type=BOOLEAN, default=False)
param("other", default="a")
`), 0600))
	testutil.AssertNoError(t, os.WriteFile(filepath.Join(dir, "app.star"),
		[]byte(`def handler(dry_run, args):
	return ace.result("ok")

app = ace.app("byparam", routes=[ace.api("/", handler=lambda req: "ok")],
	actions=[ace.action("One", "/one", handler)] if param.tools else [],
	settings={"app_config": {"audit": {"redact_url": param.redact, "skip_http_events": True}}})
`), 0600))
	_, err := server.CreateApp(ctx, "/apps/byparam", DeployOptions{Approve: true}, &types.CreateAppRequest{SourceUrl: dir, AppAuthn: "builtin"})
	testutil.AssertNoError(t, err)

	fresh := func() *appcore.App {
		t.Helper()
		server.apps.ResetAllAppCache()
		application, err := server.GetApp(ctx, types.AppPathDomain{Path: "/apps/byparam"}, false)
		testutil.AssertNoError(t, err)
		if application.IsLoaded() {
			t.Fatal("the app was loaded")
		}
		return application
	}
	update := func(name, value string) {
		t.Helper()
		_, err := server.UpdateAppParams(ctx, "/apps/byparam", DeployOptions{Promote: true}, name, value)
		testutil.AssertNoError(t, err)
	}
	check := func(step string, wantRedact, wantMCP bool) {
		t.Helper()
		application := fresh()
		audit := application.AuditConfig()
		if audit.RedactUrl != wantRedact || !audit.SkipHttpEvents {
			t.Fatalf("%s: redact %t (want %t), skip http events %t (want true)", step, audit.RedactUrl, wantRedact, audit.SkipHttpEvents)
		}
		mcp, known := storedMCPRegion(application, "/apps/byparam/mcp")
		if !known || (mcp != nil) != wantMCP {
			t.Fatalf("%s: mcp region %v (want %t), known %t", step, mcp, wantMCP, known)
		}
	}

	check("created", false, false)
	update("other", "b") // not read by the definition: the settings are kept
	check("unrelated param", false, false)
	update("redact", "true")
	check("redact enabled", true, false)
	update("tools", "true") // the app now has actions, served at /mcp
	check("actions enabled", true, true)
	update("tools", "false")
	update("redact", "false")
	check("both disabled", false, false)
}

// When the definition does not load with the updated param, the stored state
// is unknown: a new instance redacts the url and the app is initialized
// before a request at the implicit MCP path is authenticated
func TestDefinitionStateAfterFailedParamUpdate(t *testing.T) {
	server, _ := newActionsTestServer(t)
	ctx := system.WithTrustedOperation(t.Context())
	dir := t.TempDir()
	testutil.AssertNoError(t, os.WriteFile(filepath.Join(dir, "params.star"),
		[]byte(`param("broken", type=BOOLEAN, default=False)`+"\n"), 0600))
	testutil.AssertNoError(t, os.WriteFile(filepath.Join(dir, "app.star"),
		[]byte(`app = ace.app("breaks", routes=[ace.api("/", handler=lambda req: "ok")] if not param.broken else fail("broken"))`+"\n"), 0600))
	_, err := server.CreateApp(ctx, "/apps/breaks", DeployOptions{Approve: true}, &types.CreateAppRequest{SourceUrl: dir, AppAuthn: "builtin"})
	testutil.AssertNoError(t, err)
	_, err = server.UpdateAppParams(ctx, "/apps/breaks", DeployOptions{Promote: true}, "broken", "true")
	testutil.AssertNoError(t, err)

	server.apps.ResetAllAppCache()
	application, err := server.GetApp(ctx, types.AppPathDomain{Path: "/apps/breaks"}, false)
	testutil.AssertNoError(t, err)
	if application.Metadata.DefinitionAudit != nil || application.Metadata.DefinitionActions != nil || application.Metadata.DefinitionImplicitMCP != nil {
		t.Fatalf("stored state kept: %+v", application.Metadata)
	}
	if !application.AuditConfig().RedactUrl {
		t.Fatal("a new instance does not redact")
	}
	if mcp, known := storedMCPRegion(application, "/apps/breaks/mcp"); mcp != nil || known {
		t.Fatalf("mcp region %v, known %t", mcp, known)
	}
}
