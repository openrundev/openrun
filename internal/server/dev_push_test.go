// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/openrundev/openrun/internal/app"
	"github.com/openrundev/openrun/internal/devpush"
	"github.com/openrundev/openrun/internal/system"
	"github.com/openrundev/openrun/internal/types"
)

const devPushTestApp = `def handler(req):
    return {"msg": "MARKER"}

app = ace.app("pushed", routes=[ace.api("/", handler, type=ace.JSON)])
`

// pushDir runs the plan and commit of a local dir, as the CLI does
func pushDir(t *testing.T, client *system.HttpClient, dir, appPath string, approve bool) (*types.PushCommitResponse, error) {
	t.Helper()
	return pushManifest(t, client, dir, &types.PushManifest{Path: appPath, Approve: approve})
}

// pushManifest is pushDir with the commit options of manifest; its files are
// the ones of dir
func pushManifest(t *testing.T, client *system.HttpClient, dir string, manifest *types.PushManifest) (*types.PushCommitResponse, error) {
	t.Helper()
	scan, err := devpush.ScanDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	manifest.Files = scan.Files
	var plan types.PushPlanResponse
	if err := client.Post("/_openrun/app/push/plan", nil, manifest, &plan); err != nil {
		return nil, err
	}
	var upload []types.PushFile
	for _, file := range scan.Files {
		if slices.Contains(plan.Missing, file.Name) {
			upload = append(upload, file)
		}
	}
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, _ := writer.CreateFormField("manifest")
	if err := json.MarshalWrite(part, manifest); err != nil {
		t.Fatal(err)
	}
	if len(upload) > 0 {
		part, _ = writer.CreateFormFile("files", "files.tar")
		if err := devpush.WriteTar(part, dir, upload); err != nil {
			t.Fatal(err)
		}
	}
	writer.Close() //nolint:errcheck
	resp, err := client.PostRaw(context.Background(), "/_openrun/app/push", nil, writer.FormDataContentType(), &body)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close() //nolint:errcheck
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, client.ResponseError(resp.StatusCode, data)
	}
	var commit types.PushCommitResponse
	if err := json.Unmarshal(data, &commit); err != nil {
		t.Fatalf("commit response: %v: %s", err, data)
	}
	return &commit, nil
}

// getAppPage requests a page of the app through the server's router
func getAppPage(t *testing.T, ts *httptest.Server, path string) (int, string) {
	t.Helper()
	resp, err := ts.Client().Get(ts.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close() //nolint:errcheck
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

// serveAppPage serves a page from the loaded app itself, past the router's
// access check (the test server grants anonymous users nothing)
func serveAppPage(t *testing.T, server *Server, appPath, page string) (int, string) {
	t.Helper()
	application, err := server.GetApp(context.Background(), types.AppPathDomain{Path: appPath}, true)
	if err != nil {
		return http.StatusInternalServerError, err.Error()
	}
	recorder := httptest.NewRecorder()
	application.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, appPath+page, nil))
	return recorder.Code, recorder.Body.String()
}

func writeLocalApp(t *testing.T, dir, marker string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "app.star"), []byte(strings.ReplaceAll(devPushTestApp, "MARKER", marker)), 0644); err != nil {
		t.Fatal(err)
	}
}

// A remote caller creates a dev app with no source, pushes a local dir to
// it and reads the reload result: the whole loop over the REST surface
func TestDevPushFlow(t *testing.T) {
	server, ts, mintKey := newRemoteApiTestServer(t)
	server.staticConfig.System.DefaultDomain = "localhost" // app requests to the test server's 127.0.0.1 match it
	alice := remoteClient(ts, mintKey(t, &types.ApiKeyCreateRequest{User: "builtin:alice"}))
	const appPath = "/apps/pushed"

	var created types.AppCreateResponse
	request := &types.CreateAppRequest{Path: appPath, IsDev: true, AppAuthn: "none"}
	if err := alice.Post("/_openrun/app", nil, request, &created); err != nil {
		t.Fatalf("create managed dev app: %v", err)
	}
	if !created.ManagedSource || !strings.Contains(created.PushCommand, "openrun app push") {
		t.Fatalf("create response = %+v", created)
	}
	entry, err := server.db.GetAppEntry(context.Background(), types.AppPathDomain{Path: appPath})
	if err != nil {
		t.Fatal(err)
	}
	wantDir := filepath.Join(os.Getenv("OPENRUN_HOME"), "app_src", string(entry.Id))
	if entry.SourceUrl != wantDir || !entry.Metadata.ManagedSource {
		t.Fatalf("source = %q (managed %v), want %q", entry.SourceUrl, entry.Metadata.ManagedSource, wantDir)
	}
	if info, err := os.Stat(wantDir); err != nil || !info.IsDir() {
		t.Fatalf("source dir was not created: %v", err)
	}

	// Nothing pushed yet. A refused request does not learn that the app
	// waits for a push: the hint is served after the app's authentication
	// (TestDevPushFirstLoad)
	if code, body := getAppPage(t, ts, appPath); code != http.StatusForbidden || strings.Contains(body, "openrun app push") {
		t.Fatalf("anonymous request to the empty app served %d %q", code, body)
	}
	var status types.DevStatusResponse
	if err := alice.Get("/_openrun/app/dev_status", url.Values{"appPath": {appPath}}, &status); err != nil {
		t.Fatal(err)
	}
	if status.State != types.DevStateEmpty || status.Generation != 0 {
		t.Fatalf("status before the first push = %+v", status)
	}

	local := t.TempDir()
	writeLocalApp(t, local, "v1")
	commit, err := pushDir(t, alice, local, appPath, false)
	if err != nil {
		t.Fatalf("first push: %v", err)
	}
	if commit.State != types.DevStateOk || commit.Changed != 1 || commit.Generation != 1 {
		t.Fatalf("first push = %+v reload %+v", commit, commit.Reload)
	}
	if code, body := serveAppPage(t, server, appPath, ""); code != http.StatusOK || !strings.Contains(body, "v1") {
		t.Fatalf("app after the first push served %d %q", code, body)
	}

	// The config lock the reload generated is offered for download
	var lock *types.PushGenerated
	for i, file := range commit.Generated {
		if file.Name == "config_gen.lock" {
			lock = &commit.Generated[i]
		}
	}
	if lock == nil {
		t.Fatalf("config_gen.lock not in the generated list: %+v", commit.Generated)
	}
	var content types.PushFileResponse
	if err := alice.Get("/_openrun/app/push/file", url.Values{"appPath": {appPath}, "name": {lock.Name}}, &content); err != nil {
		t.Fatal(err)
	}
	if devpush.HashBytes(content.Content) != lock.Sha256 {
		t.Fatal("downloaded generated file does not match its listed hash")
	}
	if err := alice.Get("/_openrun/app/push/file", url.Values{"appPath": {appPath}, "name": {"app.star"}}, &content); err == nil {
		t.Fatal("push/file served a file which is not generated")
	}

	// A change in a new subdirectory, then a broken definition
	if err := os.MkdirAll(filepath.Join(local, "static", "sub"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(local, "static", "sub", "a.txt"), []byte("sub file"), 0644); err != nil {
		t.Fatal(err)
	}
	writeLocalApp(t, local, "v2")
	if commit, err = pushDir(t, alice, local, appPath, false); err != nil || commit.State != types.DevStateOk {
		t.Fatalf("second push = %+v, %v", commit, err)
	}
	if _, body := serveAppPage(t, server, appPath, ""); !strings.Contains(body, "v2") {
		t.Fatalf("app after the second push served %q", body)
	}
	if code, body := serveAppPage(t, server, appPath, "/static/sub/a.txt"); code != http.StatusOK || body != "sub file" {
		t.Fatalf("file in a new directory served %d %q", code, body)
	}

	if err := os.WriteFile(filepath.Join(local, "app.star"), []byte("app = ace.app(\"broken\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	commit, err = pushDir(t, alice, local, appPath, false)
	if err != nil {
		t.Fatalf("push of a broken app: %v", err)
	}
	if commit.State != types.DevStateError || commit.Reload == nil || commit.Reload.Error == "" || commit.Reload.Phase != "definition" {
		t.Fatalf("push of a broken app = %+v reload %+v", commit.State, commit.Reload)
	}
	if err := alice.Get("/_openrun/app/dev_status", url.Values{"appPath": {appPath}}, &status); err != nil {
		t.Fatal(err)
	}
	if status.State != types.DevStateError || status.Reload.Trigger != "push" {
		t.Fatalf("status after a broken push = %+v reload %+v", status.State, status.Reload)
	}

	// The push state is durable: a restart (new stores) keeps the app pushed
	server.devPush = devPushManager{}
	if err := alice.Get("/_openrun/app/dev_status", url.Values{"appPath": {appPath}}, &status); err != nil {
		t.Fatal(err)
	}
	if status.Generation != 3 || status.State != types.DevStateUnknown {
		t.Fatalf("status after a restart = state %s generation %d", status.State, status.Generation)
	}

	// A plugin load needs approval: reported, then approved by the push
	plugin := "load(\"exec.in\", \"exec\")\n" + strings.ReplaceAll(devPushTestApp, "MARKER", "v4")
	plugin = strings.Replace(plugin, "routes=", "permissions=[ace.permission(\"exec.in\", \"run\", [\"ls\"])], routes=", 1)
	if err := os.WriteFile(filepath.Join(local, "app.star"), []byte(plugin), 0644); err != nil {
		t.Fatal(err)
	}
	commit, err = pushDir(t, alice, local, appPath, false)
	if err != nil {
		t.Fatal(err)
	}
	if commit.State != types.DevStateNeedsApproval || commit.Approval == nil || len(commit.Approval.NewLoads) != 1 {
		t.Fatalf("push needing approval = %s approval %+v", commit.State, commit.Approval)
	}
	admin := remoteClient(ts, mintKey(t, &types.ApiKeyCreateRequest{User: "admin"}))
	if commit, err = pushDir(t, admin, local, appPath, true); err != nil || commit.State != types.DevStateOk {
		t.Fatalf("approving push = %+v, %v", commit, err)
	}
	if _, body := serveAppPage(t, server, appPath, ""); !strings.Contains(body, "v4") {
		t.Fatalf("app after the approving push served %q", body)
	}

	// Deleting the app removes the server allocated source
	var deleted types.AppDeleteResponse
	if err := admin.Delete("/_openrun/app", url.Values{"appPathGlob": {appPath}}, &deleted); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(wantDir); !os.IsNotExist(err) {
		t.Fatalf("source dir kept after the app delete: %v", err)
	}
	if _, err := os.Stat(devpush.StatePath(wantDir)); !os.IsNotExist(err) {
		t.Fatalf("push state kept after the app delete: %v", err)
	}
}

func TestDevPushRefusals(t *testing.T) {
	server, ts, mintKey := newRemoteApiTestServer(t)
	alice := remoteClient(ts, mintKey(t, &types.ApiKeyCreateRequest{User: "builtin:alice"}))
	carol := remoteClient(ts, mintKey(t, &types.ApiKeyCreateRequest{User: "builtin:carol"}))
	local := t.TempDir()
	writeLocalApp(t, local, "v1")

	// The prod app the test server starts with is not a dev app
	if _, err := pushDir(t, alice, local, "/apps/remote-test", false); err == nil || !strings.Contains(err.Error(), "not a dev app") {
		t.Fatalf("push to a prod app: %v", err)
	}
	// A dev app over a directory someone named is not managed
	named, _ := writeDiskApp(t, "/apps/named")
	if _, err := server.CreateApp(system.WithTrustedOperation(context.Background()), "/apps/named", DeployOptions{},
		&types.CreateAppRequest{Path: "/apps/named", SourceUrl: named, IsDev: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := pushDir(t, alice, local, "/apps/named", false); err == nil || !strings.Contains(err.Error(), "has a source of its own") {
		t.Fatalf("push to an unmanaged dev app: %v", err)
	}
	if data, _ := os.ReadFile(filepath.Join(named, "app.star")); !strings.Contains(string(data), "diskApp") {
		t.Fatal("push changed an unmanaged source dir")
	}

	var created types.AppCreateResponse
	if err := alice.Post("/_openrun/app", nil, &types.CreateAppRequest{Path: "/apps/m", IsDev: true}, &created); err != nil {
		t.Fatal(err)
	}
	// Approve at create has nothing to approve
	err := alice.Post("/_openrun/app", url.Values{"approve": {"true"}}, &types.CreateAppRequest{Path: "/apps/m2", IsDev: true}, &created)
	if err == nil {
		t.Fatal("create of a managed dev app with approve succeeded")
	}
	// carol can use apps but not update them
	if _, err := pushDir(t, carol, local, "/apps/m", false); err == nil {
		t.Fatal("push without app:update succeeded")
	}
	var status types.DevStatusResponse
	if err := carol.Get("/_openrun/app/dev_status", url.Values{"appPath": {"/apps/m"}}, &status); err == nil {
		t.Fatal("dev_status without app:read_detail succeeded")
	}
	// A manifest name outside the source dir
	bad := &types.PushManifest{Path: "/apps/m", Files: []types.PushFile{{Name: "../x", Sha256: devpush.HashBytes(nil), Size: 0}}}
	var plan types.PushPlanResponse
	if err := alice.Post("/_openrun/app/push/plan", nil, bad, &plan); err == nil {
		t.Fatal("plan accepted a name outside the source dir")
	}
	// A prod app still needs a source
	if err := alice.Post("/_openrun/app", nil, &types.CreateAppRequest{Path: "/apps/nosrc"}, &created); err == nil {
		t.Fatal("create of a prod app with no source succeeded")
	}
}

// The MCP surface creates the managed dev app and reads its status
func TestMCPDevApp(t *testing.T) {
	server, connect := newMCPTestServer(t)
	t.Setenv("OPENRUN_HOME", t.TempDir())
	session := connect(t, "admin", nil, []string{"*"})
	ctx := context.Background()

	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "create_app", Arguments: map[string]any{"path": "/mcpdev", "dev": true}})
	if err != nil || result.IsError {
		t.Fatalf("create_app dev: %v %s", err, callToolText(t, result))
	}
	if text := callToolText(t, result); !strings.Contains(text, "push_command") || !strings.Contains(text, "openrun app push") {
		t.Fatalf("create_app response has no push command: %s", text)
	}
	entry, err := server.db.GetAppEntry(ctx, types.AppPathDomain{Path: "/mcpdev"})
	if err != nil || !entry.IsDev || !entry.Metadata.ManagedSource {
		t.Fatalf("entry = %+v, %v", entry, err)
	}

	result, err = session.CallTool(ctx, &mcp.CallToolParams{Name: "dev_status", Arguments: map[string]any{"path": "/mcpdev"}})
	if err != nil || result.IsError {
		t.Fatalf("dev_status: %v %s", err, callToolText(t, result))
	}
	if text := callToolText(t, result); !strings.Contains(text, `"empty"`) {
		t.Fatalf("dev_status of an unpushed app: %s", text)
	}

	// No source and no dev flag is refused
	result, err = session.CallTool(ctx, &mcp.CallToolParams{Name: "create_app", Arguments: map[string]any{"path": "/mcpnosrc"}})
	if err == nil && !result.IsError {
		t.Fatal("create_app with no source and no dev flag succeeded")
	}
}

// The first push fills a source dir which was empty when the app object was
// built: its static_root files have to be served, a failed first push must
// not keep failing requests once the source is fixed, and an explicit
// reload is reported by the dev status
func TestDevPushFirstLoad(t *testing.T) {
	server, ts, mintKey := newRemoteApiTestServer(t)
	admin := remoteClient(ts, mintKey(t, &types.ApiKeyCreateRequest{User: "admin"}))
	const appPath = "/apps/first"
	var created types.AppCreateResponse
	if err := admin.Post("/_openrun/app", nil, &types.CreateAppRequest{Path: appPath, IsDev: true, AppAuthn: "none"}, &created); err != nil {
		t.Fatal(err)
	}
	// The app object exists, over the empty dir, before the push
	empty, err := server.GetApp(context.Background(), types.AppPathDomain{Path: appPath}, false)
	if err != nil {
		t.Fatal(err)
	}
	// The push hint is the response of the app's initialization, which runs
	// after authentication and authorization
	appInit := server.newServedAppInit(httptest.NewRequest(http.MethodGet, appPath+"/", nil), empty,
		func(context.Context) (*app.App, error) { t.Fatal("empty app was initialized"); return nil, nil })
	if served, status, msg := appInit.ensure(); served != nil || status != http.StatusServiceUnavailable || !strings.Contains(msg, "openrun app push <sourceDir> "+appPath) {
		t.Fatalf("init of the empty app = %v, %d %q", served, status, msg)
	}

	local := t.TempDir()
	if err := os.MkdirAll(filepath.Join(local, "static_root"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(local, "static_root", "robots.txt"), []byte("robots here"), 0644); err != nil {
		t.Fatal(err)
	}
	// A first push which does not load
	if err := os.WriteFile(filepath.Join(local, "app.star"), []byte("app = ace.app(\"broken\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	commit, err := pushDir(t, admin, local, appPath, false)
	if err != nil || commit.State != types.DevStateError {
		t.Fatalf("broken first push = %+v, %v", commit, err)
	}

	// The source is fixed on the server and reloaded explicitly
	entry, _ := server.db.GetAppEntry(context.Background(), types.AppPathDomain{Path: appPath})
	fixed := strings.ReplaceAll(devPushTestApp, "MARKER", "fixed")
	if err := os.WriteFile(filepath.Join(entry.SourceUrl, "app.star"), []byte(fixed), 0644); err != nil {
		t.Fatal(err)
	}
	var reload types.AppReloadResponse
	if err := admin.Post("/_openrun/reload", url.Values{"appPathGlob": {appPath}}, nil, &reload); err != nil {
		t.Fatalf("explicit reload: %v", err)
	}
	var status types.DevStatusResponse
	if err := admin.Get("/_openrun/app/dev_status", url.Values{"appPath": {appPath}}, &status); err != nil {
		t.Fatal(err)
	}
	if status.State != types.DevStateOk || status.Reload == nil || status.Reload.Trigger != "manual" {
		t.Fatalf("status after an explicit reload = %s reload %+v", status.State, status.Reload)
	}
	// Requests no longer get the error of the failed push
	if code, body := serveAppPage(t, server, appPath, ""); code != http.StatusOK || !strings.Contains(body, "fixed") {
		t.Fatalf("app after the fix served %d %q", code, body)
	}
	// The static_root file of the first push is routed
	if code, body := serveAppPage(t, server, appPath, "/robots.txt"); code != http.StatusOK || body != "robots here" {
		t.Fatalf("static_root file of the first push served %d %q", code, body)
	}
}

// A failed first push keeps no stale error once a request loads the app
func TestDevPushErrorClearedOnLoad(t *testing.T) {
	server, ts, mintKey := newRemoteApiTestServer(t)
	admin := remoteClient(ts, mintKey(t, &types.ApiKeyCreateRequest{User: "admin"}))
	const appPath = "/apps/recover"
	var created types.AppCreateResponse
	if err := admin.Post("/_openrun/app", nil, &types.CreateAppRequest{Path: appPath, IsDev: true, AppAuthn: "none"}, &created); err != nil {
		t.Fatal(err)
	}
	local := t.TempDir()
	if err := os.WriteFile(filepath.Join(local, "app.star"), []byte("app = ace.app(\"broken\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if commit, err := pushDir(t, admin, local, appPath, false); err != nil || commit.State != types.DevStateError {
		t.Fatalf("broken first push = %+v, %v", commit, err)
	}
	// Fixed on the server's disk, with no reload: the next request loads it
	entry, _ := server.db.GetAppEntry(context.Background(), types.AppPathDomain{Path: appPath})
	fixed := strings.ReplaceAll(devPushTestApp, "MARKER", "recovered")
	if err := os.WriteFile(filepath.Join(entry.SourceUrl, "app.star"), []byte(fixed), 0644); err != nil {
		t.Fatal(err)
	}
	if code, body := serveAppPage(t, server, appPath, ""); code != http.StatusOK || !strings.Contains(body, "recovered") {
		t.Fatalf("app after the fix served %d %q", code, body)
	}
}

// The reloading state lasts until every started push reload has finished
func TestDevPushOverlappingReloads(t *testing.T) {
	var manager devPushManager
	appId := types.AppId("app_dev_overlap")
	start := time.Now()
	manager.reloadStarted(appId)
	manager.reloadStarted(appId)
	manager.reloadDone(appId, "push", start, time.Now(), errors.New("newer reload failed"))
	manager.reloadFinished(appId)
	if _, running := manager.lastReload(appId); !running {
		t.Fatal("not reloading while the second push reload is outstanding")
	}
	// A watcher reload in between does not end a push reload
	manager.reloadDone(appId, "watch", start, time.Now(), errors.New("newer reload failed"))
	if _, running := manager.lastReload(appId); !running {
		t.Fatal("a watcher reload ended the push reload")
	}
	// The older push reload found a newer reload had run: it ends without a
	// result of its own, the failure of the newer one stays
	manager.reloadFinished(appId)
	if info, running := manager.lastReload(appId); running || info == nil || info.Id != 2 || info.Error == "" {
		t.Fatalf("after both reloads: running = %v, info = %+v", running, info)
	}
}

// An approving push of a source which does not load: the failure is the
// status of the app, not the result of the push before it
func TestDevPushApproveBrokenSource(t *testing.T) {
	_, ts, mintKey := newRemoteApiTestServer(t)
	admin := remoteClient(ts, mintKey(t, &types.ApiKeyCreateRequest{User: "admin"}))
	const appPath = "/apps/approvebroken"
	var created types.AppCreateResponse
	if err := admin.Post("/_openrun/app", nil, &types.CreateAppRequest{Path: appPath, IsDev: true, AppAuthn: "none"}, &created); err != nil {
		t.Fatal(err)
	}
	local := t.TempDir()
	writeLocalApp(t, local, "v1")
	if commit, err := pushDir(t, admin, local, appPath, true); err != nil || commit.State != types.DevStateOk {
		t.Fatalf("first push = %+v, %v", commit, err)
	}

	if err := os.WriteFile(filepath.Join(local, "app.star"), []byte("def broken(:\n"), 0644); err != nil {
		t.Fatal(err)
	}
	commit, err := pushDir(t, admin, local, appPath, true)
	if err != nil {
		t.Fatalf("approving push of a broken source: %v", err)
	}
	if commit.State != types.DevStateError || commit.Reload == nil || commit.Reload.Error == "" || commit.Changed != 1 {
		t.Fatalf("approving push of a broken source = %+v, reload %+v", commit, commit.Reload)
	}
	var status types.DevStatusResponse
	if err := admin.Get("/_openrun/app/dev_status", url.Values{"appPath": {appPath}}, &status); err != nil || status.State != types.DevStateError {
		t.Fatalf("status after the broken push = %s, %v", status.State, err)
	}
}
