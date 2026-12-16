// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-git/go-git/v5"
	"github.com/openrundev/openrun/internal/system"
	"github.com/openrundev/openrun/internal/types"
)

// newPublishTestApp creates a managed dev app and pushes a first source to it
func newPublishTestApp(t *testing.T, client *system.HttpClient, appPath string, request *types.CreateAppRequest) (string, *types.AppCreateResponse) {
	t.Helper()
	request.Path, request.IsDev, request.AppAuthn = appPath, true, "none"
	var created types.AppCreateResponse
	if err := client.Post("/_openrun/app", nil, request, &created); err != nil {
		t.Fatalf("create dev app %s: %v", appPath, err)
	}
	local := t.TempDir()
	writeLocalApp(t, local, "v1")
	if commit, err := pushDir(t, client, local, appPath, false); err != nil || commit.State != types.DevStateOk {
		t.Fatalf("first push to %s = %+v, %v", appPath, commit, err)
	}
	return local, &created
}

func publishApp(client *system.HttpClient, request *types.PublishAppRequest) (*types.PublishAppResponse, error) {
	var response types.PublishAppResponse
	if err := client.Post("/_openrun/app/publish", nil, request, &response); err != nil {
		return nil, err
	}
	return &response, nil
}

// A dev app with no profile is published on the server itself: the first
// publish is live, later ones land on staging, approval is explicit
func TestPublishLocalFlow(t *testing.T) {
	server, ts, mintKey := newRemoteApiTestServer(t)
	server.staticConfig.System.DefaultDomain = "localhost"
	admin := remoteClient(ts, mintKey(t, &types.ApiKeyCreateRequest{User: "admin"}))
	const devPath, prodPath = "/apps/pubdev", "/apps/pub"
	local, _ := newPublishTestApp(t, admin, devPath, &types.CreateAppRequest{})

	if _, err := publishApp(admin, &types.PublishAppRequest{Path: devPath}); err == nil || !strings.Contains(err.Error(), "publish path is required") {
		t.Fatalf("publish with no path: %v", err)
	}
	if _, err := publishApp(admin, &types.PublishAppRequest{Path: devPath, PublishPath: devPath}); err == nil {
		t.Fatal("publish over the dev app succeeded")
	}
	if _, err := publishApp(admin, &types.PublishAppRequest{Path: devPath, PublishPath: prodPath, Sync: true}); err == nil || !strings.Contains(err.Error(), "git publish") {
		t.Fatalf("local publish with sync: %v", err)
	}
	// A prod app is not a publish source, and no more a push target
	if _, err := publishApp(admin, &types.PublishAppRequest{Path: "/apps/remote-test", PublishPath: prodPath}); err == nil || !strings.Contains(err.Error(), "not a dev app") {
		t.Fatalf("publish of a prod app: %v", err)
	}

	// Files in the source dir which no push uploaded are not published
	devEntry, err := server.db.GetAppEntry(t.Context(), types.AppPathDomain{Path: devPath})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(devEntry.SourceUrl, "container_output.txt"), []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}

	published, err := publishApp(admin, &types.PublishAppRequest{Path: devPath, PublishPath: prodPath})
	if err != nil {
		t.Fatalf("first publish: %v", err)
	}
	if published.Mode != "local" || !published.Created || published.ProdVersion != 1 || !published.Promoted || published.Files < 2 {
		t.Fatalf("first publish = %+v", published)
	}
	if code, body := serveAppPage(t, server, prodPath, ""); code != 200 || !strings.Contains(body, "v1") {
		t.Fatalf("published app = %d %q", code, body)
	}
	publishedDir := filepath.Join(os.Getenv("OPENRUN_HOME"), "app_src", "apps_pub")
	for name, want := range map[string]bool{"app.star": true, "config_gen.lock": true, "container_output.txt": false} {
		if _, err := os.Stat(filepath.Join(publishedDir, name)); (err == nil) != want {
			t.Errorf("published %s: present %t, want %t", name, err == nil, want)
		}
	}
	if declared, err := os.ReadFile(filepath.Join(os.Getenv("OPENRUN_HOME"), "app_src", "apps.star")); err != nil || !strings.Contains(string(declared), prodPath) {
		t.Fatalf("apps file = %q, %v", declared, err)
	}
	prodEntry, err := server.db.GetAppEntry(t.Context(), types.AppPathDomain{Path: prodPath})
	if err != nil || prodEntry.IsDev || !prodEntry.Metadata.BuilderPublished || prodEntry.Metadata.ManagedSource {
		t.Fatalf("published entry = %+v, %v", prodEntry, err)
	}
	var status types.DevStatusResponse
	if err := admin.Get("/_openrun/app/dev_status", url.Values{"appPath": {devPath}}, &status); err != nil || status.PublishPath != prodPath {
		t.Fatalf("dev status after publish = %+v, %v", status, err)
	}
	// The published app is not a push target
	if _, err := pushDir(t, admin, local, prodPath, false); err == nil || !strings.Contains(err.Error(), "openrun app publish") {
		t.Fatalf("push to the published app: %v", err)
	}

	// An update lands on staging; the path is the stored one
	writeLocalApp(t, local, "v2")
	if commit, err := pushDir(t, admin, local, devPath, false); err != nil || commit.State != types.DevStateOk {
		t.Fatalf("push v2 = %+v, %v", commit, err)
	}
	if published, err = publishApp(admin, &types.PublishAppRequest{Path: devPath}); err != nil {
		t.Fatalf("second publish: %v", err)
	}
	if published.Created || published.PublishPath != prodPath || published.StagingVersion != 2 || published.ProdVersion != 1 || published.Promoted {
		t.Fatalf("second publish = %+v", published)
	}
	if _, body := serveAppPage(t, server, prodPath, ""); !strings.Contains(body, "v1") {
		t.Fatalf("prod after an unpromoted publish = %q", body)
	}
	if published, err = publishApp(admin, &types.PublishAppRequest{Path: devPath, Promote: true}); err != nil || !published.Promoted {
		t.Fatalf("publish with promote = %+v, %v", published, err)
	}
	if _, body := serveAppPage(t, server, prodPath, ""); !strings.Contains(body, "v2") {
		t.Fatalf("prod after the promote = %q", body)
	}

	// A source which asks for a plugin is refused without approve, before
	// anything is written
	plugin := "load(\"exec.in\", \"exec\")\n" + strings.ReplaceAll(devPushTestApp, "MARKER", "v3")
	plugin = strings.Replace(plugin, "routes=", "permissions=[ace.permission(\"exec.in\", \"run\", [\"ls\"])], routes=", 1)
	if err := os.WriteFile(filepath.Join(local, "app.star"), []byte(plugin), 0644); err != nil {
		t.Fatal(err)
	}
	if commit, err := pushDir(t, admin, local, devPath, true); err != nil || commit.State != types.DevStateOk {
		t.Fatalf("push v3 = %+v, %v", commit, err)
	}
	before := published.StagingVersion
	if _, err = publishApp(admin, &types.PublishAppRequest{Path: devPath}); err == nil || !strings.Contains(err.Error(), "needs approval") || !strings.Contains(err.Error(), "exec.in") {
		t.Fatalf("publish needing approval: %v", err)
	}
	if data, _ := os.ReadFile(filepath.Join(publishedDir, "app.star")); !strings.Contains(string(data), "v2") {
		t.Fatalf("refused publish changed the published source: %q", data)
	}
	if published, err = publishApp(admin, &types.PublishAppRequest{Path: devPath, Approve: true, Promote: true}); err != nil {
		t.Fatalf("approving publish: %v", err)
	}
	if published.StagingVersion <= before || !published.Promoted {
		t.Fatalf("approving publish = %+v", published)
	}
	if _, body := serveAppPage(t, server, prodPath, ""); !strings.Contains(body, "v3") {
		t.Fatalf("prod after the approving publish = %q", body)
	}

	// A dev app which does not load is not published
	if err := os.WriteFile(filepath.Join(local, "app.star"), []byte("def broken(:\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if commit, err := pushDir(t, admin, local, devPath, false); err != nil || commit.State != types.DevStateError {
		t.Fatalf("push of a broken source = %+v, %v", commit, err)
	}
	if _, err = publishApp(admin, &types.PublishAppRequest{Path: devPath}); err == nil {
		t.Fatal("publish of a dev app which does not load succeeded")
	}

	// A different path is a first publish of another app
	writeLocalApp(t, local, "v4")
	if commit, err := pushDir(t, admin, local, devPath, true); err != nil || commit.State != types.DevStateOk {
		t.Fatalf("push v4 = %+v, %v", commit, err)
	}
	if published, err = publishApp(admin, &types.PublishAppRequest{Path: devPath, PublishPath: "/apps/pub2"}); err != nil || !published.Created {
		t.Fatalf("publish to a second path = %+v, %v", published, err)
	}
	if _, body := serveAppPage(t, server, prodPath, ""); !strings.Contains(body, "v3") {
		t.Fatalf("first published app after a publish elsewhere = %q", body)
	}
}

// A profile sets what a dev app is created with and where it is published;
// app_builder.require_profile makes one mandatory
func TestPublishProfiles(t *testing.T) {
	server, ts, mintKey := newRemoteApiTestServer(t)
	server.staticConfig.System.DefaultDomain = "localhost"
	admin := remoteClient(ts, mintKey(t, &types.ApiKeyCreateRequest{User: "admin"}))
	carol := remoteClient(ts, mintKey(t, &types.ApiKeyCreateRequest{User: "builtin:carol"}))
	server.staticConfig.BuilderProfile = map[string]types.BuilderProfileConfig{
		"team": {Agent: "opencode", Prompt: "Use the team style guide", Description: "Team apps",
			PublishMode: "path", PublishTarget: "/apps/team"},
	}

	var list types.AppProfileListResponse
	if err := admin.Get("/_openrun/app_profiles", nil, &list); err != nil || len(list.Profiles) != 1 || list.Required {
		t.Fatalf("profile list = %+v, %v", list, err)
	}
	if profile := list.Profiles[0]; profile.Name != "team" || !profile.Default || profile.PublishTo != "local" || profile.PublishMode != "path" {
		t.Fatalf("profile = %+v", profile)
	}
	if err := carol.Get("/_openrun/app_profiles", nil, &list); err == nil {
		t.Fatal("profile list without builder:list succeeded")
	}
	var shown types.AppProfile
	if err := admin.Get("/_openrun/app_profile", url.Values{"name": {"team"}, "service": {"postgres/main"}}, &shown); err != nil ||
		!strings.Contains(shown.Instructions, "team style guide") || !strings.Contains(shown.Instructions, "POSTGRES_URL") {
		t.Fatalf("profile = %+v, %v", shown, err)
	}
	if err := admin.Get("/_openrun/app_profile", url.Values{"name": {"nope"}}, &shown); err == nil {
		t.Fatal("unknown profile was returned")
	}

	// Profile and services are for a managed dev app
	var created types.AppCreateResponse
	for name, request := range map[string]*types.CreateAppRequest{
		"unknown profile":              {Path: "/apps/p0", IsDev: true, Profile: "nope"},
		"services with no profile":     {Path: "/apps/p0", IsDev: true, Services: []string{"postgres"}},
		"profile on a sourced app":     {Path: "/apps/p0", SourceUrl: "github.com/openrundev/apps/system/list_files", Profile: "team"},
		"service which is not offered": {Path: "/apps/p0", IsDev: true, Profile: "team", Services: []string{"nosuchservice/x"}},
	} {
		if err := admin.Post("/_openrun/app", nil, request, &created); err == nil {
			t.Errorf("create with %s succeeded", name)
		}
	}

	// A dev app created before the profile was needed
	const plainPath = "/apps/plain"
	newPublishTestApp(t, admin, plainPath, &types.CreateAppRequest{})

	const devPath = "/apps/profdev"
	_, withProfile := newPublishTestApp(t, admin, devPath, &types.CreateAppRequest{Profile: "team"})
	if withProfile.Profile == nil || withProfile.Profile.Name != "team" || !strings.Contains(withProfile.Profile.Instructions, "team style guide") {
		t.Fatalf("create response profile = %+v", withProfile.Profile)
	}
	var status types.DevStatusResponse
	if err := admin.Get("/_openrun/app/dev_status", url.Values{"appPath": {devPath}}, &status); err != nil || status.Profile != "team" {
		t.Fatalf("dev status = %+v, %v", status, err)
	}
	// The profile's publish target applies
	if _, err := publishApp(admin, &types.PublishAppRequest{Path: devPath, PublishPath: "/apps/elsewhere"}); err == nil || !strings.Contains(err.Error(), "team profile") {
		t.Fatalf("publish outside the profile target: %v", err)
	}
	if _, err := publishApp(admin, &types.PublishAppRequest{Path: devPath, PublishPath: "/apps/team/one", Profile: "other"}); err == nil {
		t.Fatal("publish changed the profile of an app")
	}
	if published, err := publishApp(admin, &types.PublishAppRequest{Path: devPath, PublishPath: "/apps/team/one"}); err != nil || published.Profile != "team" || !published.Created {
		t.Fatalf("publish under the profile target = %+v, %v", published, err)
	}

	// A star base with no source is not a way around the profile
	if err := admin.Post("/_openrun/app", nil, &types.CreateAppRequest{Path: "/apps/suffix", IsDev: true, SourceUrl: "#sub"}, &created); err == nil {
		t.Fatal("create with a star base and no source succeeded")
	}

	// Mandatory: a dev app gets the only profile, an app without one is not
	// published until it is given one
	server.staticConfig.AppBuilder.RequireProfile = true
	if err := admin.Get("/_openrun/app_profiles", nil, &list); err != nil || !list.Required {
		t.Fatalf("profile list = %+v, %v", list, err)
	}
	if err := admin.Post("/_openrun/app", nil, &types.CreateAppRequest{Path: "/apps/auto", IsDev: true}, &created); err != nil ||
		created.Profile == nil || created.Profile.Name != "team" {
		t.Fatalf("create under require_profile = %+v, %v", created.Profile, err)
	}
	if _, err := publishApp(admin, &types.PublishAppRequest{Path: plainPath, PublishPath: "/apps/team/plain"}); err == nil || !strings.Contains(err.Error(), "require_profile") {
		t.Fatalf("publish of an app with no profile: %v", err)
	}
	if published, err := publishApp(admin, &types.PublishAppRequest{Path: plainPath, PublishPath: "/apps/team/plain", Profile: "team"}); err != nil || published.Profile != "team" {
		t.Fatalf("publish giving a profile = %+v, %v", published, err)
	}
	if err := admin.Get("/_openrun/app/dev_status", url.Values{"appPath": {plainPath}}, &status); err != nil || status.Profile != "team" {
		t.Fatalf("dev status after the publish = %+v, %v", status, err)
	}
	// With several profiles and no default the developer has to pick
	server.staticConfig.BuilderProfile["second"] = types.BuilderProfileConfig{Agent: "opencode"}
	err := admin.Post("/_openrun/app", nil, &types.CreateAppRequest{Path: "/apps/auto2", IsDev: true}, &created)
	if err == nil || !strings.Contains(err.Error(), "second, team") {
		t.Fatalf("create with several profiles and none named: %v", err)
	}
	// None configured: the built-in default is refused, for builder sessions too
	server.staticConfig.BuilderProfile = nil
	if err := admin.Post("/_openrun/app", nil, &types.CreateAppRequest{Path: "/apps/auto3", IsDev: true}, &created); err == nil {
		t.Fatal("create under require_profile with no profile configured succeeded")
	}
	if _, _, err := server.Config().ChooseBuilderProfile(""); err == nil {
		t.Fatal("the implicit builder profile was chosen under require_profile")
	}
}

// A profile with a git target commits the source and the declaration to the repo
func TestPublishGit(t *testing.T) {
	server, ts, mintKey := newRemoteApiTestServer(t)
	server.staticConfig.System.DefaultDomain = "localhost"
	admin := remoteClient(ts, mintKey(t, &types.ApiKeyCreateRequest{User: "admin"}))
	alice := remoteClient(ts, mintKey(t, &types.ApiKeyCreateRequest{User: "builtin:alice"}))
	bare := filepath.Join(t.TempDir(), "apps.git")
	if _, err := git.PlainInit(bare, true); err != nil {
		t.Fatal(err)
	}
	server.staticConfig.BuilderGit = map[string]types.BuilderGitConfig{"repo": {Repo: "file://" + bare}}
	server.staticConfig.BuilderProfile = map[string]types.BuilderProfileConfig{"gitops": {Agent: "opencode", GitConfig: "repo"}}

	const devPath, prodPath = "/apps/gitdev", "/apps/gitpub"
	local, created := newPublishTestApp(t, admin, devPath, &types.CreateAppRequest{Profile: "gitops"})
	if created.Profile == nil || created.Profile.PublishTo != "git" {
		t.Fatalf("profile = %+v", created.Profile)
	}

	for name, request := range map[string]*types.PublishAppRequest{
		"approve": {Path: devPath, PublishPath: prodPath, Approve: true},
		"promote": {Path: devPath, PublishPath: prodPath, Promote: true},
		"sync":    {Path: devPath, PublishPath: prodPath, Sync: true}, // no sync entry covers the repo
	} {
		if _, err := publishApp(admin, request); err == nil {
			t.Errorf("git publish with %s succeeded", name)
		}
	}

	published, err := publishApp(admin, &types.PublishAppRequest{Path: devPath, PublishPath: prodPath, Message: "first release"})
	if err != nil {
		t.Fatalf("git publish: %v", err)
	}
	if published.Mode != "git" || published.CommitSha == "" || !published.Created || published.Url != "" || len(published.SyncEntries) != 0 {
		t.Fatalf("git publish = %+v", published)
	}
	checkout := func() string {
		dir := t.TempDir()
		if _, err := git.PlainClone(dir, false, &git.CloneOptions{URL: bare, ReferenceName: gitBranchRef(types.BuilderGitDefaultBranch)}); err != nil {
			t.Fatalf("clone: %v", err)
		}
		return dir
	}
	clone := checkout()
	source, err := os.ReadFile(filepath.Join(clone, "apps", "apps_gitpub", "app.star"))
	if err != nil || !strings.Contains(string(source), "v1") {
		t.Fatalf("committed source = %q, %v", source, err)
	}
	if _, err := os.Stat(filepath.Join(clone, "apps", "apps_gitpub", "config_gen.lock")); err != nil {
		t.Fatalf("generated file not committed: %v", err)
	}
	declared, err := os.ReadFile(filepath.Join(clone, "apps.star"))
	if err != nil || !strings.Contains(string(declared), prodPath) || !strings.Contains(string(declared), "apps/apps_gitpub") {
		t.Fatalf("committed apps file = %q, %v", declared, err)
	}
	// The app is not created here: a sync does that
	if _, err := server.db.GetAppEntry(t.Context(), types.AppPathDomain{Path: prodPath}); err == nil {
		t.Fatal("git publish created the app on the server")
	}

	// The same source again has nothing to commit
	if _, err := publishApp(admin, &types.PublishAppRequest{Path: devPath}); err == nil || !strings.Contains(err.Error(), "nothing to publish") {
		t.Fatalf("publish of an unchanged source: %v", err)
	}
	writeLocalApp(t, local, "v2")
	if commit, err := pushDir(t, admin, local, devPath, false); err != nil || commit.State != types.DevStateOk {
		t.Fatalf("push v2 = %+v, %v", commit, err)
	}
	updated, err := publishApp(admin, &types.PublishAppRequest{Path: devPath})
	if err != nil || updated.Created || updated.CommitSha == published.CommitSha {
		t.Fatalf("git republish = %+v, %v", updated, err)
	}
	if source, _ := os.ReadFile(filepath.Join(checkout(), "apps", "apps_gitpub", "app.star")); !strings.Contains(string(source), "v2") {
		t.Fatalf("republished source = %q", source)
	}

	// Another dev app does not take over the published folder
	const otherPath = "/apps/gitdev2"
	newPublishTestApp(t, admin, otherPath, &types.CreateAppRequest{Profile: "gitops"})
	if _, err := publishApp(admin, &types.PublishAppRequest{Path: otherPath, PublishPath: prodPath}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("publish over another app's folder: %v", err)
	}

	// The repo is written with the server's credentials: app permissions
	// on the path are not enough
	const alicePath = "/apps/alicedev"
	newPublishTestApp(t, alice, alicePath, &types.CreateAppRequest{Profile: "gitops"})
	if _, err := publishApp(alice, &types.PublishAppRequest{Path: alicePath, PublishPath: "/apps/alicepub"}); err == nil || !strings.Contains(err.Error(), string(types.PermissionBuilderPublish)) {
		t.Fatalf("git publish without builder:publish: %v", err)
	}
}

// A sync entry deploys a git target when it applies the target's apps file
// from the target's branch; an entry with no branch follows main
func TestPublishSyncEntryMatch(t *testing.T) {
	if got := normalizeGitPath("git@github.com:org/repo.git"); got != "github.com/org/repo" {
		t.Fatalf("normalizeGitPath = %q", got)
	}
	if got := publishSyncPath(types.BuilderGitConfig{Repo: "https://github.com/org/repo/", AppsFile: "apps.star"}); got != "github.com/org/repo/apps.star" {
		t.Fatalf("publishSyncPath = %q", got)
	}
	target := func(branch string) types.BuilderGitConfig {
		return types.BuilderGitConfig{Repo: "github.com/org/repo", Branch: branch, AppsFile: "apps.star"}
	}
	entry := func(path, branch string) *types.SyncEntry {
		return &types.SyncEntry{Path: path, Metadata: types.SyncMetadata{GitBranch: branch}}
	}
	for _, tc := range []struct {
		path, entryBranch, targetBranch string
		want                            bool
	}{
		{"github.com/org/repo/apps.star", "", "main", true},
		{"https://github.com/org/repo.git/apps.star", "main", "main", true},
		{"github.com/org/repo/apps.star", "", "release", false}, // no branch is main, not any branch
		{"github.com/org/repo/apps.star", "release", "release", true},
		{"github.com/org/repo/other.star", "", "main", false},
		{"github.com/org/repo2/apps.star", "", "main", false},
	} {
		if got := syncEntryDeploys(entry(tc.path, tc.entryBranch), target(tc.targetBranch)); got != tc.want {
			t.Errorf("syncEntryDeploys(%s@%q, target %s) = %t", tc.path, tc.entryBranch, tc.targetBranch, got)
		}
	}
}

// createDevFrom creates a managed dev app from a published app and writes
// the source it returns into a new local dir
func createDevFrom(t *testing.T, client *system.HttpClient, devPath string, request *types.CreateAppRequest) (string, *types.AppCreateResponse, error) {
	t.Helper()
	request.Path, request.IsDev, request.FromSource = devPath, true, true
	var created types.AppCreateResponse
	if err := client.Post("/_openrun/app", nil, request, &created); err != nil {
		return "", nil, err
	}
	local := t.TempDir()
	if created.From == nil {
		t.Fatalf("create from %s returned no from info", request.From)
	}
	for _, file := range created.From.Files {
		target := filepath.Join(local, filepath.FromSlash(file.Name))
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, file.Content, 0644); err != nil {
			t.Fatal(err)
		}
	}
	return local, &created, nil
}

// A dev app created from an app which was published on the server takes its
// source and settings, and a publish of it updates the app
func TestPublishFromLocal(t *testing.T) {
	server, ts, mintKey := newRemoteApiTestServer(t)
	server.staticConfig.System.DefaultDomain = "localhost"
	admin := remoteClient(ts, mintKey(t, &types.ApiKeyCreateRequest{User: "admin"}))
	const devPath, prodPath, editPath = "/apps/fromdev", "/apps/frompub", "/apps/fromedit"
	newPublishTestApp(t, admin, devPath, &types.CreateAppRequest{ParamValues: map[string]string{"color": "blue"}})
	if _, err := publishApp(admin, &types.PublishAppRequest{Path: devPath, PublishPath: prodPath}); err != nil {
		t.Fatalf("first publish: %v", err)
	}
	// The dev app the app came from is gone
	if err := admin.Delete("/_openrun/app", url.Values{"appPathGlob": {devPath}}, nil); err != nil {
		t.Fatalf("delete dev app: %v", err)
	}

	if _, _, err := createDevFrom(t, admin, editPath, &types.CreateAppRequest{From: "/apps/nosuch"}); err == nil || !strings.Contains(err.Error(), "app /apps/nosuch not found") {
		t.Fatalf("create from a missing app: %v", err)
	}
	if _, _, err := createDevFrom(t, admin, editPath, &types.CreateAppRequest{From: prodPath, Spec: "python-streamlit"}); err == nil {
		t.Fatal("create from an app with a spec succeeded")
	}

	local, created, err := createDevFrom(t, admin, editPath, &types.CreateAppRequest{From: prodPath})
	if err != nil {
		t.Fatalf("create from: %v", err)
	}
	if created.From.Origin != "server" || created.From.PublishPath != prodPath {
		t.Fatalf("from = %+v", created.From)
	}
	if source, err := os.ReadFile(filepath.Join(local, "app.star")); err != nil || !strings.Contains(string(source), "v1") {
		t.Fatalf("source from the app = %q, %v", source, err)
	}
	editEntry, err := server.db.GetAppEntry(t.Context(), types.AppPathDomain{Path: editPath})
	if err != nil || editEntry.Metadata.PublishPath != prodPath || editEntry.Metadata.ParamValues["color"] != "blue" {
		t.Fatalf("dev app from the app = %+v, %v", editEntry.Metadata, err)
	}

	// The source of the app, generated files included, is pushed as it is
	if commit, err := pushDir(t, admin, local, editPath, false); err != nil || commit.State != types.DevStateOk {
		t.Fatalf("push of the app's source = %+v, %v", commit, err)
	}
	writeLocalApp(t, local, "v2")
	if commit, err := pushDir(t, admin, local, editPath, false); err != nil || commit.State != types.DevStateOk {
		t.Fatalf("push v2 = %+v, %v", commit, err)
	}
	published, err := publishApp(admin, &types.PublishAppRequest{Path: editPath, Promote: true})
	if err != nil {
		t.Fatalf("publish from the new dev app: %v", err)
	}
	if published.Created || published.PublishPath != prodPath || !published.Promoted {
		t.Fatalf("publish from the new dev app = %+v", published)
	}
	if _, body := serveAppPage(t, server, prodPath, ""); !strings.Contains(body, "v2") {
		t.Fatalf("app after the publish = %q", body)
	}
	declared, err := os.ReadFile(filepath.Join(os.Getenv("OPENRUN_HOME"), "app_src", "apps.star"))
	if err != nil || strings.Count(string(declared), "app(path=\""+prodPath+"\"") != 1 || !strings.Contains(string(declared), "blue") {
		t.Fatalf("apps file = %q, %v", declared, err)
	}

	// An app which was not published from a dev app is copied
	const copyPath = "/apps/fromcopy"
	_, created, err = createDevFrom(t, admin, copyPath, &types.CreateAppRequest{From: "/apps/remote-test"})
	if err != nil {
		t.Fatalf("create from an app with a source of its own: %v", err)
	}
	if created.From.PublishPath != "" || len(created.From.Files) == 0 {
		t.Fatalf("copy = %+v", created.From)
	}
}

// With a git target the app is read from the repo: it need not be an app on
// the server
func TestPublishFromGit(t *testing.T) {
	server, ts, mintKey := newRemoteApiTestServer(t)
	server.staticConfig.System.DefaultDomain = "localhost"
	admin := remoteClient(ts, mintKey(t, &types.ApiKeyCreateRequest{User: "admin"}))
	bare := filepath.Join(t.TempDir(), "apps.git")
	if _, err := git.PlainInit(bare, true); err != nil {
		t.Fatal(err)
	}
	server.staticConfig.BuilderGit = map[string]types.BuilderGitConfig{"repo": {Repo: "file://" + bare}}
	server.staticConfig.BuilderProfile = map[string]types.BuilderProfileConfig{
		"gitops": {Agent: "opencode", GitConfig: "repo", PublishMode: "path", PublishTarget: "/apps"}}

	const devPath, prodPath, editPath = "/dev/gitfrom", "/apps/gitfrompub", "/dev/gitedit"
	newPublishTestApp(t, admin, devPath, &types.CreateAppRequest{Profile: "gitops", ParamValues: map[string]string{"color": "blue"}})
	first, err := publishApp(admin, &types.PublishAppRequest{Path: devPath, PublishPath: prodPath})
	if err != nil {
		t.Fatalf("first publish: %v", err)
	}

	if _, _, err := createDevFrom(t, admin, editPath, &types.CreateAppRequest{From: "/apps/nosuch"}); err == nil || !strings.Contains(err.Error(), "not published in") {
		t.Fatalf("create from an app which is not in the repo: %v", err)
	}
	// A create which fails, or which does not use the clone, leaves no clone behind
	if clones, _ := filepath.Glob(filepath.Join(os.TempDir(), "openrun-from-repo*")); len(clones) != 0 {
		t.Fatalf("clones left behind: %v", clones)
	}
	// The only profile is used
	local, created, err := createDevFrom(t, admin, editPath, &types.CreateAppRequest{From: prodPath})
	if err != nil {
		t.Fatalf("create from the repo: %v", err)
	}
	if created.From.Origin != "git" || created.From.PublishPath != prodPath || created.Profile == nil || created.Profile.Name != "gitops" || len(created.Profile.Files) != 0 {
		t.Fatalf("from = %+v, profile = %+v", created.From, created.Profile)
	}
	editEntry, err := server.db.GetAppEntry(t.Context(), types.AppPathDomain{Path: editPath})
	if err != nil || editEntry.Metadata.ParamValues["color"] != "blue" || editEntry.Metadata.BuilderProfile != "gitops" {
		t.Fatalf("dev app from the repo = %+v, %v", editEntry.Metadata, err)
	}
	writeLocalApp(t, local, "v2")
	if commit, err := pushDir(t, admin, local, editPath, false); err != nil || commit.State != types.DevStateOk {
		t.Fatalf("push v2 = %+v, %v", commit, err)
	}
	updated, err := publishApp(admin, &types.PublishAppRequest{Path: editPath})
	if err != nil || updated.Created || updated.CommitSha == first.CommitSha {
		t.Fatalf("publish from the new dev app = %+v, %v", updated, err)
	}
	clone := t.TempDir()
	if _, err := git.PlainClone(clone, false, &git.CloneOptions{URL: bare, ReferenceName: gitBranchRef(types.BuilderGitDefaultBranch)}); err != nil {
		t.Fatalf("clone: %v", err)
	}
	if source, _ := os.ReadFile(filepath.Join(clone, "apps", "apps_gitfrompub", "app.star")); !strings.Contains(string(source), "v2") {
		t.Fatalf("source in the repo = %q", source)
	}
	declared, _ := os.ReadFile(filepath.Join(clone, "apps.star"))
	if strings.Count(string(declared), "app(path=\""+prodPath+"\"") != 1 || !strings.Contains(string(declared), "blue") {
		t.Fatalf("apps file in the repo = %q", declared)
	}
}
