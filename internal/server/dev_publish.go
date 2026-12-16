// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing/transport"
	"github.com/openrundev/openrun/internal/app"
	"github.com/openrundev/openrun/internal/builder"
	"github.com/openrundev/openrun/internal/metadata"
	"github.com/openrundev/openrun/internal/system"
	"github.com/openrundev/openrun/internal/types"
)

// Profiles and publish for managed dev apps. A dev app which is filled by
// the push API (dev_push.go) is to the server what a builder session is: a
// workspace (its source dir) and a preview app (the dev app), with the
// developer's own coding agent in place of the sandboxed one. So it can be
// created with a [builder_profile.*] entry, which sets its spec, offers
// services to bind and carries instructions for the agent, and it is
// released as a prod app through the builder publish path: PublishApp
// stands in for a session and calls the same local and git publish.
//
// Publish is the only way a pushed app becomes a prod app. Without a git
// target (no profile, or a profile with no git_config) it is the builder
// local publish: the source is copied to app_src/<name>, the app is declared
// in the local apps file and applied. With a git target the source and the
// declaration are committed to the repo, and a sync entry deploys them.

// applyDevProfile resolves the profile of a dev app which is being created
// with a managed source, and applies what the profile sets to the request:
// the spec and the services to bind. The request's Profile becomes the
// resolved name, empty for an app with no profile
func (s *Server) applyDevProfile(ctx context.Context, appRequest *types.CreateAppRequest) (*types.BuilderProfileConfig, error) {
	if appRequest.SourceUrl != "" || !appRequest.IsDev {
		if appRequest.Profile != "" || len(appRequest.Services) > 0 {
			return nil, types.CreateRequestError(
				"profile and services are for a dev app created with no source url (filled by openrun app push)", http.StatusBadRequest)
		}
		return nil, nil
	}
	config := s.Config()
	var name string
	var profile *types.BuilderProfileConfig
	var err error
	switch {
	case appRequest.Profile != "":
		name, profile, err = config.ResolveBuilderProfile(appRequest.Profile)
	case config.AppBuilder.RequireProfile:
		if name, profile, err = config.ChooseBuilderProfile(""); err != nil {
			err = fmt.Errorf("a dev app needs a builder profile on this server (app_builder.require_profile): %w", err)
		}
	}
	if err != nil {
		return nil, types.CreateRequestError(err.Error(), http.StatusBadRequest)
	}
	appRequest.Profile = name
	if profile == nil {
		if len(appRequest.Services) > 0 {
			return nil, types.CreateRequestError(
				"services are picked from what a profile offers: name a profile, or attach bindings to the app", http.StatusBadRequest)
		}
		return nil, nil
	}

	if appRequest.From != "" {
		// The spec and the bindings are the ones of the app (applyDevFrom)
		return profile, nil
	}
	if profile.Spec != "" {
		if appRequest.Spec != "" && string(appRequest.Spec) != profile.Spec {
			return nil, types.CreateRequestError(fmt.Sprintf("the %s profile sets the spec %s, the request asks for %s",
				name, profile.Spec, appRequest.Spec), http.StatusBadRequest)
		}
		appRequest.Spec = types.AppSpec(profile.Spec)
	}
	// The offer check and service:bind, as for a builder session
	services, err := s.builderResolveServices(ctx, profile, appRequest.Services)
	if err != nil {
		if _, ok := err.(types.RequestError); ok {
			return nil, err
		}
		return nil, types.CreateRequestError(err.Error(), http.StatusBadRequest)
	}
	appRequest.Services = services
	for _, service := range services {
		if !slices.Contains(appRequest.Bindings, service) {
			appRequest.Bindings = append(appRequest.Bindings, service)
		}
	}
	return profile, nil
}

// maxFromSourceBytes caps the source a create from an app returns
const maxFromSourceBytes = 64 << 20

// devFromSource is what a dev app created from a published app starts from
type devFromSource struct {
	app         string
	origin      string // "git" or "server"
	publishPath string // empty for a copy
	srcDir      string // the source of the app, empty when not asked for
	// modes is set when the files of srcDir have the modes of the source: a
	// source which is read from the version store has none
	modes bool
	// services are the services the app is bound to, named in the instructions
	services []string
}

// info is the create response for the dev app, with the source files
func (d *devFromSource) info() (*types.AppFromInfo, error) {
	info := &types.AppFromInfo{App: d.app, Origin: d.origin, PublishPath: d.publishPath}
	if d.srcDir == "" {
		return info, nil
	}
	var total int64
	err := filepath.WalkDir(d.srcDir, func(current string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if builderSkipDirs[entry.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(d.srcDir, current)
		if err != nil {
			return err
		}
		// The size is checked before the file is read into memory
		fileInfo, err := entry.Info()
		if err != nil {
			return err
		}
		if total += fileInfo.Size(); total > maxFromSourceBytes {
			return types.CreateRequestError(fmt.Sprintf(
				"the source of %s is over %d MiB: copy it into the source directory yourself, then run the command again (a directory with files is pushed as it is)",
				d.app, maxFromSourceBytes>>20), http.StatusBadRequest)
		}
		data, err := os.ReadFile(current)
		if err != nil {
			return err
		}
		file := types.SourceFile{Name: filepath.ToSlash(rel), Content: data, Executable: d.modes && fileInfo.Mode().Perm()&0111 != 0}
		info.Files = append(info.Files, file)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return info, nil
}

// applyDevFrom handles a dev app which is created from a published app
// (request.From), to change that app: the request gets the settings of the
// app (spec, auth, params, container options, bindings) and the profile the
// dev app is published with. When the app is published where that profile
// publishes, the dev app gets the app as its publish path, and a publish of
// the dev app updates the app. Otherwise the dev app is a copy, published to
// a path of its own.
//
// The app is read from where the profile publishes: for a git target from
// the repo (its declaration in the apps file and its source folder), so the
// app need not be deployed on this server; for a local target, or an app
// which is not in the repo, from the app on this server.
// The returned func removes the temp files, after the response is built
func (s *Server) applyDevFrom(ctx context.Context, appRequest *types.CreateAppRequest) (_ *devFromSource, cleanup func(), retErr error) {
	cleanup = func() {}
	if appRequest.From == "" {
		return nil, cleanup, nil
	}
	// On an error the temp files are removed here: the caller has nothing to clean up
	defer func() {
		if retErr != nil {
			cleanup()
			cleanup = func() {}
		}
	}()
	badRequest := func(format string, args ...any) error {
		return types.CreateRequestError(fmt.Sprintf(format, args...), http.StatusBadRequest)
	}
	if appRequest.SourceUrl != "" || !appRequest.IsDev {
		return nil, cleanup, badRequest("from is for a dev app created with no source url (filled by openrun app push)")
	}
	if len(appRequest.Services) > 0 || appRequest.Spec != "" {
		return nil, cleanup, badRequest("a dev app created from an app has the spec and the services of that app: they are not set")
	}
	fromPathDomain, err := parseAppPath(strings.TrimSpace(appRequest.From))
	if err != nil {
		return nil, cleanup, badRequest("%s", err)
	}
	fromPath := fromPathDomain.String()
	_, resolvedPathDomain, err := s.builderResolvePath(fromPath)
	if err != nil {
		return nil, cleanup, badRequest("%s", err)
	}

	// Read and update on the app, checked on its path: with a git target
	// the app may be deployed on another server only
	serverEntry, err := s.db.GetAppEntry(ctx, resolvedPathDomain)
	if errors.Is(err, metadata.ErrAppNotFound) {
		serverEntry, err = nil, nil
	} else if err != nil {
		return nil, cleanup, err
	}
	for _, perm := range []types.RBACPermission{types.PermissionRead, types.PermissionUpdate} {
		if serverEntry != nil {
			err = s.enforceAppPermEntry(ctx, perm, serverEntry)
		} else if s.rbacManager.APIEnforced(ctx) {
			err = s.enforceAppPerm(ctx, perm, resolvedPathDomain, "")
		}
		if err != nil {
			return nil, cleanup, err
		}
	}
	if serverEntry != nil && serverEntry.IsDev {
		return nil, cleanup, badRequest("%s is a dev app: push to it, or create the dev app from the app it is published as", fromPath)
	}

	// The profile: the one named, else the default profile. An app which
	// was published on this server is updated without a profile when the
	// default profile does not publish it in place
	config := s.Config()
	localSource := filepath.Join(os.ExpandEnv("$OPENRUN_HOME"), appSrcDir, builderSourceName(fromPathDomain))
	localManaged := serverEntry != nil && serverEntry.Metadata.BuilderPublished && serverEntry.SourceUrl == localSource
	profileName := appRequest.Profile
	if profileName == "" {
		noProfile := localManaged && !config.AppBuilder.RequireProfile
		name, chosen, err := config.ChooseBuilderProfile("")
		switch {
		case err != nil && !noProfile:
			return nil, cleanup, badRequest("name the builder profile of the dev app (--profile): %s", err)
		case err == nil && chosen != nil && noProfile:
			if gitCfg, gitErr := config.ResolveBuilderGit(name); gitErr == nil && gitCfg.Repo == "" &&
				s.builderCheckProfileTarget(name, chosen, resolvedPathDomain) == nil {
				profileName = name
			}
		case err == nil:
			profileName = name
		}
	}
	profileName, profile, err := config.ResolveBuilderProfile(profileName)
	if err != nil {
		return nil, cleanup, badRequest("%s", err)
	}
	gitCfg, err := config.ResolveBuilderGit(profileName)
	if err != nil {
		return nil, cleanup, badRequest("%s", err)
	}
	appRequest.Profile = profileName

	from := &devFromSource{app: fromPath}
	var seed *types.CreateAppRequest
	inPlace := false
	if gitCfg.Repo != "" {
		var srcDir string
		if seed, srcDir, cleanup, err = s.devFromRepo(ctx, gitCfg, fromPathDomain); err != nil {
			return nil, cleanup, badRequest("error reading %s from %s: %s", fromPath, gitCfg.Repo, err)
		}
		if seed != nil {
			from.origin, from.modes, inPlace = "git", true, true
			if appRequest.FromSource {
				from.srcDir = srcDir
			}
		}
	}
	if seed == nil {
		if serverEntry == nil {
			if gitCfg.Repo != "" {
				return nil, cleanup, types.CreateRequestError(fmt.Sprintf(
					"app %s is not published in %s (the %s profile) and is not an app on this server", fromPath, gitCfg.Repo, profileName), http.StatusNotFound)
			}
			return nil, cleanup, types.CreateRequestError(fmt.Sprintf("app %s not found", fromPath), http.StatusNotFound)
		}
		// An app published on this server has its source in the dir the
		// publish wrote; any other app is read from the version store
		inPlace = gitCfg.Repo == "" && localManaged
		var srcDir string
		if seed, srcDir, err = s.devFromServerApp(ctx, serverEntry, appRequest.FromSource && !inPlace); err != nil {
			return nil, cleanup, err
		}
		if srcDir != "" {
			cleanup = func() { os.RemoveAll(srcDir) } //nolint:errcheck
		}
		if inPlace && appRequest.FromSource {
			srcDir, from.modes = localSource, true
		}
		from.origin, from.srcDir = "server", srcDir
	}
	// A profile which does not publish at the app's path gives a copy
	if inPlace && profile != nil && s.builderCheckProfileTarget(profileName, profile, resolvedPathDomain) != nil {
		inPlace = false
	}
	if inPlace {
		from.publishPath = fromPath
		appRequest.PublishPath = fromPath
	}

	// The dev app binds what the app is bound to: authorized here, as for a publish
	tx, err := s.db.BeginTransaction(ctx)
	if err != nil {
		return nil, cleanup, err
	}
	defer tx.Rollback() //nolint:errcheck
	for _, ref := range seed.Bindings {
		if err := s.enforceBindingSource(ctx, tx, ref); err != nil {
			return nil, cleanup, err
		}
	}
	appRequest.Spec = seed.Spec
	if appRequest.AppAuthn == "" {
		appRequest.AppAuthn = seed.AppAuthn
	}
	appRequest.ParamValues = seed.ParamValues
	appRequest.ContainerOptions = seed.ContainerOptions
	appRequest.ContainerArgs = seed.ContainerArgs
	appRequest.ContainerVolumes = seed.ContainerVolumes
	appRequest.Sidecars = seed.Sidecars
	appRequest.Jobs = seed.Jobs
	appRequest.AppConfig = seed.AppConfig
	appRequest.MCP = seed.MCP
	appRequest.Bindings = seed.Bindings
	for _, ref := range seed.Bindings {
		// A service reference (type or type/name, with optional ;config), not a binding path
		if service, _, _ := strings.Cut(ref, ";"); service != "" && !strings.HasPrefix(service, "/") {
			from.services = append(from.services, service)
		}
	}
	return from, cleanup, nil
}

// devFromServerApp returns the settings of an app on this server as a create
// request and, when asked for, its source in a temp dir. Both are the ones
// of the staging app, which is what a publish builds on
func (s *Server) devFromServerApp(ctx context.Context, entry *types.AppEntry, withSource bool) (*types.CreateAppRequest, string, error) {
	if stage, err := s.getStageAppNoTx(ctx, entry); err == nil {
		entry = stage
	}
	tx, err := s.db.BeginTransaction(ctx)
	if err != nil {
		return nil, "", err
	}
	defer tx.Rollback() //nolint:errcheck
	allBindings, err := s.db.ListBindings(ctx, tx, "")
	if err != nil {
		return nil, "", err
	}
	bindingsByPath := make(map[string]*types.Binding, len(allBindings))
	for _, binding := range allBindings {
		bindingsByPath[binding.Path] = binding
	}
	exporter := newExportBuilder(types.ExportOptions{ServiceRef: types.ExportRefDefault, GitAuthRef: types.ExportRefDefault})
	seed := s.exportApp(ctx, tx, entry, bindingsByPath, exporter)
	if !withSource {
		return seed, "", nil
	}
	liveApp, err := s.GetApp(ctx, entry.AppPathDomain(), true)
	if err != nil {
		return nil, "", fmt.Errorf("error loading app %s: %w", entry.AppPathDomain(), err)
	}
	srcDir, err := liveApp.MaterializeSource()
	if err != nil {
		return nil, "", fmt.Errorf("error reading the source of %s: %w", entry.AppPathDomain(), err)
	}
	return seed, srcDir, nil
}

// devFromRepo reads an app which a publish put into the repo of a git
// target: its declaration, from the block the publish wrote into the apps
// file, and its source folder in a clone. A nil request means the repo has
// no such app. The returned func removes the clone
func (s *Server) devFromRepo(ctx context.Context, gitCfg types.BuilderGitConfig,
	fromPathDomain types.AppPathDomain) (seed *types.CreateAppRequest, _ string, cleanup func(), _ error) {
	cleanup = func() {}
	// The clone is kept only when the app was found in it
	defer func() {
		if seed == nil {
			cleanup()
			cleanup = func() {}
		}
	}()
	repoCache, err := NewRepoCache(s)
	if err != nil {
		return nil, "", cleanup, err
	}
	defer repoCache.Cleanup()
	auth, err := repoCache.createAuthMethod(gitCfg.Auth)
	if err != nil {
		return nil, "", cleanup, err
	}
	cloneDir, err := os.MkdirTemp("", "openrun-from-repo")
	if err != nil {
		return nil, "", cleanup, err
	}
	cleanup = func() { os.RemoveAll(cloneDir) } //nolint:errcheck
	repoUrl := gitCfg.Repo
	if !strings.Contains(repoUrl, "://") && !strings.HasPrefix(repoUrl, "git@") {
		repoUrl = "https://" + repoUrl
	}
	cloneCtx, cloneCancel := repoCache.gitOperationContext(ctx)
	_, err = git.PlainCloneContext(cloneCtx, cloneDir, false, &git.CloneOptions{
		URL: repoUrl, Auth: auth, ReferenceName: gitBranchRef(gitCfg.Branch), SingleBranch: true, Depth: 1,
	})
	cloneCancel()
	if errors.Is(err, transport.ErrEmptyRemoteRepository) {
		return nil, "", cleanup, nil
	} else if err != nil {
		return nil, "", cleanup, err
	}

	fromPath := fromPathDomain.String()
	data, exists, err := readFileIfExists(filepath.Join(cloneDir, gitCfg.AppsFile))
	if err != nil || !exists {
		return nil, "", cleanup, err
	}
	begin, end, err := findMarkerBlock(string(data), fromPath)
	if err != nil || begin < 0 {
		return nil, "", cleanup, err
	}
	srcDir := filepath.Join(cloneDir, filepath.FromSlash(gitCfg.SourceDir), builderSourceName(fromPathDomain))
	if info, err := os.Stat(srcDir); err != nil || !info.IsDir() {
		return nil, "", cleanup, nil
	}
	// The block alone is loaded: the rest of the file is not this app's
	apps, _, err := s.loadApplyInfo(gitCfg.AppsFile, data[begin:end], gitCfg.Branch, false)
	if err != nil {
		return nil, "", cleanup, err
	}
	for _, app := range apps {
		if declared, err := parseAppPath(app.Path); err == nil && declared == fromPathDomain {
			return app, srcDir, cleanup, nil
		}
	}
	return nil, "", cleanup, nil
}

// appProfileInfo describes a profile entry
func (s *Server) appProfileInfo(name string, profile *types.BuilderProfileConfig) types.AppProfileInfo {
	config := s.Config()
	info := types.AppProfileInfo{
		Name:          name,
		Description:   profile.Description,
		Spec:          profile.Spec,
		Services:      append([]string{}, profile.Services...),
		PublishMode:   profile.PublishMode,
		PublishTarget: profile.PublishTarget,
		PublishTo:     "local",
		Default:       name == config.AppBuilder.DefaultBuilderProfile || (config.AppBuilder.DefaultBuilderProfile == "" && len(config.BuilderProfile) == 1),
	}
	if gitCfg, err := config.ResolveBuilderGit(name); err == nil && gitCfg.Repo != "" {
		info.PublishTo = "git"
		info.GitRepo = gitCfg.Repo
		info.GitBranch = gitCfg.Branch
	} else if err != nil {
		info.PublishTo = "git" // a git target which does not resolve: publish reports the error
	}
	return info
}

// appProfile is the profile with its instructions and scaffold files.
// services are the ones bound to the app, named in the instructions
func (s *Server) appProfile(name string, profile *types.BuilderProfileConfig, services []string) *types.AppProfile {
	files := map[string]string{}
	maps.Copy(files, appTypes[profile.Spec])
	return &types.AppProfile{
		AppProfileInfo: s.appProfileInfo(name, profile),
		Instructions:   builder.ProfileInstructions(profile.Spec, builderSpecKind(profile.Spec), profile, services),
		ReplaceGuide:   profile.Replace && profile.Prompt != "",
		BoundServices:  services,
		Files:          files,
	}
}

// ListAppProfiles lists the builder profiles, for a developer who builds an
// app from a local checkout
func (s *Server) ListAppProfiles(ctx context.Context) (*types.AppProfileListResponse, error) {
	if err := s.enforceGlobalPerm(ctx, types.PermissionBuilderList, ""); err != nil {
		return nil, err
	}
	config := s.Config()
	response := &types.AppProfileListResponse{Profiles: []types.AppProfileInfo{}, Required: config.AppBuilder.RequireProfile}
	for _, name := range slices.Sorted(maps.Keys(config.BuilderProfile)) {
		profile := config.BuilderProfile[name]
		response.Profiles = append(response.Profiles, s.appProfileInfo(name, &profile))
	}
	return response, nil
}

// GetAppProfile returns one profile with its instructions and scaffold
// files. services, optional, are named in the instructions as bound
func (s *Server) GetAppProfile(ctx context.Context, name string, services []string) (*types.AppProfile, error) {
	if err := s.enforceGlobalPerm(ctx, types.PermissionBuilderList, ""); err != nil {
		return nil, err
	}
	if name == "" {
		return nil, types.CreateRequestError("profile name is required", http.StatusBadRequest)
	}
	resolved, profile, err := s.Config().ResolveBuilderProfile(name)
	if err != nil {
		return nil, types.CreateRequestError(err.Error(), http.StatusNotFound)
	}
	return s.appProfile(resolved, profile, services), nil
}

// publishSourceEntry returns the managed dev app a publish reads from. The
// publish records its path on the app, so update permission is needed
func (s *Server) publishSourceEntry(ctx context.Context, appPath string) (*types.AppEntry, error) {
	entry, err := s.devAppEntry(ctx, appPath, types.PermissionUpdate)
	if err != nil {
		return nil, err
	}
	if !entry.Metadata.ManagedSource {
		return nil, types.CreateRequestError(fmt.Sprintf(
			"%s has a source of its own: publish works for dev apps filled by openrun app push", entry.AppPathDomain()), http.StatusBadRequest)
	}
	return entry, nil
}

// PublishApp releases a managed dev app as a prod app, from the source the
// server has for it: the files the last push uploaded and the generated
// files. See the comment at the top of the file
func (s *Server) PublishApp(ctx context.Context, req *types.PublishAppRequest) (*types.PublishAppResponse, error) {
	entry, err := s.publishSourceEntry(ctx, req.Path)
	if err != nil {
		return nil, err
	}
	// One publish at a time, builder session publishes included: the local
	// apps file and the published source dirs are shared
	s.devPush.publishMu.Lock()
	defer s.devPush.publishMu.Unlock()
	// Read again under the lock: the app which was authorized has to be the
	// one which is published
	checkedId := entry.Id
	if entry, err = s.db.GetAppEntry(ctx, entry.AppPathDomain()); err != nil {
		return nil, err
	}
	if entry.Id != checkedId {
		return nil, types.CreateRequestError(fmt.Sprintf("app %s was replaced while the publish waited: publish again", entry.AppPathDomain()), http.StatusConflict)
	}
	devPath := entry.AppPathDomain()
	badRequest := func(format string, args ...any) error {
		return types.CreateRequestError(fmt.Sprintf(format, args...), http.StatusBadRequest)
	}

	// The source has to be one which loads: the generated files are then in
	// the source dir, and the app being released is the one which was tried
	store := s.devPush.store(entry.Id, entry.SourceUrl)
	generation, err := store.Generation()
	if err != nil {
		return nil, err
	}
	if generation == 0 {
		return nil, badRequest("nothing has been pushed to %s yet: %s", devPath, pushCommandHint(devPath))
	}
	if _, running := s.devPush.lastReload(entry.Id); running {
		return nil, badRequest("%s is reloading: publish when the reload is done (openrun app dev-status %s)", devPath, devPath)
	}
	if _, err := s.GetApp(ctx, devPath, true); err != nil {
		return nil, badRequest("the dev app does not load, fix it before publishing: %s", err)
	}
	if reload, _ := s.devPush.lastReload(entry.Id); reload != nil && reload.Error != "" {
		return nil, badRequest("the last reload of %s failed, fix it before publishing: %s", devPath, reload.Error)
	}

	// The profile: the app's own, or one given now to an app without
	config := s.Config()
	profileName := entry.Metadata.BuilderProfile
	if req.Profile != "" && profileName != "" && req.Profile != profileName {
		return nil, badRequest("%s has the profile %s: the profile of an app is not changed by a publish", devPath, profileName)
	}
	profileName = cmp.Or(profileName, req.Profile)
	if profileName == "" && config.AppBuilder.RequireProfile {
		return nil, badRequest("%s has no builder profile, which this server requires (app_builder.require_profile): publish with --profile", devPath)
	}
	if _, _, err := config.ResolveBuilderProfile(profileName); err != nil {
		return nil, badRequest("%s", err)
	}
	gitCfg, err := config.ResolveBuilderGit(profileName)
	if err != nil {
		return nil, badRequest("%s", err)
	}
	gitMode := gitCfg.Repo != ""

	publishPath := cmp.Or(req.PublishPath, entry.Metadata.PublishPath)
	if publishPath == "" {
		return nil, badRequest("the publish path is required for the first publish of %s", devPath)
	}
	// The dev app stands in for a session: the profile's publish target, the
	// first publish conflict checks and the app permissions on the path
	session := &types.BuilderSession{
		UserID:      system.GetContextUserId(ctx),
		Profile:     profileName,
		PublishPath: entry.Metadata.PublishPath,
		PreviewPath: devPath.String(),
	}
	firstPublish := session.PublishPath == ""
	publishPath, appPathDomain, err := s.builderCheckPublishPath(ctx, publishPath, session)
	if err != nil {
		if _, ok := err.(types.RequestError); ok {
			return nil, err
		}
		return nil, badRequest("%s", err)
	}
	firstPublish = firstPublish || publishPath != session.PublishPath
	resolvedPath, resolvedPathDomain, err := s.builderResolvePath(publishPath)
	if err != nil {
		return nil, badRequest("%s", err)
	}
	if resolvedPathDomain == devPath {
		return nil, badRequest("the publish path is the dev app itself: pick the path of the prod app")
	}

	// Everything the publish will be refused for is checked before the
	// first write
	var syncEntry *types.SyncEntry
	if gitMode {
		if req.Approve || req.Promote {
			return nil, badRequest("--approve and --promote apply to a local publish: the %s profile publishes to git, where the sync entry decides", profileName)
		}
		if err := s.enforceGlobalPerm(ctx, types.PermissionBuilderPublish, ""); err != nil {
			return nil, err
		}
	} else {
		if req.Sync {
			return nil, badRequest("--sync applies to a git publish: this publish is local and deploys the app itself")
		}
		owner := ""
		grantTarget := resolvedPathDomain
		if appInfo, ok, err := s.findAppInfo(resolvedPathDomain); err != nil {
			return nil, err
		} else if ok {
			grantTarget = mainAppPathDomain(appInfo.AppPathDomain, appInfo.MainApp, appInfo.LinkedAppPath)
			owner = appInfo.UserID
		}
		if req.Promote {
			if err := s.enforceAppPerm(ctx, types.PermissionPromote, grantTarget, owner); err != nil {
				return nil, err
			}
		}
		if req.Approve {
			if err := s.enforceAppPerm(ctx, types.PermissionApprove, grantTarget, owner); err != nil {
				return nil, err
			}
		} else if err := s.publishApprovalCheck(ctx, entry, resolvedPathDomain); err != nil {
			return nil, err
		}
	}
	syncEntries := s.publishSyncEntries(ctx, gitCfg)
	if req.Sync {
		if len(syncEntries) != 1 {
			return nil, badRequest("--sync needs one sync entry on this server for %s (%s), found %d: create it with openrun sync schedule",
				publishSyncPath(gitCfg), gitCfg.Branch, len(syncEntries))
		}
		syncEntry = syncEntries[0]
		if err := s.enforceGlobalPerm(ctx, types.PermissionSyncRun, syncEntry.UserID); err != nil {
			return nil, err
		}
	}

	// The files to publish, in a dir of their own: what push uploaded and
	// what the server generated, without the container's and the build's files
	stageDir, err := os.MkdirTemp("", "openrun-publish")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(stageDir) //nolint:errcheck
	fileCount, err := store.Export(stageDir)
	if err != nil {
		return nil, err
	}
	// The files copied have to be the ones which were checked above: a push
	// which came in since has changed them, and its reload has not been seen
	if current, err := store.Generation(); err != nil {
		return nil, err
	} else if _, running := s.devPush.lastReload(entry.Id); current != generation || running {
		return nil, types.CreateRequestError(fmt.Sprintf(
			"%s was pushed to while it was being published: nothing was published, publish again when its reload is done", devPath), http.StatusConflict)
	}
	session.WorkspaceDir = stageDir

	appName := builderSourceName(appPathDomain)
	var sourceUrl string
	if gitMode {
		sourceUrl = strings.TrimSuffix(gitCfg.Repo, "/") + "/" + path.Join(gitCfg.SourceDir, appName)
	} else {
		sourceUrl = filepath.Join(os.ExpandEnv("$OPENRUN_HOME"), appSrcDir, appName)
	}
	// The declaration carries the dev app's settings: auth, params,
	// container options, and its bindings as service references
	stanza, err := s.builderExportStanza(ctx, devPath.String(), publishPath, sourceUrl, gitCfg)
	if err != nil {
		return nil, err
	}

	response := &types.PublishAppResponse{
		Path:         devPath.String(),
		PublishPath:  publishPath,
		ResolvedPath: resolvedPath,
		Mode:         "local",
		Profile:      profileName,
		Source:       sourceUrl,
		Created:      firstPublish,
		Files:        fileCount,
	}
	if gitMode {
		response.Mode = "git"
		response.Repo = gitCfg.Repo
		response.Branch = gitCfg.Branch
		message := req.Message
		if message == "" {
			message = "Update app " + publishPath + " (openrun app publish)"
			if firstPublish {
				message = "Add app " + publishPath + " (openrun app publish)"
			}
		}
		if response.CommitSha, err = s.builderPublishGit(ctx, session, gitCfg, appName, publishPath, stanza, message, true, firstPublish, false); err != nil {
			return nil, badRequest("%s", err)
		}
	} else {
		if err := s.builderPublishLocal(ctx, session, gitCfg, appName, publishPath, resolvedPath, stanza, req.Approve); err != nil {
			if _, ok := err.(types.RequestError); ok {
				return nil, err
			}
			return nil, badRequest("%s", err)
		}
		// Builder sessions can then edit the app, as one they published
		if err := s.setBuilderPublished(ctx, resolvedPathDomain); err != nil {
			s.Warn().Err(err).Msgf("Error setting builder-published flag on %s", resolvedPath)
		}
	}

	// From here the publish has happened: what follows is reported with it
	if err := s.recordPublish(ctx, devPath, profileName, publishPath); err != nil {
		s.Warn().Err(err).Msgf("error recording the publish path of app %s", devPath)
	}
	var followErr error
	if gitMode {
		for _, entry := range syncEntries {
			response.SyncEntries = append(response.SyncEntries, types.PublishSyncInfo{
				Id: entry.Id, Path: entry.Path, Scheduled: entry.IsScheduled, FrequencyMinutes: entry.Metadata.ScheduleFrequency,
				Promote: entry.Metadata.Promote, Approve: entry.Metadata.Approve,
			})
		}
		if syncEntry != nil {
			status, err := s.RunSync(ctx, syncEntry.Id, false)
			response.SyncRun = status
			if err != nil {
				followErr = fmt.Errorf("committed %s, but the sync run failed: %w", response.CommitSha, err)
			} else if status != nil && status.Error != "" {
				followErr = fmt.Errorf("committed %s, but the sync run failed: %s", response.CommitSha, status.Error)
			}
		}
	} else if req.Promote && !firstPublish {
		if _, err := s.PromoteApps(ctx, resolvedPath, false); err != nil {
			followErr = fmt.Errorf("published to staging, but the promote failed: %w", err)
		}
	}
	s.publishedAppInfo(ctx, resolvedPathDomain, response)
	if followErr != nil {
		return nil, badRequest("%s", followErr)
	}
	return response, nil
}

// publishApprovalCheck refuses a local publish without approve when the
// source asks for plugins or permissions which the published app does not
// have approved (a new app has none). Nothing has been written yet
func (s *Server) publishApprovalCheck(ctx context.Context, devEntry *types.AppEntry, target types.AppPathDomain) error {
	baseline := *devEntry
	baseline.Metadata.Loads, baseline.Metadata.Permissions = nil, nil
	if prodEntry, err := s.db.GetAppEntry(ctx, target); err == nil {
		// An update lands on staging: its approvals are what the reload compares with
		approved := prodEntry
		if stage, err := s.getStageAppNoTx(ctx, prodEntry); err == nil {
			approved = stage
		}
		baseline.Metadata.Loads, baseline.Metadata.Permissions = approved.Metadata.Loads, approved.Metadata.Permissions
	} else if !errors.Is(err, metadata.ErrAppNotFound) {
		return err
	}
	audit, err := withTemporaryApp(s, ctx, &baseline, types.Transaction{}, func(application *app.App) (*types.ApproveResult, error) {
		return application.Audit()
	})
	if err != nil {
		return types.CreateRequestError(fmt.Sprintf("error auditing the source: %s", err), http.StatusBadRequest)
	}
	if !audit.NeedsApproval {
		return nil
	}
	var msg strings.Builder
	msg.WriteString("the published app needs approval")
	if len(audit.NewLoads) > 0 {
		fmt.Fprintf(&msg, " for plugins %v", audit.NewLoads)
	}
	if len(audit.NewPermissions) > 0 {
		msg.WriteString(", permissions:")
		for _, perm := range audit.NewPermissions {
			fmt.Fprintf(&msg, "\n  %s.%s %v", perm.Plugin, perm.Method, perm.Arguments)
		}
		msg.WriteString("\n")
	} else {
		msg.WriteString(". ")
	}
	msg.WriteString("Nothing was published: publish with --approve to approve them")
	return types.CreateRequestError(msg.String(), http.StatusBadRequest)
}

// recordPublish stores the profile and the publish path on the dev app
func (s *Server) recordPublish(ctx context.Context, devPath types.AppPathDomain, profileName, publishPath string) error {
	tx, err := s.db.BeginTransaction(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	entry, err := s.db.GetAppEntryTx(ctx, tx, devPath)
	if err != nil {
		return err
	}
	if entry.Metadata.BuilderProfile == profileName && entry.Metadata.PublishPath == publishPath {
		return nil
	}
	entry.Metadata.BuilderProfile, entry.Metadata.PublishPath = profileName, publishPath
	if err := s.db.UpdateAppMetadata(ctx, tx, entry); err != nil {
		return err
	}
	return tx.Commit()
}

// publishedAppInfo fills the state of the published app on this server.
// After a git publish the app is here only once a sync has applied it
func (s *Server) publishedAppInfo(ctx context.Context, target types.AppPathDomain, response *types.PublishAppResponse) {
	entry, err := s.db.GetAppEntry(ctx, target)
	if err != nil {
		return
	}
	response.Url = cmp.Or(s.getAppHttpsUrl(entry), s.getAppHttpUrl(entry))
	response.ProdVersion = entry.Metadata.VersionMetadata.Version
	if stage, err := s.getStageAppNoTx(ctx, entry); err == nil {
		response.StagingUrl = cmp.Or(s.getAppHttpsUrl(stage), s.getAppHttpUrl(stage))
		response.StagingVersion = stage.Metadata.VersionMetadata.Version
		response.Promoted = response.StagingVersion == response.ProdVersion
	}
}

// publishSyncPath is the apply file of a git target as a sync entry names it
func publishSyncPath(gitCfg types.BuilderGitConfig) string {
	return normalizeGitPath(gitCfg.Repo) + "/" + strings.TrimPrefix(path.Clean(gitCfg.AppsFile), "/")
}

// normalizeGitPath reduces the forms a git url is written in to host/path
func normalizeGitPath(url string) string {
	url = strings.TrimSpace(url)
	if rest, ok := strings.CutPrefix(url, "git@"); ok {
		url = strings.Replace(rest, ":", "/", 1)
	}
	if _, rest, ok := strings.Cut(url, "://"); ok {
		url = rest
	}
	url = strings.TrimSuffix(strings.TrimSuffix(url, "/"), ".git")
	return strings.ReplaceAll(url, ".git/", "/")
}

// publishSyncEntries returns the sync entries on this server which apply the
// apps file of the git target, out of the ones the caller can see. None for
// a local target
func (s *Server) publishSyncEntries(ctx context.Context, gitCfg types.BuilderGitConfig) []*types.SyncEntry {
	if gitCfg.Repo == "" {
		return nil
	}
	list, err := s.ListSyncEntries(ctx)
	if err != nil {
		return nil
	}
	var matched []*types.SyncEntry
	for _, entry := range list.Entries {
		if syncEntryDeploys(entry, gitCfg) {
			matched = append(matched, entry)
		}
	}
	return matched
}

// syncEntryDeploys reports whether the sync entry applies the apps file of
// the git target from the target's branch. An entry with no branch follows main
func syncEntryDeploys(entry *types.SyncEntry, gitCfg types.BuilderGitConfig) bool {
	return normalizeGitPath(entry.Path) == publishSyncPath(gitCfg) &&
		cmp.Or(entry.Metadata.GitBranch, types.BuilderGitDefaultBranch) == gitCfg.Branch
}

// listAppProfiles is the REST handler listing the builder profiles
func (h *Handler) listAppProfiles(r *http.Request) (any, error) {
	updateOperationInContext(r, string(API_LIST_PROFILES))
	return h.server.ListAppProfiles(r.Context())
}

// getAppProfile is the REST handler returning one builder profile
func (h *Handler) getAppProfile(r *http.Request) (any, error) {
	name := r.URL.Query().Get("name")
	updateTargetInContext(r, name, false)
	updateOperationInContext(r, string(API_GET_PROFILE))
	return h.server.GetAppProfile(r.Context(), name, r.URL.Query()["service"])
}

// publishApp is the REST handler of the publish API
func (h *Handler) publishApp(r *http.Request) (any, error) {
	var request types.PublishAppRequest
	if err := json.UnmarshalRead(r.Body, &request); err != nil {
		return nil, types.CreateRequestError(err.Error(), http.StatusBadRequest)
	}
	updateTargetInContext(r, request.Path, false)
	updateOperationInContext(r, string(API_PUBLISH_APP))
	return h.server.PublishApp(r.Context(), &request)
}
