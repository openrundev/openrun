// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
	apppkg "github.com/openrundev/openrun/internal/app"
	"github.com/openrundev/openrun/internal/app/appfs"
	"github.com/openrundev/openrun/internal/app/apptype"
	"github.com/openrundev/openrun/internal/app/starlark_type"
	"github.com/openrundev/openrun/internal/metadata"
	"github.com/openrundev/openrun/internal/rbac"
	"github.com/openrundev/openrun/internal/system"
	"github.com/openrundev/openrun/internal/types"
	"go.starlark.net/starlark"
	"go.starlark.net/starlarkstruct"
	"go.starlark.net/syntax"
)

const (
	APP     = "app"
	BINDING = "binding"
)

func (s *Server) loadApplyInfo(fileName string, data []byte, branch string, applyDev bool) ([]*types.CreateAppRequest, []*types.CreateBindingRequest, error) {
	applyBuiltins, err := s.builtinsForApply(applyDev)
	if err != nil {
		return nil, nil, err
	}

	builtins := starlark.StringDict{
		APP:             applyBuiltins.createAppBuiltin,
		BINDING:         applyBuiltins.createBindingBuiltin,
		apptype.CONFIG:  starlark.NewBuiltin(apptype.CONFIG, apptype.CreateConfigBuiltin(s.Config().NodeConfig, s.Config().System.AllowedEnv)),
		apptype.JOB:     apptype.CreateApplyJobBuiltin(),
		apptype.SIDECAR: apptype.CreateApplySidecarBuiltin(),
	}
	for name, fn := range apptype.TriggerBuiltins() {
		builtins[name] = fn
	}

	thread := &starlark.Thread{
		Name:  fileName,
		Print: func(_ *starlark.Thread, msg string) { s.Info().Msg(msg) },
	}

	thread.SetLocal(types.TL_BRANCH, branch)
	thread.SetLocal(types.TL_DEV, applyDev)

	options := syntax.FileOptions{}
	_, err = starlark.ExecFileOptions(&options, thread, fileName, data, builtins)
	if err != nil {
		if evalErr, ok := err.(*starlark.EvalError); ok {
			s.Error().Err(evalErr).Msgf("Error loading app declarations: %s", evalErr.Backtrace())
		}
		return nil, nil, fmt.Errorf("error loading app declarations: %w", err)
	}

	retApp := make([]*types.CreateAppRequest, 0, len(applyBuiltins.appDefs))
	retBinding := make([]*types.CreateBindingRequest, 0, len(applyBuiltins.bindingDefs))
	for _, appDef := range applyBuiltins.appDefs {
		appInfo, err := appDefToApplyInfo(appDef)
		if err != nil {
			return nil, nil, err
		}
		retApp = append(retApp, appInfo)
	}
	for _, bindingDef := range applyBuiltins.bindingDefs {
		bindingInfo, err := bindingDefToApplyInfo(bindingDef)
		if err != nil {
			return nil, nil, err
		}
		retBinding = append(retBinding, bindingInfo)
	}

	return retApp, retBinding, nil
}

func appDefToApplyInfo(appDef *starlarkstruct.Struct) (*types.CreateAppRequest, error) {
	path, err := apptype.GetStringAttr(appDef, "path")
	if err != nil {
		return nil, err
	}

	source, err := apptype.GetStringAttr(appDef, "source")
	if err != nil {
		return nil, err
	}
	if source == "" {
		// A dev app with no source (filled by the push API) is created
		// imperatively: a declared app names its source
		return nil, fmt.Errorf("app %s: source is required", path)
	}

	dev, err := apptype.GetOptionalBoolAttr(appDef, "dev")
	if err != nil {
		return nil, err
	}
	verify, err := apptype.GetOptionalBoolAttr(appDef, "verify")
	if err != nil {
		return nil, err
	}

	auth, err := apptype.GetStringAttr(appDef, "auth")
	if err != nil {
		return nil, err
	}

	gitAuth, err := apptype.GetStringAttr(appDef, "git_auth")
	if err != nil {
		return nil, err
	}
	gitBranch, err := apptype.GetStringAttr(appDef, "git_branch")
	if err != nil {
		return nil, err
	}
	gitCommit, err := apptype.GetStringAttr(appDef, "git_commit")
	if err != nil {
		return nil, err
	}
	params, err := apptype.GetDictAttr(appDef, "params", true)
	if err != nil {
		return nil, err
	}
	if system.IsGit(source) && gitCommit == "" {
		// Default to main, matching the CLI --branch default, so an entry
		// without git_branch does not clear the branch stored on an app
		// created through the CLI (issue #110). Disk sources and commit
		// pinned apps store an empty branch, so those are left as is
		gitBranch = cmp.Or(gitBranch, "main")
	}
	spec, err := apptype.GetStringAttr(appDef, "spec")
	if err != nil {
		return nil, err
	}
	stageAt, err := apptype.GetStringAttr(appDef, "stage_at")
	if err != nil {
		return nil, err
	}

	appConfig, err := apptype.GetDictAttr(appDef, "app_config", true)
	if err != nil {
		return nil, err
	}
	containerArgs, err := apptype.GetDictAttr(appDef, "container_args", true)
	if err != nil {
		return nil, err
	}
	containerOpts, err := apptype.GetDictAttr(appDef, "container_opts", true)
	if err != nil {
		return nil, err
	}
	containerVols, err := apptype.GetListStringAttr(appDef, "container_vols", true)
	if err != nil {
		return nil, err
	}
	sidecars, err := sidecarEntries(appDef)
	if err != nil {
		return nil, err
	}
	jobs, err := jobEntries(appDef)
	if err != nil {
		return nil, err
	}
	bindings, err := apptype.GetListStringAttr(appDef, "bindings", true)
	if err != nil {
		return nil, err
	}
	mcp, err := mcpEntry(appDef)
	if err != nil {
		return nil, err
	}
	paramStr, err := convertToMapString(params, false)
	if err != nil {
		return nil, err
	}
	appConfigStr, err := convertToMapString(appConfig, true)
	if err != nil {
		return nil, err
	}
	containerArgsStr, err := convertToMapString(containerArgs, false)
	if err != nil {
		return nil, err
	}
	containerOptsStr, err := convertToMapString(containerOpts, false)
	if err != nil {
		return nil, err
	}

	return &types.CreateAppRequest{
		Path:             path,
		SourceUrl:        source,
		IsDev:            dev,
		ParamValues:      paramStr,
		AppAuthn:         types.AppAuthnType(auth),
		GitAuthName:      gitAuth,
		GitBranch:        gitBranch,
		GitCommit:        gitCommit,
		Spec:             types.AppSpec(spec),
		AppConfig:        appConfigStr,
		ContainerOptions: containerOptsStr,
		ContainerArgs:    containerArgsStr,
		ContainerVolumes: containerVols,
		Sidecars:         sidecars,
		Jobs:             jobs,
		Bindings:         bindings,
		MCP:              mcp,
		StageAt:          stageAt,
		Verify:           verify,
	}, nil
}

// mcpEntry reads the app entry's mcp attribute: True (the whole app is the
// MCP endpoint), a string (upstream path or JSON document) or a dict with
// the MCPConfig fields, normalized to the canonical JSON document. False is
// the disable document; "" when unset
func mcpEntry(appDef *starlarkstruct.Struct) (string, error) {
	v, err := appDef.Attr("mcp")
	if err != nil || v == nil || v == starlark.None {
		return "", nil
	}
	var value string
	switch item := v.(type) {
	case starlark.Bool:
		// False turns all MCP off for the app (the disable document); leave
		// mcp unset for the default behavior
		value = "true"
		if !bool(item) {
			value = types.MCPValueDisable
		}
	case starlark.String:
		value = item.GoString()
		if value == "" {
			return "", nil
		}
	case *starlark.Dict:
		goValue, err := starlark_type.ToGo(item)
		if err != nil {
			return "", fmt.Errorf("mcp: %w", err)
		}
		data, err := json.Marshal(goValue)
		if err != nil {
			return "", fmt.Errorf("mcp: %w", err)
		}
		value = string(data)
	default:
		return "", fmt.Errorf("mcp must be True, False, a path/JSON string or a dict, got %s", v.Type())
	}
	doc, err := types.ParseMCPValue(value)
	if err != nil {
		return "", err
	}
	return doc, nil
}

// sidecarEntries reads the app entry's sidecars: JSON strings, dicts with
// the SidecarSpec fields or sidecar(...) structs, normalized to canonical
// JSON strings.
func sidecarEntries(appDef *starlarkstruct.Struct) ([]string, error) {
	return apptype.SpecEntries(appDef, "sidecars", apptype.SIDECAR_SPEC_ATTR, func(doc string) (string, error) {
		spec, err := types.ParseSidecarSpec(doc)
		if err != nil {
			return "", err
		}
		return spec.String(), nil
	})
}

// jobEntries reads the app entry's jobs: JSON strings, dicts with the
// JobSpec fields or job(...) structs, normalized to canonical JSON strings.
func jobEntries(appDef *starlarkstruct.Struct) ([]string, error) {
	return apptype.SpecEntries(appDef, "jobs", apptype.JOB_SPEC_ATTR, func(doc string) (string, error) {
		spec, err := types.ParseJobSpec(doc)
		if err != nil {
			return "", err
		}
		if spec.IsRun() {
			return "", fmt.Errorf("job %s: run is only supported in app.star, use command in the declaration", spec.Name)
		}
		return spec.String(), nil
	})
}

func (s *Server) setupSource(ctx context.Context, applyPath string, ref GitRef, repoCache *RepoCache, isDev bool) (string, string, error) {
	if !system.IsGit(applyPath) {
		// A disk apply file is read as the server user: unix socket callers
		// and server-owned flows only, see checkDiskSource
		if err := s.checkDiskSource(ctx, applyPath, "apply file"); err != nil {
			return "", "", err
		}
		return filepath.Dir(applyPath), filepath.Base(applyPath), nil
	}

	branch := cmp.Or(ref.Branch, "main")
	repo, applyFile, _, _, err := repoCache.CheckoutRepo(ctx, applyPath, branch, ref.Commit, ref.GitAuth, isDev)
	if err != nil {
		return "", "", err
	}
	if applyFile == "" {
		return "", "", fmt.Errorf("apply file name has to be specified within source repo")
	}
	if applyFile[len(applyFile)-1] == '/' {
		applyFile = applyFile[:len(applyFile)-1]
	}
	s.Trace().Msgf("Applying %s files from repo %s", applyFile, repo)
	return repo, applyFile, nil
}

// checkoutApplySource resolves the latest commit of a git apply path and
// checks out the source (both cached in repoCache). skipped is true when the
// apply can be skipped because the last synced commit is still the latest.
// Callers that later run Apply under a database transaction call this first,
// before opening the transaction, so the git network operations never run
// while a transaction is held; Apply's own calls then hit the cache.
// Reads opts.Source, ForceReload, Reload, IsDev and LastRunCommitId.
func (s *Server) checkoutApplySource(ctx context.Context, applyPath string, opts ApplyOptions,
	repoCache *RepoCache) (newSha, dir, file string, skipped bool, err error) {
	if system.IsGit(applyPath) {
		opts.Source.Branch = cmp.Or(opts.Source.Branch, "main")
		newSha, err = repoCache.GetSha(ctx, applyPath, opts.Source.Branch, opts.Source.GitAuth)
		if err != nil {
			return "", "", "", false, fmt.Errorf("error getting git commit sha for %s: %w", applyPath, err)
		}
		if !opts.ForceReload && (opts.Reload != types.AppReloadOptionMatched) &&
			opts.LastRunCommitId != "" && newSha == opts.LastRunCommitId && (opts.Source.Commit == "" || opts.Source.Commit == opts.LastRunCommitId) {
			// If no commit is specified, and the current version is the same as the latest commit, skip apply
			// Only schedule sync passes in the lastRunCommitId, so this does not happen for normal apply
			s.Debug().Msgf("Already applied commit for %s, skipping apply", applyPath)
			return newSha, "", "", true, nil
		}
	}

	dir, file, err = s.setupSource(ctx, applyPath, opts.Source, repoCache, opts.IsDev)
	if err != nil {
		return "", "", "", false, err
	}
	return newSha, dir, file, false, nil
}

// loadApplyConfigs parses the declaration files matched by file under
// sourceFS into the declared app and binding requests: app paths are
// normalized (trailing-dot domains get the default domain appended), binding
// paths cannot carry a domain and duplicates are rejected. bindingList
// preserves the declaration order of the binding paths.
func (s *Server) loadApplyConfigs(sourceFS *appfs.SourceFs, file, applyPath, branch string, isDev bool) (
	map[types.AppPathDomain]*types.CreateAppRequest, map[string]*types.CreateBindingRequest, []string, error) {
	applyConfig := map[types.AppPathDomain]*types.CreateAppRequest{}
	bindingConfig := map[string]*types.CreateBindingRequest{}
	globFiles, err := sourceFS.Glob(file)
	if err != nil {
		return nil, nil, nil, err
	}

	if len(globFiles) == 0 {
		return nil, nil, nil, fmt.Errorf("no matching files found in %s", applyPath)
	}
	bindingList := make([]string, 0)
	for _, f := range globFiles {
		s.Trace().Msgf("Loading declaration file %s", f)
		fileBytes, err := sourceFS.ReadFile(f)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("error reading file %s: %w", f, err)
		}

		appDefs, bindingDefs, err := s.loadApplyInfo(f, fileBytes, branch, isDev)
		if err != nil {
			return nil, nil, nil, err
		}

		for _, appDef := range appDefs {
			appPathDomain, err := parseAppPath(appDef.Path)
			if err != nil {
				return nil, nil, nil, err
			}
			if appPathDomain.Domain != "" && appPathDomain.Domain[len(appPathDomain.Domain)-1] == '.' {
				// If domain ends with a dot, append the default domain
				if s.Config().System.DefaultDomain == "" {
					return nil, nil, nil, types.CreateRequestError("Domain cannot end with a dot since default_domain is not configured", http.StatusBadRequest)
				}
				appPathDomain.Domain += s.Config().System.DefaultDomain
			}
			if _, ok := applyConfig[appPathDomain]; ok {
				return nil, nil, nil, fmt.Errorf("duplicate app %s defined in file %s", appPathDomain, f)
			}
			applyConfig[appPathDomain] = appDef
		}

		for _, bindingDef := range bindingDefs {
			bindingPathDomain, err := parseAppPath(bindingDef.Path)
			if err != nil {
				return nil, nil, nil, err
			}
			if bindingPathDomain.Domain != "" {
				return nil, nil, nil, fmt.Errorf("binding %s cannot include a domain", bindingDef.Path)
			}
			bindingDef.Path = bindingPathDomain.Path
			if _, ok := bindingConfig[bindingDef.Path]; ok {
				return nil, nil, nil, fmt.Errorf("duplicate binding %s defined in file %s", bindingDef.Path, f)
			}
			bindingConfig[bindingDef.Path] = bindingDef
			bindingList = append(bindingList, bindingDef.Path)
		}
	}
	return applyConfig, bindingConfig, bindingList, nil
}

// Apply applies the declarations in the apply file at applyPath (a git url or
// a server local path) to the apps matching appPathGlob. Reads all the opts
// fields: the deploy flags apply to every matched app (Verify is also
// enabled per app by its declaration), Source is the apply file's revision.
// inputTx and the repo cache are passed in by sync runs, nil otherwise
func (s *Server) Apply(ctx context.Context, inputTx types.Transaction, applyPath string, appPathGlob string,
	opts ApplyOptions, repoCache *RepoCache) (_ *types.AppApplyResponse, _ []types.AppPathDomain, retErr error) {
	var tx types.Transaction
	var err error
	opts.Verify = opts.Verify && !opts.DryRun

	// Before any git or Starlark work: the checkout below fetches a caller
	// named url with the server's git credentials and the apply file is
	// evaluated with the node config, neither is for a caller without apply
	// rights. The per app checks follow once the file is loaded
	if err := s.enforceHoldsAppPermSomewhere(ctx, types.PermissionApply,
		types.PermissionBindingCreate, types.PermissionBindingUpdate); err != nil {
		return nil, nil, err
	}

	if opts.Reload == "" {
		opts.Reload = types.AppReloadOptionUpdated
	}

	if repoCache == nil {
		repoCache, err = NewRepoCache(s)
		if err != nil {
			return nil, nil, err
		}
		defer repoCache.Cleanup()
	}

	// Resolve and check out the apply source before any transaction is opened,
	// so the network git operations do not run while a database transaction is
	// held. Callers that pass a transaction in are expected to have warmed the
	// repo cache the same way beforehand (see runSyncJob), making the calls
	// below cache hits.
	if system.IsGit(applyPath) {
		opts.Source.Branch = cmp.Or(opts.Source.Branch, "main")
	} else {
		opts.Source.Branch = ""
	}
	newSha, dir, file, skipped, err := s.checkoutApplySource(ctx, applyPath, opts, repoCache)
	if err != nil {
		return nil, nil, err
	}
	if skipped {
		return &types.AppApplyResponse{
			DryRun:       opts.DryRun,
			SkippedApply: true,
			CommitId:     newSha,
		}, nil, nil
	}

	sourceFS, err := appfs.NewSourceFs(s.Logger, dir, appfs.NewDiskReadFS(s.Logger, dir, nil), false)
	if err != nil {
		return nil, nil, err
	}
	defer sourceFS.Close() //nolint:errcheck

	applyConfig, bindingConfig, bindingList, err := s.loadApplyConfigs(sourceFS, file, applyPath, opts.Source.Branch, opts.IsDev)
	if err != nil {
		return nil, nil, err
	}
	s.Trace().Msgf("Applying %d apps and %d bindings", len(applyConfig), len(bindingList))

	filteredApps := make([]types.AppPathDomain, 0, len(applyConfig))
	verifyRequested := opts.Verify
	for appPathDomain := range applyConfig {
		match, err := rbac.MatchGlob(appPathGlob, appPathDomain)
		if err != nil {
			return nil, nil, err
		}
		if !match {
			continue
		}
		verifyRequested = verifyRequested || applyConfig[appPathDomain].Verify
		filteredApps = append(filteredApps, appPathDomain)
	}
	// The app sources are fetched with the git auth each declaration names:
	// enforce the caller's permissions on the matched apps before that (they
	// are enforced again inside the transaction)
	if s.rbacManager.APIEnforced(ctx) {
		currentApps, err := s.apps.GetAllAppsInfo()
		if err != nil {
			return nil, nil, err
		}
		currentAppsMap := make(map[types.AppPathDomain]types.AppInfo, len(currentApps))
		for _, appInfo := range currentApps {
			currentAppsMap[appInfo.AppPathDomain] = appInfo
		}
		if err := s.enforceApplyAppPerms(ctx, filteredApps, currentAppsMap, opts.DeployOptions); err != nil {
			return nil, nil, err
		}
	}
	s.prefetchApplyAppSources(ctx, applyConfig, filteredApps, repoCache, opts.IsDev)

	// The pre-transaction pass: the source of the apps being created or
	// reloaded is checked out and compressed, and their deploy gates
	// (before_deploy jobs) run from the new code's image, before the
	// transaction opens. Callers that pass a transaction in run this pass
	// themselves beforehand (see prepareSyncDeploys) and hand the results
	// over in the context. Never on a dry run: gates have side effects
	preps := deployPrepsFromContext(ctx)
	committed := false // whether the transaction below committed, for the pre-pass cleanup
	// The pre-pass results this apply owns are released last, after the
	// scope's rollback has stopped the containers the pre-pass started
	var ownPreps deployPreps
	defer func() { ownPreps.finish(ctx, s, committed) }()

	// Operation-level rollback scope: the containers the pre-pass starts and
	// the apps that mutate their Kubernetes deployments in-place register on
	// its stack and binding changes record the accounts and grants they
	// create, so a failure anywhere reverts both the cluster and the external
	// services along with the DB transaction. We own the scope only when we
	// own the DB transaction; when a transaction is passed in, the caller owns
	// the commit (and therefore the rollback) and we just register into its
	// scope. The scope is opened before the transaction so the transaction is
	// rolled back before the external cleanup runs
	ctx, deployScope := s.beginDeployScope(ctx, inputTx.Tx == nil, opts.DryRun)
	defer func() { retErr = deployScope.finish(ctx, retErr) }()
	bindingAccounts := deployScope.accounts

	if inputTx.Tx == nil && !opts.DryRun {
		ownPreps, err = s.prepareApplyDeploys(ctx, applyConfig, filteredApps, opts, repoCache)
		if err != nil {
			return nil, nil, err
		}
		preps = ownPreps
	}

	if inputTx.Tx == nil {
		tx, err = s.db.BeginTransaction(ctx)
		if err != nil {
			return nil, nil, err
		}
		defer tx.Rollback() //nolint:errcheck
	} else {
		tx = inputTx
		// No rollback here if transaction is passed in
	}

	// Mark this operation as a declarative apply. App creation stores the
	// ApplyInfo (for the three way merge on later applies) only in apply
	// context; presence of ApplyInfo distinguishes declaratively managed apps
	ctx = context.WithValue(ctx, types.APPLY_OPERATION, "true")

	updateResults := make([]types.AppPathDomain, 0, len(filteredApps))
	approveResults := make([]types.ApproveResult, 0, len(filteredApps))
	promoteResults := make([]types.AppPathDomain, 0, len(filteredApps))
	reloadResults := make([]types.AppPathDomain, 0, len(filteredApps))
	skippedResults := make([]types.AppPathDomain, 0, len(filteredApps))
	claimedResults := make([]types.AppPathDomain, 0, len(filteredApps))

	allApps, err := s.apps.GetAllAppsInfo()
	if err != nil {
		return nil, nil, err
	}
	allAppsMap := make(map[types.AppPathDomain]types.AppInfo)
	for _, appInfo := range allApps {
		allAppsMap[appInfo.AppPathDomain] = appInfo
	}

	// The app permissions were already enforced before the pre-pass ran
	// (see prepareApplyDeploys); enforced again here against the app owners
	// as seen by the transaction. Bindings declared in the apply file are
	// enforced separately below (binding:create/binding:update), with the
	// same authority the direct binding APIs require
	if err := s.enforceApplyAppPerms(ctx, filteredApps, allAppsMap, opts.DeployOptions); err != nil {
		return nil, nil, err
	}

	newApps := make([]types.AppPathDomain, 0, len(filteredApps))
	updatedApps := make([]types.AppPathDomain, 0, len(filteredApps))

	for _, appPath := range filteredApps {
		appInfo, ok := allAppsMap[appPath]
		if !ok {
			// New app being created
			newApps = append(newApps, appPath)
		} else {
			applyInfo := applyConfig[appPath]
			if appInfo.SourceUrl != applyInfo.SourceUrl {
				return nil, nil, fmt.Errorf("app %s already exists with different source url: %s", appPath, appInfo.SourceUrl)
			}
			if appInfo.IsDev != applyInfo.IsDev {
				return nil, nil, fmt.Errorf("app %s already exists with different dev status: %t", appPath, appInfo.IsDev)
			}

			updatedApps = append(updatedApps, appPath)
		}
	}

	// Get list of all bindings in the database: the apply diff must see every
	// binding (declared ones are permission-checked individually below)
	allBindings, err := s.listBindingsInternal(ctx, "")
	if err != nil {
		return nil, nil, err
	}
	allBindingsMap := make(map[string]*types.Binding)
	for _, binding := range allBindings {
		allBindingsMap[binding.Path] = binding
	}

	newBindings := make([]string, 0, len(bindingList))
	updatedBindings := make([]string, 0, len(bindingList))
	for _, bindingPath := range bindingList {
		bindingDef := bindingConfig[bindingPath]
		if bindingInfo, ok := allBindingsMap[bindingPath]; !ok {
			newBindings = append(newBindings, bindingPath)
		} else {
			if bindingInfo.Source != bindingDef.Source {
				return nil, nil, fmt.Errorf("binding %s already exists with different source: %s", bindingPath, bindingInfo.Source)
			}
			updatedBindings = append(updatedBindings, bindingPath)
		}
	}

	// Bindings in the apply file need the same authority as the direct binding
	// APIs: binding:create on the path plus source authority (service:bind /
	// binding:use) for new bindings, binding:update for declared existing ones
	// (updates and promotes). app:apply does not cover bindings, and this must
	// be checked even when the apply has no matching apps
	createBindingResults := make([]string, 0, len(newBindings))
	for _, newBinding := range newBindings {
		s.Trace().Msgf("Applying create binding %s", newBinding)
		applyInfo := bindingConfig[newBinding]
		if err := s.enforceBindingPerm(ctx, types.PermissionBindingCreate, applyInfo.Path, ""); err != nil {
			return nil, nil, err
		}
		if err := s.enforceBindingSource(ctx, tx, applyInfo.Source); err != nil {
			return nil, nil, err
		}
		if err := prepareBindingApplyInfo(applyInfo); err != nil {
			return nil, nil, err
		}
		if _, err := s.createBindingTx(ctx, tx, applyInfo, bindingAccounts, false); err != nil {
			return nil, nil, err
		}
		createBindingResults = append(createBindingResults, newBinding)
	}

	updateBindingResults := make([]string, 0, len(updatedBindings))
	promoteBindingResults := make([]string, 0, len(updatedBindings))
	for _, updateBinding := range updatedBindings {
		s.Trace().Msgf("Applying update binding %s", updateBinding)
		applyInfo := bindingConfig[updateBinding]
		if existing := allBindingsMap[updateBinding]; existing != nil {
			if err := s.enforceBindingPerm(ctx, types.PermissionBindingUpdate, existing.Path, existing.CreatedBy); err != nil {
				return nil, nil, err
			}
		}
		updated, promoted, err := s.applyBindingUpdate(ctx, tx, bindingAccounts, applyInfo, opts)
		if err != nil {
			return nil, nil, err
		}
		if updated {
			updateBindingResults = append(updateBindingResults, updateBinding)
		}
		if promoted {
			promoteBindingResults = append(promoteBindingResults, updateBinding)
		}
	}

	createResults := make([]types.AppCreateResponse, 0, len(newApps))
	for _, newApp := range newApps {
		s.Trace().Msgf("Applying create app %s", newApp)
		applyInfo := applyConfig[newApp]
		if opts.IsDev {
			applyInfo.IsDev = opts.IsDev // Override the dev status from the apply command cli
		}
		appVerify := opts.Verify || applyInfo.Verify
		res, err := s.CreateAppTx(ctx, tx, newApp.String(), opts.DeployOptions, applyInfo, repoCache, bindingAccounts, preps[newApp])
		if err != nil {
			return nil, nil, err
		}
		if appVerify && !opts.DryRun {
			if err := s.verifyCreatedApp(ctx, tx, newApp, preps[newApp]); err != nil {
				return nil, nil, err
			}
		}

		createResults = append(createResults, *res)
	}

	for _, updateApp := range updatedApps {
		s.Trace().Msgf("Applying update app %s", updateApp)
		applyInfo := applyConfig[updateApp]
		appOpts := opts
		appOpts.Verify = opts.Verify || applyInfo.Verify
		applyResult, err := s.applyAppUpdate(ctx, tx, updateApp, applyInfo, appOpts, repoCache, bindingAccounts, preps[updateApp])
		if err != nil {
			return nil, nil, err
		}

		updateResults = append(updateResults, applyResult.Updated...)
		if applyResult.Promoted {
			promoteResults = append(promoteResults, updateApp)
		}
		reloadResults = append(reloadResults, applyResult.Reloaded...)
		skippedResults = append(skippedResults, applyResult.Skipped...)
		claimedResults = append(claimedResults, applyResult.Claimed...)
		if applyResult.ApproveResult != nil {
			approveResults = append(approveResults, *applyResult.ApproveResult)
		}
	}

	if verifyRequested && !opts.DryRun {
		if err := s.reapplyPendingBindingGrants(ctx, tx, bindingAccounts, bindingList); err != nil {
			return nil, nil, err
		}
	}

	// Get list of all updated apps. Claimed apps were skipped but had their
	// sync id stamped: they are cleared from the caches as well (#115)
	allUpdatedApps := []types.AppPathDomain{}
	allUpdatedApps = append(allUpdatedApps, updateResults...)
	allUpdatedApps = append(allUpdatedApps, reloadResults...)
	allUpdatedApps = append(allUpdatedApps, promoteResults...)
	allUpdatedApps = append(allUpdatedApps, claimedResults...)
	for _, app := range approveResults {
		allUpdatedApps = append(allUpdatedApps, app.AppPathDomain)
	}
	for _, app := range createResults {
		allUpdatedApps = append(allUpdatedApps, app.AppPathDomain)
	}
	allAppMap := make(map[types.AppPathDomain]bool)
	for _, app := range allUpdatedApps {
		allAppMap[app] = true
	}
	allUpdatedApps = slices.Collect(maps.Keys(allAppMap))

	if inputTx.Tx == nil {
		if err := s.CompleteTransaction(ctx, tx, allUpdatedApps, opts.DryRun, "apply"); err != nil {
			return nil, nil, err
		}
		committed = !opts.DryRun
	}
	// Apply succeeded and (if we own it) the DB transaction has committed: keep
	// the binding accounts and grants created on the services, run the deferred
	// traffic switches, and execute the deferred grant revokes last. When the
	// caller owns the transaction, this is a no-op and the caller's scope decides.
	if err := deployScope.commit(ctx); err != nil {
		return nil, nil, err
	}

	ret := &types.AppApplyResponse{
		DryRun:                opts.DryRun,
		CommitId:              newSha,
		SkippedApply:          false,
		CreateResults:         createResults,
		UpdateResults:         updateResults,
		ApproveResults:        approveResults,
		PromoteResults:        promoteResults,
		ReloadResults:         reloadResults,
		SkippedResults:        skippedResults,
		FilteredApps:          filteredApps,
		FilteredBindings:      bindingList,
		CreateBindingResults:  createBindingResults,
		UpdateBindingResults:  updateBindingResults,
		PromoteBindingResults: promoteBindingResults,
	}

	return ret, allUpdatedApps, nil
}

func convertToMapString(input map[string]any, convertToml bool) (map[string]string, error) {
	ret := make(map[string]string)
	for k, v := range input {
		if value, ok := v.(string); ok {
			if convertToml {
				ret[k] = "\"" + value + "\""
			} else {
				ret[k] = value
			}
		} else {
			var val []byte
			var err error
			if convertToml {
				val, err = toml.Marshal(v)
			} else {
				val, err = json.Marshal(v)
			}
			if err != nil {
				return nil, err
			}
			ret[k] = string(val)
		}
	}
	return ret, nil
}

func convertToStringMap(input map[string]any) (map[string]string, error) {
	ret := make(map[string]string, len(input))
	for k, v := range input {
		value, ok := v.(string)
		if !ok {
			return nil, fmt.Errorf("config value %s is not a string", k)
		}
		ret[k] = value
	}
	return ret, nil
}

// applyAppUpdate applies a declaration to an existing app: the declared
// properties are merged onto the stage instance (three way, against the
// previously applied declaration), and the code reloaded when the reload
// option asks for it. prep is the pre-pass result for the app's reload.
// Reads all the opts flags except Source and IsDev; the reload uses the
// declared revision of the app
func (s *Server) applyAppUpdate(ctx context.Context, tx types.Transaction, appPathDomain types.AppPathDomain, newInfo *types.CreateAppRequest,
	opts ApplyOptions, repoCache *RepoCache, bindingAccounts *bindingAccountManager, prep *appPrep) (*types.AppApplyResult, error) {
	opts.Verify = opts.Verify && !opts.DryRun
	liveApp, err := s.GetAppEntry(ctx, tx, appPathDomain)
	if err != nil {
		return nil, fmt.Errorf("app missing during update %w", err)
	}

	prodApp := liveApp
	if !liveApp.IsDev {
		// For prod apps, update the staging app
		liveApp, err = s.getStageApp(ctx, tx, liveApp)
		if err != nil {
			return nil, err
		}
	}

	oldInfoStr := string(liveApp.Metadata.VersionMetadata.ApplyInfo)
	var oldInfo *types.CreateAppRequest
	if len(oldInfoStr) > 0 {
		if err := json.Unmarshal([]byte(oldInfoStr), &oldInfo); err != nil {
			return nil, fmt.Errorf("error unmarshalling stored app info: %w", err)
		}
		oldInfo.AppAuthn = cmp.Or(oldInfo.AppAuthn, types.AppAuthnDefault)
	}
	newInfo.AppAuthn = cmp.Or(newInfo.AppAuthn, types.AppAuthnDefault)
	newInfo.Bindings, err = s.resolveAppBindings(ctx, tx, autoBindingAppID(liveApp), newInfo.Bindings,
		liveApp.Metadata.Bindings, opts.DryRun, bindingAccounts)
	if err != nil {
		return nil, err
	}

	authChanged := checkPropertyChanged(oldInfo, func(info *types.CreateAppRequest) any {
		return info.AppAuthn
	}, newInfo.AppAuthn, liveApp.Metadata.AuthnType, opts.Clobber)
	if authChanged {
		if err := s.validateAppAuthnType(string(newInfo.AppAuthn)); err != nil {
			return nil, err
		}
		liveApp.Metadata.AuthnType = newInfo.AppAuthn
	}

	gitAuthChanged := checkPropertyChanged(oldInfo, func(info *types.CreateAppRequest) any {
		return info.GitAuthName
	}, newInfo.GitAuthName, liveApp.Metadata.GitAuthName, opts.Clobber)
	if gitAuthChanged {
		liveApp.Metadata.GitAuthName = newInfo.GitAuthName
	}

	liveMCP := ""
	if liveApp.Metadata.MCP != nil {
		liveMCP = liveApp.Metadata.MCP.Canonical()
	}
	mcpChanged := checkPropertyChanged(oldInfo, func(info *types.CreateAppRequest) any {
		return info.MCP
	}, newInfo.MCP, liveMCP, opts.Clobber)
	if mcpChanged {
		mcpConfig, err := s.parseAppMCPConfig(newInfo.MCP)
		if err != nil {
			return nil, err
		}
		if err := s.validateAppMCPResource(liveApp.Path, liveApp.Domain, mcpConfig); err != nil {
			return nil, err
		}
		liveApp.Metadata.MCP = mcpConfig
	}

	specChanged := checkPropertyChanged(oldInfo, func(info *types.CreateAppRequest) any {
		return info.Spec
	}, newInfo.Spec, liveApp.Metadata.Spec, opts.Clobber)
	if specChanged {
		if newInfo.Spec == "" {
			// Not nil, setupApp dereferences the spec files
			emptySpecFiles := make(types.SpecFiles)
			liveApp.Metadata.SpecFiles = &emptySpecFiles
			liveApp.Metadata.Spec = ""
		} else {
			appFiles := s.GetAppSpec(newInfo.Spec)
			if len(appFiles) == 0 {
				return nil, fmt.Errorf("invalid app spec %s for app %s", newInfo.Spec, appPathDomain)
			}
			liveApp.Metadata.SpecFiles = &appFiles
			liveApp.Metadata.Spec = newInfo.Spec
		}
	}

	gitBranchChanged := checkPropertyChanged(oldInfo, func(info *types.CreateAppRequest) any {
		return info.GitBranch
	}, newInfo.GitBranch, liveApp.Metadata.VersionMetadata.GitBranch, opts.Clobber)
	if gitBranchChanged {
		liveApp.Metadata.VersionMetadata.GitBranch = newInfo.GitBranch
	}
	gitCommitChanged := false
	if newInfo.GitCommit != "" {
		gitCommitChanged = checkPropertyChanged(oldInfo, func(info *types.CreateAppRequest) any {
			return info.GitCommit
		}, newInfo.GitCommit, liveApp.Metadata.VersionMetadata.GitCommit, opts.Clobber)
	}

	// mergeMap updates the live maps in place, they cannot be nil
	if liveApp.Metadata.ParamValues == nil {
		liveApp.Metadata.ParamValues = map[string]string{}
	}
	if liveApp.Metadata.ContainerOptions == nil {
		liveApp.Metadata.ContainerOptions = map[string]string{}
	}
	if liveApp.Metadata.ContainerArgs == nil {
		liveApp.Metadata.ContainerArgs = map[string]string{}
	}
	if liveApp.Metadata.AppConfig == nil {
		liveApp.Metadata.AppConfig = map[string]string{}
	}

	var oldParams map[string]string
	if oldInfo != nil {
		oldParams = oldInfo.ParamValues
	}
	paramsChanged := mergeMap(oldParams, newInfo.ParamValues, liveApp.Metadata.ParamValues, opts.Clobber)

	var oldContOptions map[string]string
	if oldInfo != nil {
		oldContOptions = oldInfo.ContainerOptions
	}
	contConfigChanged := mergeMap(oldContOptions, newInfo.ContainerOptions, liveApp.Metadata.ContainerOptions, opts.Clobber)

	var oldContArgs map[string]string
	if oldInfo != nil {
		oldContArgs = oldInfo.ContainerArgs
	}
	contArgsChanged := mergeMap(oldContArgs, newInfo.ContainerArgs, liveApp.Metadata.ContainerArgs, opts.Clobber)

	var oldContVolumes []string
	if oldInfo != nil {
		oldContVolumes = oldInfo.ContainerVolumes
	}
	contVolsChanged := mergeSlice(oldContVolumes, newInfo.ContainerVolumes, &liveApp.Metadata.ContainerVolumes, opts.Clobber)

	var oldSidecars []string
	if oldInfo != nil {
		oldSidecars = oldInfo.Sidecars
	}
	sidecarsChanged, err := mergeSidecars(oldSidecars, newInfo.Sidecars, &liveApp.Metadata.Sidecars, opts.Clobber)
	if err != nil {
		return nil, fmt.Errorf("merging sidecars for %s: %w", appPathDomain, err)
	}

	var oldJobs []string
	if oldInfo != nil {
		oldJobs = oldInfo.Jobs
	}
	jobsChanged, err := mergeJobs(oldJobs, newInfo.Jobs, &liveApp.Metadata.Jobs, opts.Clobber)
	if err != nil {
		return nil, fmt.Errorf("merging jobs for %s: %w", appPathDomain, err)
	}
	if jobsChanged {
		if err := s.validateMetadataJobs(liveApp.Metadata.Jobs); err != nil {
			return nil, err
		}
	}

	var oldAppConfig map[string]string
	if oldInfo != nil {
		oldAppConfig = oldInfo.AppConfig
	}
	appConfigChanged := mergeMap(oldAppConfig, newInfo.AppConfig, liveApp.Metadata.AppConfig, opts.Clobber)

	var oldBindings []string
	if oldInfo != nil {
		oldBindings = oldInfo.Bindings
	}
	bindingsChanged := mergeSlice(oldBindings, newInfo.Bindings, &liveApp.Metadata.Bindings, opts.Clobber)

	var approvalResult *types.ApproveResult

	updated := specChanged || gitBranchChanged || gitCommitChanged || paramsChanged ||
		contConfigChanged || contArgsChanged || contVolsChanged || sidecarsChanged || jobsChanged || appConfigChanged || authChanged || gitAuthChanged || bindingsChanged || mcpChanged
	updatedApps := make([]types.AppPathDomain, 0)
	if updated {
		liveApp.Metadata.VersionMetadata.ApplyInfo, err = json.Marshal(newInfo)
		if err != nil {
			return nil, err
		}

		updatedApps = append(updatedApps, liveApp.AppPathDomain())
		if opts.Promote && !liveApp.IsDev {
			updatedApps = append(updatedApps, prodApp.AppPathDomain())
		}
	}

	// Inputs of the app definition changed: the state stored from its last
	// load may not hold. A reload stores it again, it is refreshed here when
	// the change is saved without one
	definitionInputChanged := specChanged || paramsChanged || bindingsChanged

	reloadApp := opts.Reload == types.AppReloadOptionMatched || updated && opts.Reload == types.AppReloadOptionUpdated
	if gitCommitChanged && !reloadApp {
		// Without a reload, the declared commit is recorded as is. With one,
		// the reload records the commit it checks out: the current commit has
		// to stay in place until then, it is what the up-to-date check
		// compares the declared commit against (recording the declared commit
		// here made the check skip the load, as the app seemed to be at it
		// already)
		liveApp.Metadata.VersionMetadata.GitCommit = newInfo.GitCommit
	}
	promoteApp := false
	ret := &types.AppApplyResult{
		DryRun:        opts.DryRun,
		ApproveResult: approvalResult,
	}
	if reloadApp {
		// Reload does the version increment and promotion
		reloadResult, err := s.ReloadApp(ctx, tx, prodApp, liveApp, opts.DeployOptions, createRequestGitRef(newInfo), repoCache, prep)
		if err != nil {
			return nil, err
		}
		ret.ApproveResult = reloadResult.ApproveResult
		ret.Reloaded = reloadResult.ReloadResults
		ret.Skipped = reloadResult.SkippedResults
		ret.Claimed = reloadResult.ClaimedResults
		promoteApp = len(reloadResult.PromoteResults) > 0
		if updated && len(reloadResult.ReloadResults) == 0 {
			// The code is up to date, so the reload was skipped and nothing was
			// saved. The declaration change still has to be persisted as a new
			// version, else every later apply (and sync run) finds the same
			// difference and skips it again (#109). The app was updated, not
			// skipped
			ret.Skipped = []types.AppPathDomain{}
			if definitionInputChanged {
				s.refreshDefinitionState(ctx, tx, liveApp, opts.DryRun)
			}
			if promoteApp, err = s.saveAppUpdate(ctx, tx, liveApp, prodApp, opts.Promote); err != nil {
				return nil, err
			}
		}
	} else if updated {
		if definitionInputChanged {
			s.refreshDefinitionState(ctx, tx, liveApp, opts.DryRun)
		}
		if promoteApp, err = s.saveAppUpdate(ctx, tx, liveApp, prodApp, opts.Promote); err != nil {
			return nil, err
		}
	} else {
		// Neither reloaded nor updated: the sync still claims the app (#111)
		claimed, err := s.claimAppForSync(ctx, tx, liveApp)
		if err != nil {
			return nil, err
		}
		if claimed {
			ret.Claimed = []types.AppPathDomain{liveApp.AppPathDomain()}
		}
	}

	ret.Updated = updatedApps
	ret.Promoted = promoteApp
	return ret, nil
}

// saveAppUpdate persists a declaration change that did not reload the app's
// code: the stage (or dev) entry liveApp, with the declaration merged into its
// metadata, is saved as a new version, and promoted to prodApp when promote is
// set. Returns whether the app was promoted. The sync id is updated only when
// applied through a sync, imperative apply does not reset it
func (s *Server) saveAppUpdate(ctx context.Context, tx types.Transaction, liveApp, prodApp *types.AppEntry, promote bool) (bool, error) {
	if syncId := system.GetContextValue(ctx, types.SYNC_ID); syncId != "" {
		liveApp.Metadata.AppliedSyncId = syncId
	}
	stagingFileStore, err := metadata.NewFileStore(liveApp.Id, liveApp.Metadata.VersionMetadata.Version, s.db, tx)
	if err != nil {
		return false, fmt.Errorf("error initializing staging file store: %w", err)
	}

	if err = stagingFileStore.IncrementAppVersion(ctx, tx, &liveApp.Metadata); err != nil {
		return false, fmt.Errorf("error incrementing app version: %w", err)
	}
	if err := s.db.UpdateAppMetadata(ctx, tx, liveApp); err != nil {
		return false, err
	}
	if promote && !liveApp.IsDev {
		if err = s.promoteApp(ctx, tx, liveApp, prodApp); err != nil {
			return false, err
		}
		return true, nil
	}
	return false, nil
}

func prepareBindingApplyInfo(newInfo *types.CreateBindingRequest) error {
	newInfo.Grants = normalizeGrantList(newInfo.Grants)
	if newInfo.Config == nil {
		newInfo.Config = map[string]string{}
	}
	applyInfo, err := json.Marshal(newInfo)
	if err != nil {
		return err
	}
	newInfo.ApplyInfo = applyInfo
	return nil
}

// applyBindingUpdate applies a binding declaration to an existing binding
// (three way merge onto its staged metadata, opts.Clobber overwriting
// changes made outside the apply file) and promotes it with opts.Promote.
// opts.ForceReload re-applies all the grants, not just the changed ones
func (s *Server) applyBindingUpdate(ctx context.Context, tx types.Transaction, bindingAccounts *bindingAccountManager, newInfo *types.CreateBindingRequest,
	opts ApplyOptions) (bool, bool, error) {
	if err := prepareBindingApplyInfo(newInfo); err != nil {
		return false, false, err
	}

	binding, err := s.db.GetBinding(ctx, tx, newInfo.Path)
	if err != nil {
		return false, false, err
	}
	if binding.Source != newInfo.Source {
		return false, false, fmt.Errorf("binding %s already exists with different source: %s", newInfo.Path, binding.Source)
	}
	if binding.DerivedFrom == "" && len(newInfo.Grants) > 0 {
		return false, false, fmt.Errorf("grants are not supported for base bindings, only derived bindings can have grants")
	}

	if binding.StagedMetadata.Config == nil {
		binding.StagedMetadata.Config = map[string]string{}
	}

	var oldInfo *types.CreateBindingRequest
	oldInfoStr := string(binding.StagedMetadata.ApplyInfo)
	if oldInfoStr != "" {
		if err := json.Unmarshal([]byte(oldInfoStr), &oldInfo); err != nil {
			return false, false, fmt.Errorf("error unmarshalling stored binding info: %w", err)
		}
		oldInfo.Grants = normalizeGrantList(oldInfo.Grants)
		if oldInfo.Config == nil {
			oldInfo.Config = map[string]string{}
		}
	}

	var oldGrants []string
	if oldInfo != nil {
		oldGrants = oldInfo.Grants
	} else {
		oldGrants = append([]string{}, binding.StagedMetadata.Grants...)
	}
	configChanged := !stringMapEqual(binding.StagedMetadata.Config, newInfo.Config)
	if configChanged {
		return false, false, fmt.Errorf("binding config updates are not supported for existing binding %s", newInfo.Path)
	}
	grantsChanged := mergeSlice(oldGrants, newInfo.Grants, &binding.StagedMetadata.Grants, opts.Clobber)
	applyInfoChanged := string(binding.StagedMetadata.ApplyInfo) != string(newInfo.ApplyInfo)

	stagingGrantsAppliedChanged := false
	if binding.DerivedFrom != "" {
		derivedFrom, service, err := s.getBindingUpdateRefs(ctx, tx, binding)
		if err != nil {
			return false, false, err
		}
		stagingService := service
		if service.Staging != "" {
			stagingService, err = s.db.GetService(ctx, tx, service.ServiceType, service.Staging)
			if err != nil {
				return false, false, fmt.Errorf("error getting staging service: %w", err)
			}
		}
		grantsApplied, err := bindingAccounts.applyGrants(ctx, stagingService, binding, derivedFrom, true, opts.ForceReload)
		if err != nil {
			return false, false, fmt.Errorf("error applying staging grants: %w", err)
		}
		if !bindingGrantSetEqual(binding.StagedMetadata.GrantsApplied, grantsApplied) {
			binding.StagedMetadata.GrantsApplied = grantsApplied
			stagingGrantsAppliedChanged = true
		}
	}

	updated := grantsChanged || applyInfoChanged || stagingGrantsAppliedChanged
	if updated {
		binding.StagedMetadata.ApplyInfo = append([]byte{}, newInfo.ApplyInfo...)
	}

	promoted := false
	if opts.Promote && !stringMapEqual(binding.Metadata.Config, binding.StagedMetadata.Config) {
		return false, false, fmt.Errorf("binding config promotion is not supported for existing binding %s", newInfo.Path)
	}
	if opts.Promote && !bindingMetadataPromoteEqual(binding.Metadata, binding.StagedMetadata) {
		binding.Metadata.Config = maps.Clone(binding.StagedMetadata.Config)
		binding.Metadata.Grants = append([]string{}, binding.StagedMetadata.Grants...)
		binding.Metadata.ApplyInfo = append([]byte{}, binding.StagedMetadata.ApplyInfo...)
		if binding.DerivedFrom != "" {
			derivedFrom, service, err := s.getBindingUpdateRefs(ctx, tx, binding)
			if err != nil {
				return false, false, err
			}
			binding.Metadata.GrantsApplied, err = bindingAccounts.applyGrants(ctx, service, binding, derivedFrom, false, opts.ForceReload)
			if err != nil {
				return false, false, err
			}
		} else {
			binding.Metadata.GrantsApplied = append([]types.BindingGrant{}, binding.StagedMetadata.GrantsApplied...)
		}
		promoted = true
	}

	if updated || promoted {
		if err := s.db.UpdateBinding(ctx, tx, binding); err != nil {
			return false, false, err
		}
	}

	return updated, promoted, nil
}

// verifyCreatedApp starts the created app's instances with their containers
// and waits for their health, on the create's transaction. The pre-pass
// (prepareCreate with verify) has started them already when it could: the
// prod instances are then found running and reused, a dev instance skips the
// container
func (s *Server) verifyCreatedApp(ctx context.Context, tx types.Transaction, appPathDomain types.AppPathDomain, prep *appPrep) error {
	appEntry, err := s.GetAppEntry(ctx, tx, appPathDomain)
	if err != nil {
		return err
	}

	verifyApp := func(entry *types.AppEntry) error {
		_, err := withTemporaryApp(s, ctx, entry, tx, func(application *apppkg.App) (bool, error) {
			return false, s.reloadInstanceOpts(ctx, application, false, instanceReloadOptions(entry, true, prep))
		})
		return err
	}

	if !appEntry.IsDev {
		stageAppEntry, err := s.getStageApp(ctx, tx, appEntry)
		if err != nil {
			return err
		}
		if err := verifyApp(stageAppEntry); err != nil {
			return err
		}
	}
	if err := verifyApp(appEntry); err != nil {
		return err
	}
	return nil
}

func (s *Server) reapplyPendingBindingGrants(ctx context.Context, tx types.Transaction, bindingAccounts *bindingAccountManager, bindingPaths []string) error {
	for _, bindingPath := range bindingPaths {
		binding, err := s.db.GetBinding(ctx, tx, bindingPath)
		if err != nil {
			return err
		}
		if binding.DerivedFrom == "" {
			continue
		}

		derivedFrom, service, err := s.getBindingUpdateRefs(ctx, tx, binding)
		if err != nil {
			return err
		}

		updated := false
		stagingService := service
		if service.Staging != "" {
			stagingService, err = s.db.GetService(ctx, tx, service.ServiceType, service.Staging)
			if err != nil {
				return fmt.Errorf("error getting staging service: %w", err)
			}
		}

		stagedGrantsApplied, err := bindingAccounts.applyGrants(ctx, stagingService, binding, derivedFrom, true, false)
		if err != nil {
			return fmt.Errorf("error reapplying staging grants for binding %s: %w", binding.Path, err)
		}
		if !bindingGrantSetEqual(binding.StagedMetadata.GrantsApplied, stagedGrantsApplied) {
			binding.StagedMetadata.GrantsApplied = stagedGrantsApplied
			updated = true
		}

		prodGrantsApplied, err := bindingAccounts.applyGrants(ctx, service, binding, derivedFrom, false, false)
		if err != nil {
			return fmt.Errorf("error reapplying production grants for binding %s: %w", binding.Path, err)
		}
		if !bindingGrantSetEqual(binding.Metadata.GrantsApplied, prodGrantsApplied) {
			binding.Metadata.GrantsApplied = prodGrantsApplied
			updated = true
		}

		if updated {
			if err := s.db.UpdateBinding(ctx, tx, binding); err != nil {
				return err
			}
		}
	}

	return nil
}

func (s *Server) getBindingUpdateRefs(ctx context.Context, tx types.Transaction, binding *types.Binding) (*types.Binding, *types.Service, error) {
	derivedFrom, err := s.db.GetBinding(ctx, tx, binding.DerivedFrom)
	if err != nil {
		return nil, nil, fmt.Errorf("base binding %s not found: %w", binding.DerivedFrom, err)
	}

	service, err := s.db.GetService(ctx, tx, binding.ServiceType, binding.ServiceName)
	if err != nil {
		return nil, nil, fmt.Errorf("error getting binding service: %w", err)
	}
	return derivedFrom, service, nil
}

func bindingMetadataPromoteEqual(a, b types.BindingMetadata) bool {
	return stringSetEqual(normalizeGrantList(a.Grants), normalizeGrantList(b.Grants)) &&
		stringMapEqual(a.Config, b.Config) &&
		bindingGrantSetEqual(a.GrantsApplied, b.GrantsApplied) &&
		string(a.ApplyInfo) == string(b.ApplyInfo)
}

func stringMapEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, av := range a {
		if b[k] != av {
			return false
		}
	}
	return true
}

func stringSetEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	ac := append([]string{}, a...)
	bc := append([]string{}, b...)
	slices.Sort(ac)
	slices.Sort(bc)
	return slices.Equal(ac, bc)
}

func bindingGrantSetEqual(a, b []types.BindingGrant) bool {
	toStrings := func(grants []types.BindingGrant) []string {
		ret := make([]string, 0, len(grants))
		for _, grant := range grants {
			ret = append(ret, grant.String())
		}
		return ret
	}
	return stringSetEqual(toStrings(a), toStrings(b))
}

func mergeMap(old, new, live map[string]string, clobber bool) bool {
	if clobber {
		// Force overwrite the live map
		if reflect.DeepEqual(live, new) {
			return false
		}
		// Force update all values
		clear(live)
		for k, v := range new {
			live[k] = v
		}
		return true
	}

	updated := false
	if old == nil {
		// First run of apply
		for k, v := range new {
			// Add values from new, retaining existing live values
			updated = true
			live[k] = v
		}
	} else {
		// Three way merge
		for k, v := range old {
			newV, ok := new[k]
			if ok && v != newV {
				// Changed from old to new
				if live[k] != newV {
					updated = true
					live[k] = newV
				}
			}
			if !ok {
				// Removed from new
				_, present := live[k]
				if present {
					updated = true
					delete(live, k)
				}
			}
		}

		for k, v := range new {
			_, ok := old[k]
			if !ok {
				// Added in new
				updated = true
				live[k] = v
			}
		}
	}
	return updated
}

func mergeSlice(old, new []string, live *[]string, clobber bool) bool {
	if clobber {
		// nil and empty are the same absent value: stored/live state round
		// trips through omitempty JSON as nil while a parsed empty kwarg is
		// an empty slice
		if len(*live) == 0 && len(new) == 0 || reflect.DeepEqual(*live, new) {
			return false
		}
		// Force update all values
		*live = append([]string{}, new...)
		return true
	}

	updated := false
	liveDict := make(map[string]bool)
	for _, v := range *live {
		liveDict[v] = true
	}
	newDict := make(map[string]bool)
	for _, v := range new {
		newDict[v] = true
	}
	oldDict := make(map[string]bool)
	for _, v := range old {
		oldDict[v] = true
	}

	if old == nil {
		// First run of apply
		for _, v := range new {
			// Add values from new, retaining existing live values
			if !liveDict[v] {
				updated = true
				*live = append(*live, v)
			}
		}
	} else {
		// Three way merge
		for _, v := range old {
			if !newDict[v] && liveDict[v] {
				// Removed from new
				updated = true
				tmp := []string{}
				for _, lv := range *live {
					if lv != v {
						tmp = append(tmp, lv)
					}
				}
				*live = tmp
			}
		}
		for _, v := range new {
			if !oldDict[v] && !liveDict[v] {
				// Added in new
				updated = true
				*live = append(*live, v)
			}
		}
	}

	return updated
}

// mergeSidecars merges sidecar JSON documents keyed by sidecar NAME, with
// mergeMap's three way semantics. The whole-document mergeSlice would keep an
// independently edited live document alongside its changed replacement from
// the new config - two entries with the same name, which ParseSidecarSpecs
// rejects on the next reload. Live declaration order (the start order) is
// preserved; documents added by new append in their declared order.
func mergeSidecars(old, new []string, live *[]string, clobber bool) (bool, error) {
	return mergeNamedDocs(old, new, live, clobber, func(doc string) (string, error) {
		spec, err := types.ParseSidecarSpec(doc)
		if err != nil {
			return "", err
		}
		return spec.Name, nil
	})
}

// mergeJobs is mergeSidecars for job JSON documents
func mergeJobs(old, new []string, live *[]string, clobber bool) (bool, error) {
	return mergeNamedDocs(old, new, live, clobber, func(doc string) (string, error) {
		spec, err := types.ParseJobSpec(doc)
		if err != nil {
			return "", err
		}
		return spec.Name, nil
	})
}

// mergeNamedDocs merges JSON documents keyed by the name nameOf extracts,
// with mergeMap's three way semantics
func mergeNamedDocs(old, new []string, live *[]string, clobber bool, nameOf func(string) (string, error)) (bool, error) {
	if clobber {
		// nil and empty are the same absent value (see mergeSlice)
		if len(*live) == 0 && len(new) == 0 || reflect.DeepEqual(*live, new) {
			return false, nil
		}
		*live = append([]string{}, new...)
		return true, nil
	}

	byName := func(docs []string) (map[string]string, []string, error) {
		m := make(map[string]string, len(docs))
		order := make([]string, 0, len(docs))
		for _, doc := range docs {
			name, err := nameOf(doc)
			if err != nil {
				return nil, nil, err
			}
			m[name] = doc
			order = append(order, name)
		}
		return m, order, nil
	}
	liveMap, liveOrder, err := byName(*live)
	if err != nil {
		return false, err
	}
	newMap, newOrder, err := byName(new)
	if err != nil {
		return false, err
	}
	oldMap, _, err := byName(old)
	if err != nil {
		return false, err
	}

	// Duplicate names persisted by an earlier merge collapse to the last
	// document (byName keeps the last), healing the stored list
	updated := len(liveMap) != len(liveOrder)
	set := func(name, doc string) {
		if liveMap[name] == doc {
			return
		}
		if _, present := liveMap[name]; !present {
			liveOrder = append(liveOrder, name)
		}
		liveMap[name] = doc
		updated = true
	}
	if old == nil {
		// First run of apply
		for _, name := range newOrder {
			set(name, newMap[name])
		}
	} else {
		// Three way merge
		for name, oldDoc := range oldMap {
			newDoc, inNew := newMap[name]
			if inNew && oldDoc != newDoc {
				// Changed from old to new
				set(name, newDoc)
			}
			if !inNew {
				// Removed from new
				if _, present := liveMap[name]; present {
					delete(liveMap, name)
					updated = true
				}
			}
		}
		for _, name := range newOrder {
			if _, inOld := oldMap[name]; !inOld {
				// Added in new
				set(name, newMap[name])
			}
		}
	}
	if !updated {
		return false, nil
	}
	merged := make([]string, 0, len(liveMap))
	emitted := map[string]bool{}
	for _, name := range liveOrder {
		if doc, present := liveMap[name]; present && !emitted[name] {
			emitted[name] = true
			merged = append(merged, doc)
		}
	}
	*live = merged
	return true, nil
}

func checkPropertyChanged(oldInfo *types.CreateAppRequest, fetchVal func(*types.CreateAppRequest) any, newVal, liveVal any, clobber bool) bool {
	if clobber || oldInfo == nil {
		return !reflect.DeepEqual(liveVal, newVal)
	}
	var oldVal = fetchVal(oldInfo)
	return !reflect.DeepEqual(oldVal, newVal) && !reflect.DeepEqual(liveVal, newVal)
}

type applyBuiltins struct {
	createAppBuiltin     *starlark.Builtin
	createBindingBuiltin *starlark.Builtin
	appDefs              []*starlarkstruct.Struct
	bindingDefs          []*starlarkstruct.Struct
}

func (s *Server) builtinsForApply(applyDev bool) (*applyBuiltins, error) {
	collector := &applyBuiltins{
		appDefs:     make([]*starlarkstruct.Struct, 0),
		bindingDefs: make([]*starlarkstruct.Struct, 0),
	}

	createAppDefBuiltin := func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var path, source starlark.String
		var dev, verify starlark.Bool
		var params = starlark.NewDict(0)
		var auth, gitAuth, gitBranch, gitCommit, appSpec, stageAt starlark.String
		var appConfig = starlark.NewDict(0)
		var containerOpts = starlark.NewDict(0)
		var containerArgs = starlark.NewDict(0)
		var containerVols = &starlark.List{}
		var sidecars = &starlark.List{}
		var jobs = &starlark.List{}
		var bindings = &starlark.List{}
		var mcp starlark.Value = starlark.None

		if err := starlark.UnpackArgs(APP, args, kwargs, "path", &path, "source", &source, "dev?", &dev,
			"auth?", &auth, "git_auth?", &gitAuth, "git_branch?", &gitBranch, "git_commit?", &gitCommit,
			"params?", &params, "spec?", &appSpec, "stage_at?", &stageAt, "app_config", &appConfig,
			"container_opts?", &containerOpts, "container_args?", &containerArgs, "container_vols?", &containerVols,
			"sidecars?", &sidecars, "bindings?", &bindings, "verify?", &verify, "jobs?", &jobs, "mcp?", &mcp,
		); err != nil {
			return nil, err
		}

		fields := starlark.StringDict{
			"path":           path,
			"source":         source,
			"dev":            cmp.Or(dev, starlark.Bool(applyDev)),
			"auth":           auth,
			"git_auth":       gitAuth,
			"git_branch":     gitBranch,
			"git_commit":     gitCommit,
			"params":         params,
			"spec":           appSpec,
			"stage_at":       stageAt,
			"app_config":     appConfig,
			"container_opts": containerOpts,
			"container_args": containerArgs,
			"container_vols": containerVols,
			"sidecars":       sidecars,
			"jobs":           jobs,
			"bindings":       bindings,
			"verify":         verify,
			"mcp":            mcp,
		}

		appStruct := starlarkstruct.FromStringDict(starlark.String(APP), fields)
		collector.appDefs = append(collector.appDefs, appStruct)
		return appStruct, nil
	}

	createBindingDefBuiltin := func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var path, source starlark.String
		var config = starlark.NewDict(0)
		var grants = &starlark.List{}

		if err := starlark.UnpackArgs(BINDING, args, kwargs, "path", &path, "source", &source, "grants?", &grants, "config?", &config); err != nil {
			return nil, err
		}

		fields := starlark.StringDict{
			"path":   path,
			"source": source,
			"grants": grants,
			"config": config,
		}

		bindingStruct := starlarkstruct.FromStringDict(starlark.String(BINDING), fields)
		collector.bindingDefs = append(collector.bindingDefs, bindingStruct)
		return bindingStruct, nil
	}

	collector.createAppBuiltin = starlark.NewBuiltin(APP, createAppDefBuiltin)
	collector.createBindingBuiltin = starlark.NewBuiltin(BINDING, createBindingDefBuiltin)
	return collector, nil
}

func bindingDefToApplyInfo(bindingDef *starlarkstruct.Struct) (*types.CreateBindingRequest, error) {
	path, err := apptype.GetStringAttr(bindingDef, "path")
	if err != nil {
		return nil, err
	}

	source, err := apptype.GetStringAttr(bindingDef, "source")
	if err != nil {
		return nil, err
	}

	grants, err := apptype.GetListStringAttr(bindingDef, "grants", true)
	if err != nil {
		return nil, err
	}

	config, err := apptype.GetDictAttr(bindingDef, "config", true)
	if err != nil {
		return nil, err
	}
	configStr, err := convertToStringMap(config)
	if err != nil {
		return nil, err
	}

	return &types.CreateBindingRequest{
		Path:   path,
		Source: source,
		Grants: grants,
		Config: configStr,
	}, nil
}

// ApplyDelete is the counterpart of Apply for removal: it deletes the apps and
// bindings declared in the given apply file that match the glob and currently
// exist. Any matching resource is deleted regardless of how it was created
// (the file plus glob is an explicit statement of intent); declared resources
// that do not exist are skipped and reported. All deletes run in one
// transaction, apps before bindings (an app's auto bindings may derive from a
// declared base binding) and derived bindings before their base: any failure,
// like a declared base binding with derived bindings outside the file, rolls
// the whole command back. The deleted apps' runtime assets are removed after
// the commit, like an imperative app delete.
// ref is the apply file's revision.
func (s *Server) ApplyDelete(ctx context.Context, applyPath, appPathGlob string, dryRun bool,
	ref GitRef) (*types.ApplyDeleteResponse, error) {
	// Before the checkout, which uses the server's git credentials, see Apply
	if err := s.enforceHoldsAppPermSomewhere(ctx, types.PermissionDelete,
		types.PermissionBindingDelete); err != nil {
		return nil, err
	}
	repoCache, err := NewRepoCache(s)
	if err != nil {
		return nil, err
	}
	defer repoCache.Cleanup()

	if system.IsGit(applyPath) {
		ref.Branch = cmp.Or(ref.Branch, "main")
	} else {
		ref.Branch = ""
	}
	// The checkout runs before the transaction is opened, so no git network
	// operations happen while the transaction below is held
	_, dir, file, _, err := s.checkoutApplySource(ctx, applyPath,
		ApplyOptions{Source: ref, Reload: types.AppReloadOptionUpdated}, repoCache)
	if err != nil {
		return nil, err
	}

	sourceFS, err := appfs.NewSourceFs(s.Logger, dir, appfs.NewDiskReadFS(s.Logger, dir, nil), false)
	if err != nil {
		return nil, err
	}
	defer sourceFS.Close() //nolint:errcheck

	applyConfig, _, bindingList, err := s.loadApplyConfigs(sourceFS, file, applyPath, ref.Branch, false)
	if err != nil {
		return nil, err
	}

	allApps, err := s.apps.GetAllAppsInfo()
	if err != nil {
		return nil, err
	}
	allAppsMap := make(map[types.AppPathDomain]types.AppInfo)
	for _, appInfo := range allApps {
		allAppsMap[appInfo.AppPathDomain] = appInfo
	}

	deleteApps := make([]types.AppInfo, 0)
	missingApps := make([]types.AppPathDomain, 0)
	for appPathDomain := range applyConfig {
		match, err := rbac.MatchGlob(appPathGlob, appPathDomain)
		if err != nil {
			return nil, err
		}
		if !match {
			continue
		}
		if appInfo, ok := allAppsMap[appPathDomain]; ok {
			deleteApps = append(deleteApps, appInfo)
		} else {
			missingApps = append(missingApps, appPathDomain)
		}
	}
	slices.SortFunc(deleteApps, func(a, b types.AppInfo) int {
		return cmp.Compare(a.String(), b.String())
	})
	slices.SortFunc(missingApps, func(a, b types.AppPathDomain) int {
		return cmp.Compare(a.String(), b.String())
	})

	tx, err := s.db.BeginTransaction(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck

	accounts := s.newBindingAccountManager(dryRun)
	cleanupCtx, cancel := bindingCleanupContext(ctx)
	defer cancel()
	defer accounts.closeServices(cleanupCtx)

	// The invoker needs delete authority on every resource being deleted
	deletedAutoBindings, deletedAppIds, err := s.deleteAppsTx(ctx, tx, accounts, deleteApps)
	if err != nil {
		return nil, err
	}
	deletedApps := make([]types.AppPathDomain, 0, len(deleteApps))
	for _, appInfo := range deleteApps {
		s.Info().Msgf("Declarative delete of app %s", appInfo.AppPathDomain)
		deletedApps = append(deletedApps, appInfo.AppPathDomain)
	}

	// The app deletes above already removed their auto bindings; list after so
	// existence reflects this transaction's state
	allBindings, err := s.db.ListBindings(ctx, tx, "")
	if err != nil {
		return nil, err
	}
	allBindingsMap := make(map[string]*types.Binding)
	for _, binding := range allBindings {
		allBindingsMap[binding.Path] = binding
	}
	deleteBindings := make([]*types.Binding, 0)
	missingBindings := make([]string, 0)
	for _, bindingPath := range bindingList {
		match, err := rbac.MatchGlob(appPathGlob, types.AppPathDomain{Path: bindingPath})
		if err != nil {
			return nil, err
		}
		if !match {
			continue
		}
		if binding, ok := allBindingsMap[bindingPath]; ok {
			deleteBindings = append(deleteBindings, binding)
		} else {
			missingBindings = append(missingBindings, bindingPath)
		}
	}
	// Derived bindings are deleted before base bindings so a base declared in
	// the same file deletes cleanly; a declared base with a derived binding
	// outside the file still fails (delete the derived binding first)
	slices.SortStableFunc(deleteBindings, func(a, b *types.Binding) int {
		aDerived := strings.HasPrefix(a.Source, "/")
		bDerived := strings.HasPrefix(b.Source, "/")
		if aDerived == bDerived {
			return 0
		}
		if aDerived {
			return -1
		}
		return 1
	})
	deletedBindings := make([]string, 0, len(deleteBindings))
	for _, binding := range deleteBindings {
		s.Info().Msgf("Declarative delete of binding %s", binding.Path)
		if err := s.deleteBindingTx(ctx, tx, accounts, binding.Path); err != nil {
			return nil, err
		}
		deletedBindings = append(deletedBindings, binding.Path)
	}

	ret := &types.ApplyDeleteResponse{
		DryRun:          dryRun,
		DeletedApps:     deletedApps,
		DeletedBindings: deletedBindings,
		MissingApps:     missingApps,
		MissingBindings: missingBindings,
	}
	if dryRun {
		return ret, nil
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	if deletedAutoBindings || len(deletedBindings) > 0 {
		s.approvalCacheGen.Add(1)
	}

	// Remove from the in memory app cache
	for _, appPathDomain := range deletedApps {
		if err := s.apps.ClearLinkedApps(appPathDomain); err != nil {
			return nil, fmt.Errorf("error deleting app: %s", err)
		}
	}

	// The metadata is deleted; only the cleanup of the backend objects and
	// runtime assets can fail here, which is reported along with the result
	var cleanupErrs []error
	// Containers go first: a running app can hold database sessions open, and
	// the schema drop of its binding would wait behind their locks until the
	// cleanup context expires (see DeleteApps)
	if err := s.removeAppRuntimeResources(cleanupCtx, deletedAppIds); err != nil {
		cleanupErrs = append(cleanupErrs, err)
	}
	if err := accounts.finalizeDeletes(cleanupCtx); err != nil {
		cleanupErrs = append(cleanupErrs, err)
	}
	if len(cleanupErrs) > 0 {
		return ret, errors.Join(cleanupErrs...)
	}
	return ret, nil
}

// enforceApplyAppPerms enforces the app side of a declarative apply: app:apply
// on every affected app path, including apps the plan would create (no owner
// yet), plus app:approve with approve and app:promote with promote. Called
// before the pre-pass, which runs the apps' before_deploy jobs, and again
// inside the transaction
func (s *Server) enforceApplyAppPerms(ctx context.Context, appPaths []types.AppPathDomain,
	allAppsMap map[types.AppPathDomain]types.AppInfo, opts DeployOptions) error {
	if !s.rbacManager.APIEnforced(ctx) {
		return nil
	}
	for _, appPath := range appPaths {
		owner := ""
		if appInfo, ok := allAppsMap[appPath]; ok {
			appPath = mainAppPathDomain(appInfo.AppPathDomain, appInfo.MainApp, appInfo.LinkedAppPath)
			owner = appInfo.UserID
		}
		if err := s.enforceAppPerm(ctx, types.PermissionApply, appPath, owner); err != nil {
			return err
		}
		if opts.Approve {
			if err := s.enforceAppPerm(ctx, types.PermissionApprove, appPath, owner); err != nil {
				return err
			}
		}
		if opts.Promote {
			if err := s.enforceAppPerm(ctx, types.PermissionPromote, appPath, owner); err != nil {
				return err
			}
		}
	}
	return nil
}

// prepareApplyDeploys runs the pre-transaction pass of an apply, in app path
// order: prepareCreate for the apps not yet created, and prepareDeploy for
// the existing apps the apply will reload: every matched app with
// reload=matched, and the apps whose declaration changed with reload=updated.
// The caller's app permissions are enforced first. The results are returned
// for the transaction, on error as well (partial): the caller owns them (see
// deployPreps.finish) and releases them after the deploy scope's rollback
func (s *Server) prepareApplyDeploys(ctx context.Context, applyConfig map[types.AppPathDomain]*types.CreateAppRequest,
	filteredApps []types.AppPathDomain, opts ApplyOptions, repoCache *RepoCache) (deployPreps, error) {
	// The pass loads and runs code from the declared apps (their
	// before_deploy jobs, approved in memory with approve), so the caller's
	// authority over every affected app is checked first
	allApps, err := s.apps.GetAllAppsInfo()
	if err != nil {
		return nil, err
	}
	allAppsMap := make(map[types.AppPathDomain]types.AppInfo, len(allApps))
	for _, appInfo := range allApps {
		allAppsMap[appInfo.AppPathDomain] = appInfo
	}
	if err := s.enforceApplyAppPerms(ctx, filteredApps, allAppsMap, opts.DeployOptions); err != nil {
		return nil, err
	}

	preps := deployPreps{}
	sorted := append([]types.AppPathDomain{}, filteredApps...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].String() < sorted[j].String() })
	for _, appPathDomain := range sorted {
		entry, err := s.db.GetAppEntry(ctx, appPathDomain)
		if err != nil {
			// A new app. The apply create runs under the apply context marker
			// (see Apply); the pre-pass app object needs no apply info
			applyInfo := applyConfig[appPathDomain]
			if opts.IsDev {
				applyInfo.IsDev = true // Override the dev status from the apply command cli, as the create does
			}
			prep, err := s.prepareCreate(context.WithValue(ctx, types.APPLY_PREPARE, "true"), appPathDomain.String(),
				DeployOptions{Approve: opts.Approve, Verify: opts.Verify || applyInfo.Verify}, applyInfo, repoCache)
			if prep != nil {
				preps[appPathDomain] = prep
			}
			if err != nil {
				return preps, err
			}
			continue
		}
		if opts.Reload == types.AppReloadOptionNone || entry.IsDev {
			continue
		}
		newInfo := applyConfig[appPathDomain]
		if opts.Reload == types.AppReloadOptionUpdated {
			// reload=updated reloads only apps whose declaration changed; an
			// unchanged stored apply info means no reload, so no gate
			stageEntry, err := s.getStageAppNoTx(ctx, entry)
			if err != nil {
				return preps, err
			}
			newInfoBytes, err := json.Marshal(newInfo)
			if err != nil {
				return preps, err
			}
			if len(stageEntry.Metadata.VersionMetadata.ApplyInfo) > 0 && bytes.Equal(stageEntry.Metadata.VersionMetadata.ApplyInfo, newInfoBytes) {
				continue
			}
		}
		appOpts := opts.DeployOptions
		appOpts.Verify = opts.Verify || newInfo.Verify
		prep, err := s.prepareDeploy(ctx, appPathDomain, appOpts, createRequestGitRef(newInfo), repoCache, "apply")
		if err != nil {
			return preps, err
		}
		if prep != nil {
			preps[appPathDomain] = prep
		}
	}
	return preps, nil
}
