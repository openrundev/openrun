// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	apppkg "github.com/openrundev/openrun/internal/app"
	"github.com/openrundev/openrun/internal/container"
	"github.com/openrundev/openrun/internal/metadata"
	"github.com/openrundev/openrun/internal/system"
	"github.com/openrundev/openrun/internal/types"
)

// claimAppForSync records the running sync entry as the one that last applied
// to appEntry (the stage or dev entry) when the sync skipped it as unchanged.
// A sync deleted and scheduled again finds its apps up to date, so without
// this the apps kept the deleted entry's id and the console listed them as
// unmanaged until something changed (#111). The metadata is written only when
// the id differs, once per app after a replacement; a run outside a sync
// leaves the id alone, as the reload and update paths do. Returns whether the
// entry was written: the caller must then clear the app from the in-memory
// caches on commit (through CompleteTransaction, like a reloaded app), else
// the cached app info keeps the old id and the console lists the app as
// unmanaged until a server reload (#115)
func (s *Server) claimAppForSync(ctx context.Context, tx types.Transaction, appEntry *types.AppEntry) (bool, error) {
	syncId := system.GetContextValue(ctx, types.SYNC_ID)
	if syncId == "" || appEntry.Metadata.AppliedSyncId == syncId {
		return false, nil
	}
	appEntry.Metadata.AppliedSyncId = syncId
	if err := s.db.UpdateAppMetadata(ctx, tx, appEntry); err != nil {
		return false, err
	}
	return true, nil
}

// ReloadApp reloads one app's code on the caller's transaction: the new
// source is loaded as a new version of the stage (or dev) instance, which is
// audited and reloaded with its container, and promoted to prod when asked.
// prep, from prepareDeploy, holds the source already hashed and compressed by
// the pre-pass, leaving only the inserts for the transaction; nil loads it here.
// Reads all the opts flags; ref selects the revision (empty fields keep the
// app's recorded branch and git auth)
func (s *Server) ReloadApp(ctx context.Context, tx types.Transaction, appEntry *types.AppEntry, stageAppEntry *types.AppEntry,
	opts DeployOptions, ref GitRef, repoCache *RepoCache, prep *appPrep) (*types.AppReloadResult, error) {
	opts.Verify = opts.Verify && !opts.DryRun
	prodAppEntry := appEntry
	var err error
	if !appEntry.IsDev {
		if stageAppEntry != nil {
			appEntry = stageAppEntry
		} else {
			appEntry, err = s.getStageApp(ctx, tx, appEntry)
			if err != nil {
				return nil, err
			}
		}
	}

	var reloaded bool
	if reloaded, err = s.loadAppCode(ctx, tx, appEntry, ref, repoCache, opts.ForceReload, prep); err != nil {
		return nil, err
	}
	if !reloaded {
		claimed, err := s.claimAppForSync(ctx, tx, appEntry)
		if err != nil {
			return nil, err
		}
		ret := &types.AppReloadResult{
			DryRun:         opts.DryRun,
			ApproveResult:  nil,
			ReloadResults:  []types.AppPathDomain{},
			PromoteResults: []types.AppPathDomain{},
			SkippedResults: []types.AppPathDomain{appEntry.AppPathDomain()},
			ClaimedResults: []types.AppPathDomain{},
		}
		if claimed {
			ret.ClaimedResults = append(ret.ClaimedResults, appEntry.AppPathDomain())
		}
		return ret, nil
	}

	// Track which sync entry last applied to this app. Imperative commands do
	// not reset the sync id. The prod app picks this up on promote.
	if syncId := system.GetContextValue(ctx, types.SYNC_ID); syncId != "" {
		appEntry.Metadata.AppliedSyncId = syncId
	}

	// Persist the metadata so that any git info is saved
	if err := s.db.UpdateAppMetadata(ctx, tx, appEntry); err != nil {
		return nil, err
	}
	if err := s.db.UpdateAppSettings(ctx, tx, appEntry); err != nil {
		return nil, err
	}

	return withTemporaryApp(s, ctx, appEntry, tx, func(app *apppkg.App) (*types.AppReloadResult, error) {

		auditResult, err := app.Audit()
		if err != nil {
			return nil, fmt.Errorf("error auditing app %s: %w", appEntry, err)
		}

		var approvalResult *types.ApproveResult
		if auditResult.NeedsApproval && !opts.Approve {
			return nil, fmt.Errorf("app %s needs approval", appEntry)
		}
		if opts.Approve {
			s.approveAuditResult(app, auditResult)
			if err := s.db.UpdateAppMetadata(ctx, tx, app.AppEntry); err != nil {
				return nil, err
			}
		}
		// The audit result is returned when the approval recorded a change, and
		// when the app declares secret access it does not have (so the CLI can
		// say so); unchanged, server config covered apps are left out to
		// reduce the noise
		if auditResult.Approved && auditResult.Changed || !auditResult.Approved && len(auditResult.UngrantedSecrets) > 0 {
			approvalResult = auditResult
		}
		reloadResults := make([]types.AppPathDomain, 0)
		promoteResults := make([]types.AppPathDomain, 0)
		if err := s.reloadInstanceOpts(ctx, app, opts.DryRun, instanceReloadOptions(appEntry, opts.Verify, prep)); err != nil {
			return nil, err
		}
		// Persist name in metadata
		if err := s.db.UpdateAppMetadata(ctx, tx, appEntry); err != nil {
			return nil, err
		}

		reloadResults = append(reloadResults, appEntry.AppPathDomain())
		if opts.Promote && !appEntry.IsDev {
			if err = s.promoteApp(ctx, tx, appEntry, prodAppEntry); err != nil {
				return nil, err
			}
			promoteResults = append(promoteResults, appEntry.AppPathDomain())
			_, err = withTemporaryApp(s, ctx, prodAppEntry, tx, func(prodApp *apppkg.App) (bool, error) {
				return false, s.reloadInstance(ctx, prodApp, opts.DryRun, opts.Verify)
			})
			if err != nil {
				return nil, err
			}

			// Persist name in metadata
			if err := s.db.UpdateAppMetadata(ctx, tx, prodAppEntry); err != nil {
				return nil, err
			}
			reloadResults = append(reloadResults, prodAppEntry.AppPathDomain())
		}

		ret := &types.AppReloadResult{
			DryRun:         opts.DryRun,
			ApproveResult:  approvalResult,
			ReloadResults:  reloadResults,
			PromoteResults: promoteResults,
			SkippedResults: []types.AppPathDomain{},
		}
		return ret, nil
	})
}

// reloadInstance reloads an app instance with its container, the traffic
// switch to the new version, verifying the new version first when asked. A
// verify failure reports whether the cluster changes were rolled back. When
// the deploy pre-pass prepared the version (prepareInstance), the container
// is found running and reused, so no container work runs here
func (s *Server) reloadInstance(ctx context.Context, application *apppkg.App, dryRun, verify bool) error {
	return s.reloadInstanceOpts(ctx, application, dryRun, apppkg.ReloadOptions{ReloadContainer: true, Verify: verify})
}

// instanceReloadOptions returns the options of an instance's in-transaction
// reload: a prod instance reloads with its container (found running and
// reused when the pre-pass prepared it); a dev instance whose container the
// pre-pass built and started skips the container, a dev reload has no reuse
func instanceReloadOptions(entry *types.AppEntry, verify bool, prep *appPrep) apppkg.ReloadOptions {
	opts := apppkg.ReloadOptions{ReloadContainer: true, Verify: verify}
	if entry.IsDev && prep != nil && prep.devPrepared {
		opts.SkipContainer = true
	}
	return opts
}

// prepareInstance is the deploy pre-pass counterpart of reloadInstance, run on
// the pre-pass app object before the operation's transaction opens: the
// image is built if missing and the new version's container is started and
// health checked, registered on the operation's deploy transaction for
// rollback. Needs the deploy scope in ctx
func (s *Server) prepareInstance(ctx context.Context, application *apppkg.App, verify bool) error {
	return s.reloadInstanceOpts(ctx, application, false, apppkg.ReloadOptions{ReloadContainer: true, Verify: verify, Prepare: true})
}

func (s *Server) reloadInstanceOpts(ctx context.Context, application *apppkg.App, dryRun bool, opts apppkg.ReloadOptions) error {
	start := time.Now()
	reloaded, err := application.Reload(ctx, true, true, types.DryRun(dryRun), opts)
	// A reload which did nothing (a newer one has loaded the source) is not
	// recorded: the result of that newer reload stays
	if !dryRun && (reloaded || err != nil) && (!opts.Prepare || err != nil) {
		// A prepare pass is followed by the reload itself, which is the one
		// recorded, unless the prepare fails and ends the operation
		application.RecordReload(apppkg.ReloadTriggerManual, start, err) // dev apps: shown by dev status
	}
	if err == nil {
		return nil
	}
	verify := opts.Verify
	if verify {
		if container.ClusterRollbackClean(err) {
			return fmt.Errorf("verify failed for app %s: %w. All changes have been reverted", application.AppPathDomain(), err)
		}
		return fmt.Errorf("verify failed for app %s: %w", application.AppPathDomain(), err)
	}
	return fmt.Errorf("error reloading app %s: %w", application.AppEntry, err)
}

// ReloadApps reloads the code of the apps matching the glob from their
// source, landing in staging (promoted to prod with opts.Promote). Reads all
// the opts flags; ref overrides the apps' recorded branch/commit/git auth
func (s *Server) ReloadApps(ctx context.Context, appPathGlob string, opts DeployOptions,
	ref GitRef) (_ *types.AppReloadResponse, retErr error) {
	opts.Verify = opts.Verify && !opts.DryRun
	filteredApps, err := s.FilterApps(appPathGlob, false)
	if err != nil {
		return nil, types.CreateRequestError(err.Error(), http.StatusBadRequest)
	}

	if err := s.enforceAppPermInfos(ctx, types.PermissionReload, filteredApps); err != nil {
		return nil, err
	}
	if opts.Approve {
		// An approving reload approves plugin permissions, needs app:approve
		// on every matched app
		if err := s.enforceAppPermInfos(ctx, types.PermissionApprove, filteredApps); err != nil {
			return nil, err
		}
	}
	if opts.Promote {
		// A reload with promote pushes staging to prod, which needs app:promote
		if err := s.enforceAppPermInfos(ctx, types.PermissionPromote, filteredApps); err != nil {
			return nil, err
		}
	}

	// The repo cache is shared between the image pre-build pass and the main
	// reload loop, so each git repo is checked out only once.
	repoCache, err := NewRepoCache(s)
	if err != nil {
		return nil, err
	}
	defer repoCache.Cleanup()

	// Warm the git cache before any transaction is opened, so neither the
	// pre-build pass nor the main reload loop runs network git operations
	// while holding a database transaction
	appPaths := make([]types.AppPathDomain, 0, len(filteredApps))
	for _, appInfo := range filteredApps {
		appPaths = append(appPaths, appInfo.AppPathDomain)
	}
	s.prefetchAppSources(ctx, appPaths, ref, repoCache, opts.ForceReload)

	// Pre-transaction pass: the new code is checked out, hashed and
	// compressed, its image built, the before_deploy jobs run against the
	// stage instance (and, with promote, the prod instance), and the new
	// version's containers started and health checked. The transaction then
	// finds the image and the running containers and reuses them, so it
	// holds only the metadata writes. A gate or health failure ends the
	// reload before anything is written. Skipped on a dry run: gates and
	// container starts have real side effects
	// Operation-level cluster rollback: if any app fails after earlier apps
	// already deployed (in the pre-pass below or in-place in the transaction),
	// roll those earlier changes back too, so the cluster matches the
	// rolled-back DB transaction. Opened before the pre-pass, whose
	// containers register on it, and before the transaction, so the rollback
	// of the transaction runs before the cluster rollback
	ctx, deployScope := s.beginDeployScope(ctx, true, opts.DryRun)
	defer func() { retErr = deployScope.finish(ctx, retErr) }()

	var preps deployPreps
	if !opts.DryRun {
		if preps, err = s.prepareDeploys(ctx, appPaths, opts, ref, repoCache, "reload"); err != nil {
			return nil, err
		}
	}

	tx, err := s.db.BeginTransaction(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck

	reloadResults := make([]types.AppPathDomain, 0, len(filteredApps))
	approveResults := make([]types.ApproveResult, 0, len(filteredApps))
	promoteResults := make([]types.AppPathDomain, 0, len(filteredApps))
	skippedResults := make([]types.AppPathDomain, 0, len(filteredApps))
	claimedResults := make([]types.AppPathDomain, 0, len(filteredApps))

	// Track the staging and prod apps
	for _, appInfo := range filteredApps {
		appEntry, err := s.GetAppEntry(ctx, tx, appInfo.AppPathDomain)
		if err != nil {
			return nil, err
		}
		stageAppEntry := appEntry
		if !appEntry.IsDev {
			stageAppEntry, err = s.getStageApp(ctx, tx, appEntry)
			if err != nil {
				return nil, err
			}
		}
		ret, err := s.ReloadApp(ctx, tx, appEntry, stageAppEntry, opts, ref, repoCache, preps[appInfo.AppPathDomain])
		if err != nil {
			return nil, err
		}

		reloadResults = append(reloadResults, ret.ReloadResults...)
		if ret.ApproveResult != nil {
			approveResults = append(approveResults, *ret.ApproveResult)
		}
		promoteResults = append(promoteResults, ret.PromoteResults...)
		skippedResults = append(skippedResults, ret.SkippedResults...)
		claimedResults = append(claimedResults, ret.ClaimedResults...)
	}

	// Commit the transaction if not dry run and update the in memory app store.
	// Claimed apps (skipped, but stamped with the sync id) are cleared too,
	// else the cached app info keeps the previous sync id (#115)
	updatedApps := make([]types.AppPathDomain, 0, len(reloadResults)+len(claimedResults))
	updatedApps = append(updatedApps, reloadResults...)
	updatedApps = append(updatedApps, claimedResults...)
	if err := s.CompleteTransaction(ctx, tx, updatedApps, opts.DryRun, "reload"); err != nil {
		return nil, err
	}
	if err := deployScope.commit(ctx); err != nil {
		return nil, err
	}

	ret := &types.AppReloadResponse{
		DryRun:         opts.DryRun,
		ReloadResults:  reloadResults,
		ApproveResults: approveResults,
		PromoteResults: promoteResults,
		SkippedResults: skippedResults,
	}

	return ret, nil
}

// appCodeUpToDate reports whether a reload of the app's code can be skipped:
// a git source already at the requested commit, or at the latest commit of
// the branch when no commit is requested. A disk source always reloads
func (s *Server) appCodeUpToDate(ctx context.Context, appEntry *types.AppEntry, ref GitRef,
	repoCache *RepoCache, forceReload bool) (bool, error) {
	if forceReload || !system.IsGit(appEntry.SourceUrl) {
		return false, nil
	}
	currentSha := appEntry.Metadata.VersionMetadata.GitCommit
	if currentSha == "" {
		return false, nil
	}
	commit := ref.Commit
	if currentSha == commit {
		// Commit is specified and matches the current version, skip reload
		s.Info().Msgf("App %s already at requested commit %s, skipping reload", appEntry.AppPathDomain(), currentSha)
		return true, nil
	}
	branch := checkoutBranch(ref.Branch, appEntry)
	gitAuth := cmp.Or(ref.GitAuth, appEntry.Metadata.GitAuthName)
	newSha, err := repoCache.GetSha(ctx, appEntry.SourceUrl, branch, gitAuth)
	if err != nil {
		return false, fmt.Errorf("error getting git commit sha for %s: %w", appEntry.SourceUrl, err)
	}
	if newSha == currentSha && (commit == "" || commit == currentSha) {
		// If no commit is specified, and the current version is the same as the latest commit, skip reload
		s.Debug().Msgf("App %s already at latest commit %s, skipping reload", appEntry.AppPathDomain(), newSha)
		return true, nil
	}
	return false, nil
}

// loadAppCode loads the app's current source into the database as a new
// version, unless the code is up to date (see appCodeUpToDate). Returns
// whether the code was loaded. prep is as for ReloadApp
func (s *Server) loadAppCode(ctx context.Context, tx types.Transaction, appEntry *types.AppEntry, ref GitRef,
	repoCache *RepoCache, forceReload bool, prep *appPrep) (bool, error) {
	s.Debug().Msgf("Reloading app code %v", appEntry)
	upToDate, err := s.appCodeUpToDate(ctx, appEntry, ref, repoCache, forceReload)
	if err != nil || upToDate {
		return false, err
	}
	if err := s.loadAppSource(ctx, tx, appEntry, ref, repoCache, prep); err != nil {
		return false, err
	}
	return true, nil
}

// StagedUpdate runs handler on the stage entry of each app matching the glob,
// as a new version, and promotes it with opts.Promote. Reads DryRun and
// Promote, and passes opts on to the handler. op names the operation for
// RBAC (stagedUpdatePerms) and audit
func (s *Server) StagedUpdate(ctx context.Context, appPathGlob string, opts DeployOptions, handler stagedUpdateHandler, op string) (_ *types.AppStagedUpdateResponse, retErr error) {
	if s.rbacManager.APIEnforced(ctx) {
		perm, ok := stagedUpdatePerms[op]
		if !ok {
			return nil, fmt.Errorf("no rbac permission mapped for staged update operation %s", op)
		}
		filteredApps, err := s.FilterApps(appPathGlob, false)
		if err != nil {
			return nil, types.CreateRequestError(err.Error(), http.StatusBadRequest)
		}
		if err := s.enforceAppPermInfos(ctx, perm, filteredApps); err != nil {
			return nil, err
		}
		if opts.Promote {
			// A staged update with promote pushes staging to prod, which needs app:promote
			if err := s.enforceAppPermInfos(ctx, types.PermissionPromote, filteredApps); err != nil {
				return nil, err
			}
		}
	}

	// Handlers that touch bindings (update-metadata with bindings) create binding
	// accounts through the scope's account manager (carried in ctx), so the
	// accounts are removed from the service if this transaction rolls back
	// (which happens first, the scope is opened before the transaction)
	ctx, deployScope := s.beginDeployScope(ctx, true, opts.DryRun)
	defer func() { retErr = deployScope.finish(ctx, retErr) }()

	tx, err := s.db.BeginTransaction(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck

	ctx, warnings := withDeployWarnings(ctx)
	result, entries, promoteResults, err := s.StagedUpdateAppsTx(ctx, tx, appPathGlob, opts, handler)
	if err != nil {
		return nil, err
	}

	ret := &types.AppStagedUpdateResponse{
		DryRun:              opts.DryRun,
		StagedUpdateResults: result,
		PromoteResults:      promoteResults,
		Warnings:            warnings.list,
	}

	if err := s.CompleteTransaction(ctx, tx, entries, opts.DryRun, op); err != nil {
		return nil, err
	}
	if err := deployScope.commit(ctx); err != nil {
		return nil, err
	}

	return ret, nil
}

// stagedUpdateHandler applies a staged update to one app entry (the stage
// entry for a prod app). The operation's own arguments are bound in the
// handler (see updateMetadataHandler); opts are the StagedUpdate options,
// the one source of the dry run flag
type stagedUpdateHandler func(ctx context.Context, tx types.Transaction, appEntry *types.AppEntry, opts DeployOptions) (any, types.AppPathDomain, error)

// StagedUpdateAppsTx runs handler on the apps matching the glob, on the
// caller's transaction. Reads opts.Promote; opts is passed on to the handler
func (s *Server) StagedUpdateAppsTx(ctx context.Context, tx types.Transaction, appPathGlob string, opts DeployOptions, handler stagedUpdateHandler) ([]any, []types.AppPathDomain, []types.AppPathDomain, error) {
	filteredApps, err := s.FilterApps(appPathGlob, false)
	if err != nil {
		return nil, nil, nil, err
	}

	results := make([]any, 0, len(filteredApps))
	entries := make([]types.AppPathDomain, 0, len(filteredApps))
	promoteResults := make([]types.AppPathDomain, 0, len(filteredApps))
	for _, appInfo := range filteredApps {
		appEntry, err := s.GetAppEntry(ctx, tx, appInfo.AppPathDomain)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("error getting prod app %s: %w", appInfo, err)
		}

		var prodAppEntry *types.AppEntry
		if !appEntry.IsDev {
			// For prod apps, update the staging app
			prodAppEntry = appEntry
			appEntry, err = s.getStageApp(ctx, tx, appEntry)
			if err != nil {
				return nil, nil, nil, err
			}

			stagingFileStore, err := metadata.NewFileStore(appEntry.Id, appEntry.Metadata.VersionMetadata.Version, s.db, tx)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("error initializing staging file store: %w", err)
			}
			err = stagingFileStore.IncrementAppVersion(ctx, tx, &appEntry.Metadata)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("error incrementing app version: %w", err)
			}
		}

		result, app, err := handler(ctx, tx, appEntry, opts)
		if err != nil {
			return nil, nil, nil, err
		}

		if err := s.db.UpdateAppMetadata(ctx, tx, appEntry); err != nil {
			return nil, nil, nil, err
		}

		if opts.Promote && prodAppEntry != nil {
			if err = s.promoteApp(ctx, tx, appEntry, prodAppEntry); err != nil {
				return nil, nil, nil, err
			}

			// prod app audit result is not added to results, since it will be same as the staging app
			entries = append(entries, prodAppEntry.AppPathDomain())
			promoteResults = append(promoteResults, prodAppEntry.AppPathDomain())
		}

		entries = append(entries, app)
		results = append(results, result)
	}

	return results, entries, promoteResults, nil
}

func (s *Server) auditHandler(ctx context.Context, tx types.Transaction, appEntry *types.AppEntry, _ DeployOptions) (any, types.AppPathDomain, error) {
	appPathDomain := appEntry.AppPathDomain()
	result, err := withTemporaryApp(s, ctx, appEntry, tx, func(app *apppkg.App) (any, error) {
		result, err := s.auditApp(ctx, tx, app, true)
		if err != nil {
			return nil, err
		}
		// Load the approved app (no container) so the app definition's jobs are
		// persisted on the metadata with the approval. A definition that does
		// not load keeps the lazy semantics of approve: the error surfaces on
		// the first request, and the jobs are persisted by the next reload
		if _, err := app.Reload(ctx, true, true, types.DryRunFalse, apppkg.ReloadOptions{SkipContainer: true}); err != nil {
			s.Warn().Err(err).Msgf("app %s did not load at approve; its jobs apply on the next reload", appEntry)
		}

		return result, nil
	})
	return result, appPathDomain, err
}

// ApproveApps approves the plugin and permission usage for apps matching the
// glob. With opts.DryRun, the pending permissions are returned without
// approving. Reads DryRun and Promote
func (s *Server) ApproveApps(ctx context.Context, appPathGlob string, opts DeployOptions) (*types.AppStagedUpdateResponse, error) {
	return s.StagedUpdate(ctx, appPathGlob, opts, s.auditHandler, "approve")
}

// UpdateAppParams updates a single param value for apps matching the glob.
// A value of "-" deletes the param. The change applies to staging and is
// promoted to prod with opts.Promote. Reads DryRun and Promote
func (s *Server) UpdateAppParams(ctx context.Context, appPathGlob string, opts DeployOptions, paramName, paramValue string) (*types.AppStagedUpdateResponse, error) {
	return s.StagedUpdate(ctx, appPathGlob, opts, s.updateParamHandler(paramName, paramValue), "update-param")
}

// ReplaceAppParams replaces all the param values for apps matching the glob.
// The change applies to staging and is promoted to prod with opts.Promote.
// Reads DryRun and Promote
func (s *Server) ReplaceAppParams(ctx context.Context, appPathGlob string, opts DeployOptions, params map[string]string) (*types.AppStagedUpdateResponse, error) {
	return s.StagedUpdate(ctx, appPathGlob, opts, s.replaceParamsHandler(params), "update-param")
}

// replaceParamsHandler returns the staged update handler replacing all the
// param values with params
func (s *Server) replaceParamsHandler(params map[string]string) stagedUpdateHandler {
	return func(ctx context.Context, tx types.Transaction, appEntry *types.AppEntry, opts DeployOptions) (any, types.AppPathDomain, error) {
		before := s.ungrantedSecretsOf(ctx, tx, appEntry)
		appEntry.Metadata.ParamValues = maps.Clone(params)
		s.refreshDefinitionState(ctx, tx, appEntry, opts.DryRun) // the app definition can read the params
		addDeployWarnings(ctx, s.secretAccessWarnings(ctx, tx, appEntry, slices.Collect(maps.Values(params)), before))
		appPathDomain := appEntry.AppPathDomain()
		return appPathDomain, appPathDomain, nil
	}
}

func (s *Server) PromoteApps(ctx context.Context, appPathGlob string, dryRun bool) (*types.AppPromoteResponse, error) {
	filteredApps, err := s.FilterApps(appPathGlob, false)
	if err != nil {
		return nil, types.CreateRequestError(err.Error(), http.StatusBadRequest)
	}

	if err := s.enforceAppPermInfos(ctx, types.PermissionPromote, filteredApps); err != nil {
		return nil, err
	}

	// The prod before_deploy jobs of every app run before the transaction
	// opens, from the stage code against the prod instance. The first
	// failure ends the promote with the change still staged
	gatedVersions := map[types.AppPathDomain]int{}
	if !dryRun {
		for _, appInfo := range filteredApps {
			if !strings.HasPrefix(string(appInfo.Id), types.ID_PREFIX_APP_PROD) {
				continue
			}
			version, err := s.preparePromote(ctx, appInfo.AppPathDomain)
			if err != nil {
				return nil, err
			}
			gatedVersions[appInfo.AppPathDomain] = version
		}
	}

	tx, err := s.db.BeginTransaction(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck

	result := make([]types.AppPathDomain, 0, len(filteredApps))
	for _, appInfo := range filteredApps {
		// FilterApps returns only main apps; skip anything that is not a prod app
		if !strings.HasPrefix(string(appInfo.Id), types.ID_PREFIX_APP_PROD) {
			continue
		}

		prodAppEntry, err := s.GetAppEntry(ctx, tx, appInfo.AppPathDomain)
		if err != nil {
			return nil, fmt.Errorf("error getting prod app %s: %w", appInfo, err)
		}
		if version, ok := gatedVersions[appInfo.AppPathDomain]; ok && version != prodAppEntry.Metadata.VersionMetadata.Version {
			return nil, fmt.Errorf("app %s changed while its before_deploy jobs ran, retry the promote", appInfo.AppPathDomain)
		}

		stagingApp, err := s.getStageApp(ctx, tx, prodAppEntry)
		if err != nil {
			return nil, err
		}

		if err = s.promoteApp(ctx, tx, stagingApp, prodAppEntry); err != nil {
			return nil, err
		}

		_, err = withTemporaryApp(s, ctx, prodAppEntry, tx, func(prodApp *apppkg.App) (bool, error) {
			_, err := prodApp.Reload(ctx, true, true, types.DryRun(dryRun), apppkg.ReloadOptions{ReloadContainer: false, Verify: false})
			return false, err
		})
		if err != nil {
			return nil, fmt.Errorf("error reloading prod app %s: %w", prodAppEntry, err)
		}
		result = append(result, appInfo.AppPathDomain)
	}

	if err = s.CompleteTransaction(ctx, tx, result, dryRun, "promote"); err != nil {
		return nil, err
	}

	return &types.AppPromoteResponse{
		DryRun:         dryRun,
		PromoteResults: result}, nil
}

func (s *Server) promoteApp(ctx context.Context, tx types.Transaction, stagingApp *types.AppEntry, prodApp *types.AppEntry) error {
	stagingFileStore, err := metadata.NewFileStore(stagingApp.Id, stagingApp.Metadata.VersionMetadata.Version, s.db, tx)
	if err != nil {
		return fmt.Errorf("error initializing staging file store: %w", err)
	}
	prodFileStore, err := metadata.NewFileStore(prodApp.Id, prodApp.Metadata.VersionMetadata.Version, s.db, tx)
	if err != nil {
		return fmt.Errorf("error initializing prod file store: %w", err)
	}
	prevVersion := prodApp.Metadata.VersionMetadata.Version
	newVersion := stagingApp.Metadata.VersionMetadata.Version

	existingProdVersion, _ := prodFileStore.GetAppVersion(ctx, tx, newVersion)
	prodApp.Metadata = stagingApp.Metadata
	if prevVersion != newVersion {
		prodApp.Metadata.VersionMetadata.PreviousVersion = prevVersion
		prodApp.Metadata.VersionMetadata.Version = newVersion // the prod app version after promote is the same as the staging app version
		// there might be some gaps in the prod app version numbers, but that is ok, the attempt is to have the version number in
		// sync with the staging app version number when a promote is done

		if existingProdVersion == nil {
			if err := stagingFileStore.PromoteApp(ctx, tx, prodApp.Id, &prodApp.Metadata); err != nil {
				return err
			}
		}
	}

	// Even if there is no version change, promotion is done to update other metadata settings like account links
	if err := s.db.UpdateAppMetadata(ctx, tx, prodApp); err != nil {
		return err
	}
	return nil
}

func (s *Server) UpdateAppSettings(ctx context.Context, appPathGlob string, dryRun bool, updateAppRequest types.UpdateAppRequest) (*types.AppUpdateSettingsResponse, error) {
	filteredApps, err := s.FilterApps(appPathGlob, false)
	if err != nil {
		return nil, types.CreateRequestError(err.Error(), http.StatusBadRequest)
	}

	if err := s.enforceAppPermInfos(ctx, types.PermissionUpdate, filteredApps); err != nil {
		return nil, err
	}

	tx, err := s.db.BeginTransaction(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck

	results := make([]types.AppPathDomain, 0, len(filteredApps))
	for _, appInfo := range filteredApps {
		_, err := s.GetAppEntry(ctx, tx, appInfo.AppPathDomain)
		if err != nil {
			return nil, fmt.Errorf("error getting prod app %s: %w", appInfo, err)
		}

		appResults, err := s.updateAppSettings(ctx, tx, appInfo.AppPathDomain, updateAppRequest)
		if err != nil {
			return nil, err
		}

		results = append(results, appResults...)
	}

	ret := &types.AppUpdateSettingsResponse{
		DryRun:        dryRun,
		UpdateResults: results,
	}

	if dryRun {
		return ret, nil
	}

	if err = tx.Commit(); err != nil {
		return nil, err
	}

	err = s.apps.ClearAppsAudit(ctx, results, "update_settings") // Delete instead of update to avoid having to initialize all the linked apps
	if err != nil {
		return nil, err
	}
	// Apps will get reloaded on the next request
	return ret, nil
}

func (s *Server) updateAppSettings(ctx context.Context, tx types.Transaction, appPathDomain types.AppPathDomain, updateAppRequest types.UpdateAppRequest) ([]types.AppPathDomain, error) {
	mainAppEntry, err := s.db.GetAppEntryTx(ctx, tx, appPathDomain)
	if err != nil {
		return nil, err
	}

	linkedApps, err := s.db.GetLinkedApps(ctx, tx, mainAppEntry.Id)
	if err != nil {
		return nil, err
	}

	linkedApps = append(linkedApps, mainAppEntry) // Include the main app

	ret := make([]types.AppPathDomain, 0, len(linkedApps))
	for _, linkedApp := range linkedApps {
		if updateAppRequest.StageWriteAccess != types.BoolValueUndefined {
			if updateAppRequest.StageWriteAccess == types.BoolValueTrue {
				linkedApp.Settings.StageWriteAccess = true
			} else {
				linkedApp.Settings.StageWriteAccess = false
			}
		}

		if updateAppRequest.PreviewWriteAccess != types.BoolValueUndefined {
			if updateAppRequest.PreviewWriteAccess == types.BoolValueTrue {
				linkedApp.Settings.PreviewWriteAccess = true
			} else {
				linkedApp.Settings.PreviewWriteAccess = false
			}
		}

		if err := s.db.UpdateAppSettings(ctx, tx, linkedApp); err != nil {
			return nil, err
		}

		ret = append(ret, linkedApp.AppPathDomain())
	}

	return ret, nil
}

// accountLinkHandler returns the staged update handler linking plugin to
// account ("-" removes the link)
func (s *Server) accountLinkHandler(plugin, account string) stagedUpdateHandler {
	return func(ctx context.Context, tx types.Transaction, appEntry *types.AppEntry, _ DeployOptions) (any, types.AppPathDomain, error) {
		if appEntry.Metadata.Accounts == nil {
			appEntry.Metadata.Accounts = []types.AccountLink{}
		}

		matchIndex := -1
		for i, accountLink := range appEntry.Metadata.Accounts {
			if accountLink.Plugin == plugin {
				// Update existing value
				accountLink.AccountName = account
				matchIndex = i
				break
			}
		}
		if matchIndex == -1 {
			// Add new value
			appEntry.Metadata.Accounts = append(appEntry.Metadata.Accounts, types.AccountLink{
				Plugin:      plugin,
				AccountName: account,
			})
		} else {
			if account == "-" {
				// Delete the entry
				appEntry.Metadata.Accounts = append(appEntry.Metadata.Accounts[:matchIndex], appEntry.Metadata.Accounts[matchIndex+1:]...)
			} else {
				// Update existing value
				appEntry.Metadata.Accounts[matchIndex].AccountName = account
			}
		}

		appPathDomain := appEntry.AppPathDomain()
		return appPathDomain, appPathDomain, nil
	}
}

// refreshDefinitionState works out again the state stored from the app
// definition (the actions, the audit settings, whether the implicit MCP
// endpoint is mounted: see AppMetadata.ClearDefinitionState) after an input
// of the definition (the params, the spec, the bindings) changed in
// appEntry, the stage or dev entry of a metadata update. The definition is
// loaded with the new values, no container is started. A request which is
// refused while the app is stopped is authenticated and audited from this
// state, the app is not loaded for it. When the definition does not load
// (the error surfaces on the next request or reload, as before), and for a
// dev app (it is loaded before a request is authenticated), the state is
// left unknown
func (s *Server) refreshDefinitionState(ctx context.Context, tx types.Transaction, appEntry *types.AppEntry, dryRun bool) {
	if dryRun {
		return // nothing is saved
	}
	appEntry.Metadata.ClearDefinitionState()
	if appEntry.IsDev {
		return
	}
	_, err := withTemporaryApp(s, ctx, appEntry, tx, func(app *apppkg.App) (any, error) {
		// The load writes the state on the metadata of appEntry
		_, err := app.Reload(ctx, true, true, types.DryRunFalse, apppkg.ReloadOptions{SkipContainer: true})
		return nil, err
	})
	if err != nil {
		appEntry.Metadata.ClearDefinitionState() // a failed load can have set part of it
		s.Warn().Err(err).Msgf("app %s did not load after the update; its stored definition state applies on the next reload", appEntry)
	}
}

// updateParamHandler returns the staged update handler setting one param
// value ("-" deletes the param)
func (s *Server) updateParamHandler(paramName, paramValue string) stagedUpdateHandler {
	// Normalized once here: the handler runs for every matched app
	paramValue = types.StripQuotes(strings.TrimSpace(paramValue))
	return func(ctx context.Context, tx types.Transaction, appEntry *types.AppEntry, opts DeployOptions) (any, types.AppPathDomain, error) {
		if appEntry.Metadata.ParamValues == nil {
			appEntry.Metadata.ParamValues = make(map[string]string)
		}

		before := s.ungrantedSecretsOf(ctx, tx, appEntry)
		if paramValue == "-" {
			// Delete the entry
			delete(appEntry.Metadata.ParamValues, paramName)
		} else {
			// Update existing value
			appEntry.Metadata.ParamValues[paramName] = paramValue
		}
		// The app definition can read the params
		s.refreshDefinitionState(ctx, tx, appEntry, opts.DryRun)
		// A value referencing secrets the app cannot resolve, or a param which
		// declares secret access (the secrets param of spec based apps), is
		// accepted (the app may be approved next), with a warning saying so
		addDeployWarnings(ctx, s.secretAccessWarnings(ctx, tx, appEntry, []string{paramValue}, before))

		appPathDomain := appEntry.AppPathDomain()
		return appPathDomain, appPathDomain, nil
	}
}

// updateMetadataHandler returns the staged update handler applying the
// metadata update request
func (s *Server) updateMetadataHandler(updateMetadata types.UpdateAppMetadataRequest) stagedUpdateHandler {
	return func(ctx context.Context, tx types.Transaction, appEntry *types.AppEntry, opts DeployOptions) (any, types.AppPathDomain, error) {
		definitionInputChanged := false
		if updateMetadata.Spec != types.StringValueUndefined {
			// The type is being updated
			var appFiles types.SpecFiles
			if updateMetadata.Spec != "-" {
				appFiles = s.GetAppSpec(types.AppSpec(updateMetadata.Spec))
				if appFiles == nil {
					return nil, appEntry.AppPathDomain(), fmt.Errorf("invalid app spec %s", updateMetadata.Spec)
				}
				appEntry.Metadata.Spec = types.AppSpec(updateMetadata.Spec)
			} else {
				appFiles = make(types.SpecFiles)
				appEntry.Metadata.Spec = types.AppSpec("")
			}

			appEntry.Metadata.SpecFiles = &appFiles
			definitionInputChanged = true // the spec files are part of the definition
		}

		if updateMetadata.ConfigType != "" && updateMetadata.ConfigType != types.AppMetadataConfigType(types.StringValueUndefined) {
			accounts := bindingEffectsFromContext(ctx)
			if accounts == nil {
				return nil, appEntry.AppPathDomain(), fmt.Errorf("internal error: no operation scope for metadata update")
			}
			err := s.updateAppMetadataConfig(ctx, tx, appEntry, updateMetadata.ConfigType, updateMetadata.ConfigEntries, opts.DryRun, accounts)
			if err != nil {
				return nil, appEntry.AppPathDomain(), err
			}
			if updateMetadata.ConfigType == types.AppMetadataBindings {
				definitionInputChanged = true
			}
			if updateMetadata.ConfigType == types.AppMetadataContainerArgs {
				// Build arg values referencing secrets the app cannot resolve
				// are accepted, with a warning saying so
				addDeployWarnings(ctx, s.secretAccessWarnings(ctx, tx, appEntry, updateMetadata.ConfigEntries, nil))
			}
		}

		// A spec change to static_disk or an app config change enabling
		// static_from_disk requires a local disk source to serve from
		if err := s.validateStaticFromDisk(appEntry); err != nil {
			return nil, appEntry.AppPathDomain(), err
		}
		if definitionInputChanged {
			s.refreshDefinitionState(ctx, tx, appEntry, opts.DryRun)
		}

		appPathDomain := appEntry.AppPathDomain()
		return appPathDomain, appPathDomain, nil
	}
}

// canonicalSidecars validates sidecar JSON documents and returns them in
// canonical form (the form stored in the app metadata).
func canonicalSidecars(entries []string) ([]string, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	specs, err := types.ParseSidecarSpecs(entries)
	if err != nil {
		return nil, err
	}
	ret := make([]string, 0, len(specs))
	for _, spec := range specs {
		ret = append(ret, spec.String())
	}
	return ret, nil
}

// canonicalJobs validates job JSON documents (including the image allow
// list) and returns them in canonical form
func (s *Server) canonicalJobs(entries []string) ([]string, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	specs, err := types.ParseJobSpecs(entries)
	if err != nil {
		return nil, err
	}
	ret := make([]string, 0, len(specs))
	for _, spec := range specs {
		ret = append(ret, spec.String())
	}
	if err := s.validateMetadataJobs(ret); err != nil {
		return nil, err
	}
	return ret, nil
}

// validateMetadataJobs checks the operator-set job documents: no run jobs
// (callables live in app.star) and foreign images on the allow list. The
// rules that need the loaded app (sidecar names, params) are checked at load
func (s *Server) validateMetadataJobs(entries []string) error {
	specs, err := types.ParseJobSpecs(entries)
	if err != nil {
		return err
	}
	for _, spec := range specs {
		if spec.IsRun() {
			return fmt.Errorf("job %s: run is only supported in app.star", spec.Name)
		}
		if spec.IsAppImage() {
			continue
		}
		allowed, err := types.JobImageAllowed(s.Config().Security.AllowedJobImages, spec.ImageRef())
		if err != nil {
			return err
		}
		if !allowed {
			return fmt.Errorf("job %s image %s is not allowed by the server config security.allowed_job_images", spec.Name, spec.ImageRef())
		}
	}
	return nil
}

// updateAppMetadataConfig updates the app metadata config.
func (s *Server) updateAppMetadataConfig(ctx context.Context, tx types.Transaction, appEntry *types.AppEntry, configType types.AppMetadataConfigType,
	configEntries []string, dryRun bool, accounts *bindingAccountManager) error {
	if len(configEntries) == 0 {
		return nil
	}
	value := configEntries[0]
	if configType == types.AppMetadataAuthnType || configType == types.AppMetadataGitAuthName {
		if len(configEntries) > 1 {
			return fmt.Errorf("expected only one value for %s, got %d", configType, len(configEntries))
		}
	}

	switch configType {
	case types.AppMetadataContainerVolumes:
		appEntry.Metadata.ContainerVolumes = configEntries
		return nil
	case types.AppMetadataSidecars:
		if len(configEntries) == 1 && configEntries[0] == "-" {
			// A single "-" clears all metadata sidecars
			appEntry.Metadata.Sidecars = nil
			return nil
		}
		sidecars, err := canonicalSidecars(configEntries)
		if err != nil {
			return err
		}
		appEntry.Metadata.Sidecars = sidecars
		return nil
	case types.AppMetadataJobs:
		if len(configEntries) == 1 && configEntries[0] == "-" {
			// A single "-" clears all metadata jobs
			appEntry.Metadata.Jobs = nil
			return nil
		}
		jobs, err := s.canonicalJobs(configEntries)
		if err != nil {
			return err
		}
		appEntry.Metadata.Jobs = jobs
		return nil
	case types.AppMetadataBindings:
		if len(configEntries) == 1 && configEntries[0] == "-" {
			// A single "-" clears all bindings (an empty entries list is a
			// no-op, see the top of this function)
			appEntry.Metadata.Bindings = []string{}
			return nil
		}
		resolvedBindings, err := s.resolveAppBindings(ctx, tx, autoBindingAppID(appEntry), configEntries,
			appEntry.Metadata.Bindings, dryRun, accounts)
		if err != nil {
			return err
		}
		appEntry.Metadata.Bindings = resolvedBindings
		return nil
	case types.AppMetadataAuthnType:
		if err := s.validateAppAuthnType(string(value)); err != nil {
			return err
		}
		appEntry.Metadata.AuthnType = types.AppAuthnType(value)
		return nil
	case types.AppMetadataGitAuthName:
		appEntry.Metadata.GitAuthName = string(value)
		return nil
	case types.AppMetadataMCP:
		if len(configEntries) > 1 {
			return fmt.Errorf("expected only one value for %s, got %d", configType, len(configEntries))
		}
		// "-" clears; otherwise any ParseMCPValue form (true, /path, JSON); the
		// CLI expands @file before sending
		mcpConfig, err := s.parseAppMCPConfig(value)
		if err != nil {
			return err
		}
		if err := s.validateAppMCPResource(appEntry.Path, appEntry.Domain, mcpConfig); err != nil {
			return err
		}
		appEntry.Metadata.MCP = mcpConfig
		return nil
	}

	for _, entry := range configEntries {
		key, value, ok := strings.Cut(entry, "=")
		if !ok {
			return fmt.Errorf("invalid %s %s, need key=value", configType, entry)
		}

		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if configType != types.AppMetadataAppConfig {
			value = types.StripQuotes(value)
		}

		switch configType {
		case types.AppMetadataContainerOptions:
			if appEntry.Metadata.ContainerOptions == nil {
				appEntry.Metadata.ContainerOptions = make(map[string]string)
			}
			if value != "-" {
				appEntry.Metadata.ContainerOptions[key] = value
			} else {
				delete(appEntry.Metadata.ContainerOptions, key)
			}
		case types.AppMetadataContainerArgs:
			if appEntry.Metadata.ContainerArgs == nil {
				appEntry.Metadata.ContainerArgs = make(map[string]string)
			}
			if value != "-" {
				appEntry.Metadata.ContainerArgs[key] = value
			} else {
				delete(appEntry.Metadata.ContainerArgs, key)
			}
		case types.AppMetadataAppConfig:
			if appEntry.Metadata.AppConfig == nil {
				appEntry.Metadata.AppConfig = make(map[string]string)
			}
			if value != "-" {
				appEntry.Metadata.AppConfig[key] = value
			} else {
				delete(appEntry.Metadata.AppConfig, key)
			}
		default:
			return fmt.Errorf("invalid config type %s", configType)
		}
	}

	return nil
}
