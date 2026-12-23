// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"cmp"
	"context"
	"crypto/x509"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/go-git/go-git/v5/plumbing/transport"
	"github.com/openrundev/openrun/internal/app"
	"github.com/openrundev/openrun/internal/app/appfs"
	"github.com/openrundev/openrun/internal/bindings"
	"github.com/openrundev/openrun/internal/container"
	"github.com/openrundev/openrun/internal/devpush"
	"github.com/openrundev/openrun/internal/metadata"
	"github.com/openrundev/openrun/internal/rbac"
	"github.com/openrundev/openrun/internal/system"
	"github.com/openrundev/openrun/internal/types"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

func parseAppPath(inp string) (types.AppPathDomain, error) {
	domain := ""
	path := ""
	if strings.Contains(inp, ":") {
		split := strings.Split(inp, ":")
		if len(split) != 2 {
			return types.AppPathDomain{}, fmt.Errorf("invalid app path %s, expected one \":\"", inp)
		}
		domain = split[0]
		path = split[1]
	} else {
		path = inp
	}

	path = normalizePath(path)
	if path[0] != '/' {
		return types.AppPathDomain{}, fmt.Errorf("invalid app path %s, expected path to start with \"/\"", inp)
	}
	return types.AppPathDomain{Domain: domain, Path: path}, nil
}

func normalizePath(inp string) string {
	// remove trailing slash
	inp = strings.TrimRight(inp, "/")
	if len(inp) == 0 {
		return "/"
	}
	return inp
}

func newAppID(isDev bool) (types.AppId, error) {
	prefix := types.ID_PREFIX_APP_PROD
	if isDev {
		prefix = types.ID_PREFIX_APP_DEV
	}
	id, err := newPrefixedId(prefix)
	if err != nil {
		return "", err
	}
	return types.AppId(id), nil
}

// CreateApp creates an app at appPath from appRequest. Reads opts.Approve and
// opts.DryRun; the git revision is the one in appRequest
func (s *Server) CreateApp(ctx context.Context, appPath string,
	opts DeployOptions, appRequest *types.CreateAppRequest) (_ *types.AppCreateResponse, retErr error) {

	if s.rbacManager.APIEnforced(ctx) {
		// The app does not exist yet: match grant targets against the requested path
		appPathDomain, err := parseAppPath(appPath)
		if err != nil {
			return nil, types.CreateRequestError(err.Error(), http.StatusBadRequest)
		}
		if err := s.enforceAppPerm(ctx, types.PermissionCreate, appPathDomain, ""); err != nil {
			return nil, err
		}
		if opts.Approve {
			if err := s.enforceAppPerm(ctx, types.PermissionApprove, appPathDomain, ""); err != nil {
				return nil, err
			}
		}
	}

	// A dev app filled by push: its builder profile sets the spec and the
	// services to bind
	// From a published app: its settings, and the profile it is published with
	devFrom, cleanupFrom, err := s.applyDevFrom(ctx, appRequest)
	if err != nil {
		return nil, err
	}
	defer cleanupFrom()
	devProfile, err := s.applyDevProfile(ctx, appRequest)
	if err != nil {
		return nil, err
	}

	repoCache, err := NewRepoCache(s)
	if err != nil {
		return nil, err
	}
	defer repoCache.Cleanup()

	// The pre-pass result owns the cleanup of an uncommitted create; released
	// last, after the scope's rollback has stopped what the pre-pass started
	committed := false
	var prep *appPrep
	defer func() { prep.finish(ctx, s, committed) }()

	// The scope's account manager tracks auto binding accounts created for the
	// app, so they are removed from the service if this transaction rolls back,
	// and the pre-pass registers the containers it starts on it. The scope is
	// opened before the transaction so that, on failure, the transaction is
	// rolled back before the external cleanup runs
	ctx, deployScope := s.beginDeployScope(ctx, true, opts.DryRun)
	defer func() { retErr = deployScope.finish(ctx, retErr) }()

	// The source checkout, file compression, definition load, image build
	// and before_deploy gates run before the transaction is opened, so the
	// transaction holds only the database writes
	if prep, err = s.prepareCreate(ctx, appPath, DeployOptions{Approve: opts.Approve, DryRun: opts.DryRun},
		appRequest, repoCache); err != nil {
		return nil, err
	}

	tx, err := s.db.BeginTransaction(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck

	result, err := s.CreateAppTx(ctx, tx, appPath, opts, appRequest, repoCache, deployScope.accounts, prep)
	if err != nil {
		return nil, err
	}
	if devProfile != nil && devFrom == nil {
		result.Profile = s.appProfile(appRequest.Profile, devProfile, appRequest.Services)
	}
	if devFrom != nil {
		if result.From, err = devFrom.info(); err != nil {
			return nil, err
		}
		if devProfile != nil {
			// The instructions are for the app as it is: its spec and the
			// services it is bound to. Its source stands in for the scaffold
			fromProfile := *devProfile
			fromProfile.Spec = string(appRequest.Spec)
			result.Profile = s.appProfile(appRequest.Profile, &fromProfile, devFrom.services)
			result.Profile.Files = map[string]string{}
		}
	}

	if opts.DryRun {
		return result, nil
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	committed = true
	if err := deployScope.commit(ctx); err != nil {
		return nil, err
	}

	s.apps.ResetAllAppCache()
	return result, nil
}

// CreateAppTx creates an app on the caller's transaction. prep, when not nil,
// holds the result of prepareCreate: the app id it was run with, the app's
// source files hashed and compressed, and the before_deploy gate outcome, so
// the work left inside the transaction is the database writes (see
// prepareCreate). A nil prep runs every step inside the transaction.
// Reads opts.Approve and opts.DryRun; the git revision is the one in
// appRequest.
func (s *Server) CreateAppTx(ctx context.Context, currentTx types.Transaction, appPath string,
	opts DeployOptions, appRequest *types.CreateAppRequest, repoCache *RepoCache,
	bindingAccounts *bindingAccountManager, prep *appPrep) (*types.AppCreateResponse, error) {
	appEntry, err := s.newCreateAppEntry(ctx, appPath, appRequest)
	if err != nil {
		return nil, err
	}
	if prep != nil {
		appEntry.Id = prep.appId
		prep.consumed = true
	} else {
		appEntry.Id, err = newAppID(appEntry.IsDev)
		if err != nil {
			return nil, err
		}
	}

	appEntry.Metadata.Bindings, err = s.resolveAppBindings(ctx, currentTx, appEntry.Id, appRequest.Bindings, nil, opts.DryRun, bindingAccounts)
	if err != nil {
		return nil, types.CreateRequestError(err.Error(), http.StatusBadRequest)
	}
	appRequest.Bindings = append([]string{}, appEntry.Metadata.Bindings...)

	auditResult, err := s.createApp(ctx, currentTx, appEntry, opts, appRequest, repoCache, prep)
	if err != nil {
		return nil, types.CreateRequestError(err.Error(), http.StatusBadRequest)
	}

	return auditResult, nil
}

// newCreateAppEntry validates the create request and builds the app entry
// for it, without the app id and the resolved bindings (which need the
// transaction). Shared by the create transaction and its pre-pass. The
// request's SourceUrl star base suffix (after #) is moved into the app config
func (s *Server) newCreateAppEntry(ctx context.Context, appPath string, appRequest *types.CreateAppRequest) (*types.AppEntry, error) {
	appPathDomain, err := parseAppPath(appPath)
	if err != nil {
		return nil, err
	}
	if err := validatePathForCreate(appPathDomain.Path); err != nil {
		return nil, types.CreateRequestError(err.Error(), http.StatusBadRequest)
	}

	appPathDomain.Domain, err = s.normalizeRelativeDomain(appPathDomain.Domain, "Domain")
	if err != nil {
		return nil, types.CreateRequestError(err.Error(), http.StatusBadRequest)
	}

	// No apps may be created on the auth callback domain: it serves only the
	// login page, so app JavaScript is never same-origin with the credential
	// form. Reserved regardless of disable_login_form (the domain is claimed by
	// the feature even while the form is off)
	if authDomain, clash := s.reservedAuthDomainClash(appPathDomain.Domain); clash {
		return nil, types.CreateRequestError(
			fmt.Sprintf("apps cannot be created on the auth callback domain %q", authDomain), http.StatusBadRequest)
	}

	matchedApp, err := s.CheckAppValid(appPathDomain.Domain, appPathDomain.Path)
	if err != nil {
		return nil, types.CreateRequestError(
			fmt.Sprintf("error matching app: %s", err), http.StatusInternalServerError)
	}
	if matchedApp != "" {
		return nil, types.CreateRequestError(
			fmt.Sprintf("App already exists at %s", matchedApp), http.StatusBadRequest)
	}

	sourceUrl := appRequest.SourceUrl
	splitSource := strings.Split(sourceUrl, "#")
	if len(splitSource) > 1 {
		// If source url has a hash, the part after the hash is the star base path
		sourceUrl = splitSource[0]
		if appRequest.AppConfig == nil {
			appRequest.AppConfig = make(map[string]string)
		}
		appRequest.AppConfig["star_base"] = "\"" + splitSource[1] + "\""
	}

	var appEntry types.AppEntry
	appEntry.Path = appPathDomain.Path
	appEntry.Domain = appPathDomain.Domain
	appEntry.SourceUrl = sourceUrl
	appEntry.IsDev = appRequest.IsDev
	// A dev app with no source url gets a server allocated source dir, set
	// once the app id is known (validateCreateSource)
	if sourceUrl == "" && len(splitSource) > 1 {
		return nil, types.CreateRequestError("source url has a star base (after #) and no source", http.StatusBadRequest)
	}
	appEntry.Metadata.ManagedSource = sourceUrl == "" && appRequest.IsDev
	if appEntry.Metadata.ManagedSource {
		appEntry.Metadata.BuilderProfile = appRequest.Profile  // resolved by applyDevProfile
		appEntry.Metadata.PublishPath = appRequest.PublishPath // set by applyDevFrom
	}
	if appRequest.AppAuthn != "" {
		if err := s.validateAppAuthnType(string(appRequest.AppAuthn)); err != nil {
			return nil, err
		}
		appEntry.Metadata.AuthnType = appRequest.AppAuthn
	} else {
		appEntry.Metadata.AuthnType = types.AppAuthnDefault
	}
	// Set the default for write access by staging and preview apps
	appEntry.Settings.StageWriteAccess = s.Config().Security.StageEnableWriteAccess
	appEntry.Settings.PreviewWriteAccess = s.Config().Security.PreviewEnableWriteAccess

	appEntry.Metadata.VersionMetadata = types.VersionMetadata{
		Version: 0,
	}

	appEntry.Metadata.Spec = appRequest.Spec // validated in createApp
	appEntry.Metadata.ParamValues = appRequest.ParamValues
	appEntry.Metadata.ContainerOptions = appRequest.ContainerOptions
	appEntry.Metadata.ContainerArgs = appRequest.ContainerArgs
	appEntry.Metadata.ContainerVolumes = appRequest.ContainerVolumes
	appEntry.Metadata.Sidecars, err = canonicalSidecars(appRequest.Sidecars)
	if err != nil {
		return nil, err
	}
	appEntry.Metadata.Jobs, err = s.canonicalJobs(appRequest.Jobs)
	if err != nil {
		return nil, err
	}
	appEntry.Metadata.AppConfig = appRequest.AppConfig
	appEntry.Metadata.MCP, err = s.parseAppMCPConfig(appRequest.MCP)
	if err != nil {
		return nil, err
	}
	if err := s.validateAppMCPResource(appEntry.Path, appEntry.Domain, appEntry.Metadata.MCP); err != nil {
		return nil, err
	}
	// Set when the create is driven by a sync entry, empty for imperative creates.
	// CreatedBySyncId is stamped only here (never on update): a prune-enabled
	// sync deletes only the apps it created, not pre-existing apps it adopted
	appEntry.Metadata.AppliedSyncId = system.GetContextValue(ctx, types.SYNC_ID)
	appEntry.Metadata.CreatedBySyncId = appEntry.Metadata.AppliedSyncId
	appEntry.UserID = system.GetContextUserId(ctx)
	return &appEntry, nil
}

// parseAppMCPConfig parses an mcp document (any ParseMCPValue form; "" and
// "-" mean not an MCP app). An MCP app needs the OAuth issuer origin
// (api.external_url / security.callback_url): the protected resource
// metadata must name the authorization server
func (s *Server) parseAppMCPConfig(value string) (*types.MCPConfig, error) {
	if value == "" || value == "-" {
		return nil, nil
	}
	doc, err := types.ParseMCPValue(value)
	if err != nil {
		return nil, types.CreateRequestError(err.Error(), http.StatusBadRequest)
	}
	if doc == "" {
		return nil, nil
	}
	config, err := types.ParseMCPConfig(doc)
	if err != nil {
		return nil, types.CreateRequestError(err.Error(), http.StatusBadRequest)
	}
	if config.Disable {
		return config, nil // nothing is served, no issuer needed
	}
	if err := validateMCPAppIssuer(s.Config()); err != nil {
		return nil, types.CreateRequestError(err.Error(), http.StatusBadRequest)
	}
	return config, nil

}

func (s *Server) validateAppAuthnType(authStr string) error {
	authStr, _, err := s.checkAuthModifiers(authStr)
	if err != nil {
		return err
	}

	if strings.HasPrefix(authStr, SAML_AUTH_PREFIX) || strings.HasPrefix(authStr, rbac.RBAC_AUTH_PREFIX+SAML_AUTH_PREFIX) {
		// saml auth, with or without rbac
		if !s.samlManager.ValidateSAMLProvider(authStr) {
			return fmt.Errorf("invalid saml auth type %s", authStr)
		}
	} else if !s.oAuthManager.ValidateAuthType(authStr) {
		return fmt.Errorf("invalid authentication type %s", authStr)
	}
	return nil
}

// ListAppAuths returns the auth types an app can be configured with: the
// built-in types followed by the oauth, saml (saml_ prefixed) and client cert
// auth entries configured on this server. The rbac: prefix and +forward_
// modifiers are not expanded here
func (s *Server) ListAppAuths() []string {
	auths := []string{string(types.AppAuthnDefault), string(types.AppAuthnSystem), string(types.AppAuthnNone),
		string(types.AppAuthnBuiltin)}

	mergedConfig := s.Config()
	oauth := slices.Collect(maps.Keys(mergedConfig.Auth))
	slices.Sort(oauth)
	auths = append(auths, oauth...)

	saml := make([]string, 0, len(mergedConfig.SAML))
	for name := range mergedConfig.SAML {
		saml = append(saml, SAML_AUTH_PREFIX+name)
	}
	slices.Sort(saml)
	auths = append(auths, saml...)

	// Client cert entries usable as app auth are named cert or cert_*, same
	// rule as validateAppAuthnType
	certs := make([]string, 0, len(s.Config().ClientAuth))
	for name := range s.Config().ClientAuth {
		if name == "cert" || strings.HasPrefix(name, "cert_") {
			certs = append(certs, name)
		}
	}
	slices.Sort(certs)
	return append(auths, certs...)
}

// staticServeFromDisk reports whether the app's files are served directly from
// the local disk source directory instead of being copied into the metadata
// database. The behavior is driven by the static_from_disk app config
// ([app_config] server config default, per-app `--conf static_from_disk=true`
// override); the static_disk spec name implies it for backward compatibility.
func (s *Server) staticServeFromDisk(appEntry *types.AppEntry) bool {
	if appEntry.Metadata.Spec == types.StaticDiskSpec {
		return true
	}
	fromDisk := s.Config().AppConfig.StaticFromDisk
	if value, ok := appEntry.Metadata.AppConfig["static_from_disk"]; ok {
		// Metadata values are TOML encoded; app load errors on non-bool values
		if parsed, err := strconv.ParseBool(strings.TrimSpace(value)); err == nil {
			fromDisk = parsed
		}
	}
	return fromDisk
}

// validateStaticFromDisk verifies that an app serving static files from disk
// has a local disk directory as its source
func (s *Server) validateStaticFromDisk(appEntry *types.AppEntry) error {
	if !s.staticServeFromDisk(appEntry) {
		return nil
	}
	if system.IsGit(appEntry.SourceUrl) || appEntry.SourceUrl == types.NO_SOURCE {
		return fmt.Errorf("static_from_disk apps (--spec static_disk or --conf static_from_disk=true) require source_url to be a local disk directory")
	}
	return nil
}

// validateCreateSource checks the source url of an app being created and makes
// a disk source path absolute. A disk source needs disk access on the
// context (checkDiskSource); the check covers every create path, the
// sources declared in apply files included. Shared by the create
// transaction and its pre-pass
func (s *Server) validateCreateSource(ctx context.Context, appEntry *types.AppEntry) error {
	if appEntry.Metadata.ManagedSource {
		// A dev app created with no source: the server allocates the source
		// dir, named by the app id, which the push API fills. No disk
		// source check: the caller named no path
		if appEntry.Id == "" {
			return fmt.Errorf("app with a managed source has no id")
		}
		if err := s.validateStaticFromDisk(appEntry); err != nil {
			return err
		}
		appEntry.SourceUrl = managedSourceDir(appEntry.Id)
		return nil
	}
	if appEntry.SourceUrl == "" {
		// Never resolved against the working directory (filepath.Abs(""))
		return types.CreateRequestError("source url is required: a git url, a directory on the server, or - for no source",
			http.StatusBadRequest)
	}
	if err := s.validateStaticFromDisk(appEntry); err != nil {
		return err
	}
	if err := s.checkDiskSource(ctx, appEntry.SourceUrl, "app source"); err != nil {
		return err
	}

	if !system.IsGit(appEntry.SourceUrl) {
		if appEntry.SourceUrl != types.NO_SOURCE {
			// Make sure the source path is absolute
			var err error
			appEntry.SourceUrl, err = filepath.Abs(appEntry.SourceUrl)
			if err != nil {
				return err
			}
		} else if appEntry.IsDev {
			return fmt.Errorf("cannot create dev mode app with no source url")
		}
	}
	return nil
}

func (s *Server) createApp(ctx context.Context, tx types.Transaction,
	appEntry *types.AppEntry, opts DeployOptions, applyInfo *types.CreateAppRequest, repoCache *RepoCache, prep *appPrep) (*types.AppCreateResponse, error) {
	var err error
	if appEntry.Id == "" {
		if appEntry.Id, err = newAppID(appEntry.IsDev); err != nil {
			return nil, err
		}
	}
	if err := s.validateCreateSource(ctx, appEntry); err != nil {
		return nil, err
	}
	if appEntry.Metadata.ManagedSource && opts.Approve {
		return nil, fmt.Errorf("a dev app created without a source has nothing to approve yet: push the source with --approve, or approve the app after the first push")
	}

	if appEntry.Metadata.SpecFiles, err = s.specFilesFor(appEntry.Metadata.Spec); err != nil {
		return nil, err
	}

	var stageAppEntry *types.AppEntry
	workEntry := appEntry
	if !appEntry.IsDev {
		if stageAppEntry, err = s.prepareStageAppEntry(ctx, appEntry, applyInfo); err != nil {
			return nil, err
		}
	}

	// Insert prod before stage because stage.MainApp references the prod id. Route
	// overlap validation for both entries has already run.
	if err := s.db.CreateApp(ctx, tx, appEntry); err != nil {
		return nil, err
	}

	if stageAppEntry != nil {
		if _, err := s.db.GetAppEntryTx(ctx, tx, stageAppEntry.AppPathDomain()); err == nil {
			return nil, fmt.Errorf("stage app %s already exists", stageAppEntry.AppPathDomain())
		} else if !errors.Is(err, metadata.ErrAppNotFound) {
			return nil, err
		}
		if err := s.db.CreateApp(ctx, tx, stageAppEntry); err != nil {
			return nil, err
		}
		workEntry = stageAppEntry
	}

	if appEntry.Metadata.ManagedSource {
		// Nothing to load or audit until the first push: the source dir is
		// created empty and the app serves a placeholder
		if !opts.DryRun {
			if err := os.MkdirAll(appEntry.SourceUrl, devpush.SourceDirMode); err != nil {
				return nil, fmt.Errorf("error creating the source dir of the app: %w", err)
			}
		}
		return &types.AppCreateResponse{
			AppPathDomain:  appEntry.AppPathDomain(),
			HttpUrl:        s.getAppHttpUrl(appEntry),
			HttpsUrl:       s.getAppHttpsUrl(appEntry),
			Auth:           resolveAppAuth(appEntry.Metadata.AuthnType, s.Config()),
			DryRun:         opts.DryRun,
			ApproveResults: []types.ApproveResult{},
			SourceUrl:      appEntry.SourceUrl,
			ManagedSource:  true,
			PushCommand:    pushCommandHint(appEntry.AppPathDomain()),
		}, nil
	}

	// Load the source into the database: a git source (checked out into the
	// repo cache by the pre-pass) for every app, a disk source unless in dev
	// mode (a dev app serves from its source dir). The pre-pass has hashed
	// and compressed the files, leaving the inserts for here
	if system.IsGit(workEntry.SourceUrl) {
		if err := s.loadAppSource(ctx, tx, workEntry, createRequestGitRef(applyInfo), repoCache, prep); err != nil {
			return nil, fmt.Errorf("failed to load source %s from git: %w. Wrong org/repo name can show as auth error."+
				" Use --git-auth for private repos, --branch to change branch", workEntry.SourceUrl, err)
		}
	} else if !workEntry.IsDev {
		if err := s.loadAppSource(ctx, tx, workEntry, GitRef{}, repoCache, prep); err != nil {
			return nil, fmt.Errorf("failed to read source %s: %w", workEntry.SourceUrl, err)
		}
	}

	// Create the in memory app object
	return withTemporaryApp(s, ctx, workEntry, tx, func(application *app.App) (*types.AppCreateResponse, error) {

		s.Debug().Msgf("Created app %s %s", workEntry.Path, workEntry.Id)
		auditResult, err := s.auditApp(ctx, tx, application, opts.Approve)
		if err != nil {
			return nil, fmt.Errorf("app %s audit failed: %s", workEntry.Id, err)
		}
		if !workEntry.IsDev && (!auditResult.NeedsApproval || opts.Approve) {
			if prep != nil && prep.loaded {
				// The pre-pass loaded the definition and ran the before_deploy
				// gates outside the transaction; persist the jobs it found
				workEntry.Metadata.DefinitionJobs = prep.definitionJobs
				workEntry.Metadata.DefinitionActions = prep.definitionActions
				workEntry.Metadata.DefinitionAudit = prep.definitionAudit
				workEntry.Metadata.DefinitionImplicitMCP = prep.definitionImplicitMCP
			} else if prep == nil || !prep.gatesHandled {
				// Load the app (no container) so the app definition's jobs are
				// persisted with the create, then run its before_deploy jobs. A gate
				// failure fails the create, which rolls the app back. A definition
				// that does not load keeps the create's lazy semantics: the error
				// surfaces on the first request as before, and the jobs are
				// persisted by the next reload
				if _, err := application.Reload(ctx, true, true, types.DryRun(opts.DryRun), app.ReloadOptions{SkipContainer: true}); err != nil {
					s.Warn().Err(err).Msgf("app %s did not load at create; its jobs and before_deploy gates apply on the next reload", workEntry)
				} else if !opts.DryRun {
					if err := s.runCreateGates(ctx, tx, application, workEntry); err != nil {
						return nil, err
					}
				}
			}
		}

		// Persist the source url
		if err := s.db.UpdateSourceUrl(ctx, tx, workEntry); err != nil {
			return nil, err
		}

		// Persist the metadata so that any git info is saved
		if err := s.db.UpdateAppMetadata(ctx, tx, workEntry); err != nil {
			return nil, err
		}

		// Persist the settings
		if err := s.db.UpdateAppSettings(ctx, tx, workEntry); err != nil {
			return nil, err
		}

		results := []types.ApproveResult{*auditResult}
		if !workEntry.IsDev {
			// Update the prod app metadata, promote from stage
			if err = s.promoteApp(ctx, tx, stageAppEntry, appEntry); err != nil {
				return nil, err
			}

			prodAuditResult, err := withTemporaryApp(s, ctx, appEntry, tx, func(prodApp *app.App) (*types.ApproveResult, error) {
				return s.auditApp(ctx, tx, prodApp, opts.Approve)
			})
			if err != nil {
				return nil, fmt.Errorf("app %s audit failed: %s", appEntry.Id, err)
			}
			results = append(results, *prodAuditResult)
		}

		ret := &types.AppCreateResponse{
			AppPathDomain:  appEntry.AppPathDomain(),
			HttpUrl:        s.getAppHttpUrl(appEntry),
			HttpsUrl:       s.getAppHttpsUrl(appEntry),
			Auth:           resolveAppAuth(appEntry.Metadata.AuthnType, s.Config()),
			DryRun:         opts.DryRun,
			ApproveResults: results,
			OrigSourceUrl:  appEntry.Settings.OrigSourceUrl,
			SourceUrl:      appEntry.SourceUrl,
		}

		return ret, nil
	})
}

func (s *Server) prepareStageAppEntry(ctx context.Context, appEntry *types.AppEntry, applyInfo *types.CreateAppRequest) (*types.AppEntry, error) {
	stageAt := ""
	if applyInfo != nil {
		stageAt = applyInfo.StageAt
	}
	stagePathDomain, err := s.stageAppPathDomain(appEntry.AppPathDomain(), stageAt)
	if err != nil {
		return nil, err
	}
	// A custom stage domain named in the request is a location the caller
	// picked: the grant which allows the prod path does not cover it, so the
	// caller needs the permission on the stage location too. The derived
	// modes (path, domain, domain_suffix) and the server config's stage_at
	// are the operator's choice and follow the prod app's grant
	if isCustomStageAt(stageAt) && stagePathDomain.Domain != appEntry.Domain {
		perm := types.PermissionCreate
		if system.GetContextValue(ctx, types.APPLY_OPERATION) != "" ||
			system.GetContextValue(ctx, types.APPLY_PREPARE) != "" {
			perm = types.PermissionApply
		}
		if err := s.enforceAppPerm(ctx, perm, stagePathDomain, ""); err != nil {
			return nil, err
		}
	}
	// The derived stage domain (stage_at "domain" or a custom stage_at value)
	// must also stay off the reserved auth callback domain
	if authDomain, clash := s.reservedAuthDomainClash(stagePathDomain.Domain); clash {
		return nil, fmt.Errorf(
			"stage apps cannot be created on the auth callback domain %q, use stage_at to pick another stage location", authDomain)
	}

	stageAppEntry := *appEntry
	stageAppEntry.Path = stagePathDomain.Path
	stageAppEntry.Domain = stagePathDomain.Domain
	stageAppEntry.Id = stageAppId(appEntry.Id)
	stageAppEntry.MainApp = appEntry.Id
	stageAppEntry.LinkedAppPath = appEntry.AppPathDomain().String()
	stageAppEntry.Metadata.VersionMetadata.Version = 1
	appEntry.LinkedAppPath = stageAppEntry.AppPathDomain().String()

	matchedStageApp, err := s.CheckAppValid(stageAppEntry.Domain, stageAppEntry.Path)
	if err != nil {
		return nil, fmt.Errorf("error matching stage app: %s", err)
	}
	if matchedStageApp != "" {
		return nil, fmt.Errorf("stage app overlaps with existing app at %s", matchedStageApp)
	}
	if system.GetContextValue(ctx, types.APPLY_OPERATION) != "" {
		// Save the apply info in the app metadata, only when called from apply
		// context. Imperatively created apps have no ApplyInfo: the first apply
		// over them uses the adopt (no previous apply info) merge behavior, and
		// export --exclude-declarative uses ApplyInfo presence to detect
		// declaratively managed apps
		applyInfoBytes, err := json.Marshal(applyInfo)
		if err != nil {
			return nil, err
		}
		stageAppEntry.Metadata.VersionMetadata.ApplyInfo = applyInfoBytes
	}
	return &stageAppEntry, nil
}

// stageAppId returns the stage app id of a prod app id
func stageAppId(prodId types.AppId) types.AppId {
	return types.AppId(types.ID_PREFIX_APP_STAGE + string(prodId)[len(types.ID_PREFIX_APP_PROD):])
}

// getAppHttpUrl returns the HTTP URL for accessing the app
func (s *Server) getAppHttpUrl(appEntry *types.AppEntry) string {
	if s.Config().Http.Port <= 0 {
		return ""
	}
	domain := cmp.Or(appEntry.Domain, s.Config().System.DefaultDomain)
	return fmt.Sprintf("%s://%s:%d%s", "http", domain, s.Config().Http.Port, appEntry.Path)
}

// getAppHttpsUrl returns the HTTPS URL for accessing the app
func (s *Server) getAppHttpsUrl(appEntry *types.AppEntry) string {
	if s.Config().Https.Port <= 0 {
		return ""
	}
	domain := cmp.Or(appEntry.Domain, s.Config().System.DefaultDomain)
	return fmt.Sprintf("%s://%s:%d%s", "https", domain, s.Config().Https.Port, appEntry.Path)
}

func (s *Server) setupApp(ctx context.Context, appEntry *types.AppEntry, tx types.Transaction) (*app.App, error) {
	appLogger := s.appLogger(appEntry)
	var sourceFS *appfs.SourceFs
	if !appEntry.IsDev && s.staticServeFromDisk(appEntry) {
		var err error
		sourceFS, err = appfs.NewSourceFs(appLogger, appEntry.SourceUrl,
			appfs.NewDiskReadFS(appLogger, appEntry.SourceUrl, *appEntry.Metadata.SpecFiles),
			false)
		if err != nil {
			return nil, err
		}
	} else if !appEntry.IsDev {
		// Prod mode, use DB as source
		fileStore, err := metadata.NewFileStore(appEntry.Id, appEntry.Metadata.VersionMetadata.Version, s.db, tx)
		if err != nil {
			return nil, err
		}
		dbFs, err := metadata.NewDbFs(s.Logger, fileStore, *appEntry.Metadata.SpecFiles)
		if err != nil {
			return nil, err
		}
		sourceFS, err = appfs.NewSourceFs(appLogger, "", dbFs, false)
		if err != nil {
			return nil, err
		}
	} else {
		// Dev mode, use local disk as source
		var err error
		sourceFS, err = appfs.NewSourceFs(appLogger, appEntry.SourceUrl,
			&appfs.DiskWriteFS{DiskReadFS: appfs.NewDiskReadFS(appLogger, appEntry.SourceUrl, *appEntry.Metadata.SpecFiles)},
			appEntry.IsDev)
		if err != nil {
			return nil, err
		}
	}

	bindings, err := s.getAppBindings(ctx, tx, appEntry)
	if err != nil {
		_ = sourceFS.Close()
		return nil, err
	}
	application, err := s.newApp(appEntry, sourceFS, bindings)
	if err != nil {
		return nil, err
	}
	if appEntry.IsDev {
		s.wireDevApp(appEntry, sourceFS, application)
	}
	return application, nil
}

// setupAppFromDir builds the app object of a prod app over the source
// directory its files are loaded from, instead of the database: used by the
// create pre-pass, before the app's files exist in the database. bindings
// are the app's bindings, resolved by the caller
func (s *Server) setupAppFromDir(appEntry *types.AppEntry, dir string, bindings []*types.Binding) (*app.App, error) {
	appLogger := s.appLogger(appEntry)
	sourceFS, err := appfs.NewSourceFs(appLogger, dir,
		appfs.NewDiskReadFS(appLogger, dir, *appEntry.Metadata.SpecFiles), false)
	if err != nil {
		return nil, err
	}
	return s.newApp(appEntry, sourceFS, bindings)
}

func (s *Server) appLogger(appEntry *types.AppEntry) *types.Logger {
	subLogger := s.With().Str("id", string(appEntry.Id)).Str("path", appEntry.Path).Logger()
	return &types.Logger{Logger: &subLogger}
}

// newApp creates the in memory app object over sourceFS, with the app's work
// dir under $OPENRUN_HOME/run/app
func (s *Server) newApp(appEntry *types.AppEntry, sourceFS *appfs.SourceFs, bindings []*types.Binding) (*app.App, error) {
	appLogger := s.appLogger(appEntry)
	appPath := fmt.Sprintf(os.ExpandEnv("$OPENRUN_HOME/run/app/%s"), appEntry.Id)
	workFS := appfs.NewWorkFs(appPath,
		&appfs.DiskWriteFS{
			DiskReadFS: appfs.NewDiskReadFS(appLogger, appPath, *appEntry.Metadata.SpecFiles),
		})

	merged := s.Config()
	application, err := app.NewApp(sourceFS, workFS, appLogger, appEntry, &merged.System,
		merged.Plugins, merged.AppConfig, s.notifyClose, s.AppEvalTemplate,
		s.InsertAuditEvent, merged, s.rbacManager, bindings)
	if err != nil {
		_ = sourceFS.Close()
		_ = workFS.Close()
		return nil, err
	}
	application.SetRunServices(s.runServices())
	application.SetConfigSource(s.Config)
	application.SetDeploySwapGate(s)
	return application, nil
}

func (s *Server) getAppBindings(ctx context.Context, inpTx types.Transaction, appEntry *types.AppEntry) ([]*types.Binding, error) {
	tx := inpTx
	var err error
	if !inpTx.IsInitialized() {
		tx, err = s.db.BeginTransaction(ctx)
		if err != nil {
			return nil, err
		}
		defer tx.Rollback() //nolint:errcheck
	}

	bindings := []*types.Binding{}
	for _, bindingPath := range appEntry.Metadata.Bindings {
		binding, err := s.GetBindingWithAccount(ctx, tx, bindingPath)
		if err != nil {
			return nil, err
		}
		bindings = append(bindings, binding)
	}
	return bindings, nil
}

// GetAppApi returns the app entry at appPath, or its stage instance when
// stage is set
func (s *Server) GetAppApi(ctx context.Context, appPath string, stage bool) (*types.AppGetResponse, error) {
	tx, err := s.db.BeginTransaction(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck

	appEntry, err := s.getAppEntryOrStage(ctx, tx, appPath, stage)
	if err != nil {
		return nil, err
	}

	if err := s.enforceAppPermEntry(ctx, types.PermissionRead, appEntry); err != nil {
		return nil, err
	}
	appEntry = s.appEntryView(ctx, appEntry, mainAppPathDomain(appEntry.AppPathDomain(), appEntry.MainApp, appEntry.LinkedAppPath), appEntry.UserID)

	return &types.AppGetResponse{
		AppEntry: *appEntry,
	}, nil
}

func (s *Server) GetAppEntry(ctx context.Context, tx types.Transaction, pathDomain types.AppPathDomain) (*types.AppEntry, error) {
	return s.db.GetAppEntryTx(ctx, tx, pathDomain)
}

func (s *Server) GetApp(ctx context.Context, pathDomain types.AppPathDomain, init bool) (*app.App, error) {
	if init {
		// A stop-first deploy of the app holds its requests while the
		// previous version is stopped and the new one starts. Initializing
		// the app meanwhile would start the previous version again
		if err := s.waitSwap(ctx, pathDomain); err != nil {
			return nil, err
		}
	}
	application, err := s.apps.GetApp(pathDomain)
	if err != nil {
		// Not cached: one load per path at a time. Concurrent requests to an
		// app after an idle stop, a deploy or a restart (a page load fans out
		// into parallel asset requests) share the build instead of each
		// building, caching and initializing their own instance: the extra
		// instances were never closed, each started its own container checks,
		// and an orphan's idle check later stopped the container the cached
		// instance proxied to. The load runs detached from the leader's
		// request: a client which disconnects must not fail the others
		loadCtx := context.WithoutCancel(ctx)
		result := s.appLoads.DoChan(pathDomain.String(), func() (any, error) {
			return s.loadApp(loadCtx, pathDomain)
		})
		select {
		case res := <-result:
			if res.Err != nil {
				return nil, res.Err
			}
			application = res.Val.(*app.App)
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	if !init {
		return application, nil
	}

	// Initialize the app. A lazy container start (first request after a
	// create, a version switch or a server restart) has no metadata write:
	// the version's image is recorded here so the superseded image cleanup
	// retains it, and stays pinned against the cleanup until it is (the
	// pin set outlives the start, see container.ContextWithImagePins). A
	// failed recording is retried by the next request, which compares the
	// image with what the app knows to be recorded
	initCtx, pins := container.ContextWithImagePins(ctx)
	defer pins.Release()
	if err := application.Initialize(initCtx, types.DryRunFalse); err != nil {
		return nil, fmt.Errorf("error initializing app: %w", err)
	}
	if image := application.Metadata.VersionMetadata.ImageName; !application.IsDev && image != "" && image != application.RecordedImageName() {
		pins.Pin(container.ImageName(image)) // a retry: the start did not run again
		if err := s.db.RecordVersionImageName(ctx, application.AppEntry, image); err != nil {
			s.Warn().Err(err).Msgf("error recording the image of app %s version %d", pathDomain, application.Metadata.VersionMetadata.Version)
		} else {
			application.SetRecordedImageName(image)
		}
	}

	return application, nil
}

// loadApp builds the app from its DB entry and caches it, unless the store
// changed meanwhile (the app is then rebuilt from the current DB state) or a
// concurrent load cached the app first (that instance is used)
func (s *Server) loadApp(ctx context.Context, pathDomain types.AppPathDomain) (*app.App, error) {
	if s.appLoadHook != nil {
		s.appLoadHook(pathDomain)
	}
	for attempt := 0; ; attempt++ {
		// The store generation is read before the DB read: if the store is
		// cleared in between (say a reload committing), the insert below is
		// rejected and the app is rebuilt from the now-current DB state, so a
		// stale App is never cached
		generation := s.apps.Generation()
		appEntry, err := s.db.GetAppEntry(ctx, pathDomain)
		if err != nil {
			return nil, err
		}

		application, err := s.setupApp(ctx, appEntry, types.Transaction{})
		if err != nil {
			return nil, err
		}
		cached, ok := s.apps.AddAppIfUnchanged(application, generation)
		if ok {
			if cached != application {
				application.Close() //nolint:errcheck
			}
			return cached, nil
		}
		application.Close() //nolint:errcheck
		if attempt >= 2 {
			return nil, fmt.Errorf("app %s is being updated concurrently, retry the request", pathDomain)
		}
	}
}

func (s *Server) DeleteApps(ctx context.Context, appPathGlob string, dryRun bool) (*types.AppDeleteResponse, error) {
	// An empty glob matches every app; deleting all apps must be an explicit
	// "*", not a missing argument (the HTTP route validates this, plugin
	// callers reach here directly)
	if appPathGlob == "" {
		return nil, types.CreateRequestError("appPathGlob is required", http.StatusBadRequest)
	}
	filteredApps, err := s.FilterApps(appPathGlob, false)
	if err != nil {
		return nil, types.CreateRequestError(err.Error(), http.StatusBadRequest)
	}

	tx, err := s.db.BeginTransaction(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck

	accounts := s.newBindingAccountManager(dryRun)
	cleanupCtx, cancel := bindingCleanupContext(ctx)
	defer cancel()
	defer accounts.closeServices(cleanupCtx)

	deletedBindings, deletedAppIds, err := s.deleteAppsTx(ctx, tx, accounts, filteredApps)
	if err != nil {
		return nil, err
	}

	ret := &types.AppDeleteResponse{
		DryRun:  dryRun,
		AppInfo: filteredApps,
	}

	if dryRun {
		return ret, nil
	}

	if err = tx.Commit(); err != nil {
		return nil, err
	}
	if deletedBindings {
		s.approvalCacheGen.Add(1)
	}
	for _, appId := range deletedAppIds {
		s.actionLists.Delete(appId)
		s.appToolLists.Delete(appId)
		s.approvalCache.Delete(appId)
	}

	// Remove from in memory app cache
	for _, appInfo := range filteredApps {
		if err := s.apps.ClearLinkedApps(appInfo.AppPathDomain); err != nil {
			return nil, fmt.Errorf("error deleting app: %s", err)
		}
	}

	// The apps and their auto bindings are deleted; only the cleanup of the
	// backend objects and runtime assets can fail here, which is reported
	// along with the delete result
	var cleanupErrs []error
	// Remove the deleted apps' runtime assets: containers and sidecars,
	// generated images, volumes and networks (docker/podman) or workloads,
	// services and volume claims (kubernetes), plus each app's run dir.
	// This runs before the binding backend objects are dropped: a running
	// container can hold database sessions open (idle in transaction), and a
	// schema drop waits behind their locks until the cleanup context expires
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

// deleteAppsTx deletes the given apps' metadata within the caller's
// transaction: the delete permission checks, the app rows (linked
// staging/preview apps cascade with their main app) and their auto bindings,
// whose backend artifact drops are recorded on accounts for the caller to
// finalize after the commit. Returns whether any bindings were deleted (the
// approval cache must then be invalidated after commit) and the ids of every
// deleted app, linked apps included, which key the post-commit runtime asset
// removal.
func (s *Server) deleteAppsTx(ctx context.Context, tx types.Transaction, accounts *bindingAccountManager,
	filteredApps []types.AppInfo) (bool, []types.AppId, error) {
	if err := s.enforceAppPermInfos(ctx, types.PermissionDelete, filteredApps); err != nil {
		return false, nil, err
	}

	// Collect every app id being deleted before the rows go away
	deletedAppIds := make([]types.AppId, 0, 2*len(filteredApps))
	for _, appInfo := range filteredApps {
		deletedAppIds = append(deletedAppIds, appInfo.Id)
		linkedApps, err := s.db.GetLinkedApps(ctx, tx, appInfo.Id)
		if err != nil {
			return false, nil, err
		}
		for _, linked := range linkedApps {
			deletedAppIds = append(deletedAppIds, linked.Id)
		}
	}

	for _, appInfo := range filteredApps {
		if err := s.db.DeleteApp(ctx, tx, appInfo.Id); err != nil {
			return false, nil, err
		}
	}

	deletedBindings, err := s.deleteAutoBindings(ctx, tx, accounts, filteredApps)
	if err != nil {
		return false, nil, err
	}
	return deletedBindings, deletedAppIds, nil
}

// deleteAutoBindings deletes the auto binding rows of the apps being deleted and
// records their account objects on the backend services for dropping; the caller
// runs accounts.finalizeDeletes after the metadata transaction commits. Deleting
// the app authorizes deleting its auto bindings: they exist only for the app,
// so no separate binding:delete check is made. FilterApps returns only main and
// dev apps (linked apps are cascade-deleted with their main app), and staging
// and preview apps share the main app's auto bindings, so each deleted app's
// auto bindings are exactly the ones under /auto/<app id>/. An auto binding
// with derived bindings blocks the app delete, like any base binding delete.
func (s *Server) deleteAutoBindings(ctx context.Context, tx types.Transaction, accounts *bindingAccountManager, deletedApps []types.AppInfo) (bool, error) {
	allBindings, err := s.db.ListBindings(ctx, tx, "")
	if err != nil {
		return false, err
	}

	deleted := false
	for _, appInfo := range deletedApps {
		prefix := autoBindingPathForAppID(appInfo.Id, "")
		for _, binding := range allBindings {
			if !strings.HasPrefix(binding.Path, prefix) {
				continue
			}
			for _, other := range allBindings {
				if other.Source == binding.Path {
					return false, fmt.Errorf("cannot delete app %s: its auto binding %s has derived bindings (%s), delete the derived bindings first",
						appInfo.AppPathDomain, binding.Path, other.Path)
				}
			}
			if err := s.db.DeleteBinding(ctx, tx, binding.Path); err != nil {
				return false, err
			}
			if err := s.recordBindingArtifactDeletes(ctx, tx, accounts, binding); err != nil {
				return false, err
			}
			deleted = true
		}
	}
	return deleted, nil
}

func (s *Server) checkAuthModifiers(authTypeFull string) (string, *types.ForwardConfig, error) {
	authType, modifier, ok := strings.Cut(authTypeFull, types.AUTH_MODIFIER_DELIMITER)
	if !ok {
		return authTypeFull, nil, nil
	}

	var forwardConfig types.ForwardConfig
	forwardConfigName, ok := strings.CutPrefix(modifier, "forward_")
	if ok {
		forwardConfig, ok = s.Config().Forward[forwardConfigName]
		if !ok {
			return "", nil, fmt.Errorf("forward config %s not found for forward modifier: %s", forwardConfigName, modifier)
		}
		return authType, &forwardConfig, nil
	} else {
		return "", nil, fmt.Errorf("invalid auth modifier %s, must be in the format of auth_type+forward_<name>", modifier)
	}
}

// authenticateAndServeApp authenticates and authorizes a request to the app,
// then serves it. initApp is nil for an app which is already initialized.
// Otherwise the app is loaded but may not be initialized, and it is
// initialized (its container started) only once the request has passed the
// checks: a refused request does not wake an app stopped by the idle shutdown
func (s *Server) authenticateAndServeApp(w http.ResponseWriter, r *http.Request, app *app.App, initApp appInitFunc) {
	var err error
	appInit := s.newServedAppInit(r, app, initApp)
	// The region check runs on the cleaned path: routing resolves dot
	// segments and doubled slashes (chi CleanPath), so "//mcp" or
	// "/ui/../mcp" reach the same handler as "/mcp" and must get the same
	// authentication
	requestPath := path.Clean(r.URL.Path)
	var mcp *types.MCPConfig
	if appInit.pending() {
		var known bool
		// A managed dev app with nothing pushed yet has no MCP region and
		// is not initialized: the request gets the push hint, after the
		// app's authentication (see servedAppInit.ensure)
		if mcp, known = storedMCPRegion(app, requestPath); !known && !s.managedSourceEmpty(app) {
			// Whether the request is in the MCP region, which has its own
			// authentication, can not be told from the app metadata
			var ok bool
			if app, ok = appInit.ensureOrFail(w); !ok {
				return
			}
			mcp = loadedMCPRegion(app, requestPath)
		}
	} else {
		mcp = loadedMCPRegion(app, requestPath)
	}
	appAuth := app.Metadata.AuthnType

	coreAuth := resolveAppAuth(appAuth, s.Config())

	// Now extract the +forward_ modifier from the resolved auth type.
	appAuthStr, forwardConfig, err := s.checkAuthModifiers(coreAuth)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	coreAuth = appAuthStr
	appAuth = types.AppAuthnType(coreAuth)

	if mcp != nil {
		// The MCP region accepts only OpenRun bearer credentials bound to
		// this app: no cookies, no basic auth, no login redirects
		s.serveMCPApp(w, r, app, mcp, appInit)
		return
	}

	userId := ""
	userSubject := ""
	userEmail := ""

	// strippedAuthStr is the auth type without the rbac: prefix, used for dispatch
	strippedAuthStr := coreAuth
	strippedAuth := types.AppAuthnType(strippedAuthStr)
	groups := make([]string, 0)

	// Cookie-based auth must start on the app's configured host. Otherwise a
	// fallback-matched unknown host would receive the auth nonce/session cookie.
	if usesSessionCookieAuth(strippedAuthStr) && s.redirectToCanonicalDomain(w, r, app) {
		return
	}

	if strippedAuth == types.AppAuthnNone {
		if s.Config().Security.AuthRequired {
			http.Error(w, "Authentication required", http.StatusUnauthorized)
			return
		}
		// No authentication required
		userId = types.ANONYMOUS_USER
	} else if usesFormLogin(strippedAuthStr) {
		// System admin or builtin user/password auth. Explicit HTTP Basic
		// credentials win (API clients, scripts). When the login form is
		// enabled, browsers without a valid form session are sent to the HTML
		// login page; otherwise every unauthenticated request gets the Basic
		// challenge.
		var authOk bool
		// Only treat a Basic Authorization header as login credentials. Other
		// schemes (e.g. an app-owned Bearer token on a downstream call) must
		// fall through to the form session so they can reach the app
		if authHeader := r.Header.Get("Authorization"); strings.HasPrefix(authHeader, "Basic ") {
			if !passwordCheckAllowed(s.loginFailRate, s.Config(), r) {
				tooManyPasswordFailures(w)
				return
			}
			if strippedAuth == types.AppAuthnSystem {
				if s.authHandler.authenticate(authHeader) {
					userId = types.ADMIN_USER // not using the actual user id, just a admin placeholder
					authOk = true
				}
			} else {
				// basic auth against the builtin users table
				userId, groups, authOk = s.users.authenticate(authHeader)
			}
			if !authOk {
				recordPasswordFailure(s.loginFailRate, s.Config(), r)
			}
			// The Basic credentials are OpenRun's (the admin password or a
			// builtin user's password), consumed here. They must not reach the
			// app handler, a proxied container or a forward auth service, none
			// of which has any use for them. Other schemes are left in place
			// since they belong to the app (see above)
			r.Header.Del("Authorization")
		} else if userId, groups, authOk = s.formLogin.sessionAuth(w, r, strippedAuthStr); !authOk &&
			isBrowserNavigation(r) && s.formLogin.enabled() && s.formLogin.canStartFlow(r) {
			// Cookie-based login must start on the app's configured host, so a
			// fallback-matched unknown host does not receive the nonce/session
			// cookie (basic auth requests keep working on any matched host)
			if s.redirectToCanonicalDomain(w, r, app) {
				return
			}
			// beginLogin returns false (without writing a response) when it
			// cannot start safely - an unsafe-method request with no valid
			// landing page - so we fall through to the Basic challenge below
			if s.formLogin.beginLogin(w, r, strippedAuthStr) {
				return
			}
		}
		if !authOk {
			w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Basic realm="%s"`, REALM))
			http.Error(w, "Authentication failed", http.StatusUnauthorized)
			return
		}
	} else if strippedAuthStr == "cert" || strings.HasPrefix(strippedAuthStr, "cert_") {
		// Use client certificate authentication
		if s.Config().Https.DisableClientCerts {
			http.Error(w, "Client certificates are disabled in openrun.config, update https.disable_client_certs", http.StatusInternalServerError)
			return
		}
		err = s.verifyClientCerts(r, strippedAuthStr)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		userId = strippedAuthStr
	} else if strings.HasPrefix(strippedAuthStr, SAML_AUTH_PREFIX) {
		// Use SAML auth
		if !s.samlManager.ValidateSAMLProvider(strippedAuthStr) {
			http.Error(w, "Unsupported saml provider: "+strippedAuthStr, http.StatusInternalServerError)
			return
		}
		userId, groups, err = s.samlManager.CheckSAMLAuth(w, r, strippedAuthStr)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
		if userId == "" {
			return // Already redirected to auth provider
		}
	} else {
		// Use SSO auth
		if !s.oAuthManager.ValidateProviderName(strippedAuthStr) {
			http.Error(w, "Unsupported authentication provider: "+strippedAuthStr, http.StatusInternalServerError)
			return
		}

		// Redirect to the auth provider if not logged in
		authInfo, authErr := s.oAuthManager.CheckAuthInfo(w, r, strippedAuthStr)
		userId = authInfo.UserId
		groups = authInfo.Groups
		userSubject = authInfo.UserSubject
		userEmail = authInfo.UserEmail
		err = authErr
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
		if userId == "" {
			return // Already redirected to auth provider
		}
	}

	s.Trace().Msgf("Authenticated user %s, doing authorization check", userId)
	// Grant checks for stage/preview apps are done against the main app path
	grantPathDomain := mainAppPathDomain(app.AppPathDomain(), app.MainApp, app.LinkedAppPath)
	authorized, err := s.rbacManager.AuthorizeAppAccess(userId, grantPathDomain, groups, app.UserID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !authorized {
		// The user is authenticated but not authorized (no app:access grant): 403,
		// not 401 - re-authenticating would not help
		s.Warn().Msgf("User %s is not authorized to access app %s", userId, app.AppPathDomain())
		http.Error(w, fmt.Sprintf("Forbidden : %s does not have access to %s", userId, app.AppPathDomain()), http.StatusForbidden)
		return
	}

	// Carry the per-request identity/authorization values in a single context
	// node (authContext) instead of a chain of context.WithValue calls, each of
	// which would allocate a heap valueCtx. customPerms/rbacEnabled are filled
	// in below once the other values are readable through the context.
	authCtx := &authContext{
		Context:     r.Context(),
		userId:      userId,
		userSubject: userSubject,
		userEmail:   userEmail,
		appId:       string(app.Id),
		pathDomain:  grantPathDomain,
		appAuth:     appAuth,
		groups:      groups,
		customPerms: make([]string, 0),
	}
	var ctx context.Context = authCtx

	appRBACEnabled := s.rbacManager.IsAppRBACEnabled(ctx)
	if appRBACEnabled || rbac.HasTestUrlPerms(ctx) {
		// Under a _cl_perm test URL directive GetCustomPermissions returns the
		// simulated set (RBAC is inactive for the app then, so the computed set
		// would be allow-all). RBAC_ENABLED below stays the real value; the app
		// visible surfaces report enabled separately (see rbac.AppRBACActive)
		authCtx.customPerms, err = s.rbacManager.GetCustomPermissions(ctx)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	authCtx.rbacEnabled = appRBACEnabled

	contextShared := ctx.Value(types.SHARED)
	if contextShared != nil {
		// allow audit middleware to access the user id
		cs := contextShared.(*ContextShared)
		cs.UserId = userId
		cs.AppId = string(app.Id)
	}
	r = r.WithContext(ctx)
	stripOpenRunCookies(r)

	// The request is authenticated and authorized: initialize the app. Runs
	// after the forward auth check (below), which can still refuse the request
	var appHandler http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served, ok := appInit.ensureOrFail(w)
		if !ok {
			return
		}
		if loadedMCPRegion(served, requestPath) != nil {
			// The app was replaced by a version which serves this path as
			// its MCP region, which takes bearer credentials only
			http.Error(w, "app "+served.AppPathDomain().String()+" was updated, retry the request", http.StatusServiceUnavailable)
			return
		}
		if !served.AppConfig.Security.DisableCSRFProtection {
			// wrap the app with the csrf middleware
			s.csrfMiddleware.Handler(served).ServeHTTP(w, r)
			return
		}
		served.ServeHTTP(w, r)
	})
	if forwardConfig != nil {
		appHandler = s.forwardAuthMiddleware(appHandler, forwardConfig)
	}
	// Authentication successful, serve the app
	appHandler.ServeHTTP(w, r)
}

// usesSessionCookieAuth reports whether an auth type ALWAYS authenticates
// through a session cookie. system/builtin stay false: browsers use the form
// login session cookie, but basic auth API clients must keep working on any
// matched host, so their canonical-domain redirect happens only when the
// form login flow starts (see authenticateAndServeApp)
func usesSessionCookieAuth(authType string) bool {
	if authType == "" || authType == string(types.AppAuthnNone) || authType == string(types.AppAuthnSystem) ||
		authType == string(types.AppAuthnBuiltin) {
		return false
	}
	if authType == "cert" || strings.HasPrefix(authType, "cert_") {
		return false
	}
	return true
}

// hxRedirect issues a redirect that also works for HTMX requests: HTMX ajax
// requests follow redirects internally (swapping the target), so a full page
// navigation needs the HX-Redirect header instead of a 3xx status
func hxRedirect(w http.ResponseWriter, r *http.Request, url string, code int) {
	if r.Header.Get("HX-Request") == "true" {
		w.Header().Set("HX-Redirect", url)
		return
	}
	http.Redirect(w, r, url, code)
}

// redirectToCanonicalDomain redirects a fallback-matched request on an unknown
// host to the app's configured domain, so auth nonce/session cookies are only
// ever set on the canonical host. Reports whether a redirect was written
func (s *Server) redirectToCanonicalDomain(w http.ResponseWriter, r *http.Request, app *app.App) bool {
	if !s.Config().System.FallbackUnknownDomains {
		return false
	}
	canonicalURL, redirectNeeded := s.canonicalAuthRedirectURL(r, app.AppPathDomain())
	if !redirectNeeded {
		return false
	}
	hxRedirect(w, r, canonicalURL, http.StatusFound)
	return true
}

// isBrowserNavigation reports whether the request looks like an interactive
// browser navigation (or an HTMX request), for which an HTML login page is a
// better response than a WWW-Authenticate basic auth challenge
func isBrowserNavigation(r *http.Request) bool {
	if r.Header.Get("HX-Request") == "true" {
		return true
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

// canStartLogin reports whether an app request that has no usable session
// may start an OAuth/OIDC or SAML login handshake. Only a request the user
// will see the result of (a top level navigation, or an HTMX request, which
// turns the HX-Redirect into one) should start a login: a background request
// (a service worker script update, a fetch or EventSource poller from a tab
// whose session expired) could never finish the redirect flow, and each
// would cost a keystore row, a login cookie and a login start of the
// client's rate budget. (Logins in flight do not disturb each other: their
// state is per login, see login_cookie.go.)
//
// Decision, in order:
//  1. A speculative load (prefetch, prerender) never starts a login, even
//     when it is an HTMX request: the user did not ask for it.
//  2. An HTMX request starts a login (HX-Redirect), as before. htmx pollers
//     (hx-trigger="every ...") therefore still start logins; they cannot be
//     told apart from a click.
//  3. With fetch metadata present (browsers send it to potentially
//     trustworthy origins, https and localhost), only Sec-Fetch-Mode
//     "navigate" starts a login.
//  4. Without fetch metadata (plain http on a LAN address, older clients),
//     a request accepting HTML starts a login. This is a heuristic: a
//     background GET that asks for text/html passes it. Any method is
//     accepted, so a form submission to a page whose session expired
//     restarts the login the way a navigation with metadata does.
//
// The form login keeps its own HTML/HTMX heuristic (isBrowserNavigation),
// which also decides between the login page and the Basic challenge.
func canStartLogin(r *http.Request) bool {
	if isSpeculativeRequest(r) {
		return false
	}
	if r.Header.Get("HX-Request") == "true" {
		return true
	}
	if mode := r.Header.Get("Sec-Fetch-Mode"); mode != "" {
		return mode == "navigate"
	}
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

// isSpeculativeRequest reports whether the request is a speculative load
// the user did not navigate to: a prefetch or prerender. Chrome sends
// Sec-Purpose as "prefetch" or "prefetch;prerender" (a ';' separated list,
// "prefetch;anonymous-client-ip" for the private prefetch proxy); Safari and
// older Firefox send the legacy Purpose: prefetch, older Firefox X-moz:
// prefetch
func isSpeculativeRequest(r *http.Request) bool {
	for _, value := range r.Header.Values("Sec-Purpose") {
		for _, token := range strings.Split(value, ";") {
			switch strings.ToLower(strings.TrimSpace(token)) {
			case "prefetch", "prerender":
				return true
			}
		}
	}
	return strings.EqualFold(r.Header.Get("Purpose"), "prefetch") ||
		strings.EqualFold(r.Header.Get("X-Moz"), "prefetch")
}

// denyLoginStart answers an unauthenticated request that may not start a
// login (canStartLogin): a 401 which changes nothing, no cookie is set or
// cleared and no login state is written. App code sees a plain 401 on its
// fetch and can reload the page, which starts the login as a navigation
func denyLoginStart(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, "authentication required, reload the page to sign in", http.StatusUnauthorized)
}

func sameAppRequestDomain(requestDomain, appDomain string) bool {
	if strings.EqualFold(requestDomain, appDomain) {
		return true
	}
	if requestDomain == "localhost" && appDomain == "127.0.0.1" {
		return true
	}
	if requestDomain == "127.0.0.1" && appDomain == "localhost" {
		return true
	}
	return false
}

func (s *Server) canonicalAuthRedirectURL(r *http.Request, appPathDomain types.AppPathDomain) (string, bool) {
	requestDomain := system.GetHostname(r.Host)
	canonicalDomain := cmp.Or(appPathDomain.Domain, s.Config().System.DefaultDomain)
	if requestDomain == "" || canonicalDomain == "" || sameAppRequestDomain(requestDomain, canonicalDomain) {
		return "", false
	}

	requestURL := *r.URL
	requestURL.Scheme = system.GetRequestScheme(r, s.Config().Security.TrustedProxies)

	if _, port, err := net.SplitHostPort(r.Host); err == nil {
		requestURL.Host = net.JoinHostPort(canonicalDomain, port)
	} else {
		requestURL.Host = formatRedirectHost(canonicalDomain)
	}

	return requestURL.String(), true
}

// reservedAuthDomainClash reports whether an app's effective serving domain is
// the reserved auth callback domain, on which no apps are served (callApp 404s
// the host, so a clashing app would be unreachable). The effective domain is
// checked: an app with an empty domain serves on system.default_domain
func (s *Server) reservedAuthDomainClash(domain string) (string, bool) {
	if s.formLogin == nil {
		return "", false
	}
	authDomain, ok := s.formLogin.reservedAuthDomain()
	if !ok {
		return "", false
	}
	effective := cmp.Or(domain, s.Config().System.DefaultDomain)
	return authDomain, strings.EqualFold(effective, authDomain)
}

func isOpenRunCookieName(name string) bool {
	if name == types.GOTHIC_SESSION_COOKIE ||
		strings.HasPrefix(name, types.LOGIN_COOKIE_PREFIX) || strings.HasPrefix(name, types.LOGIN_BINDING_COOKIE_PREFIX) ||
		strings.HasPrefix(name, types.LOGOUT_MARKER_COOKIE_PREFIX) {
		return true
	}
	if !strings.Contains(name, types.OPENRUN_COOKIE_MARKER) {
		return false
	}
	return strings.HasSuffix(name, "_"+types.OAUTH_SESSION_COOKIE) ||
		strings.HasSuffix(name, "_"+types.SAML_SESSION_COOKIE)
}

func isCookieWhitespace(b byte) bool {
	return b == ' ' || b == '\t'
}

func stripOpenRunCookieHeader(cookieHeader string) (string, bool) {
	if cookieHeader == "" {
		return "", false
	}
	if !strings.Contains(cookieHeader, types.OPENRUN_COOKIE_MARKER) && !strings.Contains(cookieHeader, types.GOTHIC_SESSION_COOKIE) &&
		!strings.Contains(cookieHeader, types.LOGIN_COOKIE_PREFIX) && !strings.Contains(cookieHeader, types.LOGIN_BINDING_COOKIE_PREFIX) &&
		!strings.Contains(cookieHeader, types.LOGOUT_MARKER_COOKIE_PREFIX) {
		return cookieHeader, false
	}

	var builder strings.Builder
	builder.Grow(len(cookieHeader))
	changed := false
	start := 0
	for start < len(cookieHeader) {
		end := strings.IndexByte(cookieHeader[start:], ';')
		if end < 0 {
			end = len(cookieHeader)
		} else {
			end += start
		}

		pairStart := start
		for pairStart < end && isCookieWhitespace(cookieHeader[pairStart]) {
			pairStart++
		}
		pairEnd := end
		for pairEnd > pairStart && isCookieWhitespace(cookieHeader[pairEnd-1]) {
			pairEnd--
		}

		if pairStart < pairEnd {
			pair := cookieHeader[pairStart:pairEnd]
			name, _, _ := strings.Cut(pair, "=")
			name = strings.TrimRight(name, " \t")

			if isOpenRunCookieName(name) {
				changed = true
			} else {
				if builder.Len() != 0 {
					builder.WriteString("; ")
				}
				builder.WriteString(pair)
			}
		}

		if end == len(cookieHeader) {
			break
		}
		start = end + 1
	}

	if !changed {
		return cookieHeader, false
	}
	return builder.String(), true
}

func stripOpenRunCookies(r *http.Request) {
	cookieHeaders, ok := r.Header["Cookie"]
	if !ok || len(cookieHeaders) == 0 {
		return
	}

	changed := false
	writeIdx := 0
	for _, cookieHeader := range cookieHeaders {
		filteredHeader, headerChanged := stripOpenRunCookieHeader(cookieHeader)
		if headerChanged {
			changed = true
		}
		if filteredHeader == "" {
			continue
		}
		cookieHeaders[writeIdx] = filteredHeader
		writeIdx++
	}

	if !changed {
		return
	}
	if writeIdx == 0 {
		r.Header.Del("Cookie")
		return
	}
	r.Header["Cookie"] = cookieHeaders[:writeIdx]
}

// verifyClientCerts verifies the client certificate, whether it is signed by one
// of the root CAs in the authName config
func (s *Server) verifyClientCerts(r *http.Request, authName string) error {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return fmt.Errorf("client certificate required")
	}

	requestCert := r.TLS.PeerCertificates[0]
	clientConfig, ok := s.Config().ClientAuth[authName]
	if !ok {
		return fmt.Errorf("client auth config not found for %s", authName)
	}

	opts := x509.VerifyOptions{
		Roots:         clientConfig.RootCAs,
		Intermediates: x509.NewCertPool(),
		// The default key usage check is server auth: a client certificate
		// issued with the usual clientAuth-only extended key usage would be
		// refused, while a server certificate from the same CA would pass
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}

	for _, cert := range r.TLS.PeerCertificates[1:] {
		opts.Intermediates.AddCert(cert)
	}

	if _, err := requestCert.Verify(opts); err != nil {
		return fmt.Errorf("client certificate verification failed: %w", err)
	}

	return nil
}

func (s *Server) MatchApp(hostHeader, matchPath string) (types.AppInfo, error) {
	// Str fields instead of Msgf: format args are boxed at the call site even
	// when the level is disabled, and this runs for every app request
	s.Trace().Str("host", hostHeader).Str("path", matchPath).Msg("MatchApp")
	domainApps, domainMap, err := s.apps.GetAppsFullInfo()
	if err != nil {
		return types.AppInfo{}, err
	}
	matchPath = normalizePath(matchPath)
	if hostHeader == "127.0.0.1" {
		hostHeader = "localhost"
	}

	if s.Config().System.FallbackUnknownDomains && !domainMap[hostHeader] {
		// Request to unknown domain, match against default domain
		hostHeader = s.Config().System.DefaultDomain
	}

	// Apps are indexed by effective domain, only the request domain's apps
	// are scanned (in the same newest-first order as the full app list)
	for _, appInfo := range domainApps[hostHeader] {
		if strings.HasPrefix(matchPath, appInfo.Path) {
			if len(appInfo.Path) == 1 || len(appInfo.Path) == len(matchPath) || matchPath[len(appInfo.Path)] == '/' {
				if appInfo.Path == "/" && isInternalAppPath(matchPath) {
					continue
				}
				if s.Debug().Enabled() {
					s.Debug().Msgf("Matched app %s for path %s", appInfo, matchPath)
				}
				return appInfo, nil
			}
		}
	}

	return types.AppInfo{}, errors.New("no matching app found")
}

// checkFolderInCheckout verifies that the folder of a git source url is
// inside the checkout after symlinks are resolved
func checkFolderInCheckout(repo, checkoutFolder string) error {
	resolvedRepo, err := filepath.EvalSymlinks(repo)
	if err != nil {
		return fmt.Errorf("error resolving git checkout: %w", err)
	}
	resolvedFolder, err := filepath.EvalSymlinks(checkoutFolder)
	if err != nil {
		return fmt.Errorf("error resolving source folder in git checkout: %w", err)
	}
	inside, err := system.PathWithinDir(resolvedRepo, resolvedFolder)
	if err != nil {
		return err
	}
	if !inside {
		return fmt.Errorf("source folder in the git repo resolves outside the checkout through a symlink")
	}
	return nil
}

// isCustomStageAt reports whether a request's stage_at value names a custom
// stage domain, as opposed to one of the derived modes or no value
func isCustomStageAt(stageAt string) bool {
	switch strings.ToLower(strings.TrimSpace(stageAt)) {
	case "", stageAtPath, stageAtDomain, stageAtDomainSuffix:
		return false
	}
	return true
}

// CheckAppValid returns the existing app whose path overlaps matchPath on the
// domain, empty if there is none. Apps without a domain are served on the
// default domain, so no domain and the default domain are one namespace
func (s *Server) CheckAppValid(domain, matchPath string) (string, error) {
	domains := []string{domain}
	if defaultDomain := s.Config().System.DefaultDomain; defaultDomain != "" {
		if domain == "" {
			domains = append(domains, defaultDomain)
		} else if strings.EqualFold(domain, defaultDomain) {
			domains = append(domains, "")
		}
	}
	for _, d := range domains {
		matchedApp, err := s.checkAppValidDomain(d, matchPath)
		if err != nil || matchedApp != "" {
			return matchedApp, err
		}
	}
	return "", nil
}

func (s *Server) checkAppValidDomain(domain, matchPath string) (string, error) {
	paths, err := s.db.GetAppsForDomain(domain)
	if err != nil {
		return "", err
	}
	matchedApp := ""
	for _, path := range paths {
		// If /test is in use, do not allow /test/other
		if strings.HasPrefix(matchPath, path) {
			if len(path) == 1 || len(path) == len(matchPath) || matchPath[len(path)] == '/' {
				matchedApp = types.AppPathDomain{Domain: domain, Path: path}.String()
				s.Debug().Msgf("Matched app %s for path %s", matchedApp, matchPath)
				break
			}
		}

		// If /test/other is in use, do not allow /test
		if strings.HasPrefix(path, matchPath) {
			if len(matchPath) == 1 || len(path) == len(matchPath) || path[len(matchPath)] == '/' {
				matchedApp = types.AppPathDomain{Domain: domain, Path: path}.String()
				s.Debug().Msgf("Matched app %s for path %s", matchedApp, matchPath)
				break
			}
		}
	}

	return matchedApp, nil
}

func (s *Server) auditApp(ctx context.Context, tx types.Transaction, app *app.App, approve bool) (*types.ApproveResult, error) {
	auditResult, err := app.Audit()
	if err != nil {
		return nil, err
	}

	if approve {
		s.approveAuditResult(app, auditResult)
	}

	if err := s.db.UpdateAppMetadata(ctx, tx, app.AppEntry); err != nil {
		return nil, err
	}

	return auditResult, nil
}

func (s *Server) approveAuditResult(app *app.App, auditResult *types.ApproveResult) {
	app.Metadata.Loads = auditResult.NewLoads
	app.Metadata.Permissions = auditResult.NewPermissions
	auditResult.Approved = true
	s.Info().Msgf("Approved app %s %s: loads=%+v permissions=%+v",
		app.Path, app.Domain, auditResult.NewLoads, auditResult.NewPermissions)
}

func (s *Server) CompleteTransaction(ctx context.Context, tx types.Transaction, entries []types.AppPathDomain, dryRun bool, op string) error {
	if dryRun {
		return nil
	}

	committed := false
	if tx.Tx != nil { // Used when called in a context where the transaction is handled by the caller
		if err := tx.Commit(); err != nil {
			return err
		}
		committed = true
	}

	// Update the in memory cache
	if entries != nil {
		if err := s.apps.ClearAppsAudit(ctx, entries, op); err != nil {
			if committed {
				s.Error().Err(err).Msg("post-commit app audit cleanup failed")
				return nil
			}
			return err
		}
	}

	return nil
}

// getStageApp returns the stage app of a prod app. tx may be empty, the
// entry is then read outside a transaction
func (s *Server) getStageApp(ctx context.Context, tx types.Transaction, appEntry *types.AppEntry) (*types.AppEntry, error) {
	if !strings.HasPrefix(string(appEntry.Id), types.ID_PREFIX_APP_PROD) {
		return nil, fmt.Errorf("cannot get stage for non-prod app %s", appEntry.AppPathDomain())
	}

	stageAppPath, err := parseLinkedAppPathDomain(appEntry.LinkedAppPath)
	if err != nil {
		stageAppPath = pathBasedStageApp(appEntry)
	}
	if !tx.IsInitialized() {
		return s.db.GetAppEntry(ctx, stageAppPath)
	}
	return s.db.GetAppEntryTx(ctx, tx, stageAppPath)
}

// getStageAppNoTx is getStageApp outside a transaction
func (s *Server) getStageAppNoTx(ctx context.Context, appEntry *types.AppEntry) (*types.AppEntry, error) {
	return s.getStageApp(ctx, types.Transaction{}, appEntry)
}

func pathBasedStageApp(appEntry *types.AppEntry) types.AppPathDomain {
	stageAppPath := appEntry.AppPathDomain()
	stageAppPath.Path += types.STAGE_SUFFIX
	return stageAppPath
}

// Staging modes for system.stage_at and the per app stage_at. Any other value
// is a custom staging domain
const (
	stageAtPath         = "path"          // same domain, _cl_stage suffixed to the path
	stageAtDomain       = "domain"        // stage label prepended: stage.app.example.com
	stageAtDomainSuffix = "domain_suffix" // stage label after the app label: app.stage.example.com
)

// isStageAtMode reports whether the value is one of the staging mode names
// (as opposed to a custom staging domain)
func isStageAtMode(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case stageAtPath, stageAtDomain, stageAtDomainSuffix:
		return true
	}
	return false
}

func (s *Server) stageAppPathDomain(prodApp types.AppPathDomain, stageAt string) (types.AppPathDomain, error) {
	stageAt = cmp.Or(strings.TrimSpace(stageAt), strings.TrimSpace(s.Config().System.StageAt), stageAtDomainSuffix)
	config := s.Config().System
	switch mode := strings.ToLower(stageAt); mode {
	case stageAtPath:
		return types.AppPathDomain{Domain: prodApp.Domain, Path: prodApp.Path + types.STAGE_SUFFIX}, nil
	case stageAtDomain, stageAtDomainSuffix:
		domain := cmp.Or(prodApp.Domain, config.DefaultDomain)
		if domain == "" {
			return types.AppPathDomain{}, fmt.Errorf("stage app domain could not be derived because app domain and default_domain are empty")
		}
		stage := stageDomain(domain, config.DefaultStageDomain)
		if mode == stageAtDomainSuffix {
			stage = stageDomainSuffix(domain, config.DefaultDomain, config.DefaultStageDomain)
		}
		if strings.Contains(stage, ":") {
			// domain:path could not be parsed back from the stored link to the stage app
			return types.AppPathDomain{}, fmt.Errorf("derived stage domain %q cannot contain ':', "+
				"check default_stage_domain and default_domain or set stage_at for the app", stage)
		}
		return types.AppPathDomain{Domain: stage, Path: prodApp.Path}, nil
	default:
		domain, err := s.normalizeStageDomain(stageAt)
		if err != nil {
			return types.AppPathDomain{}, err
		}
		return types.AppPathDomain{Domain: domain, Path: prodApp.Path}, nil
	}
}

func (s *Server) normalizeStageDomain(domain string) (string, error) {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return "", fmt.Errorf("stage domain cannot be empty")
	}
	if strings.Contains(domain, ":") {
		return "", fmt.Errorf("stage domain %q cannot contain ':'", domain)
	}
	return s.normalizeRelativeDomain(domain, "stage domain")
}

func (s *Server) normalizeRelativeDomain(domain, label string) (string, error) {
	if strings.HasSuffix(domain, ".") {
		if s.Config().System.DefaultDomain == "" {
			return "", fmt.Errorf("%s cannot end with '.' since default_domain is not configured", label)
		}
		domain += s.Config().System.DefaultDomain
	}
	return domain, nil
}

func stageDomain(domain, defaultStageDomain string) string {
	defaultStageDomain = cmp.Or(strings.TrimSpace(defaultStageDomain), "stage")
	if strings.HasSuffix(defaultStageDomain, ".") {
		return defaultStageDomain + domain
	}
	return defaultStageDomain + "." + domain
}

// stageDomainSuffix derives the staging domain for the "domain_suffix" mode:
// the stage label goes after the first label of the prod domain, so that
// app.example.com stages at app.stage.example.com and the staging apps of
// *.example.com are covered by *.stage.example.com (one DNS wildcard, one
// wildcard certificate). Apex domains (see isStageApexDomain) have no parent
// to put the label in, they get it prepended like the "domain" mode does.
// domain is the effective prod domain (the app domain, or default_domain for
// apps without one) and must not be empty
func stageDomainSuffix(domain, defaultDomain, defaultStageDomain string) string {
	label := strings.TrimSuffix(strings.TrimSpace(defaultStageDomain), ".")
	if label == "" {
		label = "stage"
	}
	if isStageApexDomain(domain, defaultDomain) {
		return label + "." + domain
	}
	first, parent, _ := strings.Cut(domain, ".")
	return first + "." + label + "." + parent
}

// stageApexLookupProfile maps a domain to the form the public suffix list is
// written in: lower case, unicode normalized, punycode. The hostname checks
// of the lookup mapping are off, since this classifies names and does not
// validate them: app domains can have underscores, and hyphens anywhere
var stageApexLookupProfile = idna.New(idna.MapForLookup(), idna.StrictDomainName(false), idna.CheckHyphens(false))

// isStageApexDomain reports whether the domain is one whose parent cannot be
// assumed to belong to the operator, in which case the stage label can only
// be prepended. The default domain, bare hostnames and IP addresses are apex
// domains. Subdomains of the default domain are not (the default domain is
// the one zone the operator is known to use for apps). For everything else
// the public suffix list decides: registrable domains (example.org,
// example.co.uk, name.github.io) and public suffixes are apex domains, so the
// label never lands in a zone like stage.org or stage.co.uk. This is a
// classification of what the create path accepts, not hostname validation
func isStageApexDomain(domain, defaultDomain string) bool {
	if equalFoldASCII(domain, defaultDomain) {
		return true
	}
	if !strings.Contains(domain, ".") || strings.HasPrefix(domain, ".") ||
		strings.HasSuffix(domain, ".") || strings.Contains(domain, "..") {
		return true // bare hostname, or a malformed name with an empty label
	}
	if net.ParseIP(domain) != nil {
		return true
	}

	lookup, err := stageApexLookupProfile.ToASCII(domain)
	if err != nil {
		// Not a name which can be mapped (bad punycode, disallowed characters).
		// Checked before the default domain rule: the labels of such a name
		// are not known to be where its "." are
		return true
	}
	if strings.Count(lookup, ".") != strings.Count(domain, ".") {
		// The mapping changed the label boundaries: the name has characters
		// which are label separators to a resolver but not a "." (like the
		// ideographic full stop). The first "." is then not the end of the
		// first label, inserting after it could leave the parent domain
		return true
	}
	if isProperSubdomain(domain, defaultDomain) {
		return false
	}
	registrable, err := publicsuffix.EffectiveTLDPlusOne(lookup)
	// An error means the name is itself a public suffix
	return err != nil || registrable == lookup
}

// isProperSubdomain reports whether domain is below parent, on a label
// boundary (notexample.com is not below example.com). Comparison is ASCII
// case insensitive
func isProperSubdomain(domain, parent string) bool {
	if parent == "" || len(domain) <= len(parent)+1 {
		return false
	}
	split := len(domain) - len(parent)
	return domain[split-1] == '.' && equalFoldASCII(domain[split:], parent)
}

// equalFoldASCII compares two strings byte by byte, ignoring the case of
// ASCII letters only. Unlike strings.EqualFold it does no unicode case
// folding, so non ASCII names have to match exactly
func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if 'A' <= ca && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if 'A' <= cb && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

func parseLinkedAppPathDomain(linkedAppPath string) (types.AppPathDomain, error) {
	if linkedAppPath == "" {
		return types.AppPathDomain{}, fmt.Errorf("linked app path is not set")
	}
	return parseAppPath(linkedAppPath)
}

func isInternalAppPath(path string) bool {
	return strings.HasPrefix(path, "/"+types.STAGE_SUFFIX) ||
		strings.HasPrefix(path, "/"+types.PREVIEW_SUFFIX)
}

// mainAppPathDomain returns the path-domain used for grant checks and glob matching.
// For prod/dev apps it is the app's own path-domain. For linked (stage/preview) apps it is
// the main app's path-domain, resolved from the stored linked app path, falling back to
// legacy suffix trimming for apps that predate the linked_app_path column.
func mainAppPathDomain(inpApp types.AppPathDomain, mainApp types.AppId, linkedAppPath string) types.AppPathDomain {
	if mainApp == "" {
		return inpApp
	}
	if pathDomain, err := parseLinkedAppPathDomain(linkedAppPath); err == nil {
		return pathDomain
	}
	inpApp.Path = strings.TrimSuffix(inpApp.Path, types.STAGE_SUFFIX)
	inpApp.Path = strings.TrimSuffix(inpApp.Path, types.PREVIEW_SUFFIX)
	return inpApp
}

const REPO_FOLDER_SEPERATOR = "//"

// parseGitUrl splits a git source url into the repo to clone and the folder
// within the checkout. The folder is joined onto the checkout directory, so
// it must stay inside it: parent components are refused (a url like
// host/org/repo/../../x would otherwise select a directory outside the
// checkout, bypassing the disk source rules)
func parseGitUrl(sourceUrl string, usingSSH bool) (repo, folder string, err error) {
	repo, folder, err = splitGitUrl(sourceUrl, usingSSH)
	if err != nil {
		return "", "", err
	}
	for _, part := range strings.Split(folder, "/") {
		if part == ".." {
			return "", "", fmt.Errorf("invalid git url %s: the folder within the repo cannot contain parent (..) components", sourceUrl)
		}
	}
	if err := checkGitScpUrl(repo); err != nil {
		return "", "", err
	}
	return repo, folder, nil
}

// checkGitScpUrl refuses a repo url which starts with git@ without being a
// well formed git@host:path url. The git library would open such a value as
// a path on the server's disk (see system.IsScpGitUrl), bypassing the disk
// source rules. Checked on the repo as it is handed to the library, on top
// of the system.IsGit classification of the source
func checkGitScpUrl(repo string) error {
	if strings.HasPrefix(repo, system.GitScpPrefix) && !system.IsScpGitUrl(repo) {
		return fmt.Errorf("invalid git url %q: expected git@host:orgName/repoName", repo)
	}
	return nil
}

func splitGitUrl(sourceUrl string, usingSSH bool) (repo, folder string, err error) {
	if !strings.HasSuffix(sourceUrl, "/") {
		sourceUrl = sourceUrl + "/"
	}

	// GitLab supports groups and subgroups, like gitlab.com/g16004341/g2/pr1/app1
	// OpenRun requires such urls to be specified with // separator for the folder path
	// like gitlab.com/g16004341/g2/pr1//app1

	if strings.HasPrefix(sourceUrl, "git@") {
		if strings.Contains(sourceUrl, REPO_FOLDER_SEPERATOR) {
			repo, folder, _ := strings.Cut(sourceUrl, REPO_FOLDER_SEPERATOR)
			return repo, folder, nil
		}

		// Using git url format
		split := strings.SplitN(sourceUrl, "/", 3)
		if len(split) != 3 {
			return "", "", fmt.Errorf("invalid github url: %s, expected git@github.com:orgName/repoName or git@github.com:orgName/repoName/folder", sourceUrl)
		}

		return fmt.Sprintf("%s/%s", split[0], split[1]), split[2], nil
	}

	if !strings.HasPrefix(sourceUrl, "http://") && !strings.HasPrefix(sourceUrl, "https://") {
		sourceUrl = "https://" + sourceUrl
	}

	url, err := url.Parse(sourceUrl)
	if err != nil {
		return "", "", err
	}

	if strings.Contains(url.Path, REPO_FOLDER_SEPERATOR) {
		repo, folder, _ := strings.Cut(url.Path, REPO_FOLDER_SEPERATOR)
		if usingSSH {
			repo = strings.TrimPrefix(repo, "/")
			// Use git url like git@github.com:openrundev/openrun.git
			gitUrl := fmt.Sprintf("git@%s:%s.git", url.Host, repo)
			return gitUrl, folder, nil
		}
		return fmt.Sprintf("%s://%s%s", url.Scheme, url.Host, repo), folder, nil
	}

	split := strings.SplitN(url.Path, "/", 4)
	if len(split) == 4 {
		if usingSSH {
			// Use git url like git@github.com:openrundev/openrun.git
			gitUrl := fmt.Sprintf("git@%s:%s/%s.git", url.Host, split[1], split[2])
			return gitUrl, split[3], nil
		}
		return fmt.Sprintf("%s://%s/%s/%s", url.Scheme, url.Host, split[1], split[2]), split[3], nil
	}

	return "", "", fmt.Errorf("invalid github url: %s, expected github.com/orgName/repoName or github.com/orgName/repoName/folder", sourceUrl)
}

// gitSchemeRegex is the git library's test for a scheme://... url. Anything
// else which is not user@host:path is opened as a path on the local disk
var gitSchemeRegex = regexp.MustCompile(`^[^:]+://`)

// builderGitRepoUrl returns the clone url for a [builder_git] repo: host
// paths like github.com/org/repo get the https scheme, git@host:path and
// scheme urls are used as they are. localPath is set when the url is an
// explicit file:// repo on the server's disk; those are allowed here, the
// write of the config entry is what is gated (checkDynamicEntry). The
// result is verified against the git library's own endpoint parsing, so
// nothing but an explicit file:// url can reach its local file transport
func builderGitRepoUrl(repo string) (repoUrl string, localPath string, err error) {
	repoUrl = repo
	if !gitSchemeRegex.MatchString(repoUrl) && !strings.HasPrefix(repoUrl, system.GitScpPrefix) {
		repoUrl = "https://" + repoUrl
	}
	if err := checkGitScpUrl(repoUrl); err != nil {
		return "", "", err
	}
	endpoint, err := transport.NewEndpoint(repoUrl)
	if err != nil {
		return "", "", fmt.Errorf("invalid git url %q: %w", repo, err)
	}
	if endpoint.Protocol == "file" {
		if !strings.HasPrefix(strings.ToLower(repoUrl), "file://") {
			return "", "", fmt.Errorf("invalid git url %q: expected host/orgName/repoName, a scheme url or git@host:orgName/repoName", repo)
		}
		return repoUrl, cmp.Or(endpoint.Path, "/"), nil
	}
	return repoUrl, "", nil
}

type gitAuthEntry struct {
	user     string
	key      []byte
	password string
	usingSSH bool
}

// loadGitKey gets the git key from the config and loads the key from disk
func (s *Server) loadGitKey(gitAuth string) (*gitAuthEntry, error) {
	if gitAuth == "" {
		return &gitAuthEntry{
			user:     "",
			key:      []byte{},
			password: "",
			usingSSH: false, // default to non-SSH git url if no auth is specified
		}, nil
	}
	authEntry, ok := s.Config().GitAuth[gitAuth]
	if !ok {
		return nil, fmt.Errorf("git auth entry %s not found in server config", gitAuth)
	}

	// {{secret}} references are resolved here rather than at startup: the db
	// secret provider is bound only after the metadata database is up, so
	// startup resolution cannot support db backed git keys. authEntry is a
	// copy, the resolved values are not stored back into the config
	var err error
	if authEntry.PrivateKey, err = s.secretsMgr().EvalTemplate(authEntry.PrivateKey); err != nil {
		return nil, fmt.Errorf("error resolving git auth %s private_key: %w", gitAuth, err)
	}
	if authEntry.Password, err = s.secretsMgr().EvalTemplate(authEntry.Password); err != nil {
		return nil, fmt.Errorf("error resolving git auth %s password: %w", gitAuth, err)
	}

	gitKey := []byte{}
	user := authEntry.UserID
	usingSSH := false
	if authEntry.PrivateKey != "" {
		gitKey = []byte(authEntry.PrivateKey)
		user = cmp.Or(authEntry.UserID, "git") // https://github.com/src-d/go-git/issues/637, default user to "git"
		usingSSH = true
	} else if authEntry.KeyFilePath != "" {
		gitKey, err = os.ReadFile(authEntry.KeyFilePath)
		if err != nil {
			return nil, fmt.Errorf("error reading git key %s: %w", authEntry.KeyFilePath, err)
		}
		user = cmp.Or(authEntry.UserID, "git") // https://github.com/src-d/go-git/issues/637, default user to "git"
		usingSSH = true
	}

	return &gitAuthEntry{
		user:     user,
		key:      gitKey,
		password: authEntry.Password,
		usingSSH: usingSSH,
	}, nil
}

// checkoutAppSource resolves the directory an app's code is loaded from and
// records the source's git info on the entry: for a git source the checkout
// (a repo cache hit when prefetched), with the commit, message and branch
// stored on the version metadata; for a disk source the source dir, with the
// git info cleared. Returns NO_SOURCE when no files are to be loaded (no
// source, or an app served from disk). No database access
func (s *Server) checkoutAppSource(ctx context.Context, appEntry *types.AppEntry, ref GitRef, repoCache *RepoCache) (string, error) {
	if !system.IsGit(appEntry.SourceUrl) {
		appEntry.Metadata.VersionMetadata.GitBranch = ""
		appEntry.Metadata.VersionMetadata.GitCommit = ""
		appEntry.Metadata.GitAuthName = ""
		appEntry.Metadata.VersionMetadata.GitMessage = ""
		return s.diskLoadDir(appEntry)
	}

	gitAuth := cmp.Or(ref.GitAuth, appEntry.Metadata.GitAuthName)
	branch := checkoutBranch(ref.Branch, appEntry)
	repo, folder, message, hash, err := repoCache.CheckoutRepo(ctx, appEntry.SourceUrl, branch, ref.Commit, gitAuth, appEntry.IsDev)
	if err != nil {
		return "", err
	}
	checkoutFolder := repo
	if folder != "" {
		checkoutFolder = path.Join(repo, folder)
		// The folder comes from the repository: a symlink there (the folder
		// itself or a parent of it) must not make the server load files
		// from outside the checkout
		if err := checkFolderInCheckout(repo, checkoutFolder); err != nil {
			return "", err
		}
	}

	if appEntry.IsDev {
		// Dev app from git, we need to point the app to the local checkout location
		appEntry.Settings.OrigSourceUrl = appEntry.SourceUrl
		appEntry.SourceUrl = checkoutFolder
	}

	// The git info is persisted into the app_version metadata with the load,
	// and into the app metadata by the caller
	appEntry.Metadata.VersionMetadata.GitCommit = hash
	appEntry.Metadata.VersionMetadata.GitMessage = message
	if ref.Commit != "" {
		appEntry.Metadata.VersionMetadata.GitBranch = ""
	} else {
		appEntry.Metadata.VersionMetadata.GitBranch = branch
	}
	appEntry.Metadata.GitAuthName = gitAuth

	s.Info().Msgf("Cloned git repo %s %s:%s folder %s to %s, commit %s: %s", repo,
		appEntry.Metadata.VersionMetadata.GitBranch, appEntry.Metadata.VersionMetadata.GitCommit, folder, repo, hash, message)
	return checkoutFolder, nil
}

// diskLoadDir returns the directory whose files are loaded into the database
// for a disk sourced app: the source dir, or NO_SOURCE for an app served
// from disk (its files are not copied into the database)
func (s *Server) diskLoadDir(appEntry *types.AppEntry) (string, error) {
	if s.staticServeFromDisk(appEntry) {
		if err := validateStaticDiskSource(appEntry.SourceUrl); err != nil {
			return "", err
		}
		return types.NO_SOURCE, nil
	}
	return appEntry.SourceUrl, nil
}

// assignNextVersion sets the entry's version metadata for the code being
// loaded: the app's highest stored version plus one, with the current version
// as the previous one (zero for an app with no versions). tx may be empty, a
// read transaction is then opened
func (s *Server) assignNextVersion(ctx context.Context, tx types.Transaction, appEntry *types.AppEntry) error {
	if !tx.IsInitialized() {
		var err error
		if tx, err = s.db.BeginTransaction(ctx); err != nil {
			return err
		}
		defer tx.Rollback() //nolint:errcheck
	}
	fileStore, err := metadata.NewFileStore(appEntry.Id, appEntry.Metadata.VersionMetadata.Version, s.db, tx)
	if err != nil {
		return err
	}
	highestVersion, err := fileStore.GetHighestVersion(ctx, tx, appEntry.Id)
	if err != nil {
		return fmt.Errorf("error getting highest version: %w", err)
	}
	prevVersion := appEntry.Metadata.VersionMetadata.Version
	if highestVersion == 0 {
		prevVersion = 0 // No previous version
	}
	appEntry.Metadata.VersionMetadata.PreviousVersion = prevVersion
	appEntry.Metadata.VersionMetadata.Version = highestVersion + 1
	return nil
}

// loadAppFiles records the next app version and loads the files under
// loadDir (from checkoutAppSource) into the database as that version. prep,
// when it holds the files of this source already hashed and compressed by the
// pre-pass, leaves only the inserts to run here
func (s *Server) loadAppFiles(ctx context.Context, tx types.Transaction, appEntry *types.AppEntry, loadDir string, prep *appPrep) error {
	s.Info().Msgf("Loading app sources from %s", loadDir)
	if err := s.assignNextVersion(ctx, tx, appEntry); err != nil {
		return err
	}
	fileStore, err := metadata.NewFileStore(appEntry.Id, appEntry.Metadata.VersionMetadata.Version, s.db, tx)
	if err != nil {
		return err
	}
	if prepared := prep.preparedFiles(loadDir, appEntry.Metadata.VersionMetadata.GitCommit); prepared != nil {
		return fileStore.AddAppVersionPrepared(ctx, tx, appEntry.Metadata, prepared)
	}
	return fileStore.AddAppVersionDisk(ctx, tx, appEntry.Metadata, loadDir)
}

// loadAppSource checks out the app's source and loads it into the database as
// a new version: checkoutAppSource followed by loadAppFiles
func (s *Server) loadAppSource(ctx context.Context, tx types.Transaction, appEntry *types.AppEntry, ref GitRef,
	repoCache *RepoCache, prep *appPrep) error {
	loadDir, err := s.checkoutAppSource(ctx, appEntry, ref, repoCache)
	if err != nil {
		return err
	}
	return s.loadAppFiles(ctx, tx, appEntry, loadDir, prep)
}

// specFilesFor returns the files of the named app spec, an empty set for no
// spec
func (s *Server) specFilesFor(spec types.AppSpec) (*types.SpecFiles, error) {
	if spec == "" {
		tf := make(types.SpecFiles)
		return &tf, nil
	}
	specFiles := s.GetAppSpec(spec)
	if specFiles == nil {
		return nil, fmt.Errorf("invalid app spec %s", spec)
	}
	return &specFiles, nil
}

func validateStaticDiskSource(sourceUrl string) error {
	fi, err := os.Stat(sourceUrl)
	if err != nil {
		return fmt.Errorf("error reading static_from_disk source %s: %w", sourceUrl, err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("static_from_disk source %s is not a directory", sourceUrl)
	}
	return nil
}

func (s *Server) FilterApps(appappPathGlob string, includeInternal bool) ([]types.AppInfo, error) {
	apps, err := s.db.GetAllApps(includeInternal)
	if err != nil {
		return nil, err
	}

	linkedApps := make(map[string][]types.AppInfo)
	var mainApps []types.AppInfo
	if includeInternal {
		mainApps = make([]types.AppInfo, 0, len(apps))

		for _, appInfo := range apps {
			if appInfo.MainApp != "" {
				linkedApps[string(appInfo.MainApp)] = append(linkedApps[string(appInfo.MainApp)], appInfo)
			} else {
				mainApps = append(mainApps, appInfo)
			}
		}
	} else {
		mainApps = apps
	}
	// Filter based on path spec. This is done on the main apps path only.
	filteredApps, err := rbac.ParseGlobFromInfo(appappPathGlob, mainApps)
	if err != nil {
		return nil, err
	}

	if !includeInternal {
		return filteredApps, nil
	}

	// Include staging and preview apps for prod apps
	result := make([]types.AppInfo, 0, 2*len(filteredApps))
	for _, appInfo := range filteredApps {
		result = append(result, appInfo)
		result = append(result, linkedApps[string(appInfo.Id)]...)
	}

	return result, nil
}

// GetInternalApp returns the app at exactly path, including internal
// (staging/preview) apps: the glob filter in GetApps matches main app paths
// only, so an internal app's path (e.g. stage.localhost:/x) would match
// nothing there. Authorization is enforced per app by GetApps
func (s *Server) GetInternalApp(ctx context.Context, path string) (*types.AppResponse, error) {
	all, err := s.GetApps(ctx, "all", true)
	if err != nil {
		return nil, err
	}
	for _, app := range all {
		if app.AppPathDomain().String() == path {
			return &app, nil
		}
	}
	return nil, fmt.Errorf("app %s not found", path)
}

func (s *Server) GetApps(ctx context.Context, appPathGlob string, internal bool) ([]types.AppResponse, error) {
	tx, err := s.db.BeginTransaction(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck

	filteredApps, err := s.FilterApps(appPathGlob, internal)
	if err != nil {
		return nil, types.CreateRequestError(err.Error(), http.StatusBadRequest)
	}

	userId := system.GetContextUserId(ctx)
	groups := system.GetContextGroups(ctx)
	ret := make([]types.AppResponse, 0, len(filteredApps))
	for _, app := range filteredApps {
		authorized, err := s.AuthorizeList(ctx, userId, &app, groups)
		if err != nil {
			return nil, types.CreateRequestError(err.Error(), http.StatusInternalServerError)
		}
		if !authorized {
			continue
		}
		retApp, err := s.db.GetAppEntryTx(ctx, tx, app.AppPathDomain)
		if err != nil {
			return nil, types.CreateRequestError(err.Error(), http.StatusInternalServerError)
		}

		stagedChanges := false
		if strings.HasPrefix(string(app.Id), types.ID_PREFIX_APP_PROD) {
			stageApp, err := s.getStageApp(ctx, tx, retApp)
			if err != nil {
				return nil, err
			}
			if stageApp.Metadata.VersionMetadata.Version != retApp.Metadata.VersionMetadata.Version {
				// staging app is at different version than prod app
				stagedChanges = true
			}
		}
		retApp = s.appEntryView(ctx, retApp, mainAppPathDomain(app.AppPathDomain, app.MainApp, app.LinkedAppPath), app.UserID)
		ret = append(ret, types.AppResponse{AppEntry: *retApp, StagedChanges: stagedChanges})
	}
	return ret, nil
}

// PreviewApp creates a preview app of the main app at mainAppPath, for the
// git commit commitId. Reads opts.Approve and opts.DryRun
func (s *Server) PreviewApp(ctx context.Context, mainAppPath, commitId string, opts DeployOptions) (*types.AppPreviewResponse, error) {
	mainAppPathDomain, err := parseAppPath(mainAppPath)
	if err != nil {
		return nil, err
	}

	repoCache, err := NewRepoCache(s)
	if err != nil {
		return nil, err
	}
	defer repoCache.Cleanup()

	// Check out the requested commit before the transaction is opened, so the
	// git network operations do not run while the transaction below is held.
	// Best-effort: errors are left for the in-transaction load to report. The
	// clone runs only when the caller holds the preview permission and the
	// preview does not already exist, so an unauthorized or duplicate request
	// cannot make the server fetch the repo; the authoritative checks run
	// under the transaction below
	if prefetchEntry, err := s.db.GetAppEntry(ctx, mainAppPathDomain); err == nil {
		previewPath := types.AppPathDomain{Domain: prefetchEntry.Domain,
			Path: prefetchEntry.Path + types.PREVIEW_SUFFIX + "_" + commitId}
		if _, err := s.db.GetAppEntry(ctx, previewPath); err != nil {
			if err := s.enforceAppPermEntry(ctx, types.PermissionPreview, prefetchEntry); err == nil {
				s.prefetchAppSource(ctx, prefetchEntry, GitRef{Commit: commitId, GitAuth: prefetchEntry.Metadata.GitAuthName}, repoCache, true)
			}
		}
	}

	tx, err := s.db.BeginTransaction(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck

	mainAppEntry, err := s.db.GetAppEntryTx(ctx, tx, mainAppPathDomain)
	if err != nil {
		return nil, err
	}

	if err := s.enforceAppPermEntry(ctx, types.PermissionPreview, mainAppEntry); err != nil {
		return nil, err
	}
	if opts.Approve {
		if err := s.enforceAppPermEntry(ctx, types.PermissionApprove, mainAppEntry); err != nil {
			return nil, err
		}
	}
	// The preview is a NEW app inheriting ownership and copying the main app's
	// bindings, and it runs a caller-selected commit with those credentials:
	// each copied binding is authorized like any new attach (binding:use)
	for _, bindingPath := range mainAppEntry.Metadata.Bindings {
		binding, err := s.db.GetBinding(ctx, tx, bindingPath)
		if err != nil {
			return nil, fmt.Errorf("binding %s not found: %w", bindingPath, err)
		}
		// A sqlite binding cannot be shared with a preview: the database is a
		// single-writer file, and with litestream the preview would replicate
		// its own (empty) history into the staged replica location, corrupting
		// it for the real staging app
		if binding.ServiceType == bindings.SqliteServiceType {
			return nil, fmt.Errorf("cannot create a preview of app %s: sqlite binding %s cannot be "+
				"shared with a preview app", mainAppPath, bindingPath)
		}
		if err := s.enforceBindingSource(ctx, tx, bindingPath); err != nil {
			return nil, err
		}
	}

	if !system.IsGit(mainAppEntry.SourceUrl) {
		return nil, fmt.Errorf("cannot preview app %s, source is not git", mainAppPath)
	}

	previewAppEntry := *mainAppEntry
	previewAppEntry.Path = mainAppEntry.Path + types.PREVIEW_SUFFIX + "_" + commitId
	previewAppEntry.MainApp = mainAppEntry.Id
	previewAppEntry.LinkedAppPath = mainAppEntry.AppPathDomain().String()
	previewAppEntry.Id = types.AppId(types.ID_PREFIX_APP_PREVIEW + string(mainAppEntry.Id)[len(types.ID_PREFIX_APP_PROD):])
	// Previews inherit ownership from the main app; the requester is audited separately.

	// Check if it already exists
	if _, err = s.db.GetAppEntryTx(ctx, tx, previewAppEntry.AppPathDomain()); err == nil {
		return nil, fmt.Errorf("preview app %s already exists", previewAppEntry.AppPathDomain())
	}

	previewAppEntry.Metadata.VersionMetadata = types.VersionMetadata{
		Version: 0,
	}

	if err := s.db.CreateApp(ctx, tx, &previewAppEntry); err != nil {
		return nil, err
	}

	// Checkout the git repo locally and load into database
	if err := s.loadAppSource(ctx, tx, &previewAppEntry, GitRef{Commit: commitId, GitAuth: previewAppEntry.Metadata.GitAuthName}, repoCache, nil); err != nil {
		return nil, fmt.Errorf("failed to load source %s from git: %w", previewAppEntry.SourceUrl, err)
	}

	// Create the in memory app object
	return withTemporaryApp(s, ctx, &previewAppEntry, tx, func(application *app.App) (*types.AppPreviewResponse, error) {

		s.Debug().Msgf("Created preview app %s %s", previewAppEntry.Path, previewAppEntry.Id)
		auditResult, err := s.auditApp(ctx, tx, application, opts.Approve)
		if err != nil {
			return nil, fmt.Errorf("app %s audit failed: %s", previewAppEntry.Id, err)
		}

		// Persist the metadata so that any git info is saved
		if err := s.db.UpdateAppMetadata(ctx, tx, &previewAppEntry); err != nil {
			return nil, err
		}

		// Persist the settings
		if err := s.db.UpdateAppSettings(ctx, tx, &previewAppEntry); err != nil {
			return nil, err
		}

		ret := &types.AppPreviewResponse{
			DryRun:        opts.DryRun,
			HttpUrl:       s.getAppHttpUrl(&previewAppEntry),
			HttpsUrl:      s.getAppHttpsUrl(&previewAppEntry),
			ApproveResult: *auditResult,
			Success:       true,
		}

		if auditResult.NeedsApproval && !opts.Approve {
			ret.Success = false // Needs approval but not approved, do not create the preview app
			return ret, nil
		}

		if opts.DryRun {
			return ret, nil
		}

		if err = tx.Commit(); err != nil {
			return nil, err
		}

		s.apps.ResetAllAppCache() // Clear the cache so that the new app is loaded next time
		return ret, nil
	})
}

// withTemporaryApp bounds an operation's app lifetime, including setup failures.
func withTemporaryApp[T any](s *Server, ctx context.Context, entry *types.AppEntry, tx types.Transaction, run func(*app.App) (T, error)) (T, error) {
	application, err := s.setupApp(ctx, entry, tx)
	if err != nil {
		var zero T
		return zero, fmt.Errorf("error setting up app %s: %w", entry.AppPathDomain(), err)
	}
	defer application.Close() //nolint:errcheck
	return run(application)
}
