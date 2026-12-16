// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package app

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/bmatcuk/doublestar/v4"
	"github.com/fsnotify/fsnotify"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/openrundev/openrun/internal/app/action"
	"github.com/openrundev/openrun/internal/app/appfs"
	"github.com/openrundev/openrun/internal/app/apptype"
	"github.com/openrundev/openrun/internal/app/dev"
	"github.com/openrundev/openrun/internal/app/starlark_type"
	"github.com/openrundev/openrun/internal/container"
	"github.com/openrundev/openrun/internal/rbac"
	"github.com/openrundev/openrun/internal/system"
	"github.com/openrundev/openrun/internal/telemetry"
	"github.com/openrundev/openrun/internal/types"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
	"go.starlark.net/starlark"
	"go.starlark.net/starlarkstruct"
	"go.starlark.net/syntax"
)

// App is the main object that represents a OpenRun app. It is created when the app is loaded
type App struct {
	*types.Logger
	*types.AppEntry
	Name         string
	CustomLayout bool
	// notifyClose asks the server to close this instance. It carries the
	// instance, not the path: the server evicts it only while it is still the
	// cached one, so a retired instance cannot evict its replacement
	notifyClose chan<- *App

	codeConfig  *apptype.CodeConfig
	sourceFS    *appfs.SourceFs
	initMutex   sync.Mutex
	initialized bool
	// recordedImageName is the generated image the database holds for the
	// app's version: the stored value at load, then what the server recorded
	// after a lazy container start (see Server.GetApp, which compares it
	// with the image the start determined and retries the recording until
	// it succeeds). Read on the request path
	recordedImageName atomic.Pointer[string]
	// reloadError is written by the file-watcher reload goroutine and read on
	// the request path, so it needs atomic access
	reloadError atomic.Pointer[error]
	// reloadObserver, when set, is told about each dev mode reload (see
	// SetReloadObserver)
	reloadObserver   atomic.Pointer[ReloadObserver]
	reloadStartTime  time.Time
	appDev           *dev.AppDev
	appStyle         *dev.AppStyle
	systemConfig     *types.SystemConfig
	storeInfo        *starlark_type.StoreInfo
	paramInfo        map[string]apptype.AppParam
	actionParamInfo  map[string]apptype.AppParam // params from action_params.star, nil when the file is absent
	paramValuesStr   map[string]string           // the param values for the app, from metadata and defaults
	paramDict        starlark.StringDict         // the Starlark param values for the app
	plugins          *AppPlugins
	containerHandler *ContainerHandler
	serverConfig     *types.ServerConfig

	globals            starlark.StringDict    // global variables defined in starlark code
	appDef             *starlarkstruct.Struct // app starlark definition
	errorHandler       starlark.Callable      // error handler function
	appRouter          *chi.Mux               // router for the app
	newAppRouter       *chi.Mux               // router built by the reload in progress, published to appRouter under renderMu
	proxyTransports    []*proxyTransport      // owned by the published router; guarded by initMutex
	newProxyTransports []*proxyTransport      // staged by Reload, retired on failure
	actions            []*action.Action       // actions defined for the app
	jobs               []jobDef               // ace.job entries of the loaded app definition

	// renderMu guards appRouter and the parsed templates: a reload (dev
	// watcher or API triggered) publishes them while request handlers on
	// other goroutines read them. Reload builds the new values off to the
	// side and publishes them together at the end, so requests are served
	// from the previous app state until the reload has fully succeeded
	renderMu sync.RWMutex

	usesHtmlTemplate bool                          // Whether the app uses HTML templates, false if only JSON APIs
	template         *template.Template            // unstructured templates, no base_templates defined
	templateMap      map[string]*template.Template // structured templates, base_templates defined
	templateBase     *template.Template            // the base templates alone, for routes/blocks naming a base define instead of a file
	staticOnly       bool                          // app has only static files, no HTML routes
	redirectBarePath atomic.Bool                   // whether to redirect bare path requests to the full path with trailing slash; written by reload, read in ServeHTTP
	jsLibs           []types.JSLibrary             // JS libraries used by the app

	watcher *fsnotify.Watcher
	closed  bool // guarded by initMutex; terminal once Close begins
	pins    int  // background runs holding the app open, guarded by initMutex; see Acquire
	// sseListeners has its own lock (not initMutex) since notifyClients runs
	// from code paths that already hold initMutex
	sseMu         sync.Mutex
	sseListeners  []chan SSEMessage
	sseClosed     bool // guarded by sseMu
	funcMap       template.FuncMap
	starlarkCache map[string]*starlarkCacheEntry

	// extProcs holds this app's external plugin provider processes (one
	// process per provider), launched lazily on the first external plugin call
	extProcs *extPluginProcs

	// localHosts holds this app's in-process SDK plugin provider hosts (one
	// per provider), created lazily on the first local plugin call
	localHosts *localPluginHosts

	// App config that takes default values from toml config, overridden with app level metadata.
	// It is important that this property is used instead of reading from app metadata config, so that toml
	// config defaults are applied.
	AppConfig types.AppConfig
	// baseAppConfig is the server config level app config, before the app.star
	// app_config settings and the app metadata overrides are applied. Kept so
	// reloads can rebuild AppConfig without stale values from a previous app.star
	baseAppConfig types.AppConfig

	lastRequestTime atomic.Int64
	// publishedActions is the actions of the last published load, for readers
	// which must not wait for initMutex (held by a reload for as long as a
	// container build takes). nil until the definition has been loaded
	publishedActions atomic.Pointer[[]*action.Action]
	// newMCP is the effective MCP config staged by a load (mountActionsMCP),
	// publishedMCP that of the last published load: the stored document, or
	// the implicit actions endpoint of an app with actions; nil when the app
	// has no MCP region
	newMCP       *types.MCPConfig
	publishedMCP atomic.Pointer[types.MCPConfig]
	// storedNoActions is set when the stored metadata of the app version
	// records that the app defines no actions. Fixed when the App is created:
	// a load writes Metadata.DefinitionActions, which a request must not read
	// while another request initializes the app
	storedNoActions bool
	// storedImplicitMCP is Metadata.DefinitionImplicitMCP as stored when the
	// App was created (nil when not stored): a load writes the metadata field
	storedImplicitMCP *bool
	// publishedAudit is the audit config for readers outside of a load (the
	// audit middleware): until the first load the config worked out from the
	// stored metadata (storedAuditConfig), then that of the last published
	// load. AppConfig itself is written by a load
	publishedAudit atomic.Pointer[types.Audit]
	// aggregateTools is the tool set built for the aggregate MCP endpoint of
	// the server, for the actions of one published load
	aggregateMu    sync.Mutex
	aggregateFor   *[]*action.Action
	aggregateTools []*action.MCPTool
	// configSource returns the effective server config, for the settings
	// which change dynamically; nil in tests without a server
	configSource   func() *types.ServerConfig
	secretEvalFunc func([][]string, string, string, bool, func([]string)) (string, error)
	auditInsert    func(*types.AuditEvent) error
	runServices    *RunServices // the server services async action runs need, nil in tests without a server
	// deploySwapGate coordinates a stop-first container deploy of this app
	// with the server (held requests, paused checks); nil without a server
	deploySwapGate DeploySwapGate
	AppRunPath     string       // path to the app run directory
	rbacApi        rbac.RBACAPI // the rbac api to use

	// telemetryAttrs caches the immutable per-app OpenTelemetry attributes so
	// that ServeHTTP does not allocate them on every request.
	telemetryAttrs         []attribute.KeyValue
	telemetryIdentityAttrs []attribute.KeyValue

	// appUrl caches the app url (constant per app) so the request hot path
	// does not format it on every call. appUrlLocal is the same value pre-boxed
	// as an interface, so setting it as a starlark thread local does not box the
	// string (a heap alloc) on every request.
	appUrl      string
	appUrlLocal any

	activeContainerName container.ContainerName
	bindings            []*types.Binding
}

type starlarkCacheEntry struct {
	globals starlark.StringDict
	err     error
}

type SSEMessage struct {
	event string
	data  string
}

func NewApp(sourceFS *appfs.SourceFs, workFS *appfs.WorkFs, logger *types.Logger,
	appEntry *types.AppEntry, systemConfig *types.SystemConfig,
	plugins map[string]types.PluginSettings, appConfig types.AppConfig, notifyClose chan<- *App,
	secretEvalFunc func([][]string, string, string, bool, func([]string)) (string, error),
	auditInsert func(*types.AuditEvent) error, serverConfig *types.ServerConfig,
	rbacApi rbac.RBACAPI, bindings []*types.Binding) (*App, error) {
	newApp := &App{
		sourceFS:       sourceFS,
		Logger:         logger,
		AppEntry:       appEntry,
		systemConfig:   systemConfig,
		starlarkCache:  map[string]*starlarkCacheEntry{},
		extProcs:       newExtPluginProcs(),
		localHosts:     newLocalPluginHosts(),
		notifyClose:    notifyClose,
		secretEvalFunc: secretEvalFunc,
		appStyle:       &dev.AppStyle{},
		auditInsert:    auditInsert,
		serverConfig:   serverConfig,
		rbacApi:        rbacApi,
		bindings:       bindings,
		appUrl:         types.GetAppUrl(appEntry.AppPathDomain(), serverConfig),
	}
	newApp.appUrlLocal = newApp.appUrl // pre-box once for the thread-local hot path
	newApp.SetRecordedImageName(appEntry.Metadata.VersionMetadata.ImageName)
	newApp.plugins = NewAppPlugins(newApp, plugins, appEntry.Metadata.Accounts)
	newApp.baseAppConfig = appConfig
	newApp.AppConfig = appConfig
	if err := newApp.updateAppConfig(); err != nil {
		return nil, err
	}
	audit := newApp.storedAuditConfig()
	newApp.publishedAudit.Store(&audit)
	newApp.storedNoActions = appEntry.Metadata.DefinitionActions != nil && len(appEntry.Metadata.DefinitionActions) == 0
	if stored := appEntry.Metadata.DefinitionImplicitMCP; stored != nil {
		implicitMCP := *stored
		newApp.storedImplicitMCP = &implicitMCP
	}
	newApp.telemetryAttrs = telemetry.AppAttributes(appEntry)
	newApp.telemetryIdentityAttrs = telemetry.AppIdentityAttributes(appEntry)

	if appEntry.IsDev {
		newApp.appDev = dev.NewAppDev(logger, &appfs.WritableSourceFs{SourceFs: sourceFS}, workFS, newApp.appStyle, systemConfig)
	}

	funcMap := system.GetFuncMap()
	funcMap["static"] = func(name string) string {
		staticPath := path.Join("static", name)
		fullPath := path.Join(newApp.Path, sourceFS.HashName(staticPath))
		return fullPath
	}
	funcMap["fileNonEmpty"] = func(name string) bool {
		staticPath := path.Join("static", name)
		fi, err := sourceFS.Stat(staticPath)
		if err != nil {
			return false
		}
		return fi.Size() > 0
	}

	newApp.funcMap = funcMap

	clHome := cmp.Or(os.Getenv("OPENRUN_HOME"), "./")
	newApp.AppRunPath = fmt.Sprintf("%s/run/app/%s", clHome, appEntry.Id)
	if err := os.MkdirAll(newApp.AppRunPath, 0700); err != nil {
		return nil, err
	}
	return newApp, nil
}

func (a *App) Initialize(ctx context.Context, dryRun types.DryRun) error {
	var reloaded bool
	var err error
	start := time.Now()
	reloaded, err = a.Reload(ctx, false, true, dryRun, ReloadOptions{ReloadContainer: true, Verify: false})
	if a.IsDev && (reloaded || err != nil) {
		if reloaded && err == nil {
			// The app loaded: an error kept from an earlier failed reload
			// (a push whose source did not load) no longer describes it
			var noErr error
			a.reloadError.Store(&noErr)
		}
		a.observeReload(ReloadTriggerLoad, start, err)
	}
	if err != nil {
		return err
	}

	if reloaded && a.IsDev {
		if err := a.startWatcher(); err != nil {
			a.Info().Msgf("error starting watcher: %s", err)
			return err
		}
	}
	return nil
}

// RecordedImageName returns the generated image recorded in the database
// for the app's version, as far as this App knows (see the field)
func (a *App) RecordedImageName() string {
	if name := a.recordedImageName.Load(); name != nil {
		return *name
	}
	return ""
}

// SetRecordedImageName notes that the database records the image for the
// app's version
func (a *App) SetRecordedImageName(name string) {
	a.recordedImageName.Store(&name)
}

// RecordActivity marks the app as in use now. The idle shutdown of the app
// container (ContainerHandler.idleAppShutdown) measures from the last
// activity: requests served by ServeHTTP record it, callers which run app code
// without a request (actions through the management API) call this
func (a *App) RecordActivity() {
	a.lastRequestTime.Store(time.Now().Unix())
}

// LastActivity returns the unix time of the last recorded activity, zero
// when there has been none since the app was loaded
func (a *App) LastActivity() int64 {
	return a.lastRequestTime.Load()
}

// Actions returns the actions defined by the app, as of the last published
// load. The app definition has to be loaded (Initialize or Reload) for the
// actions to be available
func (a *App) Actions() []*action.Action {
	actions, _ := a.LoadedActions()
	return actions
}

// IsLoaded reports whether the app definition has been loaded (a first
// Initialize or Reload has completed). Does not take initMutex
func (a *App) IsLoaded() bool {
	return a.publishedActions.Load() != nil
}

// StoredNoActions reports whether the stored metadata of the app version
// records that the app defines no actions, as of when this App was created.
// False also when the metadata does not say (an older version)
func (a *App) StoredNoActions() bool {
	return a.storedNoActions
}

// StoredImplicitMCP reports whether the app version gets the implicit
// actions MCP endpoint at /mcp when the app has no MCP document, from the
// stored metadata as of when this App was created. known is false when the
// metadata does not say (an older version)
func (a *App) StoredImplicitMCP() (mounted, known bool) {
	if a.storedNoActions {
		return false, true // no actions: no endpoint
	}
	if a.storedImplicitMCP == nil {
		return false, false
	}
	return *a.storedImplicitMCP, true
}

// storedAuditConfig returns the audit config of an app which has not been
// loaded, with the same precedence as a load: server config, then the app
// definition's settings as stored with the version (DefinitionAudit), then
// the app metadata config. When the definition's settings are not known the
// url is redacted: the definition may ask for that
func (a *App) storedAuditConfig() types.Audit {
	audit := a.baseAppConfig.Audit
	def := a.Metadata.DefinitionAudit
	if def == nil {
		audit.RedactUrl = true
	} else {
		if def.RedactUrl != nil {
			audit.RedactUrl = *def.RedactUrl
		}
		if def.SkipHttpEvents != nil {
			audit.SkipHttpEvents = *def.SkipHttpEvents
		}
	}
	// a.AppConfig is the server config with the app metadata config applied
	if _, ok := a.Metadata.AppConfig["audit.redact_url"]; ok {
		audit.RedactUrl = a.AppConfig.Audit.RedactUrl
	}
	if _, ok := a.Metadata.AppConfig["audit.skip_http_events"]; ok {
		audit.SkipHttpEvents = a.AppConfig.Audit.SkipHttpEvents
	}
	return audit
}

// AuditConfig returns the audit config of the app as of the last published
// load, the config worked out from the stored metadata before the first one
// (storedAuditConfig). Safe to call while the app is being loaded
func (a *App) AuditConfig() types.Audit {
	if audit := a.publishedAudit.Load(); audit != nil {
		return *audit
	}
	return a.AppConfig.Audit // an App not built by NewApp (tests)
}

// LoadedActions is Actions for an app which may not have been loaded yet:
// loaded is false when the app definition has not been loaded, the caller
// decides whether the actions are worth loading the app for. It does not take
// initMutex: a reload holds it for as long as a container build takes, and
// listing actions must not wait behind that
func (a *App) LoadedActions() (actions []*action.Action, loaded bool) {
	published := a.publishedActions.Load()
	if published == nil {
		return nil, false
	}
	return slices.Clone(*published), true
}

// EffectiveMCP returns the MCP config the app runs with, as of the last
// published load: the stored mcp document, or for an app with actions and
// no document the implicit actions endpoint at /mcp. nil when the app has no
// MCP region (no document and no actions, MCP disabled, or the implicit
// path taken by a route of the app)
func (a *App) EffectiveMCP() *types.MCPConfig {
	return a.publishedMCP.Load()
}

// AggregateMCPTools returns the app's actions as MCP tools named by namer,
// for the aggregate MCP endpoint of the server (which serves the tools of
// many apps, each under a name carrying its app). Built once per published
// load: namer has to be a pure function of the app. The app definition has
// to be loaded
func (a *App) AggregateMCPTools(namer func(local string) string) ([]*action.MCPTool, error) {
	published := a.publishedActions.Load()
	if published == nil {
		return nil, fmt.Errorf("app %s is not loaded", a.Path)
	}
	a.aggregateMu.Lock()
	defer a.aggregateMu.Unlock()
	if a.aggregateFor == published {
		return a.aggregateTools, nil
	}
	tools, err := action.MCPToolsNamed(*published, namer)
	if err != nil {
		return nil, err
	}
	a.aggregateFor, a.aggregateTools = published, tools
	return tools, nil
}

// RunServices are the server services async action runs need: the run
// store (the metadata database) and the node's run registry
type RunServices struct {
	Store    action.RunStore
	Registry *system.RunRegistry
	NodeId   string
}

// SetConfigSource sets the accessor of the effective server config, for the
// settings which change dynamically (the MCP confirmation switch); called by
// the server when the app is created, before it is loaded
func (a *App) SetConfigSource(source func() *types.ServerConfig) {
	a.configSource = source
}

// effectiveServerConfig returns the effective server config: the server's
// current config, or the config the app was created with without a server
func (a *App) effectiveServerConfig() *types.ServerConfig {
	if a.configSource != nil {
		return a.configSource()
	}
	return a.serverConfig
}

// SetRunServices sets the services async action runs use; called by the
// server when the app is created, before it is loaded
func (a *App) SetRunServices(services *RunServices) {
	a.runServices = services
}

// runHost builds the run host of an async action of this app
func (a *App) runHost() *action.RunHost {
	if a.runServices == nil {
		return nil
	}
	return &action.RunHost{
		Store:          a.runServices.Store,
		Registry:       a.runServices.Registry,
		NodeId:         a.runServices.NodeId,
		AppId:          a.Id,
		AppPath:        a.AppPathDomain().String(),
		Version:        a.Metadata.VersionMetadata.Version,
		Acquire:        a.Acquire,
		RecordActivity: a.RecordActivity,
	}
}

// Acquire pins the app for a background run (an async action run): Close
// defers the teardown of the plugin hosts, the container handler and the
// source fs until every pin is released, so a reload or delete which replaces
// the app lets the run finish on the app it started with. It fails once
// Close was called
func (a *App) Acquire() (func(), error) {
	a.initMutex.Lock()
	defer a.initMutex.Unlock()
	if a.closed {
		return nil, fmt.Errorf("app %s is closed", a.AppPathDomain())
	}
	a.pins++
	var once sync.Once
	return func() {
		once.Do(func() {
			a.initMutex.Lock()
			a.pins--
			closeNow := a.closed && a.pins == 0
			a.initMutex.Unlock()
			if closeNow {
				if err := a.teardown(); err != nil {
					a.Warn().Err(err).Msg("error closing app after its last run ended")
				}
			}
		})
	}, nil
}

// Close marks the app closed and tears it down, unless runs pin it: the
// teardown then happens when the last pin is released
func (a *App) Close() error {
	a.initMutex.Lock()
	if a.closed {
		a.initMutex.Unlock()
		return nil
	}
	a.closed = true
	pinned := a.pins > 0
	containerHandler := a.containerHandler
	a.initMutex.Unlock()
	if pinned {
		a.Info().Msgf("app %s close deferred: %d runs active", a.AppPathDomain(), a.pins)
		if containerHandler != nil {
			// The retired instance's idle and health checkers must stop now
			// (the handler's Close does only that, the runs keep the
			// container): its idle checker would otherwise stop the
			// container under the replacement instance, and its close
			// requests could evict the replacement
			containerHandler.Close() //nolint:errcheck
		}
		return nil
	}
	return a.teardown()
}

// teardown releases the app's resources
func (a *App) teardown() error {
	a.initMutex.Lock()
	defer a.initMutex.Unlock()
	a.closeSSEClients()
	retireProxyTransports(a.proxyTransports)
	retireProxyTransports(a.newProxyTransports)
	a.proxyTransports = nil
	a.newProxyTransports = nil
	a.extProcs.shutdown()
	a.localHosts.shutdown()
	var closeErr error
	if a.watcher != nil {
		closeErr = errors.Join(closeErr, a.watcher.Close())
		a.watcher = nil
	}

	if a.appDev != nil {
		closeErr = errors.Join(closeErr, a.appDev.Close())
	}

	if a.containerHandler != nil {
		closeErr = errors.Join(closeErr, a.containerHandler.Close())
	}

	if a.sourceFS != nil {
		if err := a.sourceFS.Close(); err != nil {
			a.Warn().Err(err).Msg("Error closing source fs")
			closeErr = errors.Join(closeErr, err)
		}
	}

	return closeErr
}

// PauseIdleShutdown suspends idle-based container shutdown for this app's
// container handler, if it has one. See ContainerHandler.PauseIdleShutdown
func (a *App) PauseIdleShutdown() {
	if a.containerHandler != nil {
		a.containerHandler.PauseIdleShutdown()
	}
}

// ResumeIdleShutdown re-enables idle-based container shutdown for this app
func (a *App) ResumeIdleShutdown() {
	if a.containerHandler != nil {
		a.containerHandler.ResumeIdleShutdown()
	}
}

// DeploySwapGate coordinates a stop-first container deploy (see
// ContainerHandler.stopFirstDeploy) with the live app. From BeginSwap until
// the matching EndSwap the server holds the app's initializing requests
// instead of proxying them to the stopped previous version (refusing them
// once maxWait has passed), and the live instance's background checks
// consult SwapState and stand down, so neither a request nor the health
// checker restarts the previous version while the new one starts. A swap
// belongs to an owner (the deploy transaction of an operation, a lazy
// start): the owner's further swaps of the app nest, the gate stays held
// until every BeginSwap has its EndSwap. A swap by another owner (an
// overlapping deploy of the app) waits until the gate is released when
// waitForOthers is set, at most maxWait, and otherwise returns an error:
// two deploys never replace the app's containers at the same time, which
// would run two versions on its volumes. SwapState reports whether a swap is in progress
// and an epoch which changes on every begin and end, so a check that
// started before a swap can tell its result is stale. WithoutSwap runs fn
// only when no swap is in progress and the epoch is unchanged, and a
// BeginSwap waits for fn to return: the live instance stops its container
// after a health failure through it, so a swap never finds the container
// stopped from under it, and a container restored by a rollback is never
// stopped by a check from before the swap. BeginSwap, EndSwap, SwapState
// and WithoutSwap must not block on the app store: a reload calls them
// holding the app's init mutex, which closing an app (under the store
// lock) waits for. PreviousVersionStopped drops the cached live instance
// after a rolled back deploy stopped the previous version's containers:
// the next request initializes the app again and starts them (a restarted
// container publishes a new host port, so the instance must be rebuilt);
// it closes that instance and is called from the rollback of a deploy
// transaction only, never from a reload
type DeploySwapGate interface {
	BeginSwap(ctx context.Context, pathDomain types.AppPathDomain, owner any, maxWait time.Duration, waitForOthers bool) error
	EndSwap(pathDomain types.AppPathDomain)
	SwapState(pathDomain types.AppPathDomain) (active bool, epoch uint64)
	WithoutSwap(pathDomain types.AppPathDomain, epoch uint64, fn func()) bool
	PreviousVersionStopped(pathDomain types.AppPathDomain)
}

// SetDeploySwapGate wires the server's gate for stop-first deploys
func (a *App) SetDeploySwapGate(gate DeploySwapGate) {
	a.deploySwapGate = gate
}

// PrepareContainerBuild computes the build plan for the app's container image:
// image name, whether a build is needed, and (when it is) a temp source dir
// extracted from the app's source FS. All DB reads happen here, so the caller
// can close the transaction backing the source FS before ExecuteContainerBuild.
// Returns nil for apps with no image to build (no container, image-spec, dev).
func (a *App) PrepareContainerBuild(ctx context.Context) (*BuildPlan, error) {
	if a.containerHandler == nil {
		return nil, nil
	}
	return a.containerHandler.PrepareBuild(ctx)
}

// ExecuteContainerBuild builds the image described by the plan returned from
// PrepareContainerBuild. It touches no DB state, so no transaction is needed.
// DiscardContainerBuild releases a plan from PrepareContainerBuild that will
// not be executed (its extracted temp source dir)
func (a *App) DiscardContainerBuild(plan *BuildPlan) {
	if plan == nil || plan.SourceDir == "" {
		return
	}
	if err := os.RemoveAll(plan.SourceDir); err != nil {
		a.Warn().Err(err).Msgf("error removing temp source dir for app %s", a.Id)
	}
}

func (a *App) ExecuteContainerBuild(ctx context.Context, plan *BuildPlan) error {
	if a.containerHandler == nil || plan == nil {
		return nil
	}
	return a.containerHandler.ExecuteBuild(ctx, plan)
}

// ActiveContainerName returns the container from the last successful app reload.
func (a *App) ActiveContainerName() (container.ContainerName, bool) {
	a.initMutex.Lock()
	defer a.initMutex.Unlock()
	if a.activeContainerName == "" {
		return "", false
	}
	return a.activeContainerName, true
}

// LitestreamSidecarName returns the app's litestream replication sidecar
// container name when one applies (docker/podman with a litestream-enabled
// sqlite binding), so the stale container cleanup treats it as active.
func (a *App) LitestreamSidecarName() (container.ContainerName, bool) {
	a.initMutex.Lock()
	defer a.initMutex.Unlock()
	if a.containerHandler == nil {
		return "", false
	}
	return a.containerHandler.LitestreamSidecarName()
}

// SidecarContainerNames returns the app's active version sidecar container
// names (docker/podman), so the stale container cleanup treats them as
// active.
func (a *App) SidecarContainerNames() []container.ContainerName {
	a.initMutex.Lock()
	defer a.initMutex.Unlock()
	if a.containerHandler == nil {
		return nil
	}
	return a.containerHandler.SidecarContainerNames()
}

// ContainerStatus returns the name, state and proxy address (host:port) of
// the app's container, as of the last initialize or reload. ok is false for
// an app without a container, or one whose container has not been started
func (a *App) ContainerStatus() (name container.ContainerName, state ContainerState, address string, ok bool) {
	a.initMutex.Lock()
	defer a.initMutex.Unlock()
	if a.containerHandler == nil {
		return "", "", "", false
	}
	name, state, address = a.containerHandler.Status()
	return name, state, address, name != ""
}

// ContainerLiveRunning reports whether the app's container is running now,
// as the container manager sees it, and whether a stop-first deploy of the
// app is in progress, in which case running is not to be relied on (see
// ContainerHandler.LiveRunning). An app without a container is running
func (a *App) ContainerLiveRunning(ctx context.Context) (running, swapping bool, err error) {
	a.initMutex.Lock()
	handler := a.containerHandler
	a.initMutex.Unlock()
	if handler == nil {
		return true, false, nil
	}
	return handler.LiveRunning(ctx)
}

func (a *App) updateActiveContainerNameLocked() {
	a.activeContainerName = ""
	if a.containerHandler == nil {
		return
	}
	if name, ok := a.containerHandler.ActiveContainerName(); ok {
		a.activeContainerName = name
	}
}

func (a *App) ResetFS() {
	a.sourceFS.Reset()
}

// ReloadOptions controls how App.Reload handles the prod container.
type ReloadOptions struct {
	// ReloadContainer, when true, (re)loads the prod container (rebuild/restart
	// as needed). It is true for reload and initialize operations; only the
	// metadata-only paths leave it false. Image-spec apps always reload.
	ReloadContainer bool
	// Verify indicates the caller wants a verified, rollback-capable update.
	// For in-place container managers (Kubernetes) this makes a missing
	// rollback snapshot a fatal error rather than proceeding with an
	// irreversible in-place update.
	Verify bool
	// SkipContainer skips the prod container reload entirely, including for
	// image-spec apps (which ReloadContainer=false alone does not skip). Used
	// by the deploy pre-pass steps that need the app fully configured but
	// must not touch containers (the gate runs).
	SkipContainer bool
	// Prepare marks the deploy pre-pass reload, run before the operation's
	// metadata transaction on a throwaway app object: the image is built and
	// the new version's container is started and health checked, registered
	// on the operation's deploy transaction for rollback only. The
	// transaction's reload then finds the version running, reuses it and
	// registers the commit time switch, so it holds the transaction for no
	// container work
	Prepare bool
	// DefinitionOnly loads the definition to read it (the actions and jobs
	// an app declares), not to serve it: for a dev app it skips the style
	// setup and the tailwind watcher, the JS library setup and the HTML
	// generation. Those write into the app's source directory and start a
	// watcher process; a listing over many dev apps would otherwise rewrite
	// the files (and restart the css build) of every one of them, and reload
	// the served instances watching those directories
	DefinitionOnly bool
}

func (a *App) Reload(ctx context.Context, force, immediate bool, dryRun types.DryRun, opts ReloadOptions) (bool, error) {
	requestTime := time.Now()

	a.initMutex.Lock()
	defer a.initMutex.Unlock()
	if a.closed {
		return false, fmt.Errorf("app %s is closed", a.Path)
	}
	if a.initialized && !force {
		return false, nil
	}

	if a.initialized && requestTime.Compare(a.reloadStartTime) == -1 {
		// Current request is older than the last reloaded request, ignore.
		// Applies to initialized apps only (coalescing file-change reloads):
		// while the app is uninitialized, a request queued behind a reload
		// that then FAILED would otherwise be reported as success here, and
		// the caller would serve the app with no router built (nil panic)
		a.Info().Msg("Ignoring reload request since it is older than the last reload request")
		return false, nil
	}

	if !immediate {
		// Sleep to allow for multiple file changes to be processed together
		// For slower machines, this can be increased, default is 300ms. The tailwind watcher
		// especially might need a higher value
		time.Sleep(time.Duration(a.systemConfig.FileWatcherDebounceMillis) * time.Millisecond)
	}
	a.reloadStartTime = time.Now()
	defer func() {
		// A failed reload leaves the published router alive, but must release
		// any transports allocated while constructing its replacement.
		retireProxyTransports(a.newProxyTransports)
		a.newProxyTransports = nil
	}()

	var err error
	a.Info().Msg("Reloading app definition")

	// Clear any cached data
	a.sourceFS.ClearCache()
	clear(a.starlarkCache)

	err = a.loadSchemaInfo(a.sourceFS)
	if err != nil {
		return false, err
	}

	err = a.loadParamsInfo(a.sourceFS)
	if err != nil {
		return false, err
	}

	err = a.loadActionParamsInfo(a.sourceFS)
	if err != nil {
		return false, err
	}

	configData, err := a.sourceFS.ReadFile(apptype.CONFIG_LOCK_FILE_NAME)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return false, err
		}

		// Config lock is not present, use default config
		a.Debug().Msg("No config lock file found, using default config")
		a.codeConfig = apptype.NewCodeConfig()
		if a.IsDev {
			a.appDev.Config = a.codeConfig
			err = a.appDev.SaveConfigLockFile()
			if err != nil {
				return false, err
			}
		}
	} else {
		// Config lock file is present, read defaults from that
		a.Debug().Msg("Config lock file found, using config from lock file")
		a.codeConfig = apptype.NewCompatibleCodeConfig()
		if err := json.Unmarshal(configData, a.codeConfig); err != nil {
			return false, err
		}
	}

	// Load Starlark config, AppConfig is updated with the settings contents
	if err = a.loadStarlarkConfig(ctx, dryRun, opts); err != nil {
		return false, fmt.Errorf("error during initial setup: %w", err)
	}
	a.Metadata.Name = a.Name

	// Initialize style configuration
	if err := a.appStyle.Init(a.Id, a.appDef); err != nil {
		return false, err
	}

	if a.IsDev && !opts.DefinitionOnly {
		// Copy settings into appdev
		a.appDev.Config = a.codeConfig
		a.appDev.CustomLayout = a.CustomLayout
		a.appDev.AppStyle = a.appStyle

		// Setup the CSS files
		if err = a.appDev.AppStyle.Setup(a.appDev); err != nil {
			return false, err
		}

		// Start the watcher for CSS files unless disabled
		if !a.appDev.AppStyle.DisableWatcher {
			if err = a.appDev.AppStyle.StartWatcher(a.appDev); err != nil {
				a.Warn().Err(err).Msg("Error starting tailwind watcher")
				fmt.Printf("Error: %s\n", err)
				// Allow the app to start even if the watcher fails
			}
		} else if err := a.appDev.AppStyle.StopWatcher(); err != nil {
			return false, err
		}

		if a.usesHtmlTemplate || len(a.actions) > 0 {
			// Setup the JS libraries
			if err := a.appDev.SetupJsLibs(); err != nil {
				return false, err
			}
		}

		if a.usesHtmlTemplate && !opts.DefinitionOnly {
			// Create the generated HTML
			if err = a.appDev.GenerateHTML(); err != nil {
				return false, err
			}
		}
	}

	// Parse HTML templates if there are HTML routes or action uses HTML templates.
	// Built into locals and published under renderMu below: request handlers
	// read the template fields while the dev watcher runs Reload
	newTemplate := a.template
	newTemplateBase := a.templateBase
	newTemplateMap := a.templateMap
	baseFiles, err := a.sourceFS.Glob(path.Join(a.codeConfig.Routing.BaseTemplates, "*.go.html"))
	if err != nil {
		return false, err
	}

	if len(baseFiles) == 0 {
		// No base templates found, use the default unstructured templates
		if newTemplate, err = a.sourceFS.ParseFS(a.funcMap, a.codeConfig.Routing.TemplateLocations...); err != nil {
			if strings.Contains(err.Error(), "pattern matches no files") {
				if a.usesHtmlTemplate && !opts.DefinitionOnly {
					// No html templates found, but app has html routes. A
					// definition-only load reads the definition, it serves
					// nothing: the templates a dev app generates on a
					// serving reload need not exist yet
					return false, err
				}
				// no html templates, ignore error
			} else {
				// Some other error parsing templates, report
				return false, err
			}
		}
	} else {
		// Base templates found, using structured templates
		base, err := a.sourceFS.ParseFS(a.funcMap, baseFiles...)
		if err != nil {
			return false, err
		}
		newTemplateBase = base

		newTemplateMap = make(map[string]*template.Template)
		for _, paths := range a.codeConfig.Routing.TemplateLocations {
			files, err := a.sourceFS.Glob(paths)
			if err != nil {
				return false, err
			}

			for _, file := range files {
				tmpl, err := base.Clone()
				if err != nil {
					return false, err
				}

				newTemplateMap[file], err = tmpl.ParseFS(a.sourceFS.ReadableFS, file)
				if err != nil {
					return false, err
				}
			}
		}
	}
	for _, action := range a.actions {
		// structured templates are not supported for actions currently.
		// The actions are not reachable by requests yet: they are mounted on
		// newAppRouter, which is published below
		action.AppTemplate = newTemplate
		action.StyleType = a.appStyle.GetStyleType()
		// Apps with no style config get the OpenRun brand themes, which are
		// baked into the embedded fallback stylesheet used for actions
		action.LightTheme = cmp.Or(a.appStyle.Light, apptype.DEFAULT_ACTION_LIGHT_THEME)
		action.DarkTheme = cmp.Or(a.appStyle.Dark, apptype.DEFAULT_ACTION_DARK_THEME)
	}

	// Publish the new router and templates together; until here concurrent
	// requests were served from the previous app state
	a.renderMu.Lock()
	a.appRouter = a.newAppRouter
	a.template = newTemplate
	a.templateBase = newTemplateBase
	a.templateMap = newTemplateMap
	a.renderMu.Unlock()
	a.newAppRouter = nil
	retireProxyTransports(a.proxyTransports)
	a.proxyTransports = a.newProxyTransports
	a.newProxyTransports = nil

	a.initialized = true
	publishedActions := slices.Clone(a.actions)
	a.publishedActions.Store(&publishedActions)
	a.publishedMCP.Store(a.newMCP)
	audit := a.AppConfig.Audit
	a.publishedAudit.Store(&audit)
	a.updateActiveContainerNameLocked()

	// Retire plugin providers (external processes and in-process hosts) only
	// now, after the new app state is fully published, so the next plugin
	// call recreates them from the reloaded schema and settings. Retiring
	// earlier would not stick: reload runs concurrently with requests (which
	// do not take initMutex), so a call mid-reload could relaunch a provider
	// from intermediate state and that provider would survive the reload. The
	// launch path and this stop serialize on the manager's mutex, so every
	// provider launched before this point is retired here, and any launch
	// after it reads only the published state. Retired providers drain
	// gracefully: requests in flight during the reload finish on the old
	// provider, which is stopped when its last active session ends. On a
	// reload failure (the early returns above) existing providers
	// intentionally keep running: the app continues serving from the
	// previous state.
	a.extProcs.stopAll()
	a.localHosts.stopAll()

	if a.IsDev {
		a.notifyClients()
	}
	return true, nil
}

const (
	CONTAINERFILE = "Containerfile"
	DOCKERFILE    = "Dockerfile"
)

func (a *App) loadContainerManager(ctx context.Context, stripAppPath bool) error {
	containerConfig, err := a.appDef.Attr("container")
	if err != nil || containerConfig == starlark.None {
		// Plugin not authorized, skip any container files
		if a.containerHandler != nil {
			// The container config was removed on reload, release the previous handler
			if closeErr := a.containerHandler.Close(); closeErr != nil {
				a.Warn().Err(closeErr).Msg("error closing container handler")
			}
			a.containerHandler = nil
		}
		return nil
	}

	if a.systemConfig.ContainerCommand == "" {
		return fmt.Errorf("app requires container support. Container management is not enabled in OpenRun server config. " +
			"Install Docker/Podman and set the container_command in system config or set to auto (default) and ensure that " +
			"the container manager command is in the PATH")
	}

	var ok bool
	var responseAttr starlark.HasAttrs
	// The container config (image source, sidecars, volumes) is permission
	// checked by the container.config plugin call, only its unmodified
	// result is accepted
	if responseAttr, err = pluginConfigResponse(containerConfig, pluginSourceContainerConfig, "container config"); err != nil {
		return err
	}

	errorValue, err := responseAttr.Attr("error")
	if err != nil {
		return fmt.Errorf("error in container config: %w", err)
	}

	if errorValue != nil && errorValue != starlark.None {
		var errorString starlark.String
		if errorString, ok = errorValue.(starlark.String); !ok {
			return fmt.Errorf("error in container config: %w", err)
		}

		if errorString.GoString() != "" {
			return fmt.Errorf("error in container config: %s", errorString.GoString())
		}
	}

	config, err := responseAttr.Attr("value")
	if err != nil {
		return err
	}

	var configAttr starlark.HasAttrs
	if configAttr, ok = config.(starlark.HasAttrs); !ok {
		return fmt.Errorf("container config is not valid type")
	}

	src, err := apptype.GetStringAttr(configAttr, "source")
	if err != nil {
		return fmt.Errorf("error reading source: %w", err)
	}

	port, err := apptype.GetIntAttr(configAttr, "port")
	if err != nil {
		return fmt.Errorf("error reading port: %w", err)
	}
	lifetime, err := apptype.GetStringAttr(configAttr, "lifetime")
	if err != nil {
		return fmt.Errorf("error reading lifetime: %w", err)
	}

	scheme, err := apptype.GetStringAttr(configAttr, "scheme")
	if err != nil {
		return fmt.Errorf("error reading scheme: %w", err)
	}

	health, err := apptype.GetStringAttr(configAttr, "health")
	if err != nil {
		return fmt.Errorf("error reading health: %w", err)
	}

	buildDir, err := apptype.GetStringAttr(configAttr, "build_dir")
	if err != nil {
		return fmt.Errorf("error reading build_dir: %w", err)
	}

	volumesConfig, err := apptype.GetListStringAttr(configAttr, "volumes", true)
	if err != nil {
		return fmt.Errorf("error reading volumes: %w", err)
	}

	volumes := a.Metadata.ContainerVolumes
	volumes = append(volumes, volumesConfig...)

	cargs, err := apptype.GetDictAttr(configAttr, "cargs", true)
	if err != nil {
		return fmt.Errorf("error reading cargs: %w", err)
	}

	devSettingsMap, err := apptype.GetDictAttr(configAttr, "dev_settings", true)
	if err != nil {
		return fmt.Errorf("error reading dev_settings: %w", err)
	}
	devSettings, err := parseDevSettings(devSettingsMap)
	if err != nil {
		return fmt.Errorf("error parsing dev_settings: %w", err)
	}

	sidecarMaps, err := apptype.GetListMapAttr(configAttr, "sidecars", true)
	if err != nil {
		return fmt.Errorf("error reading sidecars: %w", err)
	}
	sidecars, err := a.resolveSidecarSpecs(sidecarMaps)
	if err != nil {
		return err
	}

	// Parse the source file specification
	var fileName string
	switch src {
	case types.CONTAINER_SOURCE_AUTO:
		// Look for a file in the source fs (ignoring spec). If not found,
		// look in spec files also.
		if _, err := a.sourceFS.StatNoSpec(CONTAINERFILE); err == nil {
			fileName = CONTAINERFILE
		} else {
			if _, err := a.sourceFS.StatNoSpec(DOCKERFILE); err == nil {
				fileName = DOCKERFILE
			}
		}

		if fileName == "" {
			// Containerfile/Dockerfile not found in source, check in spec files also
			if _, err := a.sourceFS.Stat(CONTAINERFILE); err == nil {
				fileName = CONTAINERFILE
			} else {
				if _, err := a.sourceFS.Stat(DOCKERFILE); err == nil {
					fileName = DOCKERFILE
				}
			}
		}
	case types.CONTAINER_SOURCE_NIXPACKS:
		return fmt.Errorf("nixpacks container source not supported yet")
	default:
		// Custom container file (or image name prefixed with image:)
		fileName = src
	}

	if fileName == "" {
		return fmt.Errorf("no container file found, source is set to %s", src)
	}

	if a.containerHandler != nil {
		if err := a.containerHandler.Close(); err != nil {
			return fmt.Errorf("error shutting down previous container manager: %w", err)
		}
	}

	portInt, err := types.Int64ToInt32(port)
	if err != nil {
		return fmt.Errorf("error converting port to int32: %w", err)
	}

	a.containerHandler, err = NewContainerHandler(a.Logger, a,
		fileName, a.serverConfig, portInt, lifetime, scheme, health, buildDir,
		a.sourceFS, a.paramValuesStr, a.AppConfig.Container, stripAppPath, volumes,
		a.getSecretsAllowed("container.in", "config"), cargs, a.bindings, devSettings, sidecars)
	if err != nil {
		return fmt.Errorf("error creating container handler: %w", err)
	}
	if mcp := a.Metadata.MCP; mcp != nil && !mcp.Disable && !mcp.ServesActions() && a.containerHandler.GetHealthUrl(health) == "/" {
		// MCP app with no health path configured anywhere (neither the
		// definition's health= nor container.health_url): a GET on the
		// endpoint does not answer 200, probe with the JSON-RPC request
		a.containerHandler.SetMCPHealth(mcp.UpstreamPath())
	}

	return nil
}

// resolveSidecarSpecs combines the container.config sidecars (already
// authorized through the container.in sidecar permission when evaluated)
// with the operator-set metadata sidecars, which are bounded by the server
// allowed_sidecar_images list instead. A metadata sidecar replaces a
// same-name definition sidecar.
func (a *App) resolveSidecarSpecs(sidecarMaps []map[string]any) ([]types.SidecarSpec, error) {
	fromApp := make([]types.SidecarSpec, 0, len(sidecarMaps))
	for _, m := range sidecarMaps {
		data, err := json.Marshal(m)
		if err != nil {
			return nil, fmt.Errorf("error encoding sidecar definition: %w", err)
		}
		spec, err := types.ParseSidecarSpec(string(data))
		if err != nil {
			return nil, err
		}
		fromApp = append(fromApp, spec)
	}

	fromMetadata, err := types.ParseSidecarSpecs(a.Metadata.Sidecars)
	if err != nil {
		return nil, fmt.Errorf("invalid app metadata sidecars: %w", err)
	}
	for _, spec := range fromMetadata {
		if spec.IsAppImage() {
			continue
		}
		allowed, err := types.SidecarImageAllowed(a.serverConfig.Security.AllowedSidecarImages, spec.ImageRef())
		if err != nil {
			return nil, err
		}
		if !allowed {
			return nil, fmt.Errorf("sidecar %s image %s is not allowed by the server config security.allowed_sidecar_images",
				spec.Name, spec.ImageRef())
		}
	}
	if len(fromApp) == 0 && len(fromMetadata) == 0 {
		return nil, nil
	}
	return types.MergeSidecarSpecs(fromApp, fromMetadata, 0)
}

// parseDevSettings converts the dev_settings dict from container.config into a
// DevSettings struct. Nil means no settings were explicitly configured;
// Containerfile-based dev apps may still synthesize settings through
// auto-inference.
func parseDevSettings(m map[string]any) (*types.DevSettings, error) {
	if len(m) == 0 {
		return nil, nil
	}

	// Every key must be consumed by one of the getters below; a leftover key
	// (allowed by the plugin's validation but not parsed here) fails the load
	// instead of being silently dropped
	consumed := map[string]bool{}
	getString := func(key string) (string, error) {
		consumed[key] = true
		v, ok := m[key]
		if !ok {
			return "", nil
		}
		s, ok := v.(string)
		if !ok {
			return "", fmt.Errorf("dev_settings %s must be a string", key)
		}
		return s, nil
	}
	getStringList := func(key string) ([]string, error) {
		consumed[key] = true
		v, ok := m[key]
		if !ok {
			return nil, nil
		}
		switch list := v.(type) {
		case []string:
			return list, nil
		case []any:
			ret := make([]string, 0, len(list))
			for _, entry := range list {
				s, ok := entry.(string)
				if !ok {
					return nil, fmt.Errorf("dev_settings %s must be a list of strings", key)
				}
				ret = append(ret, s)
			}
			return ret, nil
		default:
			return nil, fmt.Errorf("dev_settings %s must be a list of strings", key)
		}
	}

	ds := &types.DevSettings{}
	var err error
	if ds.Target, err = getString("target"); err != nil {
		return nil, err
	}
	if ds.Command, err = getString("command"); err != nil {
		return nil, err
	}
	if ds.Dir, err = getString("dir"); err != nil {
		return nil, err
	}
	if ds.Reload, err = getString("reload"); err != nil {
		return nil, err
	}
	if ds.DevStage, err = getString("dev_stage"); err != nil {
		return nil, err
	}
	if _, ok := m["dev_stage"]; ok && ds.DevStage == "" {
		return nil, fmt.Errorf("dev_settings dev_stage must not be empty")
	}
	consumed["disable"] = true
	if v, ok := m["disable"]; ok {
		b, ok := v.(bool)
		if !ok {
			return nil, fmt.Errorf("dev_settings disable must be a boolean")
		}
		ds.Disable = b
	}
	if ds.EnvFiles, err = getStringList("env_files"); err != nil {
		return nil, err
	}
	if ds.AdditionalMounts, err = getStringList("additional_mounts"); err != nil {
		return nil, err
	}
	consumed["port"] = true
	if v, ok := m["port"]; ok {
		var port int64
		switch p := v.(type) {
		case int:
			port = int64(p)
		case int64:
			port = p
		default:
			return nil, fmt.Errorf("dev_settings port must be an integer higher than or equal to zero")
		}
		if port < 0 {
			return nil, fmt.Errorf("dev_settings port must be an integer higher than or equal to zero")
		}
		port32, err := types.Int64ToInt32(port)
		if err != nil {
			return nil, fmt.Errorf("dev_settings port: %w", err)
		}
		ds.Port = port32
	}

	for _, key := range slices.Sorted(maps.Keys(m)) {
		if !consumed[key] {
			return nil, fmt.Errorf("unsupported dev_settings key %q", key)
		}
	}

	if ds.Reload == "" {
		ds.Reload = types.DEV_RELOAD_RESTART
	}
	switch ds.Reload {
	case types.DEV_RELOAD_NONE, types.DEV_RELOAD_RESTART, types.DEV_RELOAD_RECREATE:
	default:
		return nil, fmt.Errorf("dev_settings reload must be one of none, restart, recreate; got %q", ds.Reload)
	}
	// dir is not required here: for Containerfile based apps it defaults to
	// the WORKDIR of the dev stage (resolveDevSettings); image based apps
	// check it in NewContainerHandler
	if ds.Dir != "" && !strings.HasPrefix(ds.Dir, "/") {
		return nil, fmt.Errorf("dev_settings dir must be an absolute path inside the container")
	}

	return ds, nil
}

func (a *App) executeTemplate(w io.Writer, template, partial string, data any) error {
	// Snapshot under renderMu: a reload can publish new templates while this
	// request renders
	a.renderMu.RLock()
	appTemplate, templateMap, templateBase := a.template, a.templateMap, a.templateBase
	a.renderMu.RUnlock()

	var err error
	if appTemplate != nil {
		exec := partial
		if partial == "" {
			exec = template
		}
		if err = appTemplate.ExecuteTemplate(w, exec, data); err != nil {
			return err
		}
	} else {
		if template == "" {
			if _, ok := templateMap[partial]; ok {
				template = partial
			} else if templateBase != nil && templateBase.Lookup(partial) != nil {
				// The block is a base-template define; render it directly
				// (block-only responses, no page file involved)
				return templateBase.ExecuteTemplate(w, partial, data)
			} else {
				template = "index.go.html"
			}
		}

		t, ok := templateMap[template]
		if !ok {
			// The route's template may name a base-template define instead
			// of a template file
			if templateBase != nil && templateBase.Lookup(template) != nil {
				exec := partial
				if partial == "" {
					exec = template
				}
				return templateBase.ExecuteTemplate(w, exec, data)
			}
			return fmt.Errorf("template %s not found", template)
		}
		exec := partial
		if partial == "" {
			exec = template
		}
		if err = t.ExecuteTemplate(w, exec, data); err != nil {
			return err
		}
	}
	return err
}

func (a *App) loadSchemaInfo(sourceFS *appfs.SourceFs) error {
	// Load the schema info
	schemaInfoData, err := sourceFS.ReadFile(a.getStarPath(apptype.SCHEMA_FILE_NAME))
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil // Ignore absence of schema file
	}

	a.storeInfo, err = apptype.ReadStoreInfo(a.getStarPath(apptype.SCHEMA_FILE_NAME), schemaInfoData)
	if err != nil {
		a.logStarlarkError(err, "Error loading app schema")
		return fmt.Errorf("error reading schema info: %w", err)
	}

	return nil
}

// logStarlarkError logs the starlark backtrace when err wraps a starlark
// evaluation error, so the failing line of the app file is visible in the
// logs. Other errors are returned to the caller with the message intact and
// are not logged here
func (a *App) logStarlarkError(err error, msg string) {
	var evalErr *starlark.EvalError
	if errors.As(err, &evalErr) {
		a.Error().Err(err).Str("trace", evalErr.Backtrace()).Msg(msg)
	}
}

func (a *App) loadParamsInfo(sourceFS *appfs.SourceFs) error {
	// Load the params info
	paramsInfoData, err := sourceFS.ReadFile(a.getStarPath(apptype.PARAMS_FILE_NAME))
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil // Ignore absence of params file
	}

	a.paramInfo, err = apptype.ReadParamInfo(a.getStarPath(apptype.PARAMS_FILE_NAME), paramsInfoData, a.serverConfig)
	if err != nil {
		a.logStarlarkError(err, "Error loading app params")
		return fmt.Errorf("error reading params info: %w", err)
	}

	return nil
}

// loadActionParamsInfo reads action_params.star, the params shown on the
// action surfaces (see spec-actions.md). The file is optional: when absent,
// actionParamInfo is nil and the actions use the params.star params as before.
// Its params are app params like any other (param values, the param module,
// the container environment), so a name declared in both files is an error.
// Called after loadParamsInfo
func (a *App) loadActionParamsInfo(sourceFS *appfs.SourceFs) error {
	a.actionParamInfo = nil
	fileName := a.getStarPath(apptype.ACTION_PARAMS_FILE_NAME)
	data, err := sourceFS.ReadFile(fileName)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil // Ignore absence of action params file
	}

	info, err := apptype.ReadParamInfo(fileName, data, a.serverConfig)
	if err != nil {
		a.logStarlarkError(err, "Error loading action params")
		return fmt.Errorf("error reading action params info: %w", err)
	}
	for name := range info {
		if _, ok := a.paramInfo[name]; ok {
			return fmt.Errorf("param %s is defined in both %s and %s", name, apptype.PARAMS_FILE_NAME, apptype.ACTION_PARAMS_FILE_NAME)
		}
	}
	a.actionParamInfo = info
	return nil
}

// allParamInfo returns the params of params.star and action_params.star
// together, the app's full param set
func (a *App) allParamInfo() map[string]apptype.AppParam {
	if len(a.actionParamInfo) == 0 {
		return a.paramInfo
	}
	all := make(map[string]apptype.AppParam, len(a.paramInfo)+len(a.actionParamInfo))
	maps.Copy(all, a.paramInfo)
	maps.Copy(all, a.actionParamInfo)
	return all
}

// actionParams returns the params the actions present: the action_params.star
// params when that file exists, else every params.star param
func (a *App) actionParams() []apptype.AppParam {
	if a.actionParamInfo != nil {
		return slices.Collect(maps.Values(a.actionParamInfo))
	}
	return slices.Collect(maps.Values(a.paramInfo))
}

// applySecurityHeaders sets security related HTTP response headers based on the configured
// headers level (see AppConfig.Security.HeadersLevel). The levels are cumulative: a higher
// level includes every header of the lower levels, sometimes with a stricter value. Only
// levels 0, 2, 5 and 10 are implemented; any other value is rounded down to the nearest
// implemented level (values below 0 add nothing, values above 10 are treated as 10). Headers
// are only set when absent so an app can override any of them by setting its own value.
// Called through securityHeaderWriter just before the response headers are written, so
// headers set by the handler (including upstream headers copied by a reverse proxy) are
// already present and take precedence.
func applySecurityHeaders(h http.Header, level int) {
	if level < 2 {
		return
	}

	setIfAbsent := func(key, value string) {
		if h.Get(key) == "" {
			h.Set(key, value)
		}
	}

	// Level 2: baseline headers with minimal risk of breaking apps.
	setIfAbsent("X-Content-Type-Options", "nosniff")
	setIfAbsent("X-Frame-Options", "SAMEORIGIN")
	setIfAbsent("Referrer-Policy", "strict-origin-when-cross-origin")

	if level >= 5 {
		// Level 5: stricter framing, HSTS and cross-origin isolation of the window.
		h.Set("X-Frame-Options", "DENY")
		setIfAbsent("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		setIfAbsent("Cross-Origin-Opener-Policy", "same-origin")
		setIfAbsent("X-Permitted-Cross-Domain-Policies", "none")
	}

	if level >= 10 {
		// Level 10: full strict set, including a restrictive CSP that can break apps
		// relying on external or inline resources, so it is opt-in only.
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
		setIfAbsent("Content-Security-Policy", "default-src 'self'")
		setIfAbsent("Cross-Origin-Embedder-Policy", "require-corp")
		setIfAbsent("Cross-Origin-Resource-Policy", "same-origin")
		setIfAbsent("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
	}
}

// securityHeaderWriter applies the configured security headers just before the
// response headers are written, setting each header only when the handler did
// not produce its own value. Applying at write time (instead of pre-populating
// the header map before the handler runs) matters for proxied apps:
// httputil.ReverseProxy copies upstream headers with Add, so pre-populated
// values would be emitted as duplicate conflicting headers instead of being
// overridden by the app. The Flush/Hijack/Push/ReadFrom passthroughs keep
// streaming, websocket upgrades and sendfile working for proxied apps.
type securityHeaderWriter struct {
	http.ResponseWriter
	level   int
	applied bool
}

func (s *securityHeaderWriter) apply() {
	if !s.applied {
		s.applied = true
		applySecurityHeaders(s.Header(), s.level)
	}
}

func (s *securityHeaderWriter) WriteHeader(statusCode int) {
	s.apply()
	s.ResponseWriter.WriteHeader(statusCode)
}

func (s *securityHeaderWriter) Write(b []byte) (int, error) {
	s.apply()
	return s.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the underlying writer
func (s *securityHeaderWriter) Unwrap() http.ResponseWriter {
	return s.ResponseWriter
}

func (s *securityHeaderWriter) Flush() {
	s.apply()
	if fl, ok := s.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

func (s *securityHeaderWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if hj, ok := s.ResponseWriter.(http.Hijacker); ok {
		return hj.Hijack()
	}
	return nil, nil, fmt.Errorf("response writer does not support hijacking")
}

func (s *securityHeaderWriter) Push(target string, opts *http.PushOptions) error {
	if p, ok := s.ResponseWriter.(http.Pusher); ok {
		return p.Push(target, opts)
	}
	return http.ErrNotSupported
}

func (s *securityHeaderWriter) ReadFrom(src io.Reader) (int64, error) {
	s.apply()
	if rf, ok := s.ResponseWriter.(io.ReaderFrom); ok {
		return rf.ReadFrom(src)
	}
	return io.Copy(io.Writer(s.ResponseWriter), src)
}

// MaterializeSource writes the app's current source files to a new temp
// directory (delegating to the source FS; supported for non-dev apps whose
// source is in the metadata file store). The caller owns the directory
func (a *App) MaterializeSource() (string, error) {
	return a.sourceFS.CreateTempSourceDir()
}

func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if a.Info().Enabled() {
		a.Info().Str("method", r.Method).Str("url", system.RedactedRequestURI(r)).Msg("App Received request")
	}
	telemetry.RecordAppRequest(r.Context(), r.Method, a.telemetryIdentityAttrs...)

	var rw = w
	if a.AppConfig.Security.HeadersLevel >= 2 {
		rw = &securityHeaderWriter{ResponseWriter: w, level: a.AppConfig.Security.HeadersLevel}
	}
	wrapper := middleware.NewWrapResponseWriter(rw, r.ProtoMajor)
	defer func() {
		status := wrapper.Status()
		if status == 0 {
			status = http.StatusOK
		}
		telemetry.RecordAppResponse(r.Context(), status, a.telemetryIdentityAttrs...)
	}()

	if errPtr := a.reloadError.Load(); errPtr != nil && *errPtr != nil {
		reloadErr := *errPtr
		a.Warn().Err(reloadErr).Msg("Last reload had failed")
		http.Error(wrapper, reloadErr.Error(), http.StatusInternalServerError)
		return
	}

	if a.redirectBarePath.Load() && r.URL.Path == a.Path && !strings.HasSuffix(r.URL.Path, "/") {
		// effectivePath keeps _cl_ test URL directives in the redirect target
		http.Redirect(wrapper, r, a.effectivePath(r.Context())+"/", http.StatusTemporaryRedirect) // some apps like gradio need redirect to the full path with trailing slash
		return
	}

	if a.AppConfig.CORS.AllowOrigin != "" {
		origin := a.AppConfig.CORS.AllowOrigin
		if a.AppConfig.CORS.AllowOrigin == "origin" {
			origin = a.getRequestUrl(r)
		}

		if r.Method == http.MethodOptions {
			wrapper.Header().Set("Access-Control-Allow-Origin", origin)
			wrapper.Header().Set("Access-Control-Allow-Methods", a.AppConfig.CORS.AllowMethods)
			wrapper.Header().Set("Access-Control-Allow-Headers", a.AppConfig.CORS.AllowHeaders)
			wrapper.Header().Set("Access-Control-Allow-Credentials", a.AppConfig.CORS.AllowCredentials)
			wrapper.Header().Set("Access-Control-Max-Age", a.AppConfig.CORS.MaxAge)
			wrapper.Header().Set("Content-Type", "text/plain; charset=utf-8")
			wrapper.Header().Set("Content-Length", "0")
			wrapper.WriteHeader(http.StatusNoContent)
			return
		} else {
			wrapper.Header().Set("Access-Control-Allow-Origin", origin)
			wrapper.Header().Set("Access-Control-Allow-Methods", a.AppConfig.CORS.AllowMethods)
			wrapper.Header().Set("Access-Control-Allow-Headers", a.AppConfig.CORS.AllowHeaders)
		}
	}

	a.RecordActivity() // new api call, update last request time
	if telemetry.Enabled() && !a.AppConfig.Audit.SkipHttpEvents {
		spanName := "openrun.app.request"
		if a.AppConfig.Audit.RedactUrl {
			spanName = "openrun.app.request.redacted"
		}
		// Pass cached app attrs and per-request attrs as separate WithAttributes
		// options. The SDK concatenates them internally, so we avoid the
		// per-request allocation of a combined slice and the cached
		// a.telemetryAttrs slice is referenced (not copied) here.
		ctx, span := telemetry.Tracer().Start(r.Context(), spanName,
			trace.WithAttributes(a.telemetryAttrs...),
			trace.WithAttributes(telemetry.RequestAttributes(r)...),
		)
		defer span.End()
		r = r.WithContext(ctx)
	}
	a.renderMu.RLock()
	appRouter := a.appRouter
	a.renderMu.RUnlock()
	appRouter.ServeHTTP(wrapper, r)
}

// ReloadObserver is told about the dev mode reloads of an app: the trigger
// (ReloadTriggerWatch, ReloadTriggerPush or ReloadTriggerLoad), when the reload started and
// ended, and its error
type ReloadObserver func(trigger string, start, end time.Time, err error)

const (
	ReloadTriggerWatch  = "watch"  // a source file change seen by the file watcher
	ReloadTriggerPush   = "push"   // a source push
	ReloadTriggerLoad   = "load"   // the first load of the app, by a request
	ReloadTriggerManual = "manual" // an explicit reload through the management API
)

// SetReloadObserver registers the receiver of the app's dev mode reload
// results. The dev status API reports the last one
func (a *App) SetReloadObserver(observer ReloadObserver) {
	a.reloadObserver.Store(&observer)
}

func (a *App) observeReload(trigger string, start time.Time, err error) {
	if observer := a.reloadObserver.Load(); observer != nil && *observer != nil {
		(*observer)(trigger, start, time.Now(), err)
	}
}

// RecordReload reports the result of a reload which a caller ran on the app
// directly (the explicit reload API), so that the dev status and later
// requests reflect it like a watcher or push reload
func (a *App) RecordReload(trigger string, start time.Time, err error) {
	if !a.IsDev {
		return
	}
	a.reloadError.Store(&err)
	a.observeReload(trigger, start, err)
}

// MarkSelfWrite marks a source path as about to be changed by the server,
// so the file watcher does not reload for it (see SourceFs.MarkSelfWrite)
func (a *App) MarkSelfWrite(name string) {
	a.sourceFS.MarkSelfWrite(name)
}

// PushReload reloads a dev app after a source push changed its files: one
// reload for the whole push, whose writes the file watcher was told to
// ignore. The result is what later requests see, as with a watcher reload.
// The file watcher is started when it is not running yet (the first load of
// a managed dev app is a push, not a request).
//
// A reload which started after this one was requested has already loaded the
// pushed source: Reload then does nothing, and the result of that newer
// reload (which may have failed) is left in place
func (a *App) PushReload(ctx context.Context) error {
	start := time.Now()
	reloaded, err := a.Reload(ctx, true, true, types.DryRunFalse, ReloadOptions{ReloadContainer: true, Verify: false})
	if !reloaded && err == nil {
		return nil
	}
	a.reloadError.Store(&err)
	if err == nil {
		a.initMutex.Lock()
		watching := a.watcher != nil
		a.initMutex.Unlock()
		if !watching {
			if watchErr := a.startWatcher(); watchErr != nil {
				a.Warn().Err(watchErr).Msg("error starting watcher after push")
			}
		}
	}
	a.observeReload(ReloadTriggerPush, start, err)
	return err
}

// watchNewDir adds a directory created after the watcher started, with any
// directories already below it, to the watcher: without this, files added
// inside it later would fire no events
func (a *App) watchNewDir(watcher *fsnotify.Watcher, dir string) {
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		for _, pattern := range a.systemConfig.WatchIgnorePatterns {
			if match, matchErr := doublestar.Match(pattern, path); matchErr == nil && match {
				return filepath.SkipDir
			}
		}
		if addErr := watcher.Add(path); addErr != nil {
			a.Debug().Err(addErr).Str("path", path).Msg("error adding new directory to watcher")
		}
		return nil
	})
}

func (a *App) startWatcher() error {
	a.initMutex.Lock()
	defer a.initMutex.Unlock()
	if a.closed {
		return fmt.Errorf("app %s is closed", a.Path)
	}
	if a.watcher != nil {
		_ = a.watcher.Close()
	}

	var err error
	a.watcher, err = fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	watcher := a.watcher

	// Start listening for events.
	a.Trace().Msg("Start waiting for file changes")
	go func() {
		var styleNotify *time.Timer // reset by each style.css event, only this goroutine touches it
		defer func() {
			if styleNotify != nil {
				styleNotify.Stop()
			}
			if r := recover(); r != nil {
				a.Error().Msgf("Recovered from panic in watcher: %s", r)
			}
		}()

		debounceDur := time.Duration(a.systemConfig.FileWatcherDebounceMillis) * time.Millisecond
		inReload := atomic.Bool{}
		pendingReload := atomic.Bool{}

		for {
			select {
			case event, ok := <-watcher.Events:
				if !ok {
					return
				}

				if !(event.Has(fsnotify.Create) || event.Has(fsnotify.Write) || event.Has(fsnotify.Remove) || event.Has(fsnotify.Rename)) { //nolint:staticcheck
					// ignore chmod events
					a.Trace().Str("event", fmt.Sprint(event)).Msg("Ignoring event")
					continue
				}

				foundIgnoreMatch := false
				for _, pattern := range a.systemConfig.WatchIgnorePatterns {
					if match, err := doublestar.Match(pattern, event.Name); err == nil && match {
						a.Trace().Str("event", fmt.Sprint(event)).
							Msgf("Ignoring event on %s since it matches ignore pattern %s", event.Name, pattern)
						foundIgnoreMatch = true
						break
					}
				}
				if foundIgnoreMatch {
					continue
				}

				relName := event.Name
				if rel, err := filepath.Rel(a.SourceUrl, event.Name); err == nil {
					relName = filepath.ToSlash(rel)
				}
				if event.Has(fsnotify.Create) {
					// A directory created after the watcher started has to
					// be added, whoever created it
					if info, statErr := os.Stat(event.Name); statErr == nil && info.IsDir() {
						a.watchNewDir(watcher, event.Name)
					}
				}
				if relName == dev.STYLE_FILE_PATH {
					// The tailwind watcher (an external process) rewrites the
					// output css whenever its inputs change - including the
					// input.css every reload regenerates, so reloading on these
					// events would loop forever. The new css is served on the
					// next fetch without a reload; just refresh the clients,
					// debounced since one rebuild can emit several writes.
					if styleNotify == nil {
						styleNotify = time.AfterFunc(debounceDur, a.notifyClients)
					} else {
						styleNotify.Reset(debounceDur)
					}
					continue
				}
				if a.sourceFS.IsSelfWrite(relName) {
					// Written by the app itself during a reload (generated html,
					// config lock, js libs): an echo, not a user edit
					a.Trace().Str("event", fmt.Sprint(event)).Msg("Ignoring event for self-written file")
					continue
				}

				a.Trace().Str("event", fmt.Sprint(event)).Msg("Received event")

				// Mark the change pending first, then try to claim the reload
				// slot. If a reload is already running it drains pendingReload
				// before releasing the slot, so a change arriving mid-reload
				// triggers a follow-up reload instead of being dropped (it used
				// to be silently lost, leaving the app stale)
				pendingReload.Store(true)
				if !inReload.CompareAndSwap(false, true) {
					a.Trace().Str("event", fmt.Sprint(event)).Msg("Reload in progress, change queued")
					continue
				}
				go func() {
					defer func() {
						if r := recover(); r != nil {
							a.Error().Msgf("Recovered from panic in watcher: %s", r)
							inReload.Store(false)
						}
					}()

					for {
						for pendingReload.Load() {
							// Let a burst of events (editor save-all) settle, then
							// clear pending for everything the reload will pick up
							time.Sleep(debounceDur)
							pendingReload.Store(false)
							reloadStart := time.Now()
							reloaded, err := a.Reload(context.Background(), true, true, types.DryRun(false), ReloadOptions{ReloadContainer: true, Verify: false})
							if !reloaded && err == nil {
								// A reload which started after this one was queued
								// has loaded the source: its result, which may be
								// a failure, stays (see PushReload)
								continue
							}
							a.reloadError.Store(&err)
							a.observeReload(ReloadTriggerWatch, reloadStart, err)
							if err != nil {
								a.Error().Err(err).Msg("Error reloading app")
								if a.IsDev {
									a.notifyClients() // Force clients to refresh if reload failed
								}
							}
							a.Trace().Msg("Reloaded app after file changes")
						}
						inReload.Store(false)
						// A change that arrived between the drain above and the
						// Store set pendingReload but lost the CAS on inReload;
						// reclaim the slot for it or it would sit unprocessed
						if !pendingReload.Load() || !inReload.CompareAndSwap(false, true) {
							return
						}
					}
				}()
			case err, ok := <-watcher.Errors:
				if !ok {
					return
				}
				a.Error().Err(err).Msgf("Error in watcher error receiver")
			}
		}
	}()

	// Add watcher path.
	err = filepath.WalkDir(a.SourceUrl, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			a.Trace().Str("path", path).Msg("Adding path to watcher")
			return watcher.Add(path)
		}
		return nil
	})
	if err != nil {
		// Walk/Add can fail after the watcher goroutine has started. Closing the
		// local watcher releases its descriptor and terminates that goroutine.
		_ = watcher.Close()
		if a.watcher == watcher {
			a.watcher = nil
		}
	}
	return err
}

func (a *App) addSSEClient(newChan chan SSEMessage) {
	a.sseMu.Lock()
	defer a.sseMu.Unlock()
	if a.sseClosed {
		close(newChan)
		return
	}
	a.sseListeners = append(a.sseListeners, newChan)
}

func (a *App) removeSSEClient(chanRemove chan SSEMessage) {
	a.sseMu.Lock()
	defer a.sseMu.Unlock()
	for i, ch := range a.sseListeners {
		if ch == chanRemove {
			a.sseListeners = slices.Delete(a.sseListeners, i, i+1)
			break
		}
	}
}

// closeSSEClients ends streams belonging to a deleted or replaced app. Sends
// and closes share sseMu so a pending watcher notification cannot send after close.
func (a *App) closeSSEClients() {
	a.sseMu.Lock()
	defer a.sseMu.Unlock()
	a.sseClosed = true
	for _, ch := range a.sseListeners {
		close(ch)
	}
	a.sseListeners = nil
}

func (a *App) notifyClients() {
	a.Trace().Msg("Notifying clients for reload")
	reloadMessage := SSEMessage{
		event: "openrun_reload",
		data:  "App reloaded after file updates",
	}
	a.sseMu.Lock()
	defer a.sseMu.Unlock()
	for _, ch := range a.sseListeners {
		// Non-blocking send: the channel is buffered, so a skipped send means a
		// reload ping is already queued or the client is disconnecting
		select {
		case ch <- reloadMessage:
		default:
		}
	}
}

func (a *App) sseHandler(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "SSE not supported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	// The connection stays open for the life of the page, the server write
	// timeout must not cut it (the client would otherwise reconnect every
	// few minutes and miss reload events in between)
	system.DisableWriteDeadline(w)

	// Buffered so notifyClients can use a non-blocking send; a queued reload
	// ping makes further pings redundant
	messageChan := make(chan SSEMessage, 1)
	a.addSSEClient(messageChan)

	//keeping the connection alive with keep-alive protocol
	keepAliveTickler := time.NewTicker(15 * time.Second)
	notify := r.Context().Done()

	defer func() {
		a.Trace().Msg("Closing SSE connection")
		a.removeSSEClient(messageChan)
		keepAliveTickler.Stop()
	}()

	for {
		select {
		case appMessage, ok := <-messageChan:
			if !ok {
				return
			}
			if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", appMessage.event, appMessage.data); err != nil {
				return
			}
			flusher.Flush()
		case <-keepAliveTickler.C:
			a.Trace().Msg("Sending keepalive")
			if _, err := fmt.Fprintf(w, "event:keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case <-notify:
			// Client disconnected, exit the handler
			return
		}
	}
}

// loadStarlark loads a starlark file. The main app.star, if it calls load on a file with .star suffix, then
// this function is used to load the starlark file.
func (a *App) loadStarlark(thread *starlark.Thread, module string, cache map[string]*starlarkCacheEntry) (starlark.StringDict, error) {
	cacheEntry, ok := cache[module]
	if cacheEntry == nil {
		if ok {
			// request for package whose loading is in progress
			return nil, fmt.Errorf("cycle in starlark load graph during load of %s", module)
		}
		// Add a placeholder to indicate "load in progress".
		cache[module] = nil

		buf, err := a.sourceFS.ReadFile(a.getStarPath(module))
		if err != nil {
			return nil, err
		}

		builtin, err := a.createBuiltin()
		if err != nil {
			return nil, err
		}
		globals, err := starlark.ExecFileOptions(AppFileOptions(), thread, module, buf, builtin)
		if err == nil {
			addModuleStruct(globals, module)
		}
		cacheEntry = &starlarkCacheEntry{globals, err}
		// Update the cache.
		cache[module] = cacheEntry
	}
	return cacheEntry.globals, cacheEntry.err
}

// addModuleStruct adds a binding named after the loaded file's basename
// (handler.star -> handler) holding a struct of the file's exported globals,
// so apps can do load("handler.star", "handler") and reference
// handler.overview_data instead of listing every symbol. The flat globals stay
// in place, so load("handler.star", "overview_data") continues to work. A
// global the file itself defines with the module's name wins over the struct.
func addModuleStruct(globals starlark.StringDict, module string) {
	moduleName := strings.TrimSuffix(path.Base(module), apptype.STARLARK_FILE_SUFFIX)
	if _, present := globals[moduleName]; present || moduleName == "" {
		return
	}
	exported := make(starlark.StringDict, len(globals))
	for name, value := range globals {
		if !strings.HasPrefix(name, "_") {
			exported[name] = value
		}
	}
	globals[moduleName] = starlarkstruct.FromStringDict(starlarkstruct.Default, exported)
}

func AppFileOptions() *syntax.FileOptions {
	return &syntax.FileOptions{
		While:     true,
		Recursion: true,
	}
}

// updateAppConfig updates the app defaults from the metadata
// It creates a TOML intermediate string so that the TOML parsing can be used
func (a *App) updateAppConfig() error {
	if len(a.Metadata.AppConfig) == 0 {
		return nil
	}

	buf := strings.Builder{}
	for key, value := range a.Metadata.AppConfig {
		fmt.Fprintf(&buf, "%s=%s\n", key, value)
	}

	_, err := toml.Decode(buf.String(), &a.AppConfig)
	return err
}

// applyAppConfigSettings applies the app_config section of the ace.app
// settings dict onto the app config. AppConfig is rebuilt from the server
// config baseline on every load so removed settings do not linger, with the
// precedence server config -> app.star settings -> app metadata config
func (a *App) applyAppConfigSettings(settingsMap map[string]any) error {
	acSettings, ok := settingsMap["app_config"]
	if !ok {
		a.Metadata.DefinitionAudit = &types.DefinitionAudit{} // known: the definition sets none
		if len(a.Metadata.AppConfig) == 0 {
			return nil // AppConfig already matches baseline plus metadata from NewApp
		}
		a.AppConfig = a.baseAppConfig
		return a.updateAppConfig()
	}

	a.AppConfig = a.baseAppConfig
	tomlBuf := strings.Builder{}
	if err := toml.NewEncoder(&tomlBuf).Encode(acSettings); err != nil {
		return fmt.Errorf("error encoding app_config settings: %w", err)
	}
	tomlMeta, err := toml.Decode(tomlBuf.String(), &a.AppConfig)
	if err != nil {
		return fmt.Errorf("error applying app_config settings: %w", err)
	}
	// Persisted with the version metadata by the deploy transactions (as the
	// definition actions are): see types.AppMetadata.DefinitionAudit
	definitionAudit := &types.DefinitionAudit{}
	if tomlMeta.IsDefined("audit", "redact_url") {
		value := a.AppConfig.Audit.RedactUrl
		definitionAudit.RedactUrl = &value
	}
	if tomlMeta.IsDefined("audit", "skip_http_events") {
		value := a.AppConfig.Audit.SkipHttpEvents
		definitionAudit.SkipHttpEvents = &value
	}
	a.Metadata.DefinitionAudit = definitionAudit
	// App metadata config entries override the app.star settings
	if err := a.updateAppConfig(); err != nil {
		return err
	}

	if !a.IsDev && a.AppConfig.StaticFromDisk && a.sourceFS.Root == "" {
		// The server decides at create/reload time whether files are copied into
		// the metadata database, before app.star is evaluated, so the setting
		// cannot take effect from here for an app already loaded from the database
		return fmt.Errorf("app sets static_from_disk in app_config settings but the app source is not served from disk; " +
			"create the app with --conf static_from_disk=true (requires a local disk source directory)")
	}
	return nil
}

// getSecretsAllowed returns the secrets the plugin method may resolve for
// this app: those on the approved permissions plus those on the server
// config allow entries for the method
func (a *App) getSecretsAllowed(plugin, function string) [][]string {
	return allowedSecrets(plugin, function, a.Metadata.Permissions, a.serverConfig.Permissions.Allow)
}

// SecretsAllowed is the exported form of getSecretsAllowed, for the server's
// deploy time checks
func (a *App) SecretsAllowed(plugin, function string) [][]string {
	return a.getSecretsAllowed(plugin, function)
}

// mainAppPath is the path a user runs commands like approve on: the linked
// main app's stored path for a stage or preview app (the stage path itself
// depends on the staging config, a domain by default), the app's own path
// otherwise. Legacy entries without a linked path fall back to trimming the
// path suffix
func (a *App) mainAppPath() string {
	if a.MainApp != "" && a.LinkedAppPath != "" {
		return a.LinkedAppPath
	}
	return a.AppPathDomain().MainPath().String()
}

func (a *App) getStarPath(name string) string {
	if a.AppConfig.StarBase == "" {
		return name
	}
	return path.Join(a.AppConfig.StarBase, name)
}

// effectivePath returns the app path to use when generating app-absolute URLs
// for this request. Under a _cl_ test URL directive (dev apps only, see
// security.unsafe_enable_testurl_rbac) it is the extended prefix including the
// directive segments, so generated URLs keep the directives sticky. The bool
// checks short-circuit before any context lookup, so there is no per-request
// cost when the feature is off or the app is not a dev app.
func (a *App) effectivePath(ctx context.Context) string {
	if !a.serverConfig.Security.UnsafeEnableTestUrlRbac || !a.IsDev {
		return a.Path
	}
	if prefix := rbac.GetTestUrlPrefix(ctx); prefix != "" {
		return prefix
	}
	return a.Path
}

// insertTestUrlPrefix rewrites a path-absolute URL that starts with the app
// path to start with the effective path instead, keeping _cl_ test URL
// directives sticky across redirects. Returns loc unchanged when no
// directives are active or loc is outside the app path.
func (a *App) insertTestUrlPrefix(ctx context.Context, loc string) string {
	prefix := a.effectivePath(ctx)
	if prefix == a.Path {
		return loc
	}
	if a.Path == "/" {
		return prefix + loc
	}
	if loc == a.Path || strings.HasPrefix(loc, a.Path+"/") {
		return prefix + loc[len(a.Path):]
	}
	return loc
}
