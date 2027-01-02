// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"embed"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/openrundev/openrun/internal/app"
	"github.com/openrundev/openrun/internal/builder"
	"github.com/openrundev/openrun/internal/container"
	"github.com/openrundev/openrun/internal/metadata"
	"github.com/openrundev/openrun/internal/passwd"
	"github.com/openrundev/openrun/internal/rbac"
	"github.com/openrundev/openrun/internal/server/list_apps"
	"github.com/openrundev/openrun/internal/system"
	"github.com/openrundev/openrun/internal/telemetry"
	"github.com/openrundev/openrun/internal/types"
	"github.com/rs/zerolog"
	"github.com/segmentio/ksuid"
	"golang.org/x/sync/singleflight"

	"github.com/openrundev/openrun/internal/app/appfs"
	_ "github.com/openrundev/openrun/internal/app/store" // Register db plugin
	_ "github.com/openrundev/openrun/plugins"            // Register builtin plugins
)

const (
	DEFAULT_CERT_FILE = "default.crt"
	DEFAULT_KEY_FILE  = "default.key"
	APPSPECS          = "appspecs"
)

//go:embed appspecs
var embedAppTypes embed.FS

var appTypes map[string]types.SpecFiles

func init() {
	id, err := ksuid.NewRandom()
	if err != nil {
		panic(err)
	}
	types.CurrentServerId = types.ServerId(types.ID_PREFIX_SERVER + id.String())

	// Read app type config embedded in the binary
	appTypes = make(map[string]types.SpecFiles)
	entries, err := embedAppTypes.ReadDir(APPSPECS)
	if err != nil {
		return
	}

	for _, dir := range entries {
		// Loop through all directories in app specs, each is an app type
		if !dir.IsDir() || strings.HasPrefix(dir.Name(), ".") || dir.Name() == "dummy" {
			continue
		}
		files, err := embedAppTypes.ReadDir(path.Join(APPSPECS, dir.Name()))
		if err != nil {
			panic(err)
		}

		appType := make(types.SpecFiles)
		for _, file := range files {
			// Loop through all files in the app_type directory
			if file.IsDir() {
				continue
			}
			data, err := embedAppTypes.ReadFile(path.Join(APPSPECS, dir.Name(), file.Name()))
			if err != nil {
				panic(err)
			}
			appType[file.Name()] = string(data)
		}

		appTypes[dir.Name()] = appType
	}
}

func (s *Server) GetAppSpec(name types.AppSpec) types.SpecFiles {
	// Add custom app type config from conf folder

	specName, err := system.CleanFilename(string(name))
	if err != nil {
		return appTypes[string(name)]
	}

	customSpecsDir := path.Clean((path.Join(os.ExpandEnv("$OPENRUN_HOME/config"), APPSPECS, specName)))
	entries, err := os.ReadDir(customSpecsDir)
	if err != nil {
		// Use bundled app if present
		return appTypes[specName]
	}

	newAppType := make(types.SpecFiles)
	for _, file := range entries {
		// Loop through all files in the app_type directory
		if file.IsDir() {
			continue
		}
		data, err := os.ReadFile(path.Join(customSpecsDir, file.Name()))
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error reading file %s : %s\n", file.Name(), err)
			continue
		}
		newAppType[file.Name()] = string(data)
	}

	return newAppType
}

// Server is the instance of the OpenRun Server
type Server struct {
	*types.Logger
	// staticConfig is the openrun.toml config as loaded at startup. It is
	// immutable after NewServer and must only be referenced by startup paths
	// and the dynamic config merge; everything else reads s.Config(), which
	// includes the dynamic overrides
	staticConfig *types.ServerConfig
	db           *metadata.Metadata
	httpServer   *http.Server
	httpsServer  *http.Server
	udsServer    *http.Server
	handler      *Handler
	apps         *AppStore
	// appLoads collapses the concurrent loads of an app not in the store
	// (after an idle stop, a deploy or a restart) into one build: see GetApp
	appLoads singleflight.Group
	// devPush holds the push stores and reload records of dev apps (dev_push.go)
	devPush devPushManager
	// appLoadHook, when set, runs at the start of each app load (tests)
	appLoadHook  func(pathDomain types.AppPathDomain)
	authHandler  *AdminBasicAuth
	users        *UserManager
	oAuthManager *OAuthManager
	samlManager  *SAMLManager
	formLogin    *FormLoginManager
	notifyClose  chan *app.App
	swapGates    swapGates // request gates of stop-first deploys in progress
	// secretsManager is swapped when a dynamic config change modifies the
	// [secret] config; read it through secretsMgr(), never capture the
	// manager (or one of its method values) in a long-lived object
	secretsManager atomic.Pointer[system.SecretManager]
	listAppsApp    *app.App
	listAppsMu     sync.RWMutex // requests hold a read lease through response completion
	mu             sync.RWMutex
	auditDB        *sql.DB
	auditDBOwner   system.SQLiteMaintenanceOwner
	auditDbType    system.DBType
	litestream     *system.LitestreamManager

	// replication status cache: the listing costs an S3 sweep per
	// litestream-enabled binding environment
	replicationStatusMu    sync.Mutex
	replicationStatusAt    time.Time
	replicationStatusCache []types.ReplicationStatusEntry
	auditEvents            chan *types.AuditEvent
	auditFlush             chan chan struct{}
	auditStop              chan struct{}
	auditDone              chan struct{}
	auditCleanup           *system.BackgroundTask
	auditStopOnce          sync.Once

	// authFailureTimes tracks the last audit event time per unique auth
	// failure, to rate limit the events inserted for repeated failures
	authFailureMu    sync.Mutex
	authFailureTimes map[string]time.Time
	accessLogger     *zerolog.Logger
	jobRuns          system.RunRegistry // job and async action runs executing on this node
	syncLoop         *system.BackgroundTask
	tlsErrorLogger   *RateLimitedErrorLogger
	acmeIssuer       *certmagic.ACMEIssuer
	configMu         sync.RWMutex
	dynamicConfig    *types.DynamicConfig
	effectiveConfig  atomic.Pointer[types.ServerConfig]
	rbacManager      *rbac.RBACManager
	csrfMiddleware   *http.CrossOriginProtection
	loginFailRate    *ipRateLimiter // failed password check limiter, see passwordCheckAllowed
	mcpServerState
	aggMCPState
	actionLists  sync.Map // types.AppId -> *actionListEntry: app versions without DefinitionActions metadata, see appActionList
	implicitMCPs sync.Map // types.AppId -> *implicitMCPEntry: the implicit actions MCP endpoint of a prod app version, see effectiveAppMCP
	oauthState
	telemetry *telemetry.Providers

	forwardAuthHTTPClient *http.Client
	builderManager        *builder.Manager
	gitCacheMu            sync.Mutex
	gitAuthWarnOnce       sync.Once // the unrestricted git credential warning is logged once at runtime, on top of the startup check of the static entries
	gitCache              *sharedRepoCache

	staleContainerCleanup *system.BackgroundTask

	// deployTxnMu guards activeDeployTxns: the deploy transactions of
	// operations currently in flight, whose containers must not be treated as
	// stale by the container sweeper.
	deployTxnMu      sync.Mutex
	activeDeployTxns map[*container.DeployTxn]bool

	// approvalCache caches the needs-approval audit result per app id for
	// list_apps check_approval. An entry is valid for one (app version,
	// approvalCacheGen) pair: approval-affecting app changes bump the app
	// version, binding edits (which can change binding source perms without
	// touching any app) bump the generation instead
	approvalCache    sync.Map // types.AppId -> approvalCacheEntry
	approvalCacheGen atomic.Int64

	// healthCache caches service/binding health check results for the
	// aggregate health APIs ("service:<type>/<name>" / "binding:<path>" ->
	// healthCacheEntry). Entries are keyed on the target's update times and
	// expire after healthCacheTTL (see health.go)
	healthCache sync.Map

	stopRequested chan struct{}
	startTime     time.Time

	// generatedAdminPassword is the random admin password generated at startup
	// when security.admin_password_bcrypt is unset; printed once by Start
	generatedAdminPassword string
	// cleanupVersionsCtx cancels version/file cleanup SQL during shutdown.
	// cleanupVersionsMu is both the single-flight guard and shutdown join: the
	// worker holds it for its lifetime, and Stop waits by locking it.
	cleanupVersionsCtx    context.Context
	cleanupVersionsCancel context.CancelFunc
	cleanupVersionsMu     sync.Mutex
	// dnsCertsCancel stops the certificate management started for the DNS
	// challenge script (an issuance or a running script) during shutdown
	dnsCertsCancel context.CancelFunc
	// providerMutex serializes binding provider installs, uninstalls and
	// reconciles on this node: concurrent mutations of the same provider's
	// binary and registrations must not interleave.
	providerMutex   sync.Mutex
	stopRequestOnce sync.Once
	stopOnce        sync.Once
	stopErr         error

	// upgrader performs zero downtime in-place restarts by passing the
	// listeners to a re-exec'ed child process; connTracker tracks hijacked
	// (websocket) connections so shutdown can drain them
	upgrader    *system.Upgrader
	connTracker connTracker
	restartMu   sync.Mutex // single-flights RequestRestart pause/resume
	// handoffConfigWG tracks the goroutine reconciling the dynamic config
	// with the previous process of an in-place restart. Added to under
	// restartMu (see Ready) and joined by Stop before the database closes
	handoffConfigWG   sync.WaitGroup
	handoffConfigOnce sync.Once

	bgMu sync.Mutex // guards background tasks across pause/resume/stop
}

// NewServer creates a new instance of the OpenRun Server
func NewServer(config *types.ServerConfig) (*Server, error) {
	metadataDir := os.ExpandEnv("$OPENRUN_HOME/metadata")
	if err := os.MkdirAll(metadataDir, 0700); err != nil {
		return nil, fmt.Errorf("error creating metadata directory %s : %w", metadataDir, err)
	}

	l := types.NewLogger(&config.Log)
	l.Info().Str("version", types.GetVersion()).Str("commit", types.GetCommit()).
		Str("channel", types.GetChannel()).Str("license", types.GetLicense()).Msg("Initializing server")

	// A config loaded from toml is already normalized; one built or edited
	// in Go by an embedder (pkg/api) is not, and the origin settings are
	// concatenated with paths downstream
	if err := system.NormalizeServerConfig(config); err != nil {
		return nil, err
	}

	// Validate the [api] section up front: surface names, override op names
	// and the transport prerequisites for enabled remote surfaces. The same
	// validation runs on every dynamic config update, since the [api]
	// section is dynamically settable
	if err := validateApiSurfaceConfig(config); err != nil {
		return nil, err
	}
	// The exec allowlist is parsed per call; refuse a malformed one up front
	if err := system.ValidateExecAllowlist(config.Security.AllowedExecCommands, config.Security.AllowedExecEnv); err != nil {
		return nil, err
	}
	if apiExternalUrlIsDefault(config) {
		l.Info().Str("external_url", defaultApiExternalUrl(config)).Msg("api.external_url and security.callback_url are not set: " +
			"the HTTPS listener on system.default_domain is the OAuth issuer origin for MCP apps and API tokens (set api.external_url to override)")
	}
	if apiSurfaceEnabled(config, string(types.ApiSurfaceMCP)) && len(config.Api.MCP.EnableApis) > 0 {
		// Operator opted dangerous operations back in for MCP: make it
		// visible in the startup log
		l.Warn().Strs("operations", config.Api.MCP.EnableApis).Msg("MCP default-disabled operations are ENABLED via api.mcp enable_apis")
	}
	// A malformed git credential host allowlist is refused up front
	if _, err := parseGitAuthDomains(config.Security.GitAuthAllowedDomains); err != nil {
		return nil, err
	}
	if len(config.Security.GitAuthAllowedDomains) == 0 {
		for _, name := range slices.Sorted(maps.Keys(config.GitAuth)) {
			if gitAuthSendsPassword(config.GitAuth[name]) {
				l.Warn().Str("git_auth", name).Msg(gitAuthUnrestrictedWarning)
				break
			}
		}
	}
	if config.Security.UnsafeDisableRBAC {
		l.Warn().Msg("RBAC enforcement is DISABLED via security.unsafe_disable_rbac; every authenticated principal has full authority")
	}

	// Setup secrets manager
	secretsManager, err := system.NewSecretManager(context.Background(), config.Secret, config.AppConfig.Security.DefaultSecretsProvider, config)
	if err != nil {
		return nil, err
	}

	// Update secrets in the config (including telemetry headers, which are
	// resolved before being passed to the OTLP exporter).
	err = updateConfigSecrets(config, secretsManager.EvalTemplate)
	if err != nil {
		return nil, err
	}

	// The generated admin password is hashed in the background, see
	// setupAdminAccount. Nothing below reads the admin credentials
	generatedAdminPassword, adminHash, err := setupAdminAccount(l, config)
	if err != nil {
		return nil, err
	}

	// The container command lookup scans PATH for the runtimes, which takes
	// several milliseconds on a long PATH: overlap it with the database and
	// auth initialization
	var containerCommand chan string
	if config.System.ContainerCommand == "auto" {
		containerCommand = make(chan string, 1)
		go func() {
			containerCommand <- container.LookupContainerCommand(true)
		}()
	}

	// Initialize telemetry after secrets are resolved so OTLP headers can use
	// {{ secret ... }} references. A failure here is logged but does not block
	// server startup; observability is non-essential.
	telemetryProviders, err := telemetry.Setup(context.Background(), config, l)
	if err != nil {
		l.Error().Err(err).Msg("OpenTelemetry initialization failed; continuing without telemetry")
	}
	telemetryCleanup := true
	defer func() {
		if telemetryCleanup {
			_ = telemetryProviders.Shutdown(context.Background())
		}
	}()

	// Validate every [litestream.<name>] entry up front, whether or not it is
	// referenced yet: a sqlite service can reference any of them, and a config
	// with an invalid duration or missing bucket must fail here rather than in
	// a detached sidecar at app deploy time
	for name, lsConfig := range config.Litestream {
		if err := system.ValidateLitestreamConfig(name, lsConfig); err != nil {
			return nil, err
		}
	}

	// Metadata litestream replication: restore missing database files from the
	// replica before the pools open them (disaster recovery for a wiped
	// metadata directory); replication itself starts after the audit DB opens
	litestreamMgr, err := setupMetadataLitestream(context.Background(), l, config)
	if err != nil {
		return nil, err
	}

	db, err := metadata.NewMetadata(l, config)
	if err != nil {
		return nil, err
	}

	// Bind the db secret provider to the metadata database. Done after the
	// metadata init since the db connection config can itself use secrets.
	// Nonfatal at startup: a key mismatch must not crash loop the server
	bindDBSecretStore(context.Background(), l, secretsManager, db) //nolint:errcheck

	server := &Server{
		Logger:        l,
		staticConfig:  config,
		db:            db,
		telemetry:     telemetryProviders,
		stopRequested: make(chan struct{}),
		startTime:     time.Now(),
	}
	server.cleanupVersionsCtx, server.cleanupVersionsCancel = context.WithCancel(context.Background())
	serverCleanup := true
	defer func() {
		if serverCleanup {
			// NewServer owns every pool and background component created from
			// this point. Reuse the normal shutdown ordering on any later
			// startup error instead of returning a half-built server with live
			// database, audit, provider or telemetry resources.
			telemetryCleanup = false
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = server.Stop(cleanupCtx)
		}
	}()
	server.secretsManager.Store(secretsManager)
	server.forwardAuthHTTPClient = newForwardAuthHTTPClient(config)
	server.apps = NewAppStore(l, server) // before the notify funcs, which use it
	db.AppNotifyFunc = server.appNotifyHandler
	db.ConfigNotifyFunc = server.configNotifyHandler
	db.ProviderNotifyFunc = server.providerNotifyHandler
	db.UserNotifyFunc = server.userNotifyHandler
	server.generatedAdminPassword = generatedAdminPassword
	server.authHandler = NewAdminBasicAuth(l, config)
	server.authHandler.generated = adminHash
	server.authHandler.getConfig = server.Config // security.admin_password_bcrypt is dynamic
	server.users = NewUserManager(l, db)
	server.users.notify = func(usernames []string) {
		if err := db.NotifyUserUpdate(usernames); err != nil {
			l.Warn().Err(err).Msg("error notifying other instances about a builtin user change")
		}
	}
	server.importStaticBuiltinUsers(context.Background())
	server.notifyClose = make(chan *app.App)

	csrfMiddleware := http.NewCrossOriginProtection()
	csrfMiddleware.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "Cross origin check failed - CSRF protection", http.StatusForbidden)
	}))
	server.csrfMiddleware = csrfMiddleware

	// The login start limiter is shared by the login types: a client IP
	// gets one budget of handshakes per minute, whichever type it starts
	loginRate := newIPRateLimiter(time.Minute, rateLimiterMaxIPs)
	// Failed password checks share one per-IP budget across HTTP Basic, the
	// login form and the OAuth authorization server password page
	server.loginFailRate = newIPRateLimiter(time.Minute, rateLimiterMaxIPs)

	// Setup OAuth auth
	server.oAuthManager = NewOAuthManager(l, config, db)
	server.oAuthManager.getConfig = server.Config
	server.oAuthManager.loginRate = loginRate
	server.oAuthManager.providerStartRate = newIPRateLimiter(time.Minute, rateLimiterMaxIPs)
	var newSessionSecret, newSessionBlockKey []byte
	if newSessionSecret, err = passwd.GenerateRandomKey(32); err != nil {
		return nil, err
	}
	if newSessionBlockKey, err = passwd.GenerateRandomKey(32); err != nil {
		return nil, err
	}
	if newSessionSecret, err = server.KVInitConstant(context.Background(), types.COOKIE_SESSION_SECRET_KV, newSessionSecret); err != nil {
		return nil, err
	}
	if newSessionBlockKey, err = server.KVInitConstant(context.Background(), types.COOKIE_SESSION_BLOCK_KEY_KV, newSessionBlockKey); err != nil {
		return nil, err
	}
	if err = server.oAuthManager.Setup(newSessionSecret, newSessionBlockKey); err != nil {
		return nil, err
	}

	// Setup SAML auth
	server.samlManager = NewSAMLManager(l, config, server.oAuthManager.cookieStore, db)
	server.samlManager.getConfig = server.Config
	server.samlManager.loginRate = loginRate
	if err = server.samlManager.Setup(context.Background()); err != nil {
		return nil, err
	}

	// Setup the form login page for the system/builtin auth types. The cookie
	// store's Secure attribute is fixed here from the startup config (shared
	// with OAuth/SAML), so form login is given the same startup value to keep
	// its canStartFlow decision consistent with the actual cookie behavior
	server.formLogin, err = NewFormLoginManager(l, server.Config, server.oAuthManager.cookieStore,
		db, server.authHandler, server.users, config.Security.SessionHttpsOnly)
	if err != nil {
		return nil, err
	}
	server.formLogin.loginRate = loginRate
	server.formLogin.loginFailRate = server.loginFailRate
	server.warnIfAuthDomainOccupied()
	server.warnIfFederatedLoginUnavailable()
	// The completion redirect of every login flow (the OAuth callback, the
	// SAML ACS, the login form submit) carries a single-use token that
	// mints the session: it goes only to hosts this server serves
	server.oAuthManager.redirectHostAllowed = server.servedHost
	server.samlManager.redirectHostAllowed = server.servedHost
	server.formLogin.redirectHostAllowed = server.servedHost

	if err = server.initAuditDB(config.Metadata.AuditDBConnection); err != nil {
		return nil, fmt.Errorf("error initializing audit db: %w", err)
	}

	if litestreamMgr != nil {
		// Assign before Start so the startup-error cleanup can close a manager
		// whose Start partially succeeded.
		server.litestream = litestreamMgr
		if err := litestreamMgr.Start(context.Background()); err != nil {
			return nil, err
		}
	}

	server.initAccessLogger(config)

	if containerCommand != nil {
		config.System.ContainerCommand = <-containerCommand
		// if command is empty string, that means either containers are disabled in config or no container command found
	}

	server.Trace().Str("cmd", config.System.ContainerCommand).Msg("Container management command")
	go server.handleAppClose()

	initOpenRunPlugin(server)
	initAdminPlugin(server)
	initBuilderPlugin(server)
	// Plugins compiled into a custom OpenRun build (plugin.RegisterEmbedded)
	// are served in-process under their "<module>.in" names
	app.RegisterEmbeddedProviders()

	server.dynamicConfig, err = server.db.GetConfig()
	if err != nil && !errors.Is(err, metadata.ErrConfigNotFound) {
		return nil, fmt.Errorf("error getting dynamic config: %w", err)
	}

	if server.dynamicConfig == nil || server.dynamicConfig.VersionId == "" {
		// Fallback only: the DB migration (version 31) seeds the initial
		// row (the default RBAC config) on a fresh install. A store that
		// somehow has no row starts with the
		// default RBAC config: enforcement is always on, and the default
		// grant reproduces authenticated => app access
		if server.dynamicConfig == nil {
			server.dynamicConfig = &types.DynamicConfig{RBAC: *rbac.DefaultConfig()}
		}
		server.dynamicConfig.VersionId = metadata.NewConfigVersionId()

		err = server.db.InitConfig(context.Background(), "admin", server.dynamicConfig)
		if err != nil {
			if !errors.Is(err, metadata.ErrConfigAlreadyExists) {
				return nil, fmt.Errorf("error init dynamic config: %w", err)
			} else {
				server.dynamicConfig, err = server.db.GetConfig()
				if err != nil {
					return nil, fmt.Errorf("error getting dynamic config: %w", err)
				}
			}
		}
		err = server.db.NotifyConfigUpdate()
		if err != nil {
			return nil, fmt.Errorf("error notifying other instances about new dynamic config: %w", err)
		}
	}

	err = server.SaveDynamicConfig(context.Background())
	if err != nil {
		return nil, fmt.Errorf("error saving dynamic config: %w", err)
	}

	// Merge the dynamic config entries over the static config and register any
	// dynamically configured oauth/saml providers. Bad persisted entries must
	// not prevent server startup, so errors are logged and the server continues
	// with the static config
	if err = server.applyDynamicConfig(context.Background(), server.dynamicConfig, false); err != nil {
		l.Error().Err(err).Msg("error applying dynamic config entries, continuing with static config")
	}

	server.rbacManager, err = rbac.NewRBACHandler(l, &server.dynamicConfig.RBAC, config)
	if err != nil {
		// Fail secure, not fail open, and never block startup: enforcement
		// stays on with the built-in default config (default grant +
		// implicit admin) until the stored config is repaired over the UDS
		// recovery path or as admin. The stored config is left untouched
		l.Error().Err(err).Msg("stored RBAC config is INVALID; enforcing the built-in default RBAC config until it is repaired")
		server.rbacManager, err = rbac.NewRBACHandler(l, rbac.DefaultConfig(), config)
		if err != nil {
			return nil, fmt.Errorf("error initializing rbac manager with the default config: %w", err)
		}
	}

	// Start the sync runner (which includes the idle shutdown check) and the
	// stale container sweeper
	server.startSyncRunner()
	server.startStaleContainerCleanup()
	serverCleanup = false
	telemetryCleanup = false
	return server, nil
}

func (s *Server) startSyncRunner() {
	s.syncLoop = system.StartPeriodicTask(context.Background(), time.Minute, false, s.syncPass)
}

// PauseBackground stops the timer driven background jobs (sync runner and
// stale container sweeper) and suspends per-app idle container shutdown.
// Called when an in-place restart starts, so the old process cannot stop
// containers the new process is starting to use: idle detection is
// process-local (last request time, proxied byte counts), so the old
// process's view of "idle" does not account for requests the new process is
// now serving. Request driven subsystems keep working since the old process
// serves traffic until the handoff completes. Also the first step of Stop
func (s *Server) PauseBackground() {
	s.bgMu.Lock()
	defer s.bgMu.Unlock()
	s.syncLoop.Stop()
	s.syncLoop = nil
	s.staleContainerCleanup.Stop()
	s.staleContainerCleanup = nil
	if s.apps != nil {
		s.apps.PauseIdleShutdown()
	}
}

// ResumeBackground restarts the background jobs and per-app idle shutdown
// stopped by PauseBackground, after a failed in-place restart or once the
// previous process of a completed handoff has exited. A no-op once shutdown
// has been requested: Stop always pauses after raising stopRequested, so a
// resume that slips past this check is re-paused by Stop's own
// PauseBackground queued behind it on bgMu
func (s *Server) ResumeBackground() {
	s.bgMu.Lock()
	defer s.bgMu.Unlock()
	select {
	case <-s.stopRequested:
		return
	default:
	}
	if s.syncLoop == nil {
		s.startSyncRunner()
	}
	if s.staleContainerCleanup == nil {
		s.startStaleContainerCleanup()
	}
	if s.apps != nil {
		s.apps.ResumeIdleShutdown()
	}
}

// RequestRestart starts a zero downtime in-place restart: the current binary
// is re-exec'ed, the listeners are handed off and this process drains once
// the new process reports ready. Blocks until the new process is ready or
// has failed; on failure this process resumes normal operation and the error
// is returned
// ServerVersion reports the build version and commit. Requires
// config:basic_read; enforcement lives here so every front end (REST, MCP)
// traverses it
func (s *Server) ServerVersion(ctx context.Context) (*types.ServerVersionResponse, error) {
	if err := s.enforceGlobalPerm(ctx, types.PermissionConfigBasicRead, ""); err != nil {
		return nil, err
	}
	return &types.ServerVersionResponse{Version: types.GetVersion(), Commit: types.GetCommit(),
		Channel: types.GetChannel(), License: types.GetLicense()}, nil
}

// StopServer requests a graceful server stop. Requires server:stop
func (s *Server) StopServer(ctx context.Context) (*types.ServerStopResponse, error) {
	if err := s.enforceGlobalPerm(ctx, types.PermissionServerStop, ""); err != nil {
		return nil, err
	}
	s.Warn().Msg("Server stop called")
	s.RequestStop()
	return &types.ServerStopResponse{PID: os.Getpid()}, nil
}

// RestartServer performs a zero downtime in-place restart: a new process
// takes over the listeners and this one drains. Requires server:stop
// (restarting is a stop/start of the same server)
func (s *Server) RestartServer(ctx context.Context) (map[string]any, error) {
	if err := s.enforceGlobalPerm(ctx, types.PermissionServerStop, ""); err != nil {
		return nil, err
	}
	s.Warn().Msg("Server in-place restart called")
	if err := s.RequestRestart(); err != nil {
		if errors.Is(err, system.ErrInPlaceRestartUnavailable) {
			return nil, types.CreateRequestError(err.Error(), http.StatusNotImplemented)
		}
		return nil, types.CreateRequestError(err.Error(), http.StatusInternalServerError)
	}
	return map[string]any{"status": "restarted, new process is serving"}, nil
}

func (s *Server) RequestRestart() error {
	if s.upgrader == nil {
		return fmt.Errorf("%w: server is not started", system.ErrInPlaceRestartUnavailable)
	}
	if !s.upgrader.Supported() {
		return s.upgrader.Upgrade() // returns the unavailable error with the reason
	}
	// Serialized against blockRestarts (the first step of Stop): a restart
	// racing a stop must not win it. If a stop already closed stopRequested
	// before this acquires the lock, bail out immediately below instead of
	// forking a child that would end up serving after the old process
	// intentionally shut down. If a stop is raised while this holds the
	// lock, blockRestarts blocks until this call resolves (bounded by
	// upgrade_timeout_secs) rather than proceeding concurrently
	s.restartMu.Lock()
	defer s.restartMu.Unlock()
	select {
	case <-s.stopRequested:
		return fmt.Errorf("%w: server shutdown already in progress", system.ErrInPlaceRestartUnavailable)
	default:
	}
	// While the previous process of an earlier handoff is still draining,
	// tableflip would reject the upgrade anyway ("parent hasn't exited");
	// reject it here first so the failure path below cannot call
	// ResumeBackground and re-enable container stops that Start paused for
	// the duration of the parent's drain
	if !s.upgrader.ParentExited() {
		return fmt.Errorf("%w: the previous server process is still draining after an earlier in-place restart, retry once it has exited", system.ErrInPlaceRestartUnavailable)
	}
	s.Info().Msg("In-place restart requested, starting new process")
	s.PauseBackground()
	if err := s.upgrader.Upgrade(); err != nil {
		s.Error().Err(err).Msg("In-place restart failed, resuming operation")
		s.ResumeBackground()
		return err
	}
	s.Info().Msg("In-place restart handoff complete, new process is ready")
	return nil
}

// defaultDrainTimeout is used only if restart.drain_timeout_secs somehow
// resolves to zero; the embedded default config always sets it to 300s, so
// this is a last-resort fallback, not the documented default
const defaultDrainTimeout = 300 * time.Second

// DrainTimeout returns the effective shutdown drain timeout: how long Stop
// waits for in-flight requests and hijacked (websocket) connections to
// finish before forcing them closed. Reads the live effective config
// (Config(), which includes any dynamic override of restart.drain_timeout_secs
// applied via update-config) rather than the static config captured at
// startup, so a dynamic change actually takes effect
func (s *Server) DrainTimeout() time.Duration {
	if secs := s.Config().Restart.DrainTimeoutSecs; secs > 0 {
		return time.Duration(secs) * time.Second
	}
	return defaultDrainTimeout
}

func (s *Server) GetDynamicConfig() types.DynamicConfig {
	s.configMu.RLock()
	defer s.configMu.RUnlock()
	return *s.dynamicConfig // return a copy of the dynamic config
}

// Config returns the effective server config: the static openrun.toml config
// with the dynamic config entries and settings merged in, dynamic taking
// precedence. This is the canonical config accessor; the returned config is
// a published snapshot and must never be modified. Startup paths which run
// before the dynamic config is loaded see the static config
func (s *Server) Config() *types.ServerConfig {
	if effective := s.effectiveConfig.Load(); effective != nil {
		return effective
	}
	return s.staticConfig
}

// secretsMgr returns the current secrets manager. The manager is replaced
// when a dynamic config change modifies the [secret] config, so callers must
// not hold on to the returned value
func (s *Server) secretsMgr() *system.SecretManager {
	return s.secretsManager.Load()
}

// AppEvalTemplate resolves {{secret}} references for apps through the current
// secrets manager. Apps hold this server method instead of a manager-bound
// method value, so a dynamic secret provider change (key rotation, new
// provider) takes effect for already cached apps without a reload
func (s *Server) AppEvalTemplate(appSecrets [][]string, defaultProvider, input string, strict bool, record func(secretKeys []string)) (string, error) {
	return s.secretsMgr().AppEvalTemplateRecord(appSecrets, defaultProvider, input, strict, record)
}

// applyDynamicConfig recomputes the effective config from the static config
// and the dynamic entries/settings, then applies the runtime side effects of
// changed sections: OAuth/SAML provider re-registration and list-apps app
// invalidation. Called at startup and on every dynamic config change (API
// update, restore, cross-instance notification). With failOnBindError, a db
// secret provider bind failure rejects the whole update (used for runtime
// updates: a bad key reference must not silently swap in a disabled
// provider); at startup the bind failure is nonfatal, same as NewServer's
// own bind
func (s *Server) applyDynamicConfig(ctx context.Context, config *types.DynamicConfig, failOnBindError bool) error {
	publish, err := s.prepareDynamicConfig(ctx, config, failOnBindError)
	if err != nil {
		return err
	}
	publish()
	return nil
}

// prepareDynamicConfig resolves templates and validates runtime changes once,
// without modifying the active config or provider registrations.
func (s *Server) prepareDynamicConfig(ctx context.Context, config *types.DynamicConfig, failOnBindError bool) (func(), error) {
	// The merge always starts from the static config, so deleted dynamic
	// values revert to their static state
	effective, err := mergeDynamicConfig(s.Logger, s.staticConfig, config, s.secretsMgr().EvalTemplate)
	if err != nil {
		return nil, err
	}

	previous := s.Config()

	// The [api] section is dynamically settable and its surface checks run
	// per request, so a dynamic update must satisfy the same prerequisites
	// startup enforces (RBAC on, transport, external url, auth mechanisms).
	// At startup a bad persisted value must not block the server: log and
	// continue (the per-request gates keep the surface safe)
	if err := validateApiSurfaceConfig(effective); err != nil {
		if failOnBindError {
			return nil, fmt.Errorf("invalid api config, rejecting config update: %w", err)
		}
		s.Error().Err(err).Msg("dynamic api config is invalid, remote surfaces may be unavailable")
	}
	// security.allowed_exec_commands and allowed_exec_env are dynamic; a
	// malformed entry would make every exec call fail, so refuse the update
	// (log at startup)
	if err := system.ValidateExecAllowlist(effective.Security.AllowedExecCommands, effective.Security.AllowedExecEnv); err != nil {
		if failOnBindError {
			return nil, fmt.Errorf("invalid security config, rejecting config update: %w", err)
		}
		s.Error().Err(err).Msg("dynamic security.allowed_exec_commands/allowed_exec_env is invalid, exec calls will fail")
	}
	// Deployed MCP apps advertise the issuer origin in their discovery
	// documents: an update that clears or breaks it (api.external_url and
	// security.callback_url are dynamic) is refused while any exists. The
	// uncached check: this runs before the effective config is published,
	// and the app store's domain index must not be built against the
	// previous system.default_domain
	if s.hasMCPAppsUncached() {

		if err := validateMCPAppIssuer(effective); err != nil {
			if failOnBindError {
				return nil, fmt.Errorf("mcp apps are deployed, rejecting config update: %w", err)
			}
			s.Error().Err(err).Msg("the OAuth issuer origin is invalid for the deployed MCP apps; their clients cannot log in")
		}
	}

	// The secret providers are initialized with their config, so a change
	// rebuilds the manager. Building it validates the provider names and
	// settings, so it runs first: a bad entry fails the whole update before
	// any other side effect (the schema validation cannot catch these, secret
	// provider properties are free form)
	var secretsManager *system.SecretManager
	if !reflect.DeepEqual(previous.Secret, effective.Secret) ||
		previous.AppConfig.Security.DefaultSecretsProvider != effective.AppConfig.Security.DefaultSecretsProvider {
		secretsManager, err = system.NewSecretManager(ctx, effective.Secret,
			effective.AppConfig.Security.DefaultSecretsProvider, effective)
		if err != nil {
			return nil, fmt.Errorf("error initializing secret providers: %w", err)
		}
		// Re-bind the db provider of the rebuilt manager to the metadata
		// database, same as at startup: without this, stored-secret
		// operations fail after any dynamic [secret] config change
		if err := bindDBSecretStore(ctx, s.Logger, secretsManager, s.db); err != nil && failOnBindError {
			return nil, fmt.Errorf("error initializing embedded secrets store (db provider), rejecting config update: %w", err)
		}
	}

	// The providers embed security.callback_url (their callback and SP
	// endpoints), so a change to it rebuilds them like a provider change
	callbackChanged := previous.Security.CallbackUrl != effective.Security.CallbackUrl
	var publishOAuth func()
	if callbackChanged || !reflect.DeepEqual(previous.Auth, effective.Auth) {
		publishOAuth, err = s.oAuthManager.prepareProviders(effective.Auth, effective.Security.CallbackUrl, failOnBindError)
		if err != nil {
			if failOnBindError {
				return nil, fmt.Errorf("error updating oauth providers: %w", err)
			}
			s.Error().Err(err).Msg("committed config loaded with OAuth providers disabled")
			publishOAuth, _ = s.oAuthManager.prepareProviders(nil, "", false)
		}
	}

	var publishSAML func()
	if callbackChanged || !reflect.DeepEqual(previous.SAML, effective.SAML) {
		publishSAML, err = s.samlManager.prepareProviders(ctx, effective.SAML, effective.Security.CallbackUrl, failOnBindError)
		if err != nil {
			if failOnBindError {
				return nil, fmt.Errorf("error updating SAML providers: %w", err)
			}
			s.Error().Err(err).Msg("committed config loaded with SAML providers disabled")
			publishSAML, _ = s.samlManager.prepareProviders(ctx, nil, "", false)
		}
	}

	return func() {
		s.effectiveConfig.Store(effective)
		if secretsManager != nil {
			s.secretsManager.Store(secretsManager)
		}
		// system.memory_high_water_bytes is dynamic: the thread guard reads
		// the mark through the system package, so apply it with the config
		system.SetMemoryHighWater(effective.System.MemoryHighWaterBytes)

		if !reflect.DeepEqual(previous.Api, effective.Api) {
			// The MCP tool set snapshots [api.mcp] policy at build time:
			// re-register it with the new policy (invocation-time checks
			// stay authoritative regardless)
			s.refreshMCPServer()
		}

		// If the auth callback domain changed to one that already has apps, those
		// apps stop being served (the host is reserved for the login page, enforced
		// in callApp). Warn so the operator knows; the reservation still holds
		if previous.Security.AuthCallbackDomain != effective.Security.AuthCallbackDomain {
			s.warnIfAuthDomainOccupied()
		}
		if previous.Security.AuthCallbackDomain != effective.Security.AuthCallbackDomain ||
			previous.Security.CallbackUrl != effective.Security.CallbackUrl ||
			!reflect.DeepEqual(previous.Api, effective.Api) {
			s.warnIfFederatedLoginUnavailable()
		}

		if publishOAuth != nil {
			publishOAuth()
		}
		if publishSAML != nil {
			publishSAML()
		}

		if !reflect.DeepEqual(previous.System, effective.System) ||
			previous.Security.AppDefaultAuthType != effective.Security.AppDefaultAuthType ||
			!reflect.DeepEqual(previous.AppConfig, effective.AppConfig) ||
			!reflect.DeepEqual(previous.NodeConfig, effective.NodeConfig) {
			// The list-apps app bakes in the title/domain/auth settings at build
			// time; drop it so the next request rebuilds it with the new values
			s.closeListAppsApp()
		}
	}, nil
}

func (s *Server) SaveDynamicConfig(ctx context.Context) error {
	targetDir := os.ExpandEnv("$OPENRUN_HOME/config")
	if err := os.MkdirAll(targetDir, 0700); err != nil {
		return fmt.Errorf("error creating config directory %s : %s", targetDir, err)
	}

	targetPath := path.Join(targetDir, "dynamic_config.json")
	// Deterministic (sorted map keys) like `openrun server show-config`, so
	// the export and the API output of the same version are byte-equal
	configJson, err := json.Marshal(s.dynamicConfig, jsontext.WithIndent("  "), json.Deterministic(true))

	if err != nil {
		return fmt.Errorf("error marshalling dynamic config: %w", err)
	}
	err = os.WriteFile(targetPath, configJson, 0600)
	if err != nil {
		return fmt.Errorf("error writing dynamic config: %w", err)
	}
	return nil
}

// prepareDynamicConfigUpdate validates both RBAC and runtime configuration.
// Publishing has no failure path and is deferred until persistence succeeds.
func (s *Server) prepareDynamicConfigUpdate(ctx context.Context, config *types.DynamicConfig, strict bool) (func(), error) {
	publishRBAC, err := s.rbacManager.PrepareRBACConfig(&config.RBAC)
	if err != nil {
		return nil, fmt.Errorf("error updating rbac config: %w", err)
	}
	publishRuntime, err := s.prepareDynamicConfig(ctx, config, strict)
	if err != nil {
		return nil, fmt.Errorf("error applying dynamic config entries: %w", err)
	}
	return func() {
		publishRuntime()
		publishRBAC()
		s.dynamicConfig = config
	}, nil
}

// updateDynamicConfigCache loads an already committed document. Unavailable
// auth providers must not prevent this node from applying RBAC revocations.
func (s *Server) updateDynamicConfigCache(ctx context.Context, newConfig *types.DynamicConfig) error {
	publish, err := s.prepareDynamicConfigUpdate(ctx, newConfig, false)
	if err != nil {
		return err
	}
	publish()
	if err := s.SaveDynamicConfig(ctx); err != nil {
		return fmt.Errorf("error saving dynamic config: %w", err)
	}
	return nil
}

// serverReadHeaderTimeout bounds the time a client has to send the request
// headers. ReadTimeout stays long for large uploads; without this a client
// trickling headers holds a connection for the full ReadTimeout
const serverReadHeaderTimeout = 20 * time.Second

func (s *Server) UpdateDynamicConfig(ctx context.Context, newConfig *types.DynamicConfig, force bool) (*types.DynamicConfig, error) {
	// config:update is admin equivalent: the dynamic config includes the RBAC config
	if err := s.enforceGlobalPerm(ctx, types.PermissionConfigUpdate, ""); err != nil {
		return nil, err
	}

	s.configMu.Lock()
	defer s.configMu.Unlock()

	currentVersionId := s.dynamicConfig.VersionId
	if currentVersionId != newConfig.VersionId && !force {
		// stale update
		return nil, fmt.Errorf("config version id mismatch, expected %s, got %s", currentVersionId, newConfig.VersionId)
	}

	if err := s.validateRBACGrants(&newConfig.RBAC); err != nil {
		return nil, err
	}
	if err := s.enforceAdminSurfaceChange(ctx, s.rbacManager.AdminSurface(), rbac.ComputeAdminSurface(&newConfig.RBAC)); err != nil {
		return nil, err
	}

	// Copy before replacing redaction markers or assigning a version so
	// rejected requests and returned read documents never alias live state.
	candidate, err := copyDynamicConfig(newConfig)
	if err != nil {
		return nil, err
	}
	if err := restoreRedactedConfigValues(candidate, s.dynamicConfig); err != nil {
		return nil, err
	}
	// Only the allowlisted sections and keys can be changed dynamically
	checkEntry := func(section string, values map[string]any) error {
		return s.checkDynamicEntry(ctx, section, values)
	}
	if err := validateChangedConfigItems(candidate, s.dynamicConfig, checkEntry); err != nil {
		return nil, err
	}
	candidate.VersionId = "ver_" + ksuid.New().String()
	publish, err := s.prepareDynamicConfigUpdate(ctx, candidate, true)
	if err != nil {
		return nil, fmt.Errorf("error updating dynamic config: %w", err)
	}

	if err := s.db.UpdateConfig(ctx, system.GetContextUserId(ctx), currentVersionId, candidate); err != nil {
		return nil, fmt.Errorf("error updating dynamic config: %w", err)
	}
	publish()
	// This file is a derived export. A failure to refresh it must not turn
	// an already committed database update into a reported rejection.
	if err := s.SaveDynamicConfig(ctx); err != nil {
		s.Error().Err(err).Msg("config committed, but local dynamic config export could not be refreshed")
	}

	err = s.db.NotifyConfigUpdate()
	if err != nil {
		return nil, fmt.Errorf("error notifying other instances about new dynamic config: %w", err)
	}
	if s.rbacManager.APIEnforced(ctx) {
		return redactedDynamicConfig(candidate)
	}
	return candidate, nil
}

func (s *Server) appNotifyHandler(updatePayload types.AppUpdatePayload) {
	if updatePayload.ServerId == types.CurrentServerId {
		s.Trace().Str("server_id", string(updatePayload.ServerId)).Msg("Ignoring app update notification from self")
		return
	}
	s.Debug().Str("server_id", string(updatePayload.ServerId)).Msgf(
		"Received app update notification from %s for %s", updatePayload.ServerId, updatePayload.AppPathDomains)
	if s.apps == nil {
		// The notification arrived before the server finished initializing
		return
	}
	s.apps.ClearAppsNoNotify(updatePayload.AppPathDomains)
}

func (s *Server) configNotifyHandler(updatePayload types.ConfigUpdatePayload) {
	if updatePayload.ServerId == types.CurrentServerId {
		s.Trace().Str("server_id", string(updatePayload.ServerId)).Msg("Ignoring config update notification from self")
		return
	}
	s.Debug().Str("server_id", string(updatePayload.ServerId)).Msgf(
		"Received config update notification from %s", updatePayload.ServerId)
	if s.rbacManager == nil {
		// The notification arrived before the server finished initializing,
		// the startup reads the config from the database anyway
		return
	}
	_, _ = s.reloadDynamicConfig(context.Background(), true) // a failure is logged by the reload
}

// reloadDynamicConfig applies the dynamic config committed in the metadata
// database to this process. With force false, the reload is skipped when the
// cached version is already the committed one. Returns true if the cached
// config was replaced. An error (also logged here) means the committed config
// could not be read or applied, so the cached config may be stale. ctx bounds
// the database read and the config application
func (s *Server) reloadDynamicConfig(ctx context.Context, force bool) (bool, error) {
	s.configMu.Lock()
	defer s.configMu.Unlock()
	dynamicConfig, err := s.db.GetConfigContext(ctx) // get the latest dynamic config from database
	if err != nil {
		s.Error().Err(err).Msg("error getting dynamic config")
		return false, fmt.Errorf("error getting dynamic config: %w", err)
	}
	if !force && s.dynamicConfig != nil && s.dynamicConfig.VersionId == dynamicConfig.VersionId {
		return false, nil
	}
	// publish() runs before the derived file export in
	// updateDynamicConfigCache, so check whether the config was applied
	// rather than trusting the error alone
	err = s.updateDynamicConfigCache(ctx, dynamicConfig)
	applied := s.dynamicConfig == dynamicConfig
	if err != nil {
		s.Error().Err(err).Msg("error updating dynamic config")
		if !applied {
			return false, fmt.Errorf("error updating dynamic config: %w", err)
		}
	}
	return applied, nil
}

// Timing of reconcileDynamicConfigAfterHandoff; variables so tests can
// shorten them
var (
	configHandoffPollInterval = 2 * time.Second
	configReconcileMinBackoff = time.Second
	configReconcileMaxBackoff = 30 * time.Second
)

// reconcileDynamicConfigAfterHandoff keeps the dynamic config of this
// process, the child of an in-place restart, in step with writes committed
// by the previous process. That process serves config writes until it closes
// its listeners (after this process read the config at startup) and finishes
// the ones in flight while it drains; without a notification channel
// (sqlite) nothing else would tell this process, leaving it enforcing the
// old config (including revoked grants) and rejecting every update on a
// version id mismatch.
//
// The committed config is checked right away, then polled while the previous
// process drains (which can take the whole drain timeout), and once more
// after it has exited: that last check is retried with backoff if the read
// fails, since no later one follows. Returns when the server stops: reload
// (reloadDynamicConfig outside of tests) gets a context cancelled by the
// stop, so a read blocked in the database (a table lock on postgres) cannot
// hold up Stop, which waits for this to return
func (s *Server) reconcileDynamicConfigAfterHandoff(parentExited func() bool, reload func(ctx context.Context, force bool) (bool, error)) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-s.stopRequested:
			cancel()
		case <-ctx.Done():
		}
	}()
	stopped := func() bool {
		select {
		case <-s.stopRequested:
			return true
		default:
			return false
		}
	}
	check := func() error {
		reloaded, err := reload(ctx, false)
		if reloaded {
			s.Info().Msg("Dynamic config was changed by the previous process of the in-place restart, reloaded")
		}
		return err
	}

	for !stopped() {
		// Read before the reload: a write the parent commits between the
		// two is then covered by the final check below
		exited := parentExited()
		err := check() // a failure is logged by the reload and retried below
		if exited {
			if err == nil {
				return
			}
			break
		}
		select {
		case <-s.stopRequested:
			return
		case <-time.After(configHandoffPollInterval):
		}
	}

	backoff := configReconcileMinBackoff
	for !stopped() {
		s.Warn().Dur("retry_in", backoff).Msg("Could not check the dynamic config after the in-place restart handoff, retrying")
		select {
		case <-s.stopRequested:
			return
		case <-time.After(backoff):
		}
		if stopped() || check() == nil {
			return
		}
		backoff = min(backoff*2, configReconcileMaxBackoff)
	}
}

// bindDBSecretStore connects the db secret provider of manager to the
// metadata database. A newly built SecretManager cannot serve stored secrets
// until this runs, so every path that builds a manager after the metadata
// database is up (startup, dynamic config rebuild) must call this. A failure
// (for example a master key which does not match the stored secrets) leaves
// the db provider disabled (operations on it return the bind error, other
// providers keep working); the error is logged here and also returned so
// runtime config updates can reject the change
func bindDBSecretStore(ctx context.Context, logger *types.Logger, manager *system.SecretManager, db *metadata.Metadata) error {
	err := manager.BindDBStores(ctx, db)
	if err != nil {
		logger.Error().Err(err).Msg("embedded secrets store (db provider) initialization failed; db secrets will be unavailable")
	}
	return err
}

// updateConfigSecrets updates the secrets in the server config using the evalSecret function
func updateConfigSecrets(config *types.ServerConfig, evalSecret func(string) (string, error)) error {
	var err error
	config.Metadata.DBConnection, err = evalSecret(config.Metadata.DBConnection)
	if err != nil {
		return err
	}
	config.Metadata.AuditDBConnection, err = evalSecret(config.Metadata.AuditDBConnection)
	if err != nil {
		return err
	}
	// The store and fs plugin db connections are plugin settings
	// (db_connection under [plugins."store.in"] and [plugins."fs.in"]), they
	// are resolved in the plugins loop below

	for name, auth := range config.Auth {
		if auth.Key, err = evalSecret(auth.Key); err != nil {
			return err
		}

		if auth.Secret, err = evalSecret(auth.Secret); err != nil {
			return err
		}
		config.Auth[name] = auth
	}

	// git_auth entries are not resolved here: they can reference the db
	// secret provider, which is bound only after the metadata database is
	// initialized. loadGitKey resolves them at use time instead

	for name, pluginConfig := range config.Plugins {
		for key, value := range pluginConfig {
			valString, ok := value.(string)
			if ok {
				if valString, err = evalSecret(valString); err != nil {
					return err
				}
				pluginConfig[key] = valString
			}
		}
		config.Plugins[name] = pluginConfig
	}

	for key, val := range config.NodeConfig {
		if valStr, ok := val.(string); ok {
			if valStr, err = evalSecret(valStr); err != nil {
				return err
			}
			val = valStr
		}
		config.NodeConfig[key] = val
	}

	// Resolved once at startup, so the env of the DNS challenge script
	// cannot use the db secret provider
	for k, v := range config.Https.DNSChallengeEnv {
		resolved, err := evalSecret(v)
		if err != nil {
			return fmt.Errorf("resolving https dns_challenge_env %q: %w", k, err)
		}
		config.Https.DNSChallengeEnv[k] = resolved
	}

	for k, v := range config.Telemetry.Headers {
		resolved, err := evalSecret(v)
		if err != nil {
			return fmt.Errorf("resolving telemetry header %q: %w", k, err)
		}
		config.Telemetry.Headers[k] = resolved
	}

	// Like the auth entries, forward auth headers are resolved once at
	// startup, so they cannot use the db secret provider
	for name, forwardConfig := range config.Forward {
		for k, v := range forwardConfig.Headers {
			resolved, err := evalSecret(v)
			if err != nil {
				return fmt.Errorf("resolving forward %s header %q: %w", name, k, err)
			}
			forwardConfig.Headers[k] = resolved
		}
	}

	// Litestream credentials cannot use the db secret provider: metadata
	// replication must be resolvable before the metadata database is opened
	for name, lsConfig := range config.Litestream {
		if lsConfig.AccessKeyId, err = evalSecret(lsConfig.AccessKeyId); err != nil {
			return fmt.Errorf("resolving litestream %s access_key_id: %w", name, err)
		}
		if lsConfig.SecretAccessKey, err = evalSecret(lsConfig.SecretAccessKey); err != nil {
			return fmt.Errorf("resolving litestream %s secret_access_key: %w", name, err)
		}
		config.Litestream[name] = lsConfig
	}

	return nil
}

// setupMetadataLitestream prepares embedded litestream replication for the
// server's own sqlite databases (metadata and audit; the file cache is a
// rebuildable cache and is excluded) when metadata.litestream_config names a
// [litestream.<name>] entry. Missing database files are restored from the
// replica here, before the pools open them. Returns nil when replication is
// not configured.
func setupMetadataLitestream(ctx context.Context, logger *types.Logger, config *types.ServerConfig) (*system.LitestreamManager, error) {
	configName := config.Metadata.LitestreamConfig
	if configName == "" {
		return nil, nil
	}
	lsConfig, ok := config.Litestream[configName]
	if !ok {
		return nil, fmt.Errorf("metadata litestream_config %q is not defined in the server config; "+
			"add a [litestream.%s] section", configName, configName)
	}

	dbType, dbPath, err := system.CheckConnectString(config.Metadata.DBConnection, "metadata", system.DB_SQLITE_POSTGRES)
	if err != nil {
		return nil, err
	}
	if dbType != system.DB_TYPE_SQLITE {
		return nil, fmt.Errorf("metadata litestream replication requires a sqlite metadata database, "+
			"db_connection uses %s", dbType)
	}

	mgr, err := system.NewLitestreamManager(logger, config.Log.EffectiveLitestreamLevel(), configName, lsConfig)
	if err != nil {
		return nil, err
	}
	if err := mgr.PrepareDB(ctx, "metadata", strings.SplitN(dbPath, "?", 2)[0]); err != nil {
		return nil, err
	}

	auditType, auditPath, err := system.CheckConnectString(config.Metadata.AuditDBConnection, "audit", system.DB_SQLITE_POSTGRES)
	if err != nil {
		return nil, err
	}
	if auditType == system.DB_TYPE_SQLITE {
		if err := mgr.PrepareDB(ctx, "audit", strings.SplitN(auditPath, "?", 2)[0]); err != nil {
			return nil, err
		}
	}
	return mgr, nil
}

// handleAppClose listens for app close notifications and removes the app from the store
func (s *Server) handleAppClose() {
	for {
		select {
		case instance := <-s.notifyClose:
			if s.apps.ClearAppIfCurrent(instance) {
				s.Debug().Str("app", instance.AppPathDomain().String()).Msg("App closed")
			} else {
				s.Debug().Str("app", instance.AppPathDomain().String()).Msg("Ignoring close request from a retired app instance")
			}
		case <-s.stopRequested:
			s.Debug().Msg("App close handler stopped")
			return
		}
	}
}

// setupAdminAccount sets up the basic auth password for the admin account.
// If admin user is unset, the admin account is not enabled. If
// AdminPasswordBcrypt is set, it is used as the password hash for the admin
// account. Otherwise a random password is generated for this server startup
// (printed to stdout by Start) and its bcrypt hash is computed in the
// background: at the configured cost the hash takes tens of milliseconds,
// more than every other step of a warm startup together, so the server
// starts accepting connections without waiting for it and only the first
// admin authentication waits. Returns the generated password (empty when
// none) and the hash to install on the AdminBasicAuth handler (nil when the
// configured hash applies)
func setupAdminAccount(logger *types.Logger, config *types.ServerConfig) (string, *adminPasswordHash, error) {
	if config.AdminUser == "" {
		logger.Warn().Msg("No admin username specified, skipping admin account setup")
		return "", nil, nil
	}
	if config.Security.AdminPasswordBcrypt != "" {
		logger.Info().Msgf("Using admin password bcrypt hash from configuration")
		return "", nil, nil
	}

	logger.Debug().Msg("Generating admin password")
	password, err := passwd.GeneratePassword()
	if err != nil {
		return "", nil, err
	}
	return password, newAdminPasswordHash(logger, password), nil
}

// Start starts the OpenRun Server. Every listener (unix domain socket, HTTP
// and HTTPS) is bound first, before the provider and builder initialization:
// those steps launch provider binaries and run container commands, and can
// take seconds. A connection arriving while they run completes its TCP
// handshake into the listener's accept backlog and is served as soon as the
// servers start accepting, instead of being refused. Serving traffic still
// waits for the initialization, so binding operations and app loads of .ex
// modules never race the provider registrations
func (s *Server) Start() error {
	s.handler = NewTCPHandler(s.Logger, s.Config(), s)

	serverUri := strings.TrimSpace(os.ExpandEnv(s.Config().ServerUri))
	if serverUri == "" {
		return errors.New("server_uri is not set")
	}

	// The upgrader inherits the listeners from the previous process during a
	// zero downtime in-place restart; otherwise its Listen falls through to
	// the bind callbacks below. Created before the Chdir below: the upgrader
	// pins the (possibly relative) invocation path to an absolute one, which
	// must resolve against the directory the server was started from
	s.upgrader = system.NewUpgrader(s.Logger, s.Config())

	if s.upgrader.HasParent() {
		// This process is the child of an in-place restart handoff. The
		// previous process keeps draining in-flight requests and websockets
		// through app containers this process may not have loaded yet (or may
		// see as idle), so no activity-based container stop can be trusted
		// until it has exited: pause the background jobs now and resume only
		// once the parent is observed to have exited. Deliberately unbounded:
		// the parent drains under the drain timeout it was started with,
		// which a config change can make longer than this process would
		// compute, and resuming while it still drains would stop containers
		// beneath its live websocket/SSE connections. A warning is logged if
		// the wait runs long; staying paused is the safe state
		s.PauseBackground()
		go func() {
			warnAfter := time.AfterFunc(s.DrainTimeout()+2*time.Minute, func() {
				s.Warn().Msg("Previous process is still draining after an in-place restart handoff; background container jobs stay paused until it exits")
			})
			defer warnAfter.Stop()
			_ = s.upgrader.WaitForParent(context.Background())
			s.Info().Msg("Previous process has exited after in-place restart handoff, resuming background jobs")
			s.ResumeBackground()
		}()
	}

	// Change to OPENRUN_HOME directory, helps avoid length limit on UDS file (around 104 chars)
	clHome := os.Getenv("OPENRUN_HOME")
	err := os.Chdir(clHome)
	if err != nil {
		return fmt.Errorf("error changing to OPENRUN_HOME directory: %w", err)
	}

	if err := os.MkdirAll(path.Join(clHome, "mounts"), 0700); err != nil {
		return fmt.Errorf("error creating directory %s : %s", "mounts", err)
	}

	// The listeners bound below are handed to the servers only once every
	// startup step has passed. Until then a failure closes them, so a failed
	// start does not leave the socket file and ports held (by an embedding
	// caller that retries, or past the error exit of the CLI)
	var bound []net.Listener
	serving := false
	defer func() {
		if serving {
			return
		}
		for _, listener := range bound {
			listener.Close() //nolint:errcheck
		}
	}()

	// Bind the unix domain socket
	var udsListener net.Listener
	if !strings.HasPrefix(serverUri, "http://") && !strings.HasPrefix(serverUri, "https://") {
		if strings.HasPrefix(serverUri, clHome) {
			serverUri = path.Join(".", serverUri[len(clHome):]) // use relative path
		}

		// Unix domain sockets is enabled
		socketDir := path.Dir(serverUri)
		if err := os.MkdirAll(socketDir, 0700); err != nil {
			return fmt.Errorf("error creating directory %s : %s", socketDir, err)
		}

		udsHandler := NewUDSHandler(s.Logger, s.Config(), s)
		// bindUDS creates a fresh unix socket, recovering from a stale socket
		// file left by a crashed server. Not called when the socket is
		// inherited from the previous process during an in-place restart (the
		// previous process legitimately holds the socket then)
		bindUDS := func(network, addr string) (net.Listener, error) {
			socket, listenErr := net.Listen(network, addr)
			if listenErr == nil {
				return socket, nil
			}
			s.Debug().Err(listenErr).Msgf("Error creating socket file, trying to dial socket file %s", addr)
			probeConn, errDial := net.Dial(network, addr)
			if errDial == nil {
				probeConn.Close() //nolint:errcheck
				return nil, fmt.Errorf("error creating socket, another server already running %s : %s", addr, listenErr)
			}
			s.Debug().Err(errDial).Msg("Error dialling UDS, trying to remove socket file")
			// Cannot dial also, so it's safe to delete the socket file
			if removeErr := os.Remove(addr); removeErr != nil {
				return nil, fmt.Errorf("error removing socket file %s : %s. Original error %s", addr, removeErr, listenErr)
			}
			socket, err := net.Listen(network, addr)
			if err != nil {
				return nil, fmt.Errorf("error creating socket after deleting old file  %s : %s. Original error %s", addr, err, listenErr)
			}
			return socket, nil
		}
		socket, err := s.upgrader.Listen("unix", serverUri, bindUDS)
		if err != nil {
			return err
		}
		// net.Listen creates the socket file subject to the umask; restrict it
		// to the server user (also covers a socket inherited on in-place restart)
		if err := os.Chmod(serverUri, 0700); err != nil {
			socket.Close() //nolint:errcheck
			return fmt.Errorf("error setting permissions on socket file %s : %s", serverUri, err)
		}
		bound = append(bound, socket)
		udsListener = s.connTracker.wrap(socket)

		s.udsServer = &http.Server{
			WriteTimeout:      180 * time.Second,
			ReadTimeout:       180 * time.Second,
			ReadHeaderTimeout: serverReadHeaderTimeout,
			IdleTimeout:       30 * time.Second,
			ConnState:         s.connTracker.connState,
			Handler: telemetry.WrapServerHandler(udsHandler.router, telemetry.ServerHandlerOption{
				Operation: "openrun.uds",
				Public:    false, // UDS is admin-only, peer is authenticated by file permissions
			}),
		}
	} else {
		s.Info().Msg("Unix domain sockets are disabled")
	}

	// Bind the HTTP port
	var httpListener net.Listener
	if s.Config().Http.Port >= 0 {
		addr := fmt.Sprintf("%s:%d", system.MapServerHost(s.Config().Http.Host), s.Config().Http.Port)
		rawListener, err := s.upgrader.Listen("tcp", addr, net.Listen)
		if err != nil {
			return err
		}
		bound = append(bound, rawListener)
		s.Config().Http.Port = rawListener.Addr().(*net.TCPAddr).Port
		httpListener = s.connTracker.wrap(rawListener)

		s.httpServer = &http.Server{
			WriteTimeout:      180 * time.Second,
			ReadTimeout:       180 * time.Second,
			ReadHeaderTimeout: serverReadHeaderTimeout,
			IdleTimeout:       30 * time.Second,
			ConnState:         s.connTracker.connState,
			Handler: telemetry.WrapServerHandler(s.handler.router, telemetry.ServerHandlerOption{
				Operation: "openrun.http",
				Public:    true, // public HTTP listener; do not extract incoming traceparent
				TraceOnlyPrefixes: []string{
					types.INTERNAL_URL_PREFIX + "/", // app traffic is traced at the app layer with app redaction policy
				},
				ExtraSkipPaths: []string{
					types.WEBHOOK_URL_PREFIX + "/", // webhook URLs may include secrets in the path
				},
			}),
		}
	}

	// Bind the HTTPS port. The raw TCP listener is bound (or inherited
	// across an in-place restart) separately from the TLS wrapping: the TLS
	// state is per connection, so the restarted process applies its own TLS
	// config to the inherited socket
	var httpsListener net.Listener
	if s.Config().Https.Port >= 0 {
		addr := fmt.Sprintf("%s:%d", system.MapServerHost(s.Config().Https.Host), s.Config().Https.Port)
		rawListener, err := s.upgrader.Listen("tcp", addr, net.Listen)
		if err != nil {
			return err
		}
		bound = append(bound, rawListener)
		s.Config().Https.Port = rawListener.Addr().(*net.TCPAddr).Port

		s.httpsServer, err = s.setupHTTPSServer()
		if err != nil {
			return err
		}
		httpsListener = tls.NewListener(s.connTracker.wrap(rawListener), s.httpsServer.TLSConfig)
	}

	if s.Config().Https.EnableHTTPChallenge {
		switch {
		case s.acmeIssuer == nil:
			s.Warn().Msg("enable_http_challenge is set but automatic certificates are not enabled " +
				"(requires service_email or acme_ca_url and the HTTPS listener), HTTP-01 challenges will not be answered")
		case s.httpServer == nil:
			s.Warn().Msg("enable_http_challenge is set but the HTTP listener is disabled, HTTP-01 challenges will not be answered")
		default:
			// Answer ACME HTTP-01 challenges on the HTTP port. Wrapped outside
			// the router so challenge requests bypass the host header check,
			// the HTTPS redirect and auth
			s.httpServer.Handler = s.acmeIssuer.HTTPChallengeHandler(s.httpServer.Handler)
		}
	}

	// Register out-of-process providers of every kind — binding and Starlark
	// plugin providers, from dev config entries and database-registered
	// installs — and start the app builder before serving traffic. The two
	// are independent (provider binaries and the metadata provider table on
	// one side, the container runtime and the builder session table on the
	// other) and each can run external commands, so they run concurrently
	// to shorten the window before the servers start accepting
	var builderDone sync.WaitGroup
	builderDone.Add(1)
	go func() {
		defer builderDone.Done()
		s.startBuilder()
	}()
	s.setupProviders(context.Background())
	builderDone.Wait()

	if s.generatedAdminPassword != "" {
		fmt.Printf("Admin user    : %s\n", s.Config().AdminUser)
		fmt.Printf("Admin password: %s\n", s.generatedAdminPassword)
	}

	// Every step that can fail has passed: the listeners now belong to the
	// servers, which close them on shutdown
	serving = true

	// stopSiblings shuts down the other servers when one server's Serve
	// fails, before the process exits
	stopSiblings := func(failed *http.Server) {
		for _, server := range []*http.Server{s.udsServer, s.httpServer, s.httpsServer} {
			if server != nil && server != failed {
				server.Shutdown(context.Background()) //nolint:errcheck
			}
		}
	}

	if s.udsServer != nil {
		s.Info().Str("address", serverUri).Msg("Starting unix domain socket server")
		go func() {
			if err := s.udsServer.Serve(udsListener); err != nil && !errors.Is(err, http.ErrServerClosed) {
				s.Error().Err(err).Msg("UDS server error")
				stopSiblings(s.udsServer)
				os.Exit(1)
			}
		}()
	}

	if s.httpServer != nil {
		addr := fmt.Sprintf("%s:%d", system.MapServerHost(s.Config().Http.Host), s.Config().Http.Port)
		s.Info().Str("address", addr).Msg("Starting HTTP server")
		go func() {
			if err := s.httpServer.Serve(httpListener); err != nil && !errors.Is(err, http.ErrServerClosed) {
				s.Error().Err(err).Msg("HTTP server error")
				stopSiblings(s.httpServer)
				os.Exit(1)
			}
		}()
	}

	if s.httpsServer != nil {
		addr := fmt.Sprintf("%s:%d", system.MapServerHost(s.Config().Https.Host), s.Config().Https.Port)
		s.Info().Str("address", addr).Msg("Starting HTTPS server")
		go func() {
			if err := s.httpsServer.Serve(httpsListener); err != nil && !errors.Is(err, http.ErrServerClosed) {
				s.Error().Err(err).Msg("HTTPS server error")
				stopSiblings(s.httpsServer)
				os.Exit(1)
			}
		}()
	}

	if exit := s.upgrader.Exit(); exit != nil {
		// A successful upgrade hands the listeners to the new process; drain
		// and stop this process
		go func() {
			<-exit
			s.Info().Msg("In-place restart handoff complete, stopping this process")
			s.RequestStop()
		}()
	}
	return nil
}

// startBuilder initializes and starts the app builder. Builder config
// problems must not block startup: the builder config is dynamically
// editable, so a bad entry has to be fixable through the console. The error
// is logged and surfaces again on builder use
func (s *Server) startBuilder() {
	if err := s.initBuilder(); err != nil {
		s.Error().Err(err).Msg("app_builder config error, the builder will not work until fixed")
		return
	}
	if err := s.builderManager.Start(context.Background()); err != nil {
		s.Error().Err(err).Msg("Error starting app builder")
	}
}

// Ready signals that startup has fully completed and this process can serve
// traffic: during an in-place restart, the previous process is waiting on
// this call and starts draining as soon as it is made. Also writes the pid
// file. The caller must call this only after every startup step that can
// still fail has passed (not just Start, which only binds listeners) --
// calling it and then failing to start would leave no server running, since
// the previous process commits to the handoff and exits once Ready returns
func (s *Server) Ready() error {
	if s.upgrader == nil {
		// Start was not called (embedded server); nothing to signal
		return nil
	}
	if err := s.upgrader.Ready(); err != nil {
		return err
	}
	if s.upgrader.HasParent() {
		s.handoffConfigOnce.Do(func() {
			// restartMu orders this against Stop: blockRestarts raises
			// stopRequested under it before Stop waits on the group
			s.restartMu.Lock()
			defer s.restartMu.Unlock()
			select {
			case <-s.stopRequested:
				return
			default:
			}
			s.handoffConfigWG.Go(func() {
				s.reconcileDynamicConfigAfterHandoff(s.upgrader.ParentExited, s.reloadDynamicConfig)
			})
		})
	}
	return nil
}

// certDomainAllowed returns true if a TLS certificate can be issued or looked up
// for the domain: a host the server is configured to serve or an app domain
func (s *Server) certDomainAllowed(name string) (bool, error) {
	if name == "" {
		return false, nil
	}
	config := s.Config()
	configuredHosts := []string{
		config.System.DefaultDomain, "localhost", "127.0.0.1",
		urlHostname(config.Security.CallbackUrl), // OAuth/SAML callbacks and webhooks
		urlHostname(config.Api.ExternalUrl),      // remote APIs and the OAuth issuer
	}
	if listApps := config.System.RootServeListApps; listApps != "" && listApps != "auto" && listApps != "disable" {
		configuredHosts = append(configuredHosts, listApps)
	}
	// A provider entry can have its own callback origin (callback_url on the
	// [auth.*] / [saml.*] entry), served like the server-wide one
	for _, auth := range config.Auth {
		configuredHosts = append(configuredHosts, providerCallbackHost(auth.CallbackUrl))
	}
	for _, saml := range config.SAML {
		configuredHosts = append(configuredHosts, providerCallbackHost(saml.CallbackUrl))
	}
	for _, host := range configuredHosts {
		if host != "" && strings.EqualFold(name, host) {
			return true, nil
		}
	}
	// The auth callback domain serves the login page and the OAuth AS
	// login/consent pages but never has apps, so it needs its own
	// certificate authorization (reserved even with the login form off:
	// the AS pages are served there regardless)
	if s.formLogin != nil {
		if authDomain, ok := s.formLogin.reservedAuthDomain(); ok && strings.EqualFold(name, authDomain) {
			return true, nil
		}
	}

	allDomains, err := s.apps.GetAllDomains()
	if err != nil {
		return false, err
	}
	return allDomains[name], nil
}

// servedHost reports whether a hostname is one this server serves: the
// configured hosts, the auth callback domain and the app domains (the set
// certDomainAllowed uses). A login's completion redirect goes only to such
// a host. With fallback_unknown_domains and no default domain, apps are
// served on any host and the login is not redirected to a canonical one,
// so any host is accepted there
func (s *Server) servedHost(hostname string) bool {
	hostname = strings.ToLower(hostname)
	if hostname == "::1" {
		return true
	}
	config := s.Config()
	if config.System.FallbackUnknownDomains && config.System.DefaultDomain == "" {
		return true
	}
	allowed, err := s.certDomainAllowed(hostname)
	if err != nil {
		s.Error().Err(err).Str("host", hostname).Msg("error loading served domains")
		return false
	}
	return allowed
}

// providerCallbackHost returns the hostname of an entry's callback_url,
// empty if it is not set or not a valid callback origin (such an entry's
// provider is not registered, so its host is not served for it)
func providerCallbackHost(entryUrl string) string {
	base, err := providerCallbackBase(entryUrl, "")
	if err != nil {
		return ""
	}
	return urlHostname(base)
}

// urlHostname returns the hostname of the url, empty if it is not set or invalid
func urlHostname(rawUrl string) string {
	if rawUrl == "" {
		return ""
	}
	parsed, err := url.Parse(rawUrl)
	if err != nil {
		return ""
	}
	return parsed.Hostname()
}

func (s *Server) setupHTTPSServer() (*http.Server, error) {
	var tlsConfig *tls.Config
	var mkcertPath string
	if s.Config().Https.MkcertPath != "disable" {
		if s.Config().Https.MkcertPath == "" {
			mkcertPath = system.FindExec("mkcert")
		} else {
			mkcertPath = s.Config().Https.MkcertPath
		}
	}

	if mkcertPath != "" {
		s.Info().Msgf("mkcert path %s", mkcertPath)
	}
	if err := os.MkdirAll(os.ExpandEnv(s.Config().Https.CertLocation), 0700); err != nil {
		return nil, fmt.Errorf("error creating cert directory %s : %s",
			os.ExpandEnv(s.Config().Https.CertLocation), err)
	}

	if acmeEnabled(&s.Config().Https) {
		// Certmagic is enabled
		if err := configureACMEIssuer(&s.Config().Https, &certmagic.DefaultACME); err != nil {
			return nil, err
		}
		keyType, err := acmeKeyType(&s.Config().Https)
		if err != nil {
			return nil, err
		}
		// Keys for new and renewed certificates. Certificates already in the
		// storage keep the key they were issued with until they are renewed
		certmagic.Default.KeySource = certmagic.StandardKeyGenerator{KeyType: keyType}
		certmagic.Default.Storage = s.db.GetCertStorage() // Use the database backed storage
		// Route certmagic's logs and certificate events into the OpenRun
		// logger: by default certmagic logs to stderr, so renewal failures
		// are invisible in the log files
		certmagic.Default.Logger = newCertmagicLogger(s.Logger)
		certmagic.DefaultACME.Logger = certmagic.Default.Logger
		certmagic.Default.OnEvent = s.logCertmagicEvent

		var dnsSettings *dnsChallengeSettings
		if dnsChallengeEnabled(&s.Config().Https) {
			// DNS-01 through the script is the only challenge. Set on the
			// issuer template before the config is created from it
			var err error
			if dnsSettings, err = loadDNSChallengeSettings(&s.Config().Https); err != nil {
				return nil, err
			}
			configureDNSChallenge(&certmagic.DefaultACME,
				newExecDNSProvider(s.Logger, dnsSettings, s.db.GetCertStorage()), certmagic.Default.Logger)
			s.Info().Msgf("ACME DNS challenge script %s, domains %v, on demand %t",
				dnsSettings.scriptPath, dnsSettings.domains, dnsSettings.onDemand)
		}

		magicConfig := certmagic.NewDefault()
		if len(magicConfig.Issuers) > 0 {
			if issuer, ok := magicConfig.Issuers[0].(*certmagic.ACMEIssuer); ok {
				s.acmeIssuer = issuer // retained for answering HTTP-01 challenges on the HTTP port
			}
		}
		tlsConfig = magicConfig.TLSConfig()
		tlsConfig.NextProtos = append([]string{"h2", "http/1.1"}, tlsConfig.NextProtos...)
		if dnsSettings != nil {
			// No OnDemand: certmagic obtains the listed names now and renews
			// them in the background. Names without a managed cert are
			// handled by dnsModeCerts
			if s.acmeIssuer == nil {
				return nil, fmt.Errorf("no ACME issuer configured for the DNS challenge")
			}
			var manageCtx context.Context
			manageCtx, s.dnsCertsCancel = context.WithCancel(context.Background())
			dnsCerts := &dnsModeCerts{
				Logger:        s.Logger,
				config:        func() *types.HttpsConfig { return &s.Config().Https },
				magic:         magicConfig,
				issuerKey:     s.acmeIssuer.IssuerKey(),
				domains:       dnsSettings.domains,
				onDemand:      dnsSettings.onDemand,
				domainAllowed: s.certDomainAllowed,
				manageCtx:     manageCtx,
				names:         map[string]*dnsNameState{},
			}
			if err := magicConfig.ManageAsync(dnsCerts.manageCtx, dnsSettings.domains); err != nil {
				return nil, fmt.Errorf("error starting certificate management for dns_challenge_domains: %w", err)
			}
			tlsConfig.GetCertificate = dnsCerts.GetCertificate
		} else {
			magicConfig.OnDemand = &certmagic.OnDemandConfig{
				DecisionFunc: func(ctx context.Context, name string) error {
					allowed, err := s.certDomainAllowed(name)
					if err != nil {
						return err
					}
					if !allowed {
						return fmt.Errorf("unknown domain %s", name)
					}
					return nil
				},
			}
			// Handshakes without SNI get the default cert, see noSNIDefaultCert
			tlsConfig.GetCertificate = noSNIDefaultCert(s.Logger,
				func() *types.HttpsConfig { return &s.Config().Https }, magicConfig.GetCertificate)
		}
		tlsConfig.MinVersion = tls.VersionTLS12
	} else {
		if dnsChallengeEnabled(&s.Config().Https) {
			return nil, fmt.Errorf("https dns_challenge_script requires ACME to be enabled, set service_email or acme_ca_url")
		}
		// Certmagic is disabled, use certs from disk or create self signed ones
		certProvider, err := newDiskCertProvider(s.Logger, func() *types.HttpsConfig { return &s.Config().Https },
			mkcertPath, s.certDomainAllowed)
		if err != nil {
			return nil, err
		}
		certProvider.logSetup()
		tlsConfig = &tls.Config{
			NextProtos:     []string{"h2", "http/1.1"},
			MinVersion:     tls.VersionTLS12,
			GetCertificate: certProvider.GetCertificate,
		}
	}

	// Key exchange groups: the Go defaults, without X25519 and P-256 if https.strict_key_exchange is set
	tlsConfig.CurvePreferences = httpsCurvePreferences(&s.Config().Https)

	if !s.Config().Https.DisableClientCerts {
		// Request client certificates, verification is done in the handler
		tlsConfig.ClientAuth = tls.RequestClientCert
		for name, clientCertConfig := range s.Config().ClientAuth {
			rootCAs, err := loadRootCAs(clientCertConfig.CACertFile)
			if err != nil {
				return nil, fmt.Errorf("error loading root CAs pem file %s for %s: %w", clientCertConfig.CACertFile, name, err)
			}
			s.Config().ClientAuth[name] = types.ClientCertConfig{
				CACertFile: clientCertConfig.CACertFile,
				RootCAs:    rootCAs,
			}
		}
	}

	// Create a rate-limited error logger for TLS handshake errors
	rateLimitedWriter := NewRateLimitedErrorLogger(os.Stderr)
	s.tlsErrorLogger = rateLimitedWriter // retained so Stop can end its cleanup goroutine
	errorLog := log.New(rateLimitedWriter, "", log.LstdFlags)

	server := &http.Server{
		WriteTimeout:      180 * time.Second,
		ReadTimeout:       180 * time.Second,
		ReadHeaderTimeout: serverReadHeaderTimeout,
		IdleTimeout:       30 * time.Second,
		ConnState:         s.connTracker.connState,
		Handler: telemetry.WrapServerHandler(s.handler.router, telemetry.ServerHandlerOption{
			Operation: "openrun.https",
			Public:    true, // public HTTPS listener; do not extract incoming traceparent
			TraceOnlyPrefixes: []string{
				types.INTERNAL_URL_PREFIX + "/", // app traffic is traced at the app layer with app redaction policy
			},
			ExtraSkipPaths: []string{
				types.WEBHOOK_URL_PREFIX + "/", // webhook URLs may include secrets in the path
			},
		}),
		TLSConfig: tlsConfig,
		ErrorLog:  errorLog,
	}
	return server, nil
}

func loadRootCAs(rootCertFile string) (*x509.CertPool, error) {
	rootPEM, err := os.ReadFile(rootCertFile)
	if err != nil {
		return nil, err
	}

	roots := x509.NewCertPool()
	ok := roots.AppendCertsFromPEM(rootPEM)
	if !ok {
		return nil, fmt.Errorf("failed to parse root certificate %s", rootCertFile)
	}

	return roots, nil
}

// blockRestarts marks shutdown as requested and rejects any in-place restart
// that has not already committed to its handoff, synchronized against
// RequestRestart via restartMu so a restart racing a stop cannot leave a new
// process serving while this one exits. Held only briefly (not for the rest
// of Stop): if a restart is already mid-handoff, this blocks until it
// resolves (bounded by upgrade_timeout_secs) instead of proceeding
// concurrently with it, but does not hold up the rest of shutdown once that
// resolves
func (s *Server) blockRestarts() {
	s.restartMu.Lock()
	defer s.restartMu.Unlock()
	// Signal stopRequested so goroutines selecting on it (handleAppClose,
	// StopNotify waiters) exit even when Stop is called directly
	s.RequestStop()
	if s.upgrader != nil {
		// Rejects any Upgrade() not yet past its internal handoff point, and
		// (per tableflip's contract) unlinks any unix domain socket since no
		// handoff has completed at this point in Stop
		s.upgrader.Stop()
	}
}

// Stop stops the OpenRun Server
func (s *Server) Stop(ctx context.Context) error {
	s.stopOnce.Do(func() {
		s.Info().Msg("Stopping service")
		s.blockRestarts()
		s.jobRuns.Stop()
		s.PauseBackground()
		if s.builderManager != nil {
			s.builderManager.Stop()
		}

		// All listeners are closed before any server drains. After an
		// in-place restart handoff the new process accepts on the same
		// sockets: a listener left open here while another server drains
		// would keep routing new requests (including admin writes on the
		// unix socket) to this exiting process for the whole drain
		shutdownErrs := shutdownHTTPServers(ctx, s.httpServer, s.httpsServer, s.udsServer)
		err1, err2, err3 := shutdownErrs[0], shutdownErrs[1], shutdownErrs[2]
		// Shutdown does not wait for hijacked (websocket) connections; wait
		// for them to finish and force-close any left when ctx expires
		s.connTracker.drain(ctx)
		// The handoff config reconciliation reads the metadata database and
		// rebuilds config dependent state; it exits on stopRequested (raised
		// by blockRestarts above) and must be gone before those are closed
		s.handoffConfigWG.Wait()
		// No cleanup job may continue into metadata pool shutdown. The SQL calls
		// use this context, so an in-progress VACUUM/query is interrupted before
		// we wait for the worker to exit.
		if s.cleanupVersionsCancel != nil {
			s.cleanupVersionsCancel()
		}
		if s.dnsCertsCancel != nil {
			s.dnsCertsCancel()
		}
		// Wait for an active cleanup worker before closing the metadata pool.
		s.cleanupVersionsMu.Lock() //nolint:staticcheck // lock acquisition waits for cleanup
		//lint:ignore SA2001 acquiring and releasing this mutex is the worker join operation
		s.cleanupVersionsMu.Unlock() //nolint:staticcheck // paired join lock has no protected body
		s.jobRuns.Wait()
		// Close the apps after the HTTP servers have drained: stops dev-mode
		// child processes (tailwind watcher) which would otherwise be
		// orphaned when this process exits
		if s.apps != nil {
			s.apps.CloseAll()
		}
		s.closeListAppsApp()
		if err := app.CloseFileStore(); err != nil {
			s.Warn().Err(err).Msg("Error closing shared file store")
		}
		s.closeSharedRepoCache()

		// Stop the audit writer after the HTTP servers have drained so queued
		// audit events from in-flight requests are written out
		s.stopAuditWriter()
		// Final litestream sync while the database files are quiesced but
		// before the pools close
		if s.litestream != nil {
			if err := s.litestream.Close(ctx); err != nil {
				s.Warn().Err(err).Msg("Error closing litestream replication")
			}
		}
		if s.auditDB != nil {
			s.auditDB.Close()      //nolint:errcheck
			s.auditDBOwner.Close() //nolint:errcheck
		}
		if s.tlsErrorLogger != nil {
			s.tlsErrorLogger.Stop()
		}
		err4 := s.telemetry.Shutdown(ctx)

		// Close the metadata DB last, after the HTTP servers have drained, so
		// in-flight requests do not fail against a closed database
		s.db.Close()

		s.stopErr = cmp.Or(err1, err2, err3, err4)
	})
	return s.stopErr
}

func (s *Server) RequestStop() {
	s.stopRequestOnce.Do(func() {
		close(s.stopRequested)
	})
}

// Shutdown leaves active connections open when its deadline expires. Close
// them before releasing the databases and other resources used by requests.
func shutdownHTTPServer(ctx context.Context, server *http.Server) error {
	if err := server.Shutdown(ctx); err != nil {
		return errors.Join(err, server.Close())
	}
	return nil
}

// shutdownHTTPServers shuts down the servers concurrently, so every listener
// stops accepting right away instead of staying open while the servers
// before it drain. Nil servers are skipped. The returned errors are indexed
// like the arguments
func shutdownHTTPServers(ctx context.Context, servers ...*http.Server) []error {
	errs := make([]error, len(servers))
	var wg sync.WaitGroup
	for i, server := range servers {
		if server == nil {
			continue
		}
		wg.Go(func() {
			errs[i] = shutdownHTTPServer(ctx, server)
		})
	}
	wg.Wait()
	return errs
}

func (s *Server) StopNotify() <-chan struct{} {
	return s.stopRequested
}

func (s *Server) GetListAppsApp(ctx context.Context) (*app.App, error) {
	s.mu.RLock()
	if s.listAppsApp != nil {
		listApp := s.listAppsApp
		s.mu.RUnlock()
		return listApp, nil
	}
	s.mu.RUnlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listAppsApp != nil {
		// Another caller initialized the app while this one waited on the lock
		return s.listAppsApp, nil
	}

	var err error
	embedReadFS := appfs.NewEmbedReadFS(s.Logger, list_apps.EmbedListApps)
	_, err = embedReadFS.Stat("app.star")
	if err != nil {
		return nil, fmt.Errorf("list_apps not available in binary")
	}

	sourceFS, err := appfs.NewSourceFs(s.Logger, "", embedReadFS, false)
	if err != nil {
		return nil, err
	}

	merged := s.Config()
	authnType := types.AppAuthnType(merged.Security.AppDefaultAuthType)
	if authnType == "" {
		authnType = types.AppAuthnSystem
	}
	appEntry := types.AppEntry{
		Id:        types.AppId("app_prd_app_list"),
		Path:      "/",
		Domain:    merged.System.DefaultDomain,
		SourceUrl: "-",
		UserID:    "admin",
		Settings:  types.AppSettings{},
		Metadata: types.AppMetadata{
			Name:      "List Apps",
			AuthnType: authnType,
			Loads:     []string{"openrun.in"},
			Permissions: []types.Permission{
				{Plugin: "openrun.in", Method: "list_apps"},
			},
			ParamValues: map[string]string{
				"title":            merged.System.ListAppsTitle,
				"show_hosted_with": strconv.FormatBool(merged.System.ShowHostedWith),
			},
		},
	}

	subLogger := s.Logger.With().Str("id", string(appEntry.Id)).Logger()
	appLogger := types.Logger{Logger: &subLogger}
	listApp, err := app.NewApp(sourceFS, nil, &appLogger, &appEntry, &merged.System,
		merged.Plugins, merged.AppConfig, s.notifyClose, s.AppEvalTemplate,
		s.InsertAuditEvent, merged, s.rbacManager, []*types.Binding{})
	if err != nil {
		return nil, err
	}

	_, err = listApp.Reload(ctx, true, true, types.DryRunFalse, app.ReloadOptions{ReloadContainer: true, Verify: false})
	if err != nil {
		_ = listApp.Close()
		return nil, err
	}

	s.listAppsApp = listApp
	return s.listAppsApp, nil
}

func (s *Server) ParseGlob(appGlob string) ([]types.AppInfo, error) {
	appsInfo, err := s.apps.GetAllAppsInfo()
	if err != nil {
		return nil, err
	}

	matched, err := rbac.ParseGlobFromInfo(appGlob, appsInfo)
	if err != nil {
		return nil, err
	}

	return matched, nil
}

// AuthorizeList checks if the user has access to list the specified app.
// When RBAC enforcement is active (RBAC config enabled, which applies to every
// app), the app:read permission gates listing (with the owner rule). Otherwise,
// list visibility falls back to whether the app uses the same authentication
// type as used by the caller
func (s *Server) AuthorizeList(ctx context.Context, userId string, app *types.AppInfo, groups []string) (bool, error) {
	if s.rbacManager.APIEnforced(ctx) {
		// Grant checks for stage/preview apps are done against the main app path
		grantPathDomain := mainAppPathDomain(app.AppPathDomain, app.MainApp, app.LinkedAppPath)
		return s.rbacManager.AuthorizeAPI(ctx, types.PermissionRead, grantPathDomain, app.UserID)
	}

	appAuthStr := string(app.Auth)
	appAuthStr, _, err := s.checkAuthModifiers(appAuthStr)
	if err != nil {
		return false, err
	}

	if userId != "" && userId == types.ADMIN_USER {
		// Admin user is always authorized
		return true, nil
	}

	appAuthStr = strings.TrimPrefix(appAuthStr, rbac.RBAC_AUTH_PREFIX)
	appAuth := types.AppAuthnType(appAuthStr)
	if appAuth == types.AppAuthnDefault {
		// Strip the rbac: prefix from the resolved default too, so the provider
		// comparison below matches the userId's provider (e.g. "okta"), matching
		// how authenticateAndServeApp resolves the auth type.
		resolved := strings.TrimPrefix(s.Config().Security.AppDefaultAuthType, rbac.RBAC_AUTH_PREFIX)
		appAuth = types.AppAuthnType(resolved)
	}
	appAuthStr, _, err = s.checkAuthModifiers(string(appAuth))
	if err != nil {
		return false, err
	}
	appAuth = types.AppAuthnType(appAuthStr)

	// Verify user_id as set in authenticateAndServeApp
	if appAuth == "" || appAuth == types.AppAuthnNone {
		// No auth required for this app, authorize access
		return true, nil
	} else if appAuth == types.AppAuthnSystem {
		return userId != "" && userId == types.ADMIN_USER, nil
	} else if appAuth == "cert" || strings.HasPrefix(string(appAuth), "cert_") {
		return userId == string(appAuth), nil
	} else {
		provider, _, ok := strings.Cut(string(userId), ":")
		if !ok {
			s.Warn().Str("user_id", userId).Msg("Unknown user_id format")
			return false, nil
		}
		// Check Oauth provider is the same as the app's provider
		return provider == string(appAuth), nil
	}
}

// KVInitConstant initializes a constant value in the DB. If the value already exists, it returns the existing value.
// If the value does not exist, it inserts the new value and returns it. If another server inserts the value concurrently,
// it fetches the value from the DB and returns it.
func (s *Server) KVInitConstant(ctx context.Context, keyName string, newValue []byte) ([]byte, error) {
	keyName = types.CONSTANT_KV_PREFIX + keyName
	dbValue, err := s.db.FetchKVBlob(ctx, keyName)
	if err == nil {
		// Value already exists in DB, use it
		return dbValue, nil
	}
	err = s.db.StoreKVBlob(ctx, keyName, newValue, nil)
	if err == nil {
		// New value inserted, return it
		return newValue, nil
	}

	// Failed to insert, maybe concurrent insert from another server, get the value from the DB
	dbValue, err = s.db.FetchKVBlob(ctx, keyName)
	if err != nil {
		return nil, fmt.Errorf("error fetching constant value: %w", err)
	}
	return dbValue, nil
}

func (s *Server) CleanupVersions() {
	ctx := s.cleanupVersionsCtx
	if ctx == nil || ctx.Err() != nil || !s.cleanupVersionsMu.TryLock() {
		return
	}
	// Stop may have cancelled the context between the first check and TryLock.
	if ctx.Err() != nil {
		s.cleanupVersionsMu.Unlock()
		return
	}

	// Cleanup old versions of apps
	go func() {
		defer func() {
			s.cleanupVersionsMu.Unlock()
			if r := recover(); r != nil {
				s.Error().Msgf("error in cleanup versions: %v", r)
			}
		}()

		apps, err := s.db.GetAllAppsContext(ctx, true)
		if err != nil {
			s.Error().Err(err).Msg("error getting all apps info")
			return
		}

		for _, app := range apps {
			if ctx.Err() != nil {
				return
			}
			err := s.db.CleanupAppVersions(ctx, app)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				s.Error().Err(err).Msgf("error cleaning up versions for app %s", app.AppPathDomain)
			}
		}

		err = s.db.CleanupFiles(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			s.Error().Err(err).Msg("error cleaning up files")
		}

		// The pruned versions' images are not retained by any version
		// anymore; remove them along with those outside the image window
		s.cleanupSupersededImages(ctx)
	}()
}

// KVStore is an interface for a key-value store. Implemented by metadata.Metadata
type KVStore interface {
	FetchKV(ctx context.Context, key string) (map[string]any, error)
	FetchKVBlob(ctx context.Context, key string) ([]byte, error)
	StoreKV(ctx context.Context, key string, value map[string]any, expireAt *time.Time) error
	StoreKVBlob(ctx context.Context, key string, value []byte, expireAt *time.Time) error
	UpsertKVBlob(ctx context.Context, key string, value []byte, expireAt *time.Time) error

	UpdateKV(ctx context.Context, key string, value map[string]any) error
	UpdateKVBlob(ctx context.Context, key string, value []byte) error
	DeleteKV(ctx context.Context, key string) error
	DeleteKVIfPresent(ctx context.Context, key string) (bool, error)
}

// closeListAppsApp waits for listing requests before retiring the cached app.
func (s *Server) closeListAppsApp() {
	s.listAppsMu.Lock()
	defer s.listAppsMu.Unlock()
	s.mu.Lock()
	previous := s.listAppsApp
	s.listAppsApp = nil
	s.mu.Unlock()
	if previous != nil {
		if err := previous.Close(); err != nil {
			s.Warn().Err(err).Msg("Error closing app listing")
		}
	}
}
