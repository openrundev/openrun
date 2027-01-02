// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package types

import (
	"cmp"
	"context"
	"crypto/x509"
	"database/sql"
	_ "embed"
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/openrundev/openrun/internal/app/starlark_type"
)

// Added by goreleaser as build information
var (
	gitCommit  string // gitCommit is the git commit that was compiled
	gitVersion string // gitVersion is the build tag
	gitChannel string // gitChannel overrides the release channel from the CHANNEL file
	gitLicense string // gitLicense overrides the license derived from the channel
)

// channelFile is the release channel of this source tree, tip or pro. It is
// tip on main and pro on the Pro maintenance branches. The file is embedded
// so that every build of a branch (goreleaser, OBS, go build) reports the
// same channel without needing ldflags. The release tooling reads the same file
//
//go:embed CHANNEL
var channelFile string

const (
	CHANNEL_TIP = "tip"
	CHANNEL_PRO = "pro"
	LICENSE_TIP = "Apache-2.0"
	// LICENSE_PRO is not on the SPDX license list, so it uses the LicenseRef form
	LICENSE_PRO = "LicenseRef-PolyForm-Free-Trial-1.0.0"
)

// GetChannel returns the release channel of this build. Versions are only
// comparable within one channel
func GetChannel() string {
	return cmp.Or(gitChannel, strings.TrimSpace(channelFile), CHANNEL_TIP)
}

// GetLicense returns the SPDX identifier of the license this build is released under
func GetLicense() string {
	if gitLicense != "" {
		return gitLicense
	}
	if GetChannel() == CHANNEL_PRO {
		return LICENSE_PRO
	}
	return LICENSE_TIP
}

func GetVersion() string {
	return cmp.Or(gitVersion, "dev")
}

func GetCommit() string {
	return cmp.Or(gitCommit, "dev_build")
}

const (
	OPENRUN_HOME            = "OPENRUN_HOME"
	ID_PREFIX_APP_PROD      = "app_prd_"
	ID_PREFIX_APP_DEV       = "app_dev_"
	ID_PREFIX_APP_STAGE     = "app_stg_"
	ID_PREFIX_APP_PREVIEW   = "app_pre_"
	ID_PREFIX_SERVICE       = "srv_"
	ID_PREFIX_BINDING       = "bnd_"
	ID_PREFIX_SERVER        = "srv_id_"
	ID_PREFIX_USER          = "usr_"
	ID_PREFIX_BUILDER_SES   = "bld_ses_"
	ID_PREFIX_BUILDER_ACT   = "bld_act_"
	INTERNAL_URL_PREFIX     = "/_openrun"
	WEBHOOK_URL_PREFIX      = "/_openrun_webhook"
	APP_INTERNAL_URL_PREFIX = "/_openrun_app"
	INTERNAL_APP_DELIM      = "_cl_"
	STAGE_SUFFIX            = INTERNAL_APP_DELIM + "stage"
	PREVIEW_SUFFIX          = INTERNAL_APP_DELIM + "preview"
	NO_SOURCE               = "-" // No source url is provided
)

type ContextKey string

const (
	USER_ID         ContextKey = "user_id"
	USER_SUBJECT    ContextKey = "user_subject"
	USER_EMAIL      ContextKey = "user_email"
	SHARED          ContextKey = "shared"
	REQUEST_ID      ContextKey = "request_id"
	APP_ID          ContextKey = "app_id"
	APP_PATH_DOMAIN ContextKey = "app_path_domain"
	APP_AUTH        ContextKey = "app_auth"
	GROUPS          ContextKey = "groups"
	RBAC_ENABLED    ContextKey = "rbac_enabled"
	CUSTOM_PERMS    ContextKey = "custom_perms"
	// TESTURL_DIRECTIVES holds the parsed _cl_ test URL directives
	// (rbac.UrlDirectives) for dev app requests when security.unsafe_enable_testurl_rbac
	// is set. Never present on prod app or management API requests.
	TESTURL_DIRECTIVES ContextKey = "testurl_directives"
	// API_SCOPES holds the credential's scope ceiling ([]string permission
	// globs) for bearer-authenticated remote API requests. Absent for
	// unscoped credentials and for every non-credential invoker.
	API_SCOPES ContextKey = "api_scopes"
	// API_INVOKER identifies which front end dispatched the management API
	// call: "plugin", "uds", "tcp" or "mcp". Used for per-invoker operation
	// policy and audit attribution.
	API_INVOKER ContextKey = "api_invoker"
	// API_CREDENTIAL holds the *Credential the request authenticated with
	// (bearer invokers only). Used to enforce attenuation: a credential can
	// only mint credentials at most as powerful as itself.
	API_CREDENTIAL ContextKey = "api_credential"
	SYNC_ID        ContextKey = "sync_id" // id of the sync entry driving the current apply
	// DISK_SOURCE records whether the caller may name server disk paths as
	// sources (set for unix socket calls, server-owned flows and sync runs
	// of locally created entries), see system.WithDiskSourceAccess
	DISK_SOURCE     ContextKey = "disk_source"
	APPLY_OPERATION ContextKey = "apply_operation" // set when the current operation is a declarative apply
	// APPLY_PREPARE is set on the apply pre-pass, which prepares app creates
	// before the transaction: permission checks made there are the apply
	// ones, the apply info is stored only under APPLY_OPERATION
	APPLY_PREPARE ContextKey = "apply_prepare"
	// SYNC_RBAC holds the frozen creator authorization (rbac.SyncAuthorizer) for
	// background sync runs. Set only when the sync entry carries an RBAC snapshot
	// and RBAC is enabled; never present on interactive requests.
	SYNC_RBAC ContextKey = "sync_rbac"
	// TRUSTED_OPERATION marks a context as a trusted administrative path:
	// UDS management API requests, token authenticated webhooks and internal
	// background operations. Admin-over-TCP requests are attributed and checked.
	// RBAC enforcement fails
	// CLOSED for contexts that carry neither this nor an enforcement marker,
	// so a context propagation bug denies instead of silently running as admin
	TRUSTED_OPERATION ContextKey = "trusted_operation"
)

const (
	TL_CONTEXT                  = "TL_context"
	TL_DEFER_MAP                = "TL_defer_map"
	TL_CURRENT_MODULE_FULL_PATH = "TL_current_module_full_path"
	TL_PLUGIN_API_FAILED_ERROR  = "TL_plugin_api_failed_error"
	TL_CONTAINER_URL            = "TL_container_url"
	TL_PLUGIN_ARG_CHECK         = "TL_plugin_arg_check"
	TL_AUDIT_OPERATION          = "TL_audit_operation"
	TL_AUDIT_TARGET             = "TL_audit_target"
	TL_AUDIT_DETAIL             = "TL_audit_detail"
	TL_CONTAINER_HANDLER        = "TL_container_handler"
	TL_BRANCH                   = "TL_branch"
	TL_DEV                      = "TL_dev"
	TL_APP_URL                  = "TL_app_url"
	TL_SERVER_CONFIG            = "TL_server_config" // host value: the app's *ServerConfig, for in-process plugins
)

const (
	CONTAINER_SOURCE_AUTO         = "auto"
	CONTAINER_SOURCE_NIXPACKS     = "nixpacks"
	CONTAINER_SOURCE_IMAGE_PREFIX = "image:"
	CONTAINER_LIFETIME_COMMAND    = "command"

	CONTAINER_KUBERNETES = "kubernetes"
)

const (
	DEV_RELOAD_NONE     = "none"
	DEV_RELOAD_RESTART  = "restart"
	DEV_RELOAD_RECREATE = "recreate"
)

// DevSettings enables the fast dev-mode reload flow for container apps. When
// set, the dev image is built once (keyed on the Containerfile, cargs, target
// and EnvFiles contents), the app source is bind mounted at Dir and a source
// change restarts the container instead of rebuilding the image.
type DevSettings struct {
	Target           string   // Containerfile stage to build for dev (docker build --target)
	Command          string   // app start command, overrides the image entrypoint/cmd
	Dir              string   // source mount point and working dir inside the container
	Reload           string   // none | restart | recreate, what a source change does
	EnvFiles         []string // files whose content changes trigger a dev image rebuild
	AdditionalMounts []string // extra volume mounts (build/dependency caches)
	Port             int32    // container port override for dev mode
	DevStage         string   // Containerfile stage used as the dev stage; empty means the default "dev" with auto-inference fallback
	Disable          bool     // disable the fast dev reload flow, use the legacy rebuild-on-change flow
	Inferred         bool     // set during resolution (not a config key) when the command was auto-inferred; used to hint on startup failures
}

// DevSettingsKeys are the allowed keys of the container.config dev_settings
// dict, one per DevSettings field. The container plugin validates dict keys
// against this list and app.parseDevSettings rejects any key it did not
// consume, so a key added here without parser support fails the app load
// instead of being silently dropped.
var DevSettingsKeys = []string{"target", "command", "dir", "reload", "env_files", "additional_mounts", "port", "dev_stage", "disable"}

const (
	ANONYMOUS_USER                 = "anonymous"
	ADMIN_USER                     = "admin"
	AUTH_MODIFIER_DELIMITER string = "+"
)

// Config entries shared between client and server
type GlobalConfig struct {
	ConfigFile string `toml:"config_file"`
	AdminUser  string `toml:"admin_user"`
	ServerUri  string `toml:"server_uri"`
}

// ServerConfig is the configuration for the OpenRun Server
type ServerConfig struct {
	GlobalConfig
	Http            HttpConfig                      `toml:"http"`
	Https           HttpsConfig                     `toml:"https"`
	Security        SecurityConfig                  `toml:"security"`
	Bindings        BindingsConfig                  `toml:"bindings"`
	PluginProviders PluginProvidersConfig           `toml:"plugin_providers"`
	Metadata        MetadataConfig                  `toml:"metadata"`
	Log             LogConfig                       `toml:"logging"`
	Telemetry       TelemetryConfig                 `toml:"telemetry"`
	System          SystemConfig                    `toml:"system"`
	Registry        RegistryConfig                  `toml:"registry"`
	Builder         BuilderConfig                   `toml:"builder"`
	Kubernetes      KubernetesConfig                `toml:"kubernetes"`
	Litestream      map[string]LitestreamConfig     `toml:"litestream"`
	GitAuth         map[string]GitAuthEntry         `toml:"git_auth"`
	Plugins         map[string]PluginSettings       `toml:"plugin"`
	Auth            map[string]AuthConfig           `toml:"auth"`
	BuiltinAuth     map[string]BuiltinAuthEntry     `toml:"builtin_auth"`
	SAML            map[string]SAMLConfig           `toml:"saml"`
	ClientAuth      map[string]ClientCertConfig     `toml:"client_auth"`
	Secret          map[string]SecretConfig         `toml:"secret"`
	Forward         map[string]ForwardConfig        `toml:"forward"`
	ProfileMode     string                          `toml:"profile_mode"`
	AppConfig       AppConfig                       `toml:"app_config"`
	NodeConfig      NodeConfig                      `toml:"node_config"`
	Permissions     PermissionsConfig               `toml:"permissions"`
	AppBuilder      AppBuilderConfig                `toml:"app_builder"`
	BuilderAgent    map[string]BuilderAgentConfig   `toml:"builder_agent"`
	BuilderProfile  map[string]BuilderProfileConfig `toml:"builder_profile"`
	BuilderGit      map[string]BuilderGitConfig     `toml:"builder_git"`
	Restart         RestartConfig                   `toml:"restart"`
	Api             ApiConfig                       `toml:"api"`

	// EnableInPlaceRestart is set by the server start command; zero downtime
	// in-place restarts need process-wide state (signal handling, re-exec)
	// which embedded and test servers must not take over
	EnableInPlaceRestart bool `toml:"-"`
}

// ApiSurface names a remote API surface ([api.rest] / [api.mcp])
type ApiSurface string

const (
	ApiSurfaceRest ApiSurface = "rest" // the REST management API over TCP (/_openrun, remote CLI)
	ApiSurfaceMCP  ApiSurface = "mcp"  // the MCP endpoint (/_openrun/mcp)
)

// ApiSurfaceConfig is one remote surface's configuration ([api.rest] for
// the management REST API over TCP, [api.mcp] for the MCP endpoint)
type ApiSurfaceConfig struct {
	// Enable turns the surface on. Default false: the surface does not
	// exist (its paths are plain 404s)
	Enable bool `toml:"enable"`

	// Auth lists the login mechanisms for the surface's interactive auth
	// (the OAuth authorize page / openrun login): "builtin", "admin", or an
	// [auth.*]/[saml.*] entry name (the federated login step). Default
	// ["admin"]; an empty list is an invalid config. API keys work on any
	// enabled surface regardless
	Auth []string `toml:"auth"`

	// EnableApis lists operations disabled by default for this surface
	// (like secret_reveal on mcp), opted back in. DisableApis turns
	// additional operations off. Names are the audit operation vocabulary
	// (create_app, list_apps, ...)
	EnableApis  []string `toml:"enable_apis"`
	DisableApis []string `toml:"disable_apis"`

	// DestructiveConfirm is what happens when a destructive MCP tool is
	// called (DestructiveConfirmRequire, the default, Ask or Skip). mcp only
	DestructiveConfirm string `toml:"destructive_confirm"`

	// SkipDestructiveConfirm is the pre-0.21 form of DestructiveConfirm =
	// "skip", kept for existing configs. mcp only
	SkipDestructiveConfirm bool `toml:"skip_destructive_confirm"`
}

// The destructive_confirm modes of the MCP surfaces, an app's actions
// (action.destructive_confirm) and an API key (--confirm skip)
const (
	// DestructiveConfirmRequire asks capable clients to confirm a
	// destructive tool call and refuses the call from a client which cannot
	// confirm (an older protocol, no form elicitation). The default
	DestructiveConfirmRequire = "require"
	// DestructiveConfirmAsk asks capable clients and runs the call at once
	// for the others, the behavior before require existed
	DestructiveConfirmAsk = "ask"
	// DestructiveConfirmSkip never asks: destructive tools run at once
	DestructiveConfirmSkip = "skip"
)

// ValidateDestructiveConfirm checks a destructive_confirm value; "" is
// accepted as unset
func ValidateDestructiveConfirm(value string) error {
	switch value {
	case "", DestructiveConfirmRequire, DestructiveConfirmAsk, DestructiveConfirmSkip:
		return nil
	}
	return fmt.Errorf("invalid destructive_confirm %q: expected require, ask or skip", value)
}

// DestructiveConfirmMode is the effective destructive_confirm mode of the
// surface: the deprecated skip_destructive_confirm = true is skip, an unset
// destructive_confirm is require
func (c ApiSurfaceConfig) DestructiveConfirmMode() string {
	if c.SkipDestructiveConfirm {
		return DestructiveConfirmSkip
	}
	return cmp.Or(c.DestructiveConfirm, DestructiveConfirmRequire)
}

// Enabled reports whether the surface is on
func (c ApiSurfaceConfig) Enabled() bool {
	return c.Enable
}

// ApiConfig is the remote management API configuration ([api] in openrun.toml).
// Remote surfaces (REST over TCP, MCP) are off by default: each is turned on
// by its [api.<surface>] enable flag. Any enabled surface requires RBAC
// enforcement and the transport rules (HTTPS or a trusted TLS-terminating
// proxy)
type ApiConfig struct {
	// ExternalUrl is the canonical https origin for token resource URIs and
	// the OAuth issuer/metadata documents. Never derived from the request
	// Host. Defaults to security.callback_url when unset.
	ExternalUrl string `toml:"external_url"`

	AccessTokenTTL       string `toml:"access_token_ttl"`       // OAuth access token lifetime, default 1h
	RefreshTokenTTL      string `toml:"refresh_token_ttl"`      // OAuth refresh token lifetime per rotation, default 720h
	GrantMaxTTL          string `toml:"grant_max_ttl"`          // absolute OAuth grant lifetime: refresh rotation slides within this bound, then a new login is required. Default 2160h (90d)
	FederatedIdentityTTL string `toml:"federated_identity_ttl"` // provider-derived group snapshot max age, default 720h
	PatDefaultTTL        string `toml:"pat_default_ttl"`        // default API key expiry, default 2160h (90d)

	// Client ID Metadata Documents (OAuth clients identified by an https URL
	// serving their metadata). Domain entries match the host or any subdomain
	CIMDAllowedDomains    []string `toml:"cimd_allowed_domains"`     // empty = any domain
	CIMDDeniedDomains     []string `toml:"cimd_denied_domains"`      // deny wins over allow
	CIMDAllowPrivateHosts bool     `toml:"cimd_allow_private_hosts"` // permit documents on private/loopback addresses (dev only)

	MCP  ApiSurfaceConfig `toml:"mcp"`  // the MCP endpoint (/_openrun/mcp)
	Rest ApiSurfaceConfig `toml:"rest"` // the management REST API over TCP (remote CLI)

	AppMCP ApiAppMCPConfig `toml:"app_mcp"` // the aggregate app actions MCP endpoint (/_openrun/app_mcp)
}

// ApiAppMCPConfig configures the aggregate MCP endpoint ([api.app_mcp],
// /_openrun/app_mcp): the actions of all apps the caller can run, each as a
// tool. The login mechanism comes from the request (?auth=, default
// security.app_default_auth_type), there is no auth list
type ApiAppMCPConfig struct {
	// Enable turns the endpoint and its OAuth resource on. Default true
	// (openrun.default.toml). The endpoint is served only with RBAC
	// enforced, see the server's aggMCPEnabled
	Enable bool `toml:"enable"`
	// ListTTL is the freshness hint (ttlMs) of the tool list, default 3m
	ListTTL string `toml:"list_ttl"`
	// MaxTools caps the tool list: tools/list fails above it, the caller
	// narrows the apps glob. Default 300
	MaxTools int `toml:"max_tools"`
	// AllowedAuth limits the login mechanisms the auth param may name.
	// Empty (default): any configured mechanism
	AllowedAuth []string `toml:"allowed_auth"`
}

// Surface returns the config of the named surface ("rest"/"mcp",
// case-insensitive); ok is false for any other name
func (c *ApiConfig) Surface(name string) (ApiSurfaceConfig, bool) {
	switch strings.ToLower(name) {
	case string(ApiSurfaceRest):
		return c.Rest, true
	case string(ApiSurfaceMCP):
		return c.MCP, true
	}
	return ApiSurfaceConfig{}, false
}

// RestartConfig controls zero downtime in-place restarts and shutdown drain
type RestartConfig struct {
	DrainTimeoutSecs   int `toml:"drain_timeout_secs"`   // max wait for in-flight requests and websockets to finish on shutdown
	UpgradeTimeoutSecs int `toml:"upgrade_timeout_secs"` // max wait for the new process to report ready during an in-place restart
}

// BuilderProfileConfig is one [builder_profile.*] entry: a named bundle of
// how builder apps are built and published. With no profiles configured the
// implicit default applies (default_agent_config or opencode, local publish,
// publish anywhere); once profiles exist, sessions use a configured profile
// (the only one automatically, or the one picked in the new-app form)
type BuilderProfileConfig struct {
	Agent     string `toml:"agent"`      // [builder_agent.*] entry to run (required)
	GitConfig string `toml:"git_config"` // [builder_git.*] target; empty = local publish

	// PublishMode restricts where sessions publish and shapes the publish
	// dialog input:
	//   ""          - anywhere (free-form path)
	//   "subdomain" - as a subdomain of PublishTarget: the user types the
	//                 subdomain label, the app publishes at <label>.<target>:/.
	//                 A target ending in "." appends system.default_domain
	//                 ("." alone = subdomain of the default domain)
	//   "path"      - under the PublishTarget path prefix: the user types the
	//                 app name, the app publishes at <target>/<name>
	//   "glob"      - the typed path must match the PublishTarget app glob
	PublishMode   string `toml:"publish_mode"`
	PublishTarget string `toml:"publish_target"`

	Spec        string `toml:"spec"`        // default appspec scaffold for new sessions
	Prompt      string `toml:"prompt"`      // instructions added to (or replacing) the system prompt
	Replace     bool   `toml:"replace"`     // replace the system prompt instead of appending to it
	Description string `toml:"description"` // shown in the new-app form

	// Services the new-app form offers for auto binding: service sources
	// ("postgres" = the type's default service, "postgres/main" = that
	// service), or ["defaults"] to offer the default service of every type
	// (one per type). Empty offers none. The implicit default profile (no
	// profiles configured) behaves as defaults
	Services []string `toml:"services"`
}

// BuilderGitConfig is one [builder_git.*] entry: a named git publish
// destination for builder apps. Empty branch/apps_file/source_dir default
// to main/apps.star/apps
type BuilderGitConfig struct {
	Repo      string `toml:"repo"`       // publish repo url
	Branch    string `toml:"branch"`     // branch for publish commits
	Auth      string `toml:"auth"`       // [git_auth.*] entry for the repo
	AppsFile  string `toml:"apps_file"`  // declarative file, relative to repo root
	SourceDir string `toml:"source_dir"` // repo directory for published app sources
}

// AppBuilderConfig configures the AI app builder (console Builder tab). Not
// supported when the container backend is Kubernetes: the agent sandbox needs
// a local docker/podman runtime with host directory volume mounts
type AppBuilderConfig struct {
	Enabled         bool   `toml:"enabled"`
	PreviewPath     string `toml:"preview_path"` // mount prefix for draft preview apps
	MaxSessions     int    `toml:"max_sessions"`
	SessionIdleMins int    `toml:"session_idle_mins"`
	WorkspaceDir    string `toml:"workspace_dir"` // default $OPENRUN_HOME/run/builder
	SystemPrompt    string `toml:"system_prompt"` // replaces the embedded base prompt when set

	// DefaultBuilderProfile names the [builder_profile.*] entry used when
	// the user does not pick one. Empty: a single configured profile is
	// used automatically; none at all selects the built-in default
	// (opencode agent, local publish, publish anywhere)
	DefaultBuilderProfile string `toml:"default_builder_profile"`

	// RequireProfile makes a [builder_profile.*] entry mandatory: a builder
	// session, and a dev app which is filled by openrun app push, is created
	// only with a profile (the built-in default is refused), and openrun
	// app publish refuses an app without one
	RequireProfile bool `toml:"require_profile"`
}

// Defaults applied to empty [builder_git.*] entry fields
const (
	BuilderGitDefaultBranch    = "main"
	BuilderGitDefaultAppsFile  = "apps.star"
	BuilderGitDefaultSourceDir = "apps"
)

// ChooseBuilderProfile resolves the profile choice for a NEW session. An
// empty choice resolves app_builder.default_builder_profile when set;
// otherwise with no configured profiles the implicit default applies (nil
// profile - opencode agent, local publish, publish anywhere), exactly one
// profile is used automatically, and with several the caller must pick one.
// The returned name is the resolved profile name (empty for the implicit
// default), stored on the session
func (c *ServerConfig) ChooseBuilderProfile(choice string) (string, *BuilderProfileConfig, error) {
	if choice == "" {
		choice = c.AppBuilder.DefaultBuilderProfile
	}
	if choice == "" {
		switch len(c.BuilderProfile) {
		case 0:
			if c.AppBuilder.RequireProfile {
				return "", nil, fmt.Errorf("a builder profile is required (app_builder.require_profile) and none is configured")
			}
			return "", nil, nil // implicit default
		case 1:
			for name, profile := range c.BuilderProfile {
				return name, &profile, nil
			}
		}
		return "", nil, fmt.Errorf("multiple builder profiles are configured, pick one of: %s",
			strings.Join(slices.Sorted(maps.Keys(c.BuilderProfile)), ", "))
	}
	return c.ResolveBuilderProfile(choice)
}

// ResolveBuilderProfile looks up a STORED session profile name. Empty means
// the session was created under the implicit default (possibly before any
// profiles existed) and stays unrestricted - the create-time defaulting of
// ChooseBuilderProfile never applies retroactively
func (c *ServerConfig) ResolveBuilderProfile(profileName string) (string, *BuilderProfileConfig, error) {
	if profileName == "" {
		return "", nil, nil
	}
	profile, ok := c.BuilderProfile[profileName]
	if !ok {
		return "", nil, fmt.Errorf("no [builder_profile.%s] config entry", profileName)
	}
	return profileName, &profile, nil
}

// ResolveBuilderGit returns the git publish destination for a builder
// session created with the named profile: the profile's git_config when
// set. Otherwise the result has an empty Repo, which selects local publish
// mode ($OPENRUN_HOME/app_src)
func (c *ServerConfig) ResolveBuilderGit(profileName string) (BuilderGitConfig, error) {
	name := ""
	if profileName != "" {
		_, profile, err := c.ResolveBuilderProfile(profileName)
		if err != nil {
			return BuilderGitConfig{}, err
		}
		if profile != nil {
			name = profile.GitConfig
		}
	}
	if name == "" {
		return BuilderGitConfig{AppsFile: BuilderGitDefaultAppsFile}, nil // local mode
	}

	entry, ok := c.BuilderGit[name]
	if !ok {
		return BuilderGitConfig{}, fmt.Errorf("no [builder_git.%s] config entry", name)
	}
	if entry.Branch == "" {
		entry.Branch = BuilderGitDefaultBranch
	}
	if entry.AppsFile == "" {
		entry.AppsFile = BuilderGitDefaultAppsFile
	}
	if entry.SourceDir == "" {
		entry.SourceDir = BuilderGitDefaultSourceDir
	}
	return entry, nil
}

// BuilderAgentConfig is one agent profile for the app builder. The agent
// type is inferred from the entry name, like auth entries: opencode,
// opencode_dev, pi, ... use the embedded Dockerfile and ACP launch command
// for their type; custom_<name> entries must set Dockerfile and Command.
// The command must speak the Agent Client Protocol on stdio
type BuilderAgentConfig struct {
	Type        string            `toml:"type"`         // optional; must match the type inferred from the name
	Dockerfile  string            `toml:"dockerfile"`   // overrides the embedded Dockerfile
	Command     []string          `toml:"command"`      // overrides the embedded ACP command
	Env         map[string]string `toml:"env"`          // container env, {{secret ...}} resolved at launch
	ConfigFiles []string          `toml:"config_files"` // host:container[:ro] mounts
	Model       string            `toml:"model"`        // model passed to the agent at session start (agent's naming)
	Effort      string            `toml:"effort"`       // reasoning effort level passed to the agent at session start
}

// BuilderSessionStatus is the lifecycle state of a builder session
type BuilderSessionStatus string

const (
	BuilderSessionStarting  BuilderSessionStatus = "starting"  // sandbox launching / first turn running
	BuilderSessionReady     BuilderSessionStatus = "ready"     // agent idle, sandbox live
	BuilderSessionRunning   BuilderSessionStatus = "running"   // prompt turn in flight
	BuilderSessionDetached  BuilderSessionStatus = "detached"  // sandbox stopped, workspace persists
	BuilderSessionPublished BuilderSessionStatus = "published" // published at least once
	BuilderSessionError     BuilderSessionStatus = "error"     // failed to start / load
)

// BuilderSession is one app builder session (draft app + agent sandbox)
type BuilderSession struct {
	Id           string               `json:"id"`
	UserID       string               `json:"user_id"`
	Name         string               `json:"name"`
	Spec         string               `json:"spec"`
	Agent        string               `json:"agent"`          // [builder_agent.*] config name
	Profile      string               `json:"profile"`        // [builder_profile.*] entry resolved at creation; decides git/publish destinations
	EditApp      string               `json:"edit_app"`       // app path this session edits (builder-published app); empty for create sessions
	Services     []string             `json:"services"`       // service ids auto-bound to the preview and published app
	AcpSessionId string               `json:"acp_session_id"` // agent-side ACP session id, for session/resume-session/load on sandbox restart
	EditVersion  int                  `json:"edit_version"`   // app version the workspace was seeded from
	Status       BuilderSessionStatus `json:"status"`
	WorkspaceDir string               `json:"workspace_dir"`
	PreviewPath  string               `json:"preview_path"` // dev app path, once created
	PublishPath  string               `json:"publish_path"` // once published
	CreateTime   time.Time            `json:"create_time"`
	UpdateTime   time.Time            `json:"update_time"`
}

// BuilderActivity is one activity log row: prompts, agent messages, tool
// calls and lifecycle events for a builder session
type BuilderActivity struct {
	Id         string         `json:"id"`
	SessionId  string         `json:"session_id"`
	UserID     string         `json:"user_id"`
	CreateTime time.Time      `json:"create_time"`
	Kind       string         `json:"kind"` // prompt|agent_message|tool_call|lifecycle|approve|publish|unpublish|error
	Content    string         `json:"content"`
	Metadata   map[string]any `json:"metadata,omitempty"`
}

type PluginSettings map[string]any
type SecretConfig map[string]any
type NodeConfig map[string]any

type AppConfig struct {
	CORS       CORS         `toml:"cors"`
	Action     ActionConfig `toml:"action"`
	Container  Container    `toml:"container"`
	Kubernetes Kubernetes   `toml:"kubernetes"`
	Proxy      Proxy        `toml:"proxy"`
	FS         FS           `toml:"fs"`
	Audit      Audit        `toml:"audit"`
	Security   Security     `toml:"security"`
	Jobs       JobsConfig   `toml:"jobs"`
	StarBase   string       `toml:"star_base"` // The base directory for starlark config files
	// StaticFromDisk serves the app files directly from the local disk source
	// directory instead of copying them into the metadata database. Requires a
	// local disk source. The static_disk spec name enables the same behavior
	StaticFromDisk bool `toml:"static_from_disk"`
	// StaticRootCacheControl is the Cache-Control header value for files
	// served from the app's static_root directory (favicons and other
	// stable-named root files), e.g. "public, max-age=3600". Empty sends no
	// Cache-Control header
	StaticRootCacheControl string `toml:"static_root_cache_control"`
	// MaxRequestBodyBytes caps the request body of the Starlark handler
	// routes (html, fragment, api): a larger body is refused with 413.
	// Proxied routes are not capped. Action routes have their own cap,
	// action.max_request_body_bytes
	MaxRequestBodyBytes int64 `toml:"max_request_body_bytes"`
}

// ActionConfig holds the action settings of an app
type ActionConfig struct {
	MaxRequestBodyBytes int64 `toml:"max_request_body_bytes"`
	// RunTimeout is the timeout of an async run without its own timeout
	RunTimeout string `toml:"run_timeout"`
	// MaxAsyncRuns is the number of active async runs per app instance on a
	// node; further submissions are refused
	MaxAsyncRuns int `toml:"max_async_runs"`
	// RetainRuns is the number of async run records kept per app instance
	RetainRuns int `toml:"retain_runs"`
	// OutputHeadBytes and OutputTailBytes are the first and last bytes of a
	// stream run's output which are stored
	OutputHeadBytes int64 `toml:"output_head_bytes"`
	OutputTailBytes int64 `toml:"output_tail_bytes"`
	// ResultMaxBytes caps the JSON size of a stored values result
	ResultMaxBytes int64 `toml:"result_max_bytes"`
	// DisplayRows is the number of result rows the run page renders inline
	DisplayRows int `toml:"display_rows"`
	// MaxWaitSecs caps the wait of the run read APIs
	MaxWaitSecs int `toml:"max_wait_secs"`
	// MCPListTTL is the freshness hint (ttlMs) of the MCP tool list of an
	// app serving its actions as tools: how long a client may use a listed
	// tool set before listing again. A Go duration, default 3m
	MCPListTTL string `toml:"mcp_list_ttl"`
	// DestructiveConfirm overrides the [api.mcp] destructive_confirm mode
	// for the destructive actions of this app (require, ask or skip); ""
	// inherits the surface setting
	DestructiveConfirm string `toml:"destructive_confirm"`
}

// JobsConfig holds the job run settings of an app
type JobsConfig struct {
	// RetainRuns is the number of run records (and their finished containers)
	// kept per job; older runs are deleted when a run finishes
	RetainRuns int `toml:"retain_runs"`
}
type Security struct {
	DefaultSecretsProvider string `toml:"default_secrets_provider"`
	DisableCSRFProtection  bool   `toml:"disable_csrf_protection"`
	// HeadersLevel controls the set of security related HTTP response headers added to
	// app responses. Valid values are 0 to 10: 0 adds no extra headers and 10 adds the
	// strictest full set. Levels 0, 2, 5 and 10 are currently implemented; any other
	// value is rounded down to the nearest implemented level. Default is 2.
	HeadersLevel int `toml:"headers_level"`
}

type CORS struct {
	AllowOrigin      string `toml:"allow_origin"`
	AllowMethods     string `toml:"allow_methods"`
	AllowHeaders     string `toml:"allow_headers"`
	AllowCredentials string `toml:"allow_credentials"`
	MaxAge           string `toml:"max_age"`
}

type FS struct {
	FileAccess     []string `toml:"file_access"`
	RetainVersions int      `toml:"retain_versions"` // number of older versions to keep for each app
}

// ClearDefinitionState marks as unknown the stored state which is worked out
// from the app definition and read without loading the app
// (DefinitionActions, DefinitionAudit, DefinitionImplicitMCP). For when an
// input of the definition (the params, the spec, the bindings) changed and
// the definition could not be loaded with the new values: the state stored
// for the previous values may not hold. The next load which is persisted (a
// reload) stores it again
func (m *AppMetadata) ClearDefinitionState() {
	m.DefinitionActions = nil
	m.DefinitionAudit = nil
	m.DefinitionImplicitMCP = nil
}

// DefinitionAudit is the audit settings set by an app definition. A nil
// field is not set by the definition: the server config value applies
type DefinitionAudit struct {
	RedactUrl      *bool `json:"redact_url,omitempty"`
	SkipHttpEvents *bool `json:"skip_http_events,omitempty"`
}

type Audit struct {
	RedactUrl      bool `toml:"redact_url"`
	SkipHttpEvents bool `toml:"skip_http_events"`
}

type Container struct {
	// Health check related config
	HealthUrl                  string `toml:"health_url"`
	HealthAttemptsAfterStartup int    `toml:"health_attempts_after_startup"`
	HealthTimeoutSecs          int    `toml:"health_timeout_secs"`
	DeployProbePeriodSecs      int    `toml:"deploy_probe_period_secs"`
	DeployHealthAttempts       int    `toml:"deploy_health_attempts"`
	// Overrides Kubernetes progressDeadlineSeconds when >0. Keep 0 unless tests
	// or operators deliberately want failed rollouts to be declared earlier.
	DeployProgressDeadlineSecs int `toml:"deploy_progress_deadline_secs"`

	LogLinesToShow     int  `toml:"log_lines_to_show"`
	ShowLogsForFailure bool `toml:"show_logs_for_failure"`

	// RetainPreviousImages is the number of older app versions (below the
	// current one) whose generated images are kept on the container host
	// after a deploy; older images are removed. -1 keeps every image. Images
	// of the current version of each app copy (prod, stage) and of versions
	// newer than the current one are always kept. Docker/Podman only
	RetainPreviousImages int `toml:"retain_previous_images"`

	// BlueGreenDeploy (Docker/Podman) selects the deploy strategy of a new
	// version: "true" starts the new version's container beside the running
	// one and stops the previous version once the new one is healthy and
	// the deploy commits; "false" stops the previous version's containers
	// first, then starts the new version, holding requests while it starts
	// and restarting the previous version if the new one fails; "auto"
	// (the default) is "false" for apps with a persistent volume (a named
	// or unnamed volume of the app or a sidecar, which includes a sqlite
	// binding) and "true" otherwise, the rule Kubernetes applies. Ignored
	// on Kubernetes, where persistent-volume apps use the Recreate strategy
	// and stateless apps a rolling update. Bare TOML booleans are accepted
	BlueGreenDeploy BlueGreenDeployMode `toml:"blue_green_deploy"`

	// Idle shutdown related config
	IdleShutdownSecs       int  `toml:"idle_shutdown_secs"`
	IdleShutdownDevApps    bool `toml:"idle_shutdown_dev_apps"`
	IdleBytesHighWatermark int  `toml:"idle_bytes_high_watermark"`

	// Status check related config
	StatusCheckIntervalSecs int `toml:"status_check_interval_secs"`
	StatusHealthAttempts    int `toml:"status_health_attempts"`
}

// BlueGreenDeployMode is the Container.BlueGreenDeploy value: "auto",
// "true" or "false". It decodes from a TOML string or a bare boolean
type BlueGreenDeployMode string

const (
	BlueGreenDeployAuto  BlueGreenDeployMode = "auto"
	BlueGreenDeployTrue  BlueGreenDeployMode = "true"
	BlueGreenDeployFalse BlueGreenDeployMode = "false"
)

// UnmarshalTOML accepts "auto", "true", "false" (case insensitive) and the
// booleans true and false
func (m *BlueGreenDeployMode) UnmarshalTOML(value any) error {
	switch v := value.(type) {
	case bool:
		if v {
			*m = BlueGreenDeployTrue
		} else {
			*m = BlueGreenDeployFalse
		}
		return nil
	case string:
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "auto", "":
			*m = BlueGreenDeployAuto
		case "true":
			*m = BlueGreenDeployTrue
		case "false":
			*m = BlueGreenDeployFalse
		default:
			return fmt.Errorf("invalid blue_green_deploy value %q, expected auto, true or false", v)
		}
		return nil
	default:
		return fmt.Errorf("invalid blue_green_deploy value %v, expected auto, true or false", value)
	}
}

// MarshalText encodes the mode as its string, for TOML and JSON encoders
func (m BlueGreenDeployMode) MarshalText() ([]byte, error) {
	if m == "" {
		return []byte(BlueGreenDeployAuto), nil
	}
	return []byte(m), nil
}

// Kubernetes related settings in the App Config
type Kubernetes struct {
	DefaultVolumeSize   string `toml:"default_volume_size"`
	ScalingThresholdCPU int32  `toml:"scaling_threshold_cpu"` // CPU utilization threshold for HPA scaling
}

type Proxy struct {
	// Proxy related config
	MaxIdleConns        int  `toml:"max_idle_conns"`
	IdleConnTimeoutSecs int  `toml:"idle_conn_timeout_secs"`
	DisableCompression  bool `toml:"disable_compression"`
	RewriteLocation     bool `toml:"rewrite_location"`
}

type PluginContext struct {
	Logger    *Logger
	AppId     AppId
	StoreInfo *starlark_type.StoreInfo
	Config    PluginSettings
	AppConfig AppConfig
	AppPath   string
}

// HttpConfig is the configuration for the HTTP server
type HttpConfig struct {
	Host            string `toml:"host"`
	Port            int    `toml:"port"`
	RedirectToHttps bool   `toml:"redirect_to_https"`
}

// HttpsConfig is the configuration for the HTTPs server
type HttpsConfig struct {
	Host                string   `toml:"host"`
	Port                int      `toml:"port"`
	EnableCertLookup    bool     `toml:"enable_cert_lookup"`
	MkcertPath          string   `toml:"mkcert_path"`
	MkcertDomains       []string `toml:"mkcert_domains"`
	ServiceEmail        string   `toml:"service_email"`
	UseStaging          bool     `toml:"use_staging"`
	ACMECAUrl           string   `toml:"acme_ca_url"`
	ACMECACert          string   `toml:"acme_ca_cert"`
	ACMEEABKeyId        string   `toml:"acme_eab_key_id"`
	ACMEEABMacKey       string   `toml:"acme_eab_mac_key"`
	EnableHTTPChallenge bool     `toml:"enable_http_challenge"`
	CertLocation        string   `toml:"cert_location"`
	DisableClientCerts  bool     `toml:"disable_client_certs"`

	// ACMEKeyType is the key type for certificates obtained through ACME:
	// p384 (default), p256 (the default of earlier versions), rsa4096 or
	// rsa2048
	ACMEKeyType string `toml:"acme_key_type"`
	// StrictKeyExchange limits the TLS key exchanges to the ML-KEM hybrids,
	// ML-KEM, P-384 and P-521. Clients which support only X25519 or P-256
	// fail the handshake. The default (false) accepts those clients
	StrictKeyExchange bool `toml:"strict_key_exchange"`
	// NoSNIDefaultCert applies when ACME is enabled: a TLS handshake without
	// a server name (SNI) is served the default cert from the cert location
	// (default true). When false, such handshakes are refused
	NoSNIDefaultCert bool `toml:"no_sni_default_cert"`

	// DNSChallengeScript is the absolute path of a program which creates and
	// deletes the TXT record of the ACME DNS-01 challenge. When set (with
	// ACME enabled), DNS-01 is the only challenge used. The program is run
	// as "<script> present|cleanup <fqdn> <value>". Static config only
	DNSChallengeScript string `toml:"dns_challenge_script"`
	// DNSChallengeDomains are the names (wildcards allowed) for which certs
	// are obtained at server start and kept renewed, one cert for each
	DNSChallengeDomains []string `toml:"dns_challenge_domains"`
	// DNSChallengeEnv are the env variables passed to the script, the values
	// can be secret templates. The script does not get the server env
	DNSChallengeEnv map[string]string `toml:"dns_challenge_env"`
	// DNSChallengeOnDemand obtains a cert in the background for a served
	// domain which is not covered by DNSChallengeDomains, on its first use
	DNSChallengeOnDemand bool `toml:"dns_challenge_on_demand"`
	// DNSChallengeLogOutput logs the output of the script. Off by default:
	// a failing script can print its credentials
	DNSChallengeLogOutput bool `toml:"dns_challenge_log_output"`
	// DNSChallengeOverrideDomain is the record the TXT value is written to
	// in place of _acme-challenge.<domain>, for a CNAME delegated challenge
	DNSChallengeOverrideDomain string `toml:"dns_challenge_override_domain"`
	// DNSChallengeScriptTimeout is the max run time of the script (duration)
	DNSChallengeScriptTimeout string `toml:"dns_challenge_script_timeout"`
	// DNSPropagationTimeout is how long to wait for the TXT record to be
	// visible (duration), "-1" skips the check
	DNSPropagationTimeout string `toml:"dns_propagation_timeout"`
	// DNSPropagationDelay is the wait before the propagation check starts
	DNSPropagationDelay string `toml:"dns_propagation_delay"`
	// DNSResolvers are the DNS resolvers (host or host:port) for the zone
	// lookup and the propagation check, the system resolvers if empty
	DNSResolvers []string `toml:"dns_resolvers"`
}

// SecurityConfig is the security related configuration
type SecurityConfig struct {
	AdminPasswordBcrypt string `toml:"admin_password_bcrypt"`
	AppDefaultAuthType  string `toml:"app_default_auth_type"`
	AuthRequired        bool   `toml:"auth_required"`
	SessionMaxAge       int    `toml:"session_max_age"`
	SessionHttpsOnly    bool   `toml:"session_https_only"`

	// SessionAbsoluteMaxAge caps the total lifetime of a login session in
	// seconds, counted from the login. session_max_age is an idle timeout
	// (sessions in use are renewed); this bounds how long renewals can keep a
	// session alive. 0 disables the cap. Read at startup
	SessionAbsoluteMaxAge int `toml:"session_absolute_max_age"`

	// DisableLoginForm reverts the system/builtin auth types to the plain
	// HTTP Basic challenge for browsers too, disabling the HTML login page.
	// Off by default (browsers get the login page)
	DisableLoginForm bool `toml:"disable_login_form"`
	// LoginStartRateLimit is the number of login handshakes (form login,
	// OAuth/OIDC, SAML) a client IP may start per minute; 0 disables the limit
	LoginStartRateLimit int `toml:"login_start_rate_limit"`
	// LoginFailureRateLimit is the number of failed password checks (admin
	// password or builtin user, over HTTP Basic, the login form and the OAuth
	// authorization server) a client IP may incur per minute before further
	// password checks from that IP are refused for the rest of the minute;
	// 0 disables the limit
	LoginFailureRateLimit int `toml:"login_failure_rate_limit"`

	// AuthCallbackDomain is the domain that serves the system/builtin login
	// page and the login/consent pages of the OAuth authorization server
	// (remote CLI and MCP clients). No apps can be created on it, so app
	// JavaScript is never same-origin with the credential form or the
	// consent step. A value ending in "." is a prefix combined with
	// system.default_domain (default "auth." -> auth.<default_domain>); a
	// value without a trailing "." is used as a full domain.
	// DisableLoginForm turns off only the system/builtin page; the
	// federated (OAuth/OIDC, SAML) logins of the remote API are refused
	// when no auth callback domain resolves (or, with a plain http
	// api.external_url, when the domain is not a *.localhost name)
	AuthCallbackDomain string `toml:"auth_callback_domain"`
	// SSOAllowPrivateHosts permits the OIDC discovery document, JWKS, token
	// and userinfo endpoints and the SAML IdP metadata url to be on
	// private, loopback or link-local addresses (an IdP on the same network,
	// or a local one in development). Off by default: [auth.*] and [saml.*]
	// entries can be set dynamically by config:update holders, and the
	// server must not be steered into fetching internal services for them.
	// Static config only
	SSOAllowPrivateHosts bool     `toml:"sso_allow_private_hosts"`
	TrustedProxies       []string `toml:"trusted_proxies"`
	CallbackUrl          string   `toml:"callback_url"`
	DefaultGitAuth       string   `toml:"default_git_auth"`
	// GitAuthAllowedDomains lists the git hosts the [git_auth.*] credentials
	// can be sent to: host names (github.com), subdomain wildcards
	// (*.example.com) or either with a port (git.example.com:8443, without
	// a port only the default port of the protocol matches). Empty allows
	// every host. With a list, a named git auth for another host is refused
	// and default_git_auth is not used for it (the source is fetched without
	// credentials). Static config only: git_auth entries can be set
	// dynamically by config:update holders, who must not be able to widen
	// where the stored credentials go
	GitAuthAllowedDomains    []string          `toml:"git_auth_allowed_domains"`
	StageEnableWriteAccess   bool              `toml:"stage_enable_write_access"`
	PreviewEnableWriteAccess bool              `toml:"preview_enable_write_access"`
	AllowedContainerArgs     map[string]string `toml:"allowed_container_args"` // the container args that are allowed to be used in the app config
	AllowedMounts            []string          `toml:"allowed_mounts"`         // the volume mounts paths that are allowed to be used in the app config
	// AllowedSidecarImages bounds the foreign images operator-set sidecars
	// (app create --sidecar, app update sidecars, apps.star sidecars) may
	// run: exact references or regex: entries. Empty allows any image. App
	// definition sidecars are bounded by the app's approved container.in
	// sidecar permission instead
	AllowedSidecarImages []string `toml:"allowed_sidecar_images"`
	// AllowedJobImages bounds the foreign images jobs may run, from the app
	// definition and from metadata alike: "*" (the default) allows every
	// image, other entries are exact references or regex: entries
	AllowedJobImages []string `toml:"allowed_job_images"`
	// AllowedExecCommands bounds the host executables the exec plugin may run,
	// in addition to the per-app approval of the command: "*" allows any,
	// other entries are bare names (PATH lookup), absolute paths or absolute
	// globs (doublestar), and a "!" prefix excludes. An exact entry matches
	// the resolved file under the entry's own name (so one command of a
	// multi-call binary does not admit the others), a glob the resolved
	// path. Empty allows none. The OpenRun binary itself is always refused
	AllowedExecCommands []string `toml:"allowed_exec_commands"`
	// AllowedExecEnv bounds the environment variables an app may pass to a
	// host command through the exec plugin: names or name patterns ("*",
	// "MYAPP_*"), with a "!" prefix excluding. Empty allows none: a call
	// passing an unlisted variable is refused. Variables such as LD_PRELOAD,
	// BASH_FUNC_* and GIT_SSH_COMMAND make an allowed program run other code
	AllowedExecEnv []string `toml:"allowed_exec_env"`

	// UnsafeAgentWithoutSandbox runs app builder agents as plain host
	// processes instead of container sandboxes. The sandbox is the safety
	// boundary for auto-approved agent tool calls, so this is not
	// recommended; dev-only escape hatch (e.g. codex using the host login
	// instead of an API key)
	UnsafeAgentWithoutSandbox bool `toml:"unsafe_agent_without_sandbox"`

	// UnsafeEnableTestUrlRbac allows _cl_perm= and _cl_role= URL path directives on
	// dev mode apps with none auth, simulating RBAC permissions/roles for
	// testing. Off by default.
	UnsafeEnableTestUrlRbac bool `toml:"unsafe_enable_testurl_rbac"`

	// UnsafeAllowSystemPluginsAnon allows anonymous (unauthenticated) callers to
	// invoke the privileged system plugins (openrun_admin, build). By default
	// these plugins require an authenticated user regardless of RBAC status, so
	// a console app accidentally served with none auth cannot perform admin or
	// builder operations. The read-only openrun plugin is never gated. Enabling
	// this is dev-only (e.g. the console running with none auth).
	UnsafeAllowSystemPluginsAnon bool `toml:"unsafe_allow_system_plugins_anon"`

	// UnsafeDisableRBAC turns off ALL RBAC enforcement. RBAC is on by
	// default with no dynamic disable; this static flag is the dev/test
	// escape hatch. Like every unsafe_ field it cannot be set through the
	// dynamic config API, and it excludes the remote API surfaces
	// (an enabled api.rest / api.mcp surface requires enforcement)
	UnsafeDisableRBAC bool `toml:"unsafe_disable_rbac"`

	// UnsafeEnableRemoteDiskRead lets remote callers (the REST and MCP
	// management surfaces, the console's in-process plugins) name paths on
	// the server's disk as app sources, apply/sync files and pretty-print
	// input. Off by default: those paths are accepted over the unix domain
	// socket only, since any readable file of the server user could
	// otherwise be fetched through an app created from it. Static config
	// only, like every unsafe_ field
	UnsafeEnableRemoteDiskRead bool `toml:"unsafe_enable_remote_disk_read"`

	// RemoteDiskReadPaths are the server disk directories remote callers may
	// name paths under (app sources, apply/sync files) with
	// UnsafeEnableRemoteDiskRead off. The default is the server's own
	// publish and checkout area, $OPENRUN_HOME/app_src (builder local
	// publishes, dev mode git checkouts). Entries are env expanded like
	// AllowedMounts; symlinks are resolved before the containment check.
	// Static config only: a config:update holder must not be able to widen
	// what the remote API can read
	RemoteDiskReadPaths []string `toml:"remote_disk_read_paths"`
}

// MetadataConfig is the configuration for the Metadata persistence layer
type MetadataConfig struct {
	DBConnection        string `toml:"db_connection"`
	AutoUpgrade         bool   `toml:"auto_upgrade"`
	AuditDBConnection   string `toml:"audit_db_connection"`
	IgnoreHigherVersion bool   `toml:"ignore_higher_version"` // If true, ignore higher version of the metadata schema
	FileCacheConnection string `toml:"file_cache_connection"` // The connection string for the file cache database

	// LitestreamConfig names the [litestream.<name>] entry used to replicate the
	// server's own sqlite databases (metadata and audit; the file cache is a
	// rebuildable cache and is not replicated). Empty disables metadata
	// replication. Only applies when the metadata DB is sqlite.
	LitestreamConfig string `toml:"litestream_config"`

	// ConfigHistoryVersions is the number of dynamic config snapshots retained
	// in the config_history table. Every config change appends a snapshot
	ConfigHistoryVersions int `toml:"config_history_versions"`

	// SQLite self-maintenance settings, applied to the server's sqlite
	// databases (metadata, audit, file cache). App data stores use the
	// built-in defaults.
	SQLiteJournalSizeLimit        int64 `toml:"sqlite_journal_size_limit"`        // WAL size in bytes the file is truncated back to on checkpoint, <=0 for no limit
	SQLiteMaintenanceIntervalSecs int   `toml:"sqlite_maintenance_interval_secs"` // background checkpoint/vacuum period, <=0 disables the maintenance loop
	SQLiteTruncateCheckpointEvery int   `toml:"sqlite_truncate_checkpoint_every"` // maintenance passes between truncate checkpoints, <=0 disables truncate checkpoints
	SQLiteVacuumPages             int   `toml:"sqlite_vacuum_pages"`              // max free pages returned to the OS per maintenance pass, <=0 disables incremental vacuum
}

// LitestreamConfig is one named litestream configuration ([litestream.<name>]
// in the server config). Metadata replication references a config by name via
// metadata.litestream_config; each sqlite service references one via its
// litestream_config service config key. The credential values go through the
// secret providers (e.g. "env:LITESTREAM_KEY_ID"), resolved at use time.
type LitestreamConfig struct {
	// Type is the litestream replica type: "s3" (default) or "file". The file
	// type replicates to a local directory (Path) and needs no credentials;
	// it is intended for tests and simple local-disk backup setups.
	Type string `toml:"type"`

	Endpoint string `toml:"endpoint"` // S3-compatible endpoint URL; empty for AWS S3
	// ContainerEndpoint is the endpoint URL as seen from inside app
	// containers/pods, when it differs from Endpoint (e.g. a host-local S3
	// endpoint that pods reach through a different address). Used for the
	// litestream sidecar config and restore URLs; the server keeps using
	// Endpoint. When empty, a localhost Endpoint is rewritten automatically
	// for docker/podman (host.docker.internal); kubernetes has no automatic
	// rewrite, so cluster setups with a host-local endpoint must set this.
	ContainerEndpoint string `toml:"container_endpoint"`
	Bucket            string `toml:"bucket"`
	Region            string `toml:"region"`
	PathPrefix        string `toml:"path_prefix"`       // replica key prefix inside the bucket
	Path              string `toml:"path"`              // file replica type: the local directory
	AccessKeyId       string `toml:"access_key_id"`     // secret reference or raw value
	SecretAccessKey   string `toml:"secret_access_key"` // secret reference or raw value
	ForcePathStyle    bool   `toml:"force_path_style"`  // required by most S3-compatibles (Garage, MinIO)
	// SignAcceptEncoding controls whether the Accept-Encoding header is part
	// of the request signature (default true). Some S3-compatible services
	// (Garage, services behind proxies that rewrite the header) alter the
	// header in transit and then reject the signature; set false for those.
	// Google Cloud Storage endpoints (*.googleapis.com) are detected and
	// excluded automatically. Pointer so unset differs from an explicit false.
	SignAcceptEncoding *bool `toml:"sign_accept_encoding"`

	SyncInterval     string `toml:"sync_interval"`     // litestream replica sync interval, default 1s
	Retention        string `toml:"retention"`         // replica retention, e.g. 72h
	SnapshotInterval string `toml:"snapshot_interval"` // snapshot interval; lower means faster restores

	// Checkpoint tuning, passed through to litestream's db settings. Defaults
	// (1m / 1000 pages / ~500MB) suit typical apps; long-running-read workloads
	// should set truncate_page_n = 0 to avoid blocking TRUNCATE checkpoints.
	CheckpointInterval     string `toml:"checkpoint_interval"`
	MinCheckpointPageCount int    `toml:"min_checkpoint_page_count"`
	TruncatePageN          *int   `toml:"truncate_page_n"` // pointer so an explicit 0 (disable) differs from unset; see system.LitestreamTruncatePageN

	// SidecarImage is the litestream image used for app restore/replicate
	// containers. Pinned per config: the 0.5 LTX replica format ties restore
	// compatibility to the bucket contents.
	SidecarImage string `toml:"sidecar_image"`

	StorageClass string `toml:"storage_class"`  // optional S3 storage class, e.g. STANDARD_IA
	SseKmsKeyId  string `toml:"sse_kms_key_id"` // optional S3 server-side encryption key
}

// SignsAcceptEncoding reports the effective sign_accept_encoding setting
// (true when unset).
func (c LitestreamConfig) SignsAcceptEncoding() bool {
	return c.SignAcceptEncoding == nil || *c.SignAcceptEncoding
}

// LogConfig is the configuration for the Logger
type LogConfig struct {
	Level         string `toml:"level"`
	MaxBackups    int    `toml:"max_backups"`
	MaxSizeMB     int    `toml:"max_size_mb"`
	Console       bool   `toml:"console"`
	File          bool   `toml:"file"`
	AccessLogging bool   `toml:"access_logging"`
	// LitestreamLogLevel is the level for litestream replication logs, both
	// the embedded metadata replication (written to the openrun logs) and
	// the app sidecar containers (their own container logs). Independent of
	// Level; empty = DefaultLitestreamLogLevel (WARN).
	LitestreamLogLevel string `toml:"litestream_log_level"`
}

// TelemetryConfig is the OpenTelemetry configuration.
type TelemetryConfig struct {
	Enabled     bool              `toml:"enabled"`
	ServiceName string            `toml:"service_name"`
	Environment string            `toml:"environment"`
	Endpoint    string            `toml:"endpoint"`
	Headers     map[string]string `toml:"headers"`
	Traces      bool              `toml:"traces"`
	Metrics     bool              `toml:"metrics"`
	// PluginSpans, when true, creates a span around each Starlark plugin
	// invocation. Off by default because data-heavy apps may issue many
	// plugin calls per request.
	PluginSpans bool `toml:"plugin_spans"`
}

const (
	TailwindVersionLegacy  = 3
	TailwindVersionCurrent = 4
	TailwindVersionDefault = TailwindVersionCurrent
	TailwindVersionMin     = TailwindVersionLegacy
)

// BindingsConfig configures out-of-process binding providers.
type BindingsConfig struct {
	// CacheDir is the node-local directory where installed provider
	// executables are materialized from the metadata database.
	CacheDir string `toml:"cache_dir"`
	// ReleaseURLTemplate is the source url used by provider install when no
	// source url is given. {provider}, {version}, {os} and {arch} are
	// replaced. Point this at a mirror for restricted networks.
	ReleaseURLTemplate string `toml:"release_url_template"`
	// Install declares providers (name = version, or name =
	// "version@sha256:HEX[,HEX...]" to pin accepted binary digests; list one
	// per platform for mixed-architecture deployments) installed automatically at server
	// startup from ReleaseURLTemplate. This is the declarative alternative to
	// `openrun provider install`, for deployments managed through config
	// (Kubernetes/Helm); providers listed here cannot be modified with the
	// provider CLI. Removing an entry does not uninstall the provider: it
	// stays installed and becomes manageable with the provider CLI.
	Install map[string]string `toml:"install"`
	// UnsafeAllowHTTP allows plain http:// provider source urls. Downloads over
	// http can be tampered with in transit; enable only for isolated dev setups.
	UnsafeAllowHTTP bool `toml:"unsafe_allow_http"`
	// PreinstalledDir is a directory of pre-placed provider executables
	// (openrun-binding-<name>), discovered and registered at startup without
	// database registration or downloads. Used by the Kubernetes OCI image
	// distribution path, where init containers copy provider binaries from
	// per-provider images into a shared volume; integrity comes from the image
	// digests that placed the files (the sha256 computed at discovery is still
	// verified on every launch).
	PreinstalledDir string `toml:"preinstalled_dir"`
	// DisableInstall disables the imperative `openrun provider
	// install/uninstall` API/CLI on this server; providers come only from the
	// Install config or PreinstalledDir. For declaratively managed
	// (Kubernetes/Helm) deployments.
	DisableInstall bool `toml:"disable_install"`
	// DevProviders registers a provider executable directly from a local path,
	// bypassing database registration and checksum verification. Development
	// use only; keys are provider names.
	DevProviders map[string]DevProviderConfig `toml:"dev_providers"`
}

// DevProviderConfig is one [bindings.dev_providers.<name>] entry.
type DevProviderConfig struct {
	Path string `toml:"path"` // path to the provider executable
}

// PluginProvidersConfig configures out-of-process Starlark plugin providers
// (modules loaded by apps with the .ex suffix). It mirrors BindingsConfig:
// installed providers are registered in the metadata database (installed with
// `openrun provider install plugin/<name>` or declared in
// [plugin_providers.install]) and materialized into the local cache dir.
type PluginProvidersConfig struct {
	// CacheDir is the node-local directory where installed provider
	// executables are materialized from the metadata database.
	CacheDir string `toml:"cache_dir"`
	// ReleaseURLTemplate is the source url used by provider install when no
	// source url is given. {provider}, {version}, {os} and {arch} are
	// replaced. Point this at a mirror for restricted networks.
	ReleaseURLTemplate string `toml:"release_url_template"`
	// Install declares providers (name = version, or name =
	// "version@sha256:HEX[,HEX...]" to pin accepted binary digests) installed
	// automatically at server startup from ReleaseURLTemplate. Providers
	// listed here cannot be modified with the provider CLI.
	Install map[string]string `toml:"install"`
	// UnsafeAllowHTTP allows plain http:// provider source urls. Downloads
	// over http can be tampered with in transit; enable only for isolated dev
	// setups.
	UnsafeAllowHTTP bool `toml:"unsafe_allow_http"`
	// PreinstalledDir is a directory of pre-placed provider executables
	// (openrun-plugin-<name>), discovered and registered at startup without
	// database registration or downloads. Used by the Kubernetes OCI image
	// distribution path, where init containers copy provider binaries from
	// per-provider images into a shared volume; integrity comes from the
	// image digests that placed the files (the sha256 computed at discovery
	// is still verified on every launch).
	PreinstalledDir string `toml:"preinstalled_dir"`
	// DisableInstall disables the imperative `openrun provider
	// install/uninstall` API/CLI for plugin providers on this server.
	DisableInstall bool `toml:"disable_install"`
	// DevProviders registers a plugin provider executable directly from a
	// local path, bypassing checksum verification and database registration.
	// Development use only; keys are provider names.
	DevProviders map[string]DevProviderConfig `toml:"dev_providers"`
}

// SystemConfig is the system level configuration
type SystemConfig struct {
	TailwindCSSCommand                  string   `toml:"tailwindcss_command"`
	TailwindVersion                     int      `toml:"tailwind_version"`
	DaisyUIURL                          string   `toml:"daisyui_url"`       // url for the prebundled daisyui plugin, used with tailwind_version 4
	DaisyUIThemeURL                     string   `toml:"daisyui_theme_url"` // url for the prebundled daisyui theme plugin, used for custom themes
	FileWatcherDebounceMillis           int      `toml:"file_watcher_debounce_millis"`
	WatchIgnorePatterns                 []string `toml:"watch_ignore_patterns"`
	NodePath                            string   `toml:"node_path"`
	ContainerCommand                    string   `toml:"container_command"`
	StaleContainerCleanupIntervalMins   int      `toml:"stale_container_cleanup_interval_mins"` // Interval for stale OpenRun container cleanup. Set <=0 to disable.
	ContainerBuilder                    string   `toml:"container_builder"`
	DefaultDomain                       string   `toml:"default_domain"`
	RootServeListApps                   string   `toml:"root_serve_list_apps"`
	EnableCompression                   bool     `toml:"enable_compression"`
	HttpEventRetentionDays              int      `toml:"http_event_retention_days"`
	NonHttpEventRetentionDays           int      `toml:"non_http_event_retention_days"`
	AllowedEnv                          []string `toml:"allowed_env"`                             // List of environment variables that are allowed to be used in the node config
	DefaultScheduleMins                 int      `toml:"default_schedule_mins"`                   // Default schedule time in minutes for scheduled sync
	MaxSyncFailureCount                 int      `toml:"max_sync_failure_count"`                  // Max failure count for sync jobs
	MaxConcurrentBuilds                 int      `toml:"max_concurrent_builds"`                   // Max concurrent container builds
	MaxBuildWaitSecs                    int      `toml:"max_build_wait_secs"`                     // Max wait time for a build lock
	EarlyHints                          bool     `toml:"early_hints"`                             // enable early hints for HTML responses
	LeaderElectionLeaseSecs             int      `toml:"leader_election_lease_secs"`              // The lease time for the leader election
	LeaderElectionHeartbeatIntervalSecs int      `toml:"leader_election_heartbeat_interval_secs"` // The interval for the leader election heartbeat
	FileWorkers                         int      `toml:"file_workers"`                            // number of parallel workers for file compression during app version creation
	MemoryHighWaterBytes                int64    `toml:"memory_high_water_bytes"`                 // memory in use over which running Starlark handlers are canceled; 0 derives it from the Go memory limit (GOMEMLIMIT), none set disables the check
	ListAppsTitle                       string   `toml:"list_apps_title"`                         // the title of the list apps page
	ShowHostedWith                      bool     `toml:"show_hosted_with"`                        // whether to show "Hosted with OpenRun" in the list apps page
	FallbackUnknownDomains              bool     `toml:"fallback_unknown_domains"`                // whether to fallback to default domain for unknown domains
	ForwardAuthTimeoutSecs              int      `toml:"forward_auth_timeout_secs"`               // timeout in seconds for forward auth requests. Defaults to 30 seconds.
	BuilderAuthToken                    string   `toml:"builder_auth_token"`                      // the token for the builder auth
	GitCheckoutCacheEntries             int      `toml:"git_checkout_cache_entries"`              // number of immutable git checkouts reused across operations; 0 disables the cache
	GitRemoteCheckIntervalSecs          int      `toml:"git_remote_check_interval_secs"`          // reuse a checked branch head for this many seconds; 0 checks every operation
	GitOperationTimeoutSecs             int      `toml:"git_operation_timeout_secs"`              // timeout for each remote git operation; <=0 disables the timeout
	// StageAt is the default staging mode for new prod apps. "domain_suffix" puts the stage
	// label after the app label (app.stage.example.com), "domain" prepends it
	// (stage.app.example.com), "path" stages at path level, and any other value is treated
	// as the staging domain. Defaults to "domain_suffix".
	StageAt string `toml:"stage_at"`
	// DefaultStageDomain is the stage label used by the "domain_suffix" and "domain" modes
	DefaultStageDomain string `toml:"default_stage_domain"`
}

type RegistryConfig struct {
	URL            string `toml:"url"`
	Project        string `toml:"project"`
	Type           string `toml:"type"` // "", "ecr"
	Username       string `toml:"username"`
	Password       string `toml:"password"`
	PasswordFile   string `toml:"password_file"`
	CAFile         string `toml:"ca_file"`
	ClientCertFile string `toml:"client_cert_file"`
	ClientKeyFile  string `toml:"client_key_file"`
	Insecure       bool   `toml:"insecure"`
	AWSRegion      string `toml:"aws_region"`
}

type KubernetesConfig struct {
	Namespace   string `toml:"namespace"`
	UseNodePort bool   `toml:"use_node_port"` // Use NodePort mode instead of default ClusterIP mode
	// Can be used with k3s for single node cluster where the OpenRun server is not running as a pod
}

type BuilderConfig struct {
	Mode            string `toml:"mode"` // "auto", "kaniko", "command", "delegate:<url>", "delegate_server"
	KanikoImage     string `toml:"kaniko_image"`
	KanikoCache     bool   `toml:"kaniko_cache"`      // enable kaniko layer caching in the registry
	KanikoCacheRepo string `toml:"kaniko_cache_repo"` // cache repo, defaults to <registry_url>[/<project>]/kaniko-cache
}

// GitAuth is a github auth config entry
type GitAuthEntry struct {
	UserID      string `toml:"user_id"`       // the user id of the user, defaults to "git" https://github.com/src-d/go-git/issues/637
	KeyFilePath string `toml:"key_file_path"` // the path to the private key file
	PrivateKey  string `toml:"private_key"`   // the private key contents (PEM), used instead of key_file_path; supports {{secret}} references
	Password    string `toml:"password"`      // the password for the private key file
}

// AuthConfig is the configuration for the Authentication provider
type AuthConfig struct {
	Key          string   `toml:"key"`           // the client id
	Secret       string   `toml:"secret"`        // the client secret
	OrgUrl       string   `toml:"org_url"`       // the org url, used for Okta
	Domain       string   `toml:"domain"`        // the domain, used for Auth0
	DiscoveryUrl string   `toml:"discovery_url"` // the discovery url, used for OIDC
	HostedDomain string   `toml:"hosted_domain"` // the hosted domain, used for Google
	Scopes       []string `toml:"scopes"`        // oauth scopes
	// TrustUnverifiedEmail (oidc only) makes the ID token's email the user
	// identity when the IdP sends no email_verified (or xms_edov) claim at
	// all, for a single-tenant IdP whose admins own the email attribute
	// (Microsoft Entra ID never sends email_verified). An explicit false
	// still drops the email, and an address that only appears in, or
	// differs in, the userinfo response is never trusted
	TrustUnverifiedEmail bool `toml:"trust_unverified_email"`
	// IgnoreEmailVerifiedFalse (oidc only) extends TrustUnverifiedEmail to
	// an IdP that sends email_verified false for every user, whatever the
	// user's real state (Okta, for apps from the Okta Integration Network):
	// the false is read as no claim and the ID token's email is the user
	// identity. A malformed claim and an xms_edov false still drop the
	// email, as does an address that only appears in, or differs in, the
	// userinfo response
	IgnoreEmailVerifiedFalse bool `toml:"ignore_email_verified_false"`
	// EmailClaim (oidc only) names the ID token claim the user's email
	// identity is taken from, in place of the email claim, for an IdP which
	// sends no email claim for some users (Microsoft Entra ID, for a user
	// with an empty mail attribute: "upn"). When set it is always used, the
	// email claim and email_verified are not consulted. A guest (#EXT#)
	// principal name and a value which is not an address give no email, and
	// an xms_edov false still drops it. For a single-tenant IdP whose
	// admins own the attribute
	EmailClaim string `toml:"email_claim"`
	// ClientAuth (oidc only) is how the provider authenticates to the IdP's
	// token endpoint: "client_secret" (default, the Secret), "private_key_jwt"
	// (an assertion signed with PrivateKeyFile, RFC 7523) or
	// "client_assertion" (a federated token read from ClientAssertionFile).
	// With the last two no Secret is set
	ClientAuth string `toml:"client_auth"`
	// PrivateKeyFile is the PEM private key (RSA or EC, not encrypted) which
	// signs the private_key_jwt assertions. Static config only
	PrivateKeyFile string `toml:"private_key_file"`
	// KeyId is the kid header of the private_key_jwt assertions, the id the
	// IdP knows the public key by
	KeyId string `toml:"key_id"`
	// CertificateFile is the PEM certificate of the PrivateKeyFile key. Its
	// SHA-256 thumbprint is sent as the x5t#S256 header, which is how
	// Microsoft Entra ID selects the certificate. Static config only
	CertificateFile string `toml:"certificate_file"`
	// SigningAlg is the private_key_jwt signing algorithm: RS256 (default)
	// or PS256 for an RSA key. An EC key signs with its curve's algorithm
	SigningAlg string `toml:"signing_alg"`
	// ClientAssertionFile holds the JWT sent as the client assertion for
	// client_auth "client_assertion", read for every token request since
	// its issuer rotates it (a workload identity token). Static config only
	ClientAssertionFile string `toml:"client_assertion_file"`
	// CallbackUrl overrides security.callback_url for this provider only:
	// the origin (scheme://host[:port], no path) its login and callback
	// endpoints are served on and the redirect URI sent to the identity
	// provider is built from. Its host is served and gets a certificate
	// like the server-wide one. Empty uses security.callback_url
	CallbackUrl string `toml:"callback_url"`
	// IdpRedirectUrl is the redirect URI sent to the identity provider (in
	// the authorize and the token request) in place of the provider's own
	// callback endpoint, for a sign-in relay in front of several servers
	// which share one identity provider app: the relay forwards the
	// browser, with the query unchanged, to the callback endpoint of this
	// server (still served on the callback_url origin). A full https url
	// (http for a loopback host), without a query, fragment or
	// credentials. This server does not serve its host. Empty sends the
	// callback endpoint, as before
	IdpRedirectUrl string `toml:"idp_redirect_url"`
	// StatePrefix is put in front of the state parameter of this provider's
	// logins, so a sign-in relay (see IdpRedirectUrl) can tell from the
	// state which server and provider a callback belongs to. Letters,
	// digits, ".", "_" and "-", ending with "." (which the rest of the
	// state never contains), at most 64 characters. It is a routing key
	// only and not a secret: a callback whose state does not carry it is
	// refused like an unknown state. Empty adds nothing
	StatePrefix string `toml:"state_prefix"`
	// LogoutPrompt is the prompt parameter sent to the identity provider for
	// the first login after a sign-out in the same browser: "login",
	// "select_account" or "none" (send nothing, the login may complete
	// without a screen). Empty uses the default of the provider type
	LogoutPrompt string `toml:"logout_prompt"`
}

// BuiltinAuthEntry is one [builtin_auth.<username>] entry of openrun.toml.
// DEPRECATED: builtin users are rows of the builtin_users table, managed with
// `openrun user`. Static entries are imported into the table at startup when
// no user of that name exists (never updating an existing user) and are
// otherwise ignored; the section will be removed in a later release
type BuiltinAuthEntry struct {
	Password string   `toml:"password" json:"password"` // password hash (bcrypt or argon2id) of the user's password
	Groups   []string `toml:"groups" json:"groups"`     // groups the user belongs to, matched by RBAC group: references
}

type ForwardConfig struct {
	AuthUrl             string   `toml:"auth_url"`              // the auth url to send the GET request to
	ForwardHeaders      []string `toml:"forward_headers"`       // the headers to forward to the auth url. If empty, all headers are forwarded.
	CopyResponseHeaders []string `toml:"copy_response_headers"` // the headers to copy from the authserver response to app. Default is none
	// Headers are static headers sent on every auth request, for example a
	// shared secret identifying OpenRun to the auth server. Values can be
	// {{secret_from ...}} references. They are set after the client request
	// headers are copied, so a client can not override them
	Headers map[string]string `toml:"headers"`
}

// PermissionsConfig is the permissions configuration for the server. This overrides the permissions configured in the app metadata.
type PermissionsConfig struct {
	Allow []Permission `toml:"allow"` // the permissions that are allowed for all apps, without requiring explicit approval
	// Disallow blocks matching plugin calls for every app, even when the app's
	// approved permissions (or the allow list) would permit them. Matching uses
	// the same options as allow entries: an empty method matches every method
	// of the plugin, and arguments (exact or regex:) narrow the block to
	// matching calls
	Disallow []Permission `toml:"disallow"`
}

type ClientCertConfig struct {
	CACertFile string         `toml:"ca_cert_file"`
	RootCAs    *x509.CertPool `toml:"-"`
}

// ClientConfig is the configuration for the OpenRun Client
type ClientConfig struct {
	GlobalConfig
	Client ClientConfigStruct `toml:"client"`
}

// ClientConfigStruct is the configuration for the OpenRun Client
type ClientConfigStruct struct {
	SkipCertCheck bool `toml:"skip_cert_check"`
	// ApiKey is the bearer credential (openrun apikey create) for remote
	// servers; the OPENRUN_API_KEY environment variable takes precedence.
	// Not needed over the unix domain socket
	ApiKey        string `toml:"api_key"`
	DefaultFormat string `toml:"default_format"` // the default format for the CLI output
	// AsUser runs the management API call as this user id (the --as flag,
	// e.g. builtin:user1) with RBAC enforcement instead of as the trusted
	// administrator. Per invocation, not a config file setting
	AsUser string `toml:"-"`
}

// AppId is the identifier for an App
type AppId string

// AppPathDomain is a unique identifier for an app, consisting of the path and domain
type AppPathDomain struct {
	Path   string
	Domain string
}

// MainPath returns the prod app's path domain for a stage app path (the
// stage suffix stripped), the path domain itself otherwise. This is the path
// a user runs commands like approve on
func (a AppPathDomain) MainPath() AppPathDomain {
	return AppPathDomain{Path: strings.TrimSuffix(a.Path, STAGE_SUFFIX), Domain: a.Domain}
}

func (a AppPathDomain) String() string {
	if a.Domain == "" {
		return a.Path
	} else {
		return a.Domain + ":" + a.Path
	}
}

// AppInfo is the basic info for an app
type AppInfo struct {
	AppPathDomain
	Name            string
	Id              AppId
	IsDev           bool
	MainApp         AppId
	LinkedAppPath   string
	Auth            AppAuthnType
	SourceUrl       string
	Spec            AppSpec
	Version         int
	GitSha          string
	GitMessage      string
	Branch          string
	StarBase        string
	UpdateTime      time.Time
	RetainVersions  int
	AppliedSyncId   string
	CreatedBySyncId string // id of the sync entry which created this app, used by sync prune
	UserID          string // user who created the app, used for RBAC owner checks
	// MCP is the effective MCP config (EffectiveMCP): the stored document,
	// or the implicit actions endpoint of an app with actions. nil when the
	// app has no MCP endpoint
	MCP         *MCPConfig
	MCPImplicit bool // MCP is the implicit actions endpoint, not a stored document
	MCPDisabled bool // the stored document turns all MCP off (--mcp=disable)
	HasActions  bool // the app version defines actions (from the stored definitions)

	// RetainPreviousImages is the effective container.retain_previous_images
	// of the app (server config, overridden by the app metadata config)
	RetainPreviousImages int
	// ImageName is the generated image the current version was deployed
	// with (VersionMetadata.ImageName), empty when not recorded
	ImageName string
}

func CreateAppPathDomain(path, domain string) AppPathDomain {
	return AppPathDomain{
		Path:   path,
		Domain: domain,
	}
}

func CreateAppInfo(id AppId, name, path, domain string, isDev bool, mainApp AppId, linkedAppPath string,
	auth AppAuthnType, sourceUrl string, spec AppSpec,
	version int, gitSha, gitMessage, branch, starBase string, updatedAt time.Time, retainVersions int,
	appliedSyncId string, userId string) AppInfo {
	return AppInfo{
		AppPathDomain: AppPathDomain{
			Path:   path,
			Domain: domain,
		},
		Name:           name,
		Id:             id,
		IsDev:          isDev,
		MainApp:        mainApp,
		LinkedAppPath:  linkedAppPath,
		Auth:           auth,
		SourceUrl:      sourceUrl,
		Spec:           spec,
		Version:        version,
		GitSha:         gitSha,
		GitMessage:     gitMessage,
		Branch:         branch,
		StarBase:       starBase,
		UpdateTime:     updatedAt,
		RetainVersions: retainVersions,
		AppliedSyncId:  appliedSyncId,
		UserID:         userId,
	}
}

// Permission represents a permission granted to an app to run
// a plugin method with the given arguments
type Permission struct {
	Plugin    string   `json:"plugin" toml:"plugin"`
	Method    string   `json:"method" toml:"method"`
	Arguments []string `json:"arguments" toml:"arguments"`
	Permit    []string `json:"permit" toml:"permit"`                       // Custom RBAC permissions, any one of which allows the call.
	IsRead    *bool    `json:"is_read,omitempty" toml:"is_read,omitempty"` // Whether the call is a Read operation or Write operation.
	// nil value means go with the default as set in the plugin code
	Secrets [][]string `json:"secrets" toml:"secrets"` // The secrets that are allowed to be used in the call.
}

// SecretsString formats the permission's secret patterns for messages:
// entries of a pattern joined with "," and patterns with ";"
func (p Permission) SecretsString() string {
	parts := make([]string, 0, len(p.Secrets))
	for _, entry := range p.Secrets {
		parts = append(parts, strings.Join(entry, ","))
	}
	return strings.Join(parts, ";")
}

// Describe formats the permission as plugin.method with its arguments and
// secrets, for messages (not String, so %v output of the struct is unchanged)
func (p Permission) Describe() string {
	ret := p.Plugin + "." + p.Method
	if len(p.Arguments) > 0 {
		ret += " " + strings.Join(p.Arguments, ",")
	}
	if len(p.Secrets) > 0 {
		ret += " secrets=" + p.SecretsString()
	}
	return ret
}

// AppAuthnType is the app level authentication type
type AppAuthnType string

const (
	AppAuthnNone    AppAuthnType = "none"    // No auth
	AppAuthnDefault AppAuthnType = "default" // Use whatever auth is the default for the system
	AppAuthnSystem  AppAuthnType = "system"  // Use the system admin user
	AppAuthnBuiltin AppAuthnType = "builtin" // Builtin user/password auth against [builtin_auth.*] entries
)

type AppSpec string

const (
	StaticDiskSpec AppSpec = "static_disk"
)

// VersionMetadata contains the metadata for an app
type VersionMetadata struct {
	Version         int    `json:"version"`
	PreviousVersion int    `json:"previous_version"`
	GitBranch       string `json:"git_branch"`
	GitCommit       string `json:"git_commit"`
	GitMessage      string `json:"git_message"`
	// ImageDigest is the upstream image digest an image spec app resolved at
	// its last deploy; jobs run the app image at this digest, not at whatever
	// the tag points to later
	ImageDigest   string `json:"image_digest,omitempty,omitzero"`
	ApplyInfo     []byte `json:"apply_info"`
	AppliedSyncId string `json:"applied_sync_id"`

	// ImageName is the generated image (cli-<id>:<build hash>) the version
	// was last deployed with, recorded by the container handler at deploy;
	// empty for image spec apps and for versions deployed before it was
	// recorded. The superseded image cleanup keeps the images of retained
	// versions by this name
	ImageName string `json:"image_name,omitempty,omitzero"`
}

// AppEntry is the application configuration in the DB
type AppEntry struct {
	Id            AppId  `json:"id"`
	Path          string `json:"path"`
	Domain        string `json:"domain"`
	MainApp       AppId  `json:"main_app"`        // the id of the app that this app is linked to
	LinkedAppPath string `json:"linked_app_path"` // the path of the app that this app is linked to
	// for main app, points to the stage app. For stage app, points to the main app.
	// For preview apps, points to the base app. Not set for dev apps.
	SourceUrl  string      `json:"source_url"`
	IsDev      bool        `json:"is_dev"`
	UserID     string      `json:"user_id"`
	CreateTime *time.Time  `json:"create_time"`
	UpdateTime *time.Time  `json:"update_time"`
	Settings   AppSettings `json:"settings"` // settings are not version controlled
	Metadata   AppMetadata `json:"metadata"` // metadata is version controlled
}

// BasicInfo returns the app:read view of the entry: identity and status only
// (path, name, id, links, dev flag, owner, timestamps, auth type, version,
// sync id, builder flag). Everything app:read_detail gates - source url, git
// info, spec and spec files, config, params, container options, bindings,
// requested permissions and accounts, settings (including webhook tokens) -
// is zeroed. Used by the app get/list APIs for callers without app:read_detail
func (ae *AppEntry) BasicInfo() AppEntry {
	return AppEntry{
		Id:            ae.Id,
		Path:          ae.Path,
		Domain:        ae.Domain,
		MainApp:       ae.MainApp,
		LinkedAppPath: ae.LinkedAppPath,
		IsDev:         ae.IsDev,
		UserID:        ae.UserID,
		CreateTime:    ae.CreateTime,
		UpdateTime:    ae.UpdateTime,
		Metadata: AppMetadata{
			Name:             ae.Metadata.Name,
			VersionMetadata:  VersionMetadata{Version: ae.Metadata.VersionMetadata.Version},
			AuthnType:        ae.Metadata.AuthnType,
			AppliedSyncId:    ae.Metadata.AppliedSyncId,
			BuilderPublished: ae.Metadata.BuilderPublished,
		},
	}
}

func (ae *AppEntry) String() string {
	if ae.Domain == "" {
		return ae.Path
	} else {
		return ae.Domain + ":" + ae.Path
	}
}

func (ae *AppEntry) AppPathDomain() AppPathDomain {
	return AppPathDomain{
		Path:   ae.Path,
		Domain: ae.Domain,
	}
}

// AppMetadata contains the configuration for an app. App configurations are version controlled.
type AppMetadata struct {
	Name             string            `json:"name"`
	VersionMetadata  VersionMetadata   `json:"version_metadata"`
	Loads            []string          `json:"loads"`
	Permissions      []Permission      `json:"permissions"`
	Accounts         []AccountLink     `json:"accounts"`
	ParamValues      map[string]string `json:"param_values"`
	Spec             AppSpec           `json:"spec"`
	SpecFiles        *SpecFiles        `json:"spec_files"`
	ContainerOptions map[string]string `json:"container_options"`
	ContainerArgs    map[string]string `json:"container_args"`
	ContainerVolumes []string          `json:"container_volumes"`
	// Sidecars are the operator-set sidecar definitions (JSON SidecarSpec
	// documents), merged by name over the app definition's container.config
	// sidecars. See SidecarSpec
	Sidecars []string `json:"sidecars,omitempty,omitzero"`
	// DefinitionJobs are the app definition's ace.job entries (JSON JobSpec
	// documents), persisted when the app loads so the scheduler and the job
	// APIs read the database only. Jobs are the operator-set jobs (apps.ace
	// jobs, --job, app update jobs), replacing same-name definition jobs.
	// See JobSpec
	DefinitionJobs []string `json:"definition_jobs,omitempty,omitzero"`
	Jobs           []string `json:"jobs,omitempty,omitzero"`
	// DefinitionActions are the app definition's ace.action entries, persisted
	// when the app loads so that actions are listed from the database without
	// loading apps. nil is unknown (a version stored before the field existed,
	// or whose definition never loaded): the lister falls back to loading the
	// definition. An empty list is an app without actions, which is why this
	// is omitzero and not omitempty. See ActionDef
	DefinitionActions []ActionDef `json:"definition_actions,omitzero"`
	// DefinitionAudit is the audit settings the app definition sets in its
	// app_config, persisted when the app loads. A request which is refused
	// before the app is initialized is audited with them, so that an
	// audit.redact_url set in app.star applies without loading the app. nil
	// is unknown (a version stored before the field existed, or whose
	// definition never loaded): the url is redacted then. omitzero and not
	// omitempty: a definition which sets none is stored as {}, which
	// omitempty drops
	DefinitionAudit *DefinitionAudit `json:"definition_audit,omitzero"`
	// DefinitionImplicitMCP records whether the app definition gets the
	// implicit actions MCP endpoint at /mcp when the app has no MCP document:
	// it defines actions and none of its routes is at that path. Persisted
	// when the app loads, so that the authentication a request at that path
	// needs is known without loading the app. nil is unknown (a version
	// stored before the field existed, or whose definition never loaded): the
	// app is initialized before the request is authenticated then
	DefinitionImplicitMCP *bool             `json:"definition_implicit_mcp,omitzero"`
	AppConfig             map[string]string `json:"appconfig"`
	AuthnType             AppAuthnType      `json:"authn_type"`
	GitAuthName           string            `json:"git_auth_name"`
	Bindings              []string          `json:"bindings"`
	MCP                   *MCPConfig        `json:"mcp,omitempty"`                        // the app is an OAuth-protected MCP server, see MCPConfig
	AppliedSyncId         string            `json:"applied_sync_id"`                      // id of the sync entry which last applied to this app, empty for imperative changes
	CreatedBySyncId       string            `json:"created_by_sync_id,omitempty"`         // id of the sync entry which created this app, empty for imperative/apply creates; used by sync prune
	BuilderPublished      bool              `json:"builder_published,omitempty,omitzero"` // app was published by the app builder; enables builder edit sessions
	// ManagedSource marks a dev app whose source dir the server allocated
	// ($OPENRUN_HOME/app_src/<app id>) and which is filled by the push API:
	// a dev app created with no source. Push is accepted for these apps only
	ManagedSource bool `json:"managed_source,omitempty,omitzero"`
	// BuilderProfile is the [builder_profile.*] entry a managed dev app was
	// created with (or given at its first publish). Empty is no profile: as
	// for builder sessions, create time defaulting is not applied later
	BuilderProfile string `json:"builder_profile,omitempty,omitzero"`
	// PublishPath is the app path a managed dev app was last published to
	// (openrun app publish), as declared: a relative domain is kept
	PublishPath string `json:"publish_path,omitempty,omitzero"`
}

// AppSettings contains the settings for an app. Settings are not version controlled.
type AppSettings struct {
	//Deprecated: use AppMetadata.AuthnType instead
	AuthnType AppAuthnType `json:"authn_type"`
	//Deprecated: use AppMetadata.GitAuthName instead
	GitAuthName        string        `json:"git_auth_name"`
	StageWriteAccess   bool          `json:"stage_write_access"`
	PreviewWriteAccess bool          `json:"preview_write_access"`
	WebhookTokens      WebhookTokens `json:"webhook_tokens"`
	OrigSourceUrl      string        `json:"orig_source_url"` // the original source url of the app, used for git create in dev mode
}

type WebhookTokens struct {
	Reload        string `json:"reload"`
	ReloadPromote string `json:"reload_promote"`
	Promote       string `json:"promote"`
}

type WebhookType string

const (
	WebhookReload        WebhookType = "reload"
	WebhookReloadPromote WebhookType = "reload_promote"
	WebhookPromote       WebhookType = "promote"
)

// SpecFiles is a map of file names to file data. JSON encoding uses base 64 encoding of file text
type SpecFiles map[string]string

func (t *SpecFiles) UnmarshalJSON(data []byte) error {
	encodedData := map[string]string{}
	if err := json.Unmarshal(data, &encodedData); err != nil {
		return err
	}
	return t.decode(encodedData)
}

func (t *SpecFiles) UnmarshalJSONFrom(in *jsontext.Decoder) error {
	encodedData := map[string]string{}
	if err := json.UnmarshalDecode(in, &encodedData); err != nil {
		return err
	}
	return t.decode(encodedData)
}

func (t *SpecFiles) decode(encodedData map[string]string) error {
	decoded := map[string]string{}
	for name, encodedData := range encodedData {
		decodedData, err := base64.StdEncoding.DecodeString(encodedData)
		if err != nil {
			return err
		}
		decoded[name] = string(decodedData)
	}

	*t = SpecFiles(decoded)
	return nil
}

func (t *SpecFiles) MarshalJSON() ([]byte, error) {
	return json.Marshal(t.encoded(), json.Deterministic(true))
}

func (t *SpecFiles) MarshalJSONTo(out *jsontext.Encoder) error {
	return json.MarshalEncode(out, t.encoded())
}

func (t *SpecFiles) encoded() map[string]string {
	encoded := map[string]string{}
	for name, decodedData := range *t {
		encoded[name] = base64.StdEncoding.EncodeToString([]byte(decodedData))
	}

	return encoded
}

// AccountLink links the account to use for each plugin
type AccountLink struct {
	Plugin      string `json:"plugin"`
	AccountName string `json:"account_name"`
}

type BoolValue int

const (
	BoolValueUndefined BoolValue = iota
	BoolValueTrue
	BoolValueFalse
)

type StringValue string

const (
	StringValueUndefined StringValue = "<OPENRUN_UNDEFINED>"
)

type AppMetadataConfigType string

const (
	AppMetadataAppConfig        AppMetadataConfigType = "app_config"
	AppMetadataContainerOptions AppMetadataConfigType = "container_options"
	AppMetadataContainerArgs    AppMetadataConfigType = "container_args"
	AppMetadataContainerVolumes AppMetadataConfigType = "container_volumes"
	AppMetadataSidecars         AppMetadataConfigType = "sidecars"
	AppMetadataJobs             AppMetadataConfigType = "jobs"
	AppMetadataAuthnType        AppMetadataConfigType = "auth"
	AppMetadataGitAuthName      AppMetadataConfigType = "git_auth"
	AppMetadataBindings         AppMetadataConfigType = "bindings"
	AppMetadataMCP              AppMetadataConfigType = "mcp"
)

type AppVersion struct {
	Active          bool
	AppId           AppId
	Version         int
	PreviousVersion int
	UserId          string
	Metadata        *AppMetadata
	CreateTime      time.Time
}

type AppFile struct {
	Name string
	Etag string
	Size int64
}

// Transaction is a wrapper around sql.Tx
type Transaction struct {
	*sql.Tx
}

func (t *Transaction) IsInitialized() bool {
	return t.Tx != nil
}

func StripQuotes(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return s[1 : len(s)-1]
	}
	return s
}

// StyleType is the type of style library used by the app
type StyleType string

type UserFile struct {
	Id           string
	AppId        string
	FilePath     string
	FileName     string
	MimeType     string
	CreateTime   time.Time
	ExpireAt     time.Time
	CreatedBy    string
	SingleAccess bool
	Visibility   string
	Metadata     map[string]any
}

type EventType string

const (
	EventTypeSystem EventType = "system"
	EventTypeHTTP   EventType = "http"
	EventTypeAction EventType = "action"
	EventTypeJob    EventType = "job"
	EventTypeMCP    EventType = "mcp" // an MCP call: a JSON-RPC request to the management, an app's or the aggregate MCP endpoint
	EventTypeCustom EventType = "custom"
)

type AuditEvent struct {
	RequestId  string
	AppId      AppId
	CreateTime time.Time
	UserId     string
	EventType  EventType
	Operation  string
	Target     string
	Status     string
	Detail     string
}

type EventStatus string

const (
	EventStatusSuccess EventStatus = "Success"
	EventStatusFailure EventStatus = "Failed"
)

const REGEX_PREFIX = "regex:"

// PluginArgCheckFunc is set by the plugin call hook (thread local
// TL_PLUGIN_ARG_CHECK) for the duration of a plugin call. It reports whether
// a call of functionName (empty for the function being called) with its
// first positional argument replaced by arg would be permitted: the server
// disallow list and the app's approved permissions are re-run against the
// value. The http plugin uses it to check each redirect target the way the
// original url was checked, under the method the redirected request uses
type PluginArgCheckFunc func(functionName, arg string) error

func RegexMatch(perm, entry string) (bool, error) {
	if len(perm) <= 6 || !strings.HasPrefix(perm, REGEX_PREFIX) {
		return false, nil
	}
	perm = perm[6:]
	return regexp.MatchString(perm, entry)
}

func GetAppUrl(appPathDomain AppPathDomain, serverConfig *ServerConfig) string {
	useHttps := serverConfig.Https.Port > 0
	domain := cmp.Or(appPathDomain.Domain, serverConfig.System.DefaultDomain)
	if useHttps {
		return fmt.Sprintf("https://%s:%d%s", domain, serverConfig.Https.Port, appPathDomain.Path)
	} else {
		return fmt.Sprintf("http://%s:%d%s", domain, serverConfig.Http.Port, appPathDomain.Path)
	}
}

type DryRun bool

const (
	DryRunTrue  DryRun = true
	DryRunFalse DryRun = false
)

type SyncEntry struct {
	Id          string        `json:"id"`
	Path        string        `json:"path"`
	IsScheduled bool          `json:"is_scheduled"` // whether this is a scheduled sync
	UserID      string        `json:"user_id"`
	CreateTime  *time.Time    `json:"create_time"`
	Metadata    SyncMetadata  `json:"metadata"`
	Status      SyncJobStatus `json:"status"`
}

// RBACSnapshot freezes the sync creator's RBAC authorization at sync create
// time: the grants whose Users matched the creator (group membership, including
// SSO context groups, resolved at create time), with role permissions flattened.
// Background sync runs are authorized against this snapshot, so later role,
// group or grant edits do not change what an existing sync entry may do. Nil
// when the create call was not RBAC enforced; such syncs run unrestricted.
type RBACSnapshot struct {
	UserId           string                      `json:"user_id"`
	Scopes           []string                    `json:"scopes,omitzero"`          // nil is unscoped; an empty non-nil list denies every permission
	Admin            bool                        `json:"admin,omitempty,omitzero"` // creator held the admin super-user permission; Grants is empty
	Grants           []RBACSnapshotGrant         `json:"grants,omitempty"`
	OwnerPermissions map[string][]RBACPermission `json:"owner_permissions,omitempty"` // resource -> perms, for the owner virtual grant
}

// RBACSnapshotGrant is one grant that matched the creator, with the referenced
// roles flattened into their permission entries (exact permissions with
// implications expanded, glob and custom: entries preserved)
type RBACSnapshotGrant struct {
	Description string           `json:"description,omitempty"`
	Permissions []RBACPermission `json:"permissions"`
	Targets     []string         `json:"targets"`
}

type SyncMetadata struct {
	GitBranch string `json:"git_branch"` // the git branch to sync from
	GitAuth   string `json:"git_auth"`   // the git auth entry to use for the sync

	Promote     bool   `json:"promote"`      // whether this sync does a promote
	Approve     bool   `json:"approve"`      // whether this sync does an approve
	Verify      bool   `json:"verify"`       // whether this sync verifies container reloads
	Reload      string `json:"reload"`       // which apps to reload after the sync
	Clobber     bool   `json:"clobber"`      // whether to force update the sync, overwriting non-declarative changes
	ForceReload bool   `json:"force_reload"` // whether to force reload even if there is no new commit
	Prune       bool   `json:"prune"`        // whether to delete resources created by this sync that are no longer declared

	WebhookUrl        string `json:"webhook_url"`        // for webhook : the url to use
	WebhookSecret     string `json:"webhook_secret"`     // for webhook : the secret to use
	ScheduleFrequency int    `json:"schedule_frequency"` // for scheduled: the frequency of the sync, every N minutes

	RBAC *RBACSnapshot `json:"rbac,omitempty"` // creator authorization frozen at create time, nil means unrestricted
	// RemoteCreated is set when the entry was created by a caller without
	// server disk access (a remote API or console call): its runs then refuse
	// disk paths unless security.unsafe_enable_remote_disk_read is set.
	// Entries from before the field exists read as locally created
	RemoteCreated bool `json:"remote_created,omitempty"`
}

type SyncJobStatus struct {
	State             string           `json:"state"`               // the state of the sync job
	FailureCount      int              `json:"failure_count"`       // the number of times the sync job has failed recently
	LastExecutionTime time.Time        `json:"last_execution_time"` // the last time the sync job was executed
	Error             string           `json:"error"`               // the error message if the sync job failed
	CommitId          string           `json:"commit_id"`           // the commit id of the sync job
	IsApply           bool             `json:"is_apply"`            // whether this is an apply job
	ApplyResponse     AppApplyResponse `json:"app_apply_response"`  // the response of the apply job
}

// NotificationMessage is the message sent through the postgres listener
type NotificationMessage struct {
	MessageType string `json:"message_type"`
}

type ServerId string // the id of the server that sent the notification

var CurrentServerId ServerId // initialized in server.go init()

const MessageTypeAppUpdate = "app_update"
const MessageTypeConfigUpdate = "config_update"
const MessageTypeProviderUpdate = "provider_update"
const MessageTypeUserUpdate = "user_update"

type AppUpdatePayload struct {
	AppPathDomains []AppPathDomain `json:"app_path_domains"`
	ServerId       ServerId        `json:"server_id"`
}

type AppUpdateMessage struct {
	MessageType string           `json:"message_type"`
	Payload     AppUpdatePayload `json:"payload"`
}

type ConfigUpdatePayload struct {
	ServerId ServerId `json:"server_id"`
}

type ConfigUpdateMessage struct {
	MessageType string              `json:"message_type"`
	Payload     ConfigUpdatePayload `json:"payload"`
}

// ProviderUpdatePayload notifies replicas that a provider was installed,
// updated or uninstalled; each replica reconciles the named provider from
// the database.
type ProviderUpdatePayload struct {
	Name string `json:"name"`
	// Type is the provider kind ("binding" or "plugin"); empty means
	// "binding" (messages from replicas predating provider types).
	Type     string   `json:"type,omitempty"`
	Deleted  bool     `json:"deleted"`
	ServerId ServerId `json:"server_id"`
}

type ProviderUpdateMessage struct {
	MessageType string                `json:"message_type"`
	Payload     ProviderUpdatePayload `json:"payload"`
}

// UserUpdatePayload notifies replicas that builtin user rows changed (create,
// update, delete, login bookkeeping); each replica drops the named users from
// its cache and reloads them from the database on next use
type UserUpdatePayload struct {
	Usernames []string `json:"usernames"`
	ServerId  ServerId `json:"server_id"`
}

type UserUpdateMessage struct {
	MessageType string            `json:"message_type"`
	Payload     UserUpdatePayload `json:"payload"`
}

type LibraryType string

const (
	ESModule LibraryType = "ecmascript_module"
	Library  LibraryType = "library"
)

const (
	LIB_PATH = "static/gen/lib"
	ESM_PATH = "static/gen/esm"
)

// JSLibrary handles the downloading for JS libraries and esbuild based bundling for ESM libraries
type JSLibrary struct {
	LibType           LibraryType
	DirectUrl         string
	PackageName       string
	Version           string
	EsbuildArgs       [10]string // use an array so that the struct can be used as key in the jsCache map
	SanitizedFileName string
}

// DynamicConfig is the configuration which is settable through API and is persisted to metadata
type DynamicConfig struct {
	VersionId string     `json:"version_id"`
	RBAC      RBACConfig `json:"rbac"`

	// Entries holds the dynamically configured named entries: section name ->
	// entry name -> field values, mirroring the named-entry map sections of
	// openrun.toml ([git_auth.x], [auth.y], [saml.z], ...). Dynamic entries
	// take precedence over static entries with the same name. Unlike RBAC,
	// entry updates are not staged and take effect immediately
	Entries map[string]map[string]map[string]any `json:"entries,omitempty"`

	// Settings holds dynamically configured fields of the struct sections of
	// openrun.toml: section name -> dotted field key -> value (for example
	// security -> default_git_auth, app_config -> cors.allow_origin). A set
	// field takes precedence over the static config value. Like Entries,
	// settings updates are not staged and take effect immediately
	Settings map[string]map[string]any `json:"settings,omitempty"`
}

// ConfigDraft is the staged dynamic config edit, stored separately from the
// versioned config so draft edits do not pollute the config history.
// Enforcement always reads the live config; the draft goes live on publish
type ConfigDraft struct {
	RBAC         RBACConfig `json:"rbac"`          // the draft RBAC section
	BaseVersion  string     `json:"base_version"`  // live config version the draft was forked from
	DraftVersion string     `json:"draft_version"` // bumped on every draft edit, CAS for edits/discard
	CreatedBy    string     `json:"created_by"`
	CreateTime   time.Time  `json:"create_time"`
	UpdatedBy    string     `json:"updated_by"`
	UpdateTime   time.Time  `json:"update_time"`
}

// ConfigHistoryEntry describes one snapshot in the dynamic config history
type ConfigHistoryEntry struct {
	VersionId  string    `json:"version_id"`
	UserId     string    `json:"user_id"`
	UpdateTime time.Time `json:"update_time"`
}

// RBACConfig is the dynamic RBAC configuration. Enforcement is always on:
// there is no dynamic enable/disable, only the static
// security.unsafe_disable_rbac escape hatch (dev/test)
type RBACConfig struct {
	Groups map[string][]string         `json:"groups"` // groups names to user ids. These groups are appended to the groups info from SAML
	Roles  map[string][]RBACPermission `json:"roles"`  // role names to permissions.
	Grants []RBACGrant                 `json:"grants"` // grants are used to grant permissions to users/groups for specific apps

	// OwnerPermissions overrides the default permissions granted to the creator of an
	// asset. Keys are resource names (app, sync, service, binding); values are the permissions the owner
	// gets on assets they created. Missing key means the built-in default; an empty
	// list disables the owner rule for that resource. approve is not allowed.
	OwnerPermissions map[string][]RBACPermission `json:"owner_permissions,omitempty"`
}

type RBACGrant struct {
	Description string   `json:"description"`
	Users       []string `json:"users"`   // users/groups granted by this rule
	Roles       []string `json:"roles"`   // the roles granted by this rule
	Targets     []string `json:"targets"` // the app path globs for which this grant applies
}

type RBACPermission string

// Permissions are resource:verb strings. app:read gates listing apps and reading
// their basic info (identity and status: path, name, id, auth type, version,
// timestamps, staging state); there is no separate list permission. app:read_detail
// (which implies app:read) gates everything else an app exposes: source url and
// git info, spec, config, params, bindings, requested plugin permissions, versions,
// files and diffs, job runs and logs, and the app's container details and logs.
// approve is special: it is app scoped like the other app permissions, but never
// implied by app:manage, owner permissions or permission globs; it has to be granted
// by its literal name (or via the built-in admin role).
const (
	PermissionAccess      RBACPermission = "app:access"       // access the served app (checked for every app when RBAC is enabled)
	PermissionRead        RBACPermission = "app:read"         // list apps, get basic app info (identity and status)
	PermissionReadDetail  RBACPermission = "app:read_detail"  // full app info: source/git/spec/config/params, versions, files, diffs, job runs/logs, container logs; implies app:read
	PermissionCreate      RBACPermission = "app:create"       // create app
	PermissionUpdate      RBACPermission = "app:update"       // settings/metadata/links/params/version switch
	PermissionReload      RBACPermission = "app:reload"       // reload apps
	PermissionApply       RBACPermission = "app:apply"        // declarative apply
	PermissionDelete      RBACPermission = "app:delete"       // delete apps
	PermissionPromote     RBACPermission = "app:promote"      // promote staging to prod
	PermissionPreview     RBACPermission = "app:preview"      // create preview apps
	PermissionTokenRead   RBACPermission = "app:token_read"   // list webhook tokens
	PermissionTokenManage RBACPermission = "app:token_manage" // create/delete webhook tokens
	PermissionAppManage   RBACPermission = "app:manage"       // all app permissions except approve

	PermissionSyncCreate RBACPermission = "sync:create"
	PermissionSyncRun    RBACPermission = "sync:run"
	PermissionSyncDelete RBACPermission = "sync:delete"
	PermissionSyncRead   RBACPermission = "sync:read"

	// service:* permissions are scoped: they apply to the services matched by the
	// grant's service:<glob> target entries (globs match the service id
	// <type>/<name>, like postgres/main)
	PermissionServiceCreate RBACPermission = "service:create"
	PermissionServiceUpdate RBACPermission = "service:update"
	PermissionServiceDelete RBACPermission = "service:delete"
	PermissionServiceRead   RBACPermission = "service:read"
	PermissionServiceBind   RBACPermission = "service:bind"   // provision binding accounts on the service (base/auto bindings)
	PermissionServiceManage RBACPermission = "service:manage" // all service permissions

	// binding:* permissions are scoped: they apply to the bindings matched by the
	// grant's binding:<glob> target entries (globs match the binding path)
	PermissionBindingCreate     RBACPermission = "binding:create"
	PermissionBindingUpdate     RBACPermission = "binding:update"
	PermissionBindingDelete     RBACPermission = "binding:delete"
	PermissionBindingRead       RBACPermission = "binding:read"
	PermissionBindingRunCommand RBACPermission = "binding:run_command"
	PermissionBindingUse        RBACPermission = "binding:use"    // attach the binding to an app, or use it as the source of a derived binding
	PermissionBindingManage     RBACPermission = "binding:manage" // all binding permissions except binding:reveal
	// PermissionBindingReveal gates reading back a binding's account
	// credentials (binding show-account). Like secret:reveal it requires an
	// explicit grant: it is never implied by binding:manage. Operators can opt
	// binding owners in via owner_permissions.binding
	PermissionBindingReveal RBACPermission = "binding:reveal"

	PermissionContainerRead   RBACPermission = "container:read"   // list containers, get container details/logs/stats
	PermissionContainerManage RBACPermission = "container:manage" // start/stop managed containers

	// provider:* permissions are global (granted with target "all"): binding
	// providers are deployment-wide plugin executables, not per-resource entries.
	// provider:manage is deployment-admin level authority: installed provider
	// binaries execute as the server user, with access to the server's config,
	// secrets and (on Kubernetes) service account. Grant it like admin.
	PermissionProviderRead   RBACPermission = "provider:read"   // list installed binding providers
	PermissionProviderManage RBACPermission = "provider:manage" // install/uninstall binding providers (RCE-equivalent, see above)

	PermissionConfigBasicRead RBACPermission = "config:basic_read" // read non-sensitive config metadata (auth/git-auth entry names, specs, permission catalog); implied by config:read
	PermissionConfigRead      RBACPermission = "config:read"
	PermissionConfigUpdate    RBACPermission = "config:update"
	PermissionServerStop      RBACPermission = "server:stop"
	PermissionAuditRead       RBACPermission = "audit:read" // read the audit log across all apps

	PermissionSecretCreate RBACPermission = "secret:create" // create/update secrets, rekey the store
	PermissionSecretRead   RBACPermission = "secret:read"   // list secrets, get secret metadata (not values)
	PermissionSecretDelete RBACPermission = "secret:delete"
	PermissionSecretReveal RBACPermission = "secret:reveal" // read back a secret value

	PermissionBuilderList    RBACPermission = "builder:list"    // list and view one's own builder sessions (transcript, files, activity)
	PermissionBuilderCreate  RBACPermission = "builder:create"  // create sessions, message/stop/resume/delete one's own sessions
	PermissionBuilderPublish RBACPermission = "builder:publish" // publish/unpublish (also needs app:create on the path)

	// user:* permissions are global: builtin user accounts are server-wide
	// entities, not per-app resources. The write permissions are never
	// matched by permission globs (a user can be created in any group, so
	// user:create is a route to every other permission)
	PermissionUserRead   RBACPermission = "user:read"   // list users, get a user (never the password hash)
	PermissionUserCreate RBACPermission = "user:create" // create users
	PermissionUserUpdate RBACPermission = "user:update" // set password/groups, disable/enable/unlock
	PermissionUserDelete RBACPermission = "user:delete"
	PermissionUserManage RBACPermission = "user:manage" // all user permissions

	// PermissionApiKeyManageSelf allows creating/listing/deleting one's OWN
	// API keys (openrun apikey). Managing another user's keys requires the
	// admin permission, not a broader apikey permission
	PermissionApiKeyManageSelf RBACPermission = "apikey:manage:self"

	// PermissionAdmin is the super-user permission: holders pass every RBAC
	// check (management APIs, app access, other users' builder sessions).
	// The "admin" user holds it implicitly; other users acquire it through a
	// grant of the literal permission (or the built-in admin role). Like
	// approve it is never matched by permission globs
	PermissionAdmin RBACPermission = "admin"
	// PermissionAdminManage allows changing who holds the admin permission:
	// the grants whose roles confer admin, the roles that resolve to admin
	// and the groups those grants reference (through the group hierarchy),
	// plus placing a builtin user in such a group. config:update alone does
	// not cover these changes, otherwise any config editor could add
	// themselves to an admin group. Holders of admin have it implicitly.
	// Like admin it is never matched by permission globs or scope globs
	PermissionAdminManage RBACPermission = "admin:manage"
	// PermissionApprove allows approving an app's plugin permissions. App
	// scoped (matched against the grant's target glob) but admin-only:
	// never implied by app:manage, never matched by permission globs and
	// never granted through ownership
	PermissionApprove RBACPermission = "app:approve"
)

// RBACPermissionGroup lists the permissions for one resource type, in display order
type RBACPermissionGroup struct {
	Resource    string           `json:"resource"`
	Permissions []RBACPermission `json:"permissions"`
}

// RBACPermissionGroups is the canonical list of all RBAC permissions, grouped by
// resource type. UIs read this through the list_rbac_permissions plugin API;
// keep it in sync with the permission constants above
var RBACPermissionGroups = []RBACPermissionGroup{
	{Resource: "app", Permissions: []RBACPermission{
		PermissionAccess, PermissionRead, PermissionReadDetail, PermissionCreate, PermissionUpdate,
		PermissionReload, PermissionApply, PermissionDelete,
		PermissionPromote, PermissionPreview, PermissionTokenRead,
		PermissionTokenManage, PermissionAppManage, PermissionApprove}},
	{Resource: "sync", Permissions: []RBACPermission{
		PermissionSyncCreate, PermissionSyncRun, PermissionSyncDelete, PermissionSyncRead}},
	{Resource: "service", Permissions: []RBACPermission{
		PermissionServiceCreate, PermissionServiceUpdate, PermissionServiceDelete,
		PermissionServiceRead, PermissionServiceBind, PermissionServiceManage}},
	{Resource: "binding", Permissions: []RBACPermission{
		PermissionBindingCreate, PermissionBindingUpdate, PermissionBindingDelete,
		PermissionBindingRead, PermissionBindingRunCommand, PermissionBindingUse,
		PermissionBindingManage, PermissionBindingReveal}},
	{Resource: "container", Permissions: []RBACPermission{
		PermissionContainerRead, PermissionContainerManage}},
	{Resource: "provider", Permissions: []RBACPermission{
		PermissionProviderRead, PermissionProviderManage}},
	{Resource: "config", Permissions: []RBACPermission{
		PermissionConfigBasicRead, PermissionConfigRead, PermissionConfigUpdate}},
	{Resource: "secret", Permissions: []RBACPermission{
		PermissionSecretCreate, PermissionSecretRead, PermissionSecretDelete,
		PermissionSecretReveal}},
	{Resource: "builder", Permissions: []RBACPermission{
		PermissionBuilderList, PermissionBuilderCreate,
		PermissionBuilderPublish}},
	{Resource: "user", Permissions: []RBACPermission{
		PermissionUserRead, PermissionUserCreate, PermissionUserUpdate, PermissionUserDelete, PermissionUserManage}},
	{Resource: "apikey", Permissions: []RBACPermission{PermissionApiKeyManageSelf}},
	{Resource: "server", Permissions: []RBACPermission{PermissionServerStop}},
	{Resource: "audit", Permissions: []RBACPermission{PermissionAuditRead}},
	{Resource: "admin", Permissions: []RBACPermission{PermissionAdmin, PermissionAdminManage}},
}

type AuthorizerFunc func(ctx context.Context, permissions []string) (bool, error)
type CustomPermsFunc func(ctx context.Context) ([]string, error)

type SAMLConfig struct {
	MetadataURL string `toml:"metadata_url"`
	GroupsAttr  string `toml:"groups_attr"`
	UsePost     bool   `toml:"use_post"`     // whether to use POST binding
	ForceAuthn  bool   `toml:"force_authn"`  // whether to force authn
	SPKeyFile   string `toml:"sp_key_file"`  // the SP key file to use
	SPCertFile  string `toml:"sp_cert_file"` // the SP cert file to use
	// CallbackUrl overrides security.callback_url for this provider only:
	// the origin (scheme://host[:port], no path) of its SP endpoints. The
	// ACS and SLO urls and the SP entity ID (audience) are all built from
	// it. Empty uses security.callback_url
	CallbackUrl string `toml:"callback_url"`
}

const (
	SAML_SESSION_KV_PREFIX  = "saml_session:"
	OAUTH_SESSION_KV_PREFIX = "oauth_session:"
	// OAUTH_LOGIN_DONE_KV_PREFIX rows mark a login state the callback has
	// completed, for a short time: a duplicate of the callback is sent back
	// to the app instead of failing. They hold no identity and mint nothing
	OAUTH_LOGIN_DONE_KV_PREFIX  = "oauth_login_done:"
	FORM_LOGIN_KV_PREFIX        = "form_login:"
	HTTP_SESSION_KV_PREFIX      = "http_session:"
	OAUTH_CODE_KV_PREFIX        = "oauth_code:" // pending OAuth authorization codes (AS)
	CONSTANT_KV_PREFIX          = "constant:"
	COOKIE_SESSION_SECRET_KV    = "cookie_session_secret"
	COOKIE_SESSION_BLOCK_KEY_KV = "cookie_session_block_key"
	OPENRUN_COOKIE_MARKER       = "_openrun_"
	// GOTHIC_SESSION_COOKIE was set on the callback domain by earlier
	// versions; it is no longer set, but still not forwarded to apps
	GOTHIC_SESSION_COOKIE = "_gothic_session"
	OAUTH_SESSION_COOKIE  = "openrun_session"
	SAML_SESSION_COOKIE   = "openrun_saml_session"
	// Per-login cookies of the OAuth and SAML flows, followed by an id of
	// the login: the nonce cookie on the app domain and the binding cookie
	// on the callback domain
	LOGIN_COOKIE_PREFIX         = "openrun_login_"
	LOGIN_BINDING_COOKIE_PREFIX = "openrun_cb_"
	// LOGOUT_MARKER_COOKIE_PREFIX is followed by an id of the provider: the
	// cookie a sign-out leaves on the app domain, so that the next login
	// with that provider asks the identity provider for a screen
	LOGOUT_MARKER_COOKIE_PREFIX = "openrun_signedout_"
)

const (
	// OpenRun headers are used to pass information to the downstream service
	OPENRUN_HEADER_PREFIX           = "X-Openrun-"
	OPENRUN_HEADER_USER             = OPENRUN_HEADER_PREFIX + "User"
	OPENRUN_HEADER_USER_STRIPPED    = OPENRUN_HEADER_PREFIX + "User-Stripped" // the user ID stripped of the provider prefix
	OPENRUN_HEADER_USER_ID          = OPENRUN_HEADER_PREFIX + "User-Id"
	OPENRUN_HEADER_USER_EMAIL       = OPENRUN_HEADER_PREFIX + "User-Email"
	OPENRUN_HEADER_PERMS            = OPENRUN_HEADER_PREFIX + "Perms"
	OPENRUN_HEADER_APP_RBAC_ENABLED = OPENRUN_HEADER_PREFIX + "Rbac-Enabled"
	// Set on requests authenticated with an OpenRun bearer credential (MCP
	// apps): the granted scopes (comma separated, empty = unscoped) and the
	// OAuth client id that holds the token ("apikey" for API keys)
	OPENRUN_HEADER_SCOPES    = OPENRUN_HEADER_PREFIX + "Scopes"
	OPENRUN_HEADER_CLIENT_ID = OPENRUN_HEADER_PREFIX + "Client-Id"

	// API_INVOKER_MCP is the request context invoker marker for MCP calls
	// (management MCP and MCP apps), see system.WithApiInvoker
	API_INVOKER_MCP = "mcp"

	// OPENRUN_HEADER_AS_USER is sent by the CLI --as flag on management API
	// calls over the unix domain socket: run the call as this user id with
	// RBAC enforcement instead of as the trusted administrator
	OPENRUN_HEADER_AS_USER = OPENRUN_HEADER_PREFIX + "As-User"
)

// ErrSecretExists is returned when a secret with the given name already exists
var ErrSecretExists = errors.New("secret already exists")

// ErrSecretNotFound is returned when a secret with the given name does not exist
var ErrSecretNotFound = errors.New("secret not found")

// ErrApiKeyNotFound is returned on lookup/delete of an absent credential
var ErrApiKeyNotFound = errors.New("api key not found")

// SecretMetadata is the non-sensitive metadata stored with an encrypted secret
type SecretMetadata struct {
	Description string `json:"description,omitempty"`
	SourceFile  string `json:"source_file,omitempty"` // original file name when created from a file
}

// SecretEntry is a row in the secrets table. Value is the AES-256-GCM
// ciphertext of the secret, sealed with the master key identified by KeyId
// and a per-write random Nonce
type SecretEntry struct {
	Name       string
	Value      []byte
	Nonce      []byte
	KeyId      string
	CreatedBy  string
	CreateTime time.Time
	UpdateTime time.Time
	Metadata   SecretMetadata
}

// BindingProvider is a binding provider entry in the metadata database: an
// out-of-process binding plugin installed on this deployment. The database row
// is the source of truth; the executable in the local bindings cache directory
// is materialized from it by each server replica.
type BindingProvider struct {
	Name string `json:"name"` // provider name, e.g. "mongodb"
	// Version is the provider release version reported by Describe.
	Version string `json:"version"`
	// SourceURL is where the provider binary was installed from: an http(s)
	// URL (re-downloadable by other replicas) with optional {os}/{arch}
	// placeholders, or a local file path (single node installs only).
	SourceURL string `json:"source_url"`
	// Checksums maps "os/arch" to the hex sha256 of the provider binary.
	Checksums map[string]string `json:"checksums"`
	// Type is the provider kind: "binding" (service binding provider) or
	// "plugin" (Starlark plugin provider). Empty means "binding" (rows
	// predating provider types). Further kinds can be added later.
	Type string `json:"type"`
	// ServiceTypes are the provider's capability names, cached from Describe:
	// the service types served for a binding provider, the module names
	// served for a plugin provider.
	ServiceTypes []string `json:"service_types"`
	// Manifest is the kind-specific Describe payload cached at install time.
	// For plugin providers it holds the module manifests (functions,
	// constants), so module loading and app audit work on every replica
	// without launching the provider. Empty for binding providers.
	Manifest   string    `json:"manifest,omitempty"`
	CreatedBy  string    `json:"created_by"`
	CreateTime time.Time `json:"create_time"`
	UpdateTime time.Time `json:"update_time"`
}

// ProviderInstallRequest is the request body for the provider install API.
type ProviderInstallRequest struct {
	Name string `json:"name"`
	// SourceURL is an http(s) URL for the provider binary, with optional
	// {os}/{arch} placeholders, or a local (server side) file path.
	SourceURL string `json:"source_url"`
	Version   string `json:"version"`
	// Sha256 optionally pins the expected hex sha256 of the binary; the
	// install fails before the binary is written or executed on a mismatch.
	Sha256 string `json:"sha256"`
}

// Service is a service entry in the metadata database
// service is the admin level connection from which bindings are created
type Service struct {
	Id          string            `json:"id"`
	Name        string            `json:"name"`
	ServiceType string            `json:"service_type"`
	IsDefault   bool              `json:"is_default"`
	Staging     string            `json:"staging"`
	Config      map[string]string `json:"config"`
	CreatedBy   string            `json:"created_by"` // user who created the service
	CreateTime  time.Time         `json:"create_time"`
	UpdateTime  time.Time         `json:"update_time"`
}
