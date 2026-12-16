// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package types

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"
)

// RequestError is the error returned by the API
type RequestError struct {
	Message string `json:"message"`
	Code    int    `json:"code"`
}

func CreateRequestError(message string, code int) RequestError {
	return RequestError{
		Message: message,
		Code:    code,
	}
}

func (r RequestError) Error() string {
	if r.Message == "" {
		return fmt.Sprintf("status code %d", r.Code)
	} else {
		return r.Message
	}
}

// CreateAppRequest is the request body for creating an app
// This gets saved as ApplyInfo when doing declarative app creation
type CreateAppRequest struct {
	Path             string            `json:"path"`
	SourceUrl        string            `json:"source_url"`
	IsDev            bool              `json:"is_dev"`
	AppAuthn         AppAuthnType      `json:"app_authn"`
	GitBranch        string            `json:"git_branch"`
	GitCommit        string            `json:"git_commit"`
	GitAuthName      string            `json:"git_auth_name"`
	Spec             AppSpec           `json:"spec"`
	ParamValues      map[string]string `json:"param_values"`
	ContainerOptions map[string]string `json:"container_options"`
	ContainerArgs    map[string]string `json:"container_args"`
	ContainerVolumes []string          `json:"container_volumes"`
	Sidecars         []string          `json:"sidecars,omitempty,omitzero"` // JSON SidecarSpec documents
	Jobs             []string          `json:"jobs,omitempty,omitzero"`     // JSON JobSpec documents
	AppConfig        map[string]string `json:"appconfig"`
	Bindings         []string          `json:"bindings"`
	MCP              string            `json:"mcp,omitempty"` // JSON MCPConfig document, see ParseMCPArg
	StageAt          string            `json:"stage_at"`
	Verify           bool              `json:"verify"`
	// Profile and Services are for a dev app created with no source url (a
	// managed source, filled by the push API). Profile names the
	// [builder_profile.*] entry of the app; Services are the services to
	// auto bind, out of the ones the profile offers
	Profile  string   `json:"profile,omitempty,omitzero"`
	Services []string `json:"services,omitempty,omitzero"`
	// From, for a dev app created with no source url, names a published app
	// the dev app starts from: its settings, and its publish path when the
	// app is published where the dev app's profile publishes. FromSource
	// asks for the app's source files in the response
	From       string `json:"from,omitempty,omitzero"`
	FromSource bool   `json:"from_source,omitempty,omitzero"`
	// PublishPath is set by the server for a dev app created with From
	PublishPath string `json:"-"`
	// fields supported by declarative apply must be merged in applyAppUpdate
}

// UpdateAppRequest is the request body for updating an app settings. Auth
// type, git auth and spec are app metadata (versioned, staged and promoted),
// updated through UpdateAppMetadataRequest
type UpdateAppRequest struct {
	StageWriteAccess   BoolValue `json:"stage_write_access"`
	PreviewWriteAccess BoolValue `json:"preview_write_access"`
}

func CreateUpdateAppRequest() UpdateAppRequest {
	return UpdateAppRequest{
		StageWriteAccess:   BoolValueUndefined,
		PreviewWriteAccess: BoolValueUndefined,
	}
}

// UpdateAppMetadataRequest is the request body for updating an app metadata
type UpdateAppMetadataRequest struct {
	Spec          StringValue           `json:"spec"`
	ConfigType    AppMetadataConfigType `json:"config_type"`
	ConfigEntries []string              `json:"config_entries"`
}

func CreateUpdateAppMetadataRequest() UpdateAppMetadataRequest {
	return UpdateAppMetadataRequest{
		Spec:          StringValueUndefined,
		ConfigType:    AppMetadataConfigType(StringValueUndefined),
		ConfigEntries: []string{},
	}
}

// CreateBindingRequest is the request body for creating a binding.
type CreateBindingRequest struct {
	Path      string            `json:"path"`
	Source    string            `json:"source"`
	Grants    []string          `json:"grants"`
	Config    map[string]string `json:"config"`
	ApplyInfo []byte            `json:"-"`
}

// Export reference modes, controlling how server-level config references
// (service names, git auth entries) are written in the exported config
const (
	ExportRefDefault = "default" // reference the target instance's default entry
	ExportRefExact   = "exact"   // reference the exact entry name from this instance
)

// ExportOptions are the options for exporting app config declaratively
type ExportOptions struct {
	ServiceRef         string `json:"service_ref"`         // default: emit service type only; exact: emit type/name
	GitAuthRef         string `json:"git_auth_ref"`        // default: omit git_auth; exact: emit stored git auth name
	ExactCommit        bool   `json:"exact_commit"`        // pin git_commit to the currently deployed commit
	ExcludeDeclarative bool   `json:"exclude_declarative"` // skip apps and bindings already managed declaratively
}

// AppExportResponse is the response for the export and pretty-print APIs
type AppExportResponse struct {
	Config string `json:"config"`
}

// UpdateBindingRequest is the request body for updating a binding. Binding
// updates are limited to grant changes.
type UpdateBindingRequest struct {
	Path         string   `json:"path"`
	AddGrants    []string `json:"add_grants"`
	DeleteGrants []string `json:"delete_grants"`
}

// RunBindingCommandRequest is the request body for running a command through a
// service binding account.
type RunBindingCommandRequest struct {
	BindingName string `json:"binding_name"`
	UseStaging  bool   `json:"use_staging"`
	Command     string `json:"command"`
}

// UngrantedSecretsWarning is the advisory for an app declaring secret access
// which is neither approved on the app nor allowed by the server config: the
// app deploys, but the secrets do not resolve until it is approved. context
// (optional) says what prompted the warning, e.g. "the new value references
// secrets"
func UngrantedSecretsWarning(appPath, context string, ungranted []Permission) string {
	descs := make([]string, 0, len(ungranted))
	for _, p := range ungranted {
		descs = append(descs, p.Describe())
	}
	prefix := fmt.Sprintf("app %s: ", appPath)
	if context != "" {
		prefix += context + ", but "
	}
	return prefix + fmt.Sprintf("the app declares secret access which is not approved: %s. The secrets will not resolve until "+
		"the app is approved: run `openrun app approve %s` (or use --approve), or allow the secrets in the server config "+
		"[[permissions.allow]] entry for the plugin method", strings.Join(descs, "; "), appPath)
}

// ApproveResult represents the result of an app approval audit
type ApproveResult struct {
	Id            AppId         `json:"id"`
	AppPathDomain AppPathDomain `json:"app_path_domain"`
	// MainAppPath is the path a user runs commands like approve on: the prod
	// app's path for a stage app (whose own path depends on the staging
	// config), the app's own path otherwise
	MainAppPath         string       `json:"main_app_path"`
	NewLoads            []string     `json:"new_loads"`
	NewPermissions      []Permission `json:"new_permissions"`
	ApprovedLoads       []string     `json:"approved_loads"`
	ApprovedPermissions []Permission `json:"approved_permissions"`
	// NeedsApproval is set when the app declares loads or permissions which
	// are neither approved on the app nor allowed by the server config
	NeedsApproval bool `json:"needs_approval"`
	// Changed is set when the declared loads or permissions differ from the
	// ones approved on the app, whether or not the server config allows
	// them. An approve records the declared ones when this is set
	Changed bool `json:"changed"`
	// Approved is set by the server when the audit recorded the declared
	// loads and permissions as the app's approved ones
	Approved bool `json:"approved"`
	// UngrantedSecrets lists the declared permissions asking for secrets
	// which neither the approved permissions nor the server config allow.
	// Such an app deploys (the plugin call itself is allowed), but the
	// secrets do not resolve until the app is approved
	UngrantedSecrets []Permission `json:"ungranted_secrets,omitempty"`
}

type AppResponse struct {
	AppEntry
	StagedChanges bool `json:"staged_changes"`
}

type AppListResponse struct {
	Apps []AppResponse `json:"apps"`
}

type AppCreateResponse struct {
	AppPathDomain AppPathDomain `json:"app_path_domain"`
	DryRun        bool          `json:"dry_run"`
	HttpUrl       string        `json:"http_url"`
	HttpsUrl      string        `json:"https_url"`
	// Auth is the effective login of the app (its auth setting resolved
	// through security.app_default_auth_type): the app is reachable at its
	// urls as soon as it is created, "none" means by anyone
	Auth           string          `json:"auth"`
	ApproveResults []ApproveResult `json:"approve_results"`
	OrigSourceUrl  string          `json:"orig_source_url"`
	SourceUrl      string          `json:"source_url"`
	// ManagedSource is set for a dev app created with no source url: the
	// server allocated its (empty) source dir, PushCommand fills it
	ManagedSource bool   `json:"managed_source,omitzero"`
	PushCommand   string `json:"push_command,omitzero"`
	// Profile is the builder profile of a dev app created with one: its
	// instructions and the scaffold files of its spec, to be written into
	// the local source directory before the first push
	Profile *AppProfile `json:"profile,omitzero"`
	// From is set for a dev app created from a published app
	From *AppFromInfo `json:"from,omitzero"`
}

// AppFromInfo describes what a dev app created from a published app took
// from it
type AppFromInfo struct {
	App string `json:"app"`
	// Origin is where the app was read from: "git", the repo of the
	// profile's git target, or "server", the app on this server
	Origin string `json:"origin"`
	// PublishPath is set when a publish of the dev app updates the app. When
	// empty the dev app is a copy, to be published to a path of its own
	PublishPath string `json:"publish_path,omitzero"`
	// Files is the source of the app, when the request asked for it
	Files []SourceFile `json:"files,omitzero"`
}

// SourceFile is one file of an app's source
type SourceFile struct {
	Name       string `json:"name"`
	Executable bool   `json:"executable,omitzero"`
	Content    []byte `json:"content"`
}

// AppProfileInfo describes a [builder_profile.*] entry for a developer who
// builds an app from a local checkout with openrun app push
type AppProfileInfo struct {
	Name          string   `json:"name"`
	Description   string   `json:"description,omitzero"`
	Spec          string   `json:"spec,omitzero"`
	Services      []string `json:"services"`                // services offered for auto binding
	PublishMode   string   `json:"publish_mode,omitzero"`   // "" (anywhere), subdomain, path or glob
	PublishTarget string   `json:"publish_target,omitzero"` // the target of the publish mode
	PublishTo     string   `json:"publish_to"`              // local, or git
	GitRepo       string   `json:"git_repo,omitzero"`       // git: the repo a publish commits to
	GitBranch     string   `json:"git_branch,omitzero"`
	Default       bool     `json:"default,omitzero"` // used when no profile is named
}

// AppProfile is a profile with what a coding agent needs to build an app
// under it. Instructions are the profile's part of the builder prompt: its
// prompt, the note on its spec and the environment variables of the bound
// services. With ReplaceGuide the instructions stand in place of the general
// app authoring guidance. Files are the scaffold files of the spec
type AppProfile struct {
	AppProfileInfo
	Instructions  string            `json:"instructions"`
	ReplaceGuide  bool              `json:"replace_guide,omitzero"`
	BoundServices []string          `json:"bound_services,omitzero"` // create response: the services bound to the app
	Files         map[string]string `json:"files"`
}

// AppProfileListResponse lists the builder profiles
type AppProfileListResponse struct {
	Profiles []AppProfileInfo `json:"profiles"`
	// Required is set when a dev app can be created, and published, only
	// with a profile (app_builder.require_profile)
	Required bool `json:"required"`
}

// PublishAppRequest releases a managed dev app as a prod app, from the
// source the server has for it
type PublishAppRequest struct {
	Path        string `json:"path"`                  // the dev app
	PublishPath string `json:"publish_path,omitzero"` // the prod app path; empty is the path of the last publish
	Profile     string `json:"profile,omitzero"`      // gives a profile to a dev app which has none
	Approve     bool   `json:"approve,omitzero"`      // local publish: approve the plugin permissions (app:approve)
	Promote     bool   `json:"promote,omitzero"`      // local publish: promote the update from staging to prod (app:promote)
	Sync        bool   `json:"sync,omitzero"`         // git publish: run the sync entry which covers the repo now (sync:run)
	Message     string `json:"message,omitzero"`      // git publish: the commit message
}

// PublishSyncInfo is a sync entry which deploys what a git publish commits
type PublishSyncInfo struct {
	Id               string `json:"id"`
	Path             string `json:"path"`
	Scheduled        bool   `json:"scheduled"`
	FrequencyMinutes int    `json:"frequency_minutes,omitzero"`
	Promote          bool   `json:"promote"`
	Approve          bool   `json:"approve"`
}

// PublishAppResponse is the result of a publish
type PublishAppResponse struct {
	Path         string `json:"path"`          // the dev app
	PublishPath  string `json:"publish_path"`  // as declared
	ResolvedPath string `json:"resolved_path"` // on this server, a relative domain expanded
	Mode         string `json:"mode"`          // local or git
	Profile      string `json:"profile,omitzero"`
	Source       string `json:"source"`  // the source url of the published app
	Created      bool   `json:"created"` // the first publish to the path
	Files        int    `json:"files"`   // source files published

	// git publish
	Repo        string            `json:"repo,omitzero"`
	Branch      string            `json:"branch,omitzero"`
	CommitSha   string            `json:"commit_sha,omitzero"`
	SyncEntries []PublishSyncInfo `json:"sync_entries,omitzero"`
	SyncRun     *SyncJobStatus    `json:"sync_run,omitzero"` // the result of the sync run asked for

	// The published app on this server: after a local publish, and after a
	// git publish when the app exists here
	Url            string `json:"url,omitzero"`
	StagingUrl     string `json:"staging_url,omitzero"`
	StagingVersion int    `json:"staging_version,omitzero"`
	ProdVersion    int    `json:"prod_version,omitzero"`
	Promoted       bool   `json:"promoted,omitzero"` // prod runs the staging version
}

type AppDeleteResponse struct {
	DryRun  bool      `json:"dry_run"`
	AppInfo []AppInfo `json:"app_info"`
}

type AppStagedUpdateResponse struct {
	DryRun              bool            `json:"dry_run"`
	StagedUpdateResults any             `json:"staged_update_results"`
	PromoteResults      []AppPathDomain `json:"promote_results"`
	// Warnings are advisories about the update which did not fail it, such
	// as a param referencing secrets the app has no access to
	Warnings []string `json:"warnings,omitempty"`
}

type AppApproveResponse struct {
	DryRun              bool            `json:"dry_run"`
	StagedUpdateResults []ApproveResult `json:"staged_update_results"`
	PromoteResults      []AppPathDomain `json:"promote_results"`
}

type AppReloadResult struct {
	DryRun         bool            `json:"dry_run"`
	ReloadResults  []AppPathDomain `json:"reload_results"`
	ApproveResult  *ApproveResult  `json:"approve_result"`
	PromoteResults []AppPathDomain `json:"promote_results"`
	SkippedResults []AppPathDomain `json:"skipped_results"`
	// ClaimedResults are the skipped apps whose applied sync id was updated to
	// the running sync's (#111), to be cleared from the in-memory caches on
	// commit like the reloaded apps: a stale cache listed them under the
	// deleted sync (#115)
	ClaimedResults []AppPathDomain `json:"claimed_results"`
}

type AppReloadResponse struct {
	DryRun         bool            `json:"dry_run"`
	ReloadResults  []AppPathDomain `json:"reload_results"`
	ApproveResults []ApproveResult `json:"approve_results"`
	PromoteResults []AppPathDomain `json:"promote_results"`
	SkippedResults []AppPathDomain `json:"skipped_results"`
}

type AppApplyResult struct {
	DryRun        bool              `json:"dry_run"`
	CreateResult  AppCreateResponse `json:"create_result"`
	ApproveResult *ApproveResult    `json:"approve_result"`
	Updated       []AppPathDomain   `json:"updated"`
	Reloaded      []AppPathDomain   `json:"reloaded"`
	Skipped       []AppPathDomain   `json:"skipped"`
	Promoted      bool              `json:"promoted"`
	Claimed       []AppPathDomain   `json:"claimed"` // skipped apps now stamped with the sync id, see AppReloadResult
}

type AppApplyResponse struct {
	DryRun                bool                `json:"dry_run"`
	CommitId              string              `json:"commit_id"`
	SkippedApply          bool                `json:"skipped_apply"`
	CreateResults         []AppCreateResponse `json:"create_results"`
	UpdateResults         []AppPathDomain     `json:"update_results"`
	ApproveResults        []ApproveResult     `json:"approve_results"`
	PromoteResults        []AppPathDomain     `json:"promote_results"`
	ReloadResults         []AppPathDomain     `json:"reload_results"`
	SkippedResults        []AppPathDomain     `json:"skipped_results"`
	FilteredApps          []AppPathDomain     `json:"filtered_apps"`
	FilteredBindings      []string            `json:"filtered_bindings"`
	CreateBindingResults  []string            `json:"create_binding_results"`
	UpdateBindingResults  []string            `json:"update_binding_results"`
	PromoteBindingResults []string            `json:"promote_binding_results"`
	// PrunedApps/PrunedBindings are the resources deleted by a prune-enabled
	// sync. Nil (null) when no prune ran; non-nil (possibly empty) when it did.
	PrunedApps     []AppPathDomain `json:"pruned_apps"`
	PrunedBindings []string        `json:"pruned_bindings"`
}

// ApplyDeleteResponse is the response of the declarative delete API: the apps
// and bindings declared in the apply file (and matching the glob) that were
// deleted, and the declared ones skipped because they do not exist.
type ApplyDeleteResponse struct {
	DryRun          bool            `json:"dry_run"`
	DeletedApps     []AppPathDomain `json:"deleted_apps"`
	DeletedBindings []string        `json:"deleted_bindings"`
	MissingApps     []AppPathDomain `json:"missing_apps"`
	MissingBindings []string        `json:"missing_bindings"`
}

type AppPromoteResponse struct {
	DryRun         bool            `json:"dry_run"`
	PromoteResults []AppPathDomain `json:"promote_results"`
}

// AppStartResponse is the result of start_app: the app instance which was
// initialized, with its container when it has one
type AppStartResponse struct {
	AppPath   string                  `json:"app_path"`
	Id        AppId                   `json:"id"`
	Version   int                     `json:"version"`
	Container *AppStartContainerState `json:"container,omitempty"`
}

// AppStartContainerState is the container of a started app. Address is the
// host:port the server proxies app requests to
type AppStartContainerState struct {
	Name    string `json:"name"`
	State   string `json:"state"`
	Address string `json:"address"`
}

type AppUpdateSettingsResponse struct {
	DryRun        bool            `json:"dry_run"`
	UpdateResults []AppPathDomain `json:"update_results"`
}

type AppPreviewResponse struct {
	DryRun        bool          `json:"dry_run"`
	HttpUrl       string        `json:"http_url"`
	HttpsUrl      string        `json:"https_url"`
	Success       bool          `json:"success"`
	ApproveResult ApproveResult `json:"approve_result"`
}

// UpdateParamRequest is the request body of the update param API. The value
// is sent in the body, not the url, since a param can hold a secret
type UpdateParamRequest struct {
	ParamName  string `json:"param_name"`
	ParamValue string `json:"param_value"` // "-" deletes the param
}

type AppLinkAccountResponse struct {
	DryRun              bool            `json:"dry_run"`
	StagedUpdateResults []AppPathDomain `json:"staged_update_results"`
	PromoteResults      []AppPathDomain `json:"promote_results"`
	// Warnings are advisories about the update which did not fail it, such
	// as a param referencing secrets the app has no access to
	Warnings []string `json:"warnings,omitempty"`
}

type AppUpdateMetadataResponse struct {
	DryRun              bool            `json:"dry_run"`
	StagedUpdateResults []AppPathDomain `json:"staged_update_results"`
	PromoteResults      []AppPathDomain `json:"promote_results"`
	// Warnings are advisories about the update which did not fail it, such
	// as a param referencing secrets the app has no access to
	Warnings []string `json:"warnings,omitempty"`
}

type AppGetResponse struct {
	AppEntry AppEntry `json:"app_entry"`
}

type AppVersionListResponse struct {
	Versions []AppVersion `json:"versions"`
}

type AppVersionFilesResponse struct {
	Files []AppFile `json:"files"`
}

type AppVersionSwitchResponse struct {
	DryRun      bool `json:"dry_run"`
	FromVersion int  `json:"from_version"`
	ToVersion   int  `json:"to_version"`
}

type AppToken struct {
	Type  WebhookType `json:"type"`
	Url   string      `json:"url"`
	Token string      `json:"token"`
}

type TokenListResponse struct {
	Tokens []AppToken `json:"tokens"`
}

type TokenCreateResponse struct {
	DryRun bool     `json:"dry_run"`
	Token  AppToken `json:"token"`
}

type TokenDeleteResponse struct {
	DryRun bool `json:"dry_run"`
}

type SyncCreateResponse struct {
	DryRun            bool          `json:"dry_run"`
	Id                string        `json:"id"`
	WebhookUrl        string        `json:"webhook_url"`
	WebhookSecret     string        `json:"webhook_secret"`
	ScheduleFrequency int           `json:"schedule_minutes"`
	SyncJobStatus     SyncJobStatus `json:"sync_job_status"`
}

type SyncDeleteResponse struct {
	DryRun bool   `json:"dry_run"`
	Id     string `json:"id"`
}

type SyncListResponse struct {
	Entries []*SyncEntry `json:"entries"`
}

type ConfigResponse struct {
	DynamicConfig DynamicConfig `json:"dynamic_config"`
}

// ServerStopResponse is the response of the server stop API. The PID lets a
// local client wait for the process to fully exit: the API responds when
// shutdown starts, and cleanup (final litestream sync) runs as the process
// exits, after the listeners are already closed
type ServerStopResponse struct {
	PID int `json:"pid"`
}

// ServerStatusResponse is the response of the server status API
type ServerStatusResponse struct {
	Status string `json:"status"`
}

// ServerVersionResponse is the response of the server version API
type ServerVersionResponse struct {
	Version string `json:"version"`
	Commit  string `json:"commit"`
	Channel string `json:"channel,omitempty"` // release channel, empty from servers older than the channel split
	License string `json:"license,omitempty"` // SPDX license identifier of the server build
}

// DatabasePoolMetrics is the database/sql connection pool snapshot returned
// by the metadata health API. Durations are milliseconds.
type DatabasePoolMetrics struct {
	MaxOpenConnections int   `json:"max_open_connections"`
	OpenConnections    int   `json:"open_connections"`
	InUse              int   `json:"in_use"`
	Idle               int   `json:"idle"`
	WaitCount          int64 `json:"wait_count"`
	WaitDurationMillis int64 `json:"wait_duration_ms"`
	MaxIdleClosed      int64 `json:"max_idle_closed"`
	MaxIdleTimeClosed  int64 `json:"max_idle_time_closed"`
	MaxLifetimeClosed  int64 `json:"max_lifetime_closed"`
}

// SQLiteMetadataMetrics contains sqlite file and maintenance measurements.
type SQLiteMetadataMetrics struct {
	DatabasePath           string `json:"database_path"`
	DatabaseBytes          int64  `json:"database_bytes"`
	WALBytes               int64  `json:"wal_bytes"`
	SHMBytes               int64  `json:"shm_bytes"`
	MaintenanceEnabled     bool   `json:"maintenance_enabled"`
	LitestreamManaged      bool   `json:"litestream_managed"`
	CheckpointRuns         uint64 `json:"checkpoint_runs"`
	CheckpointErrors       uint64 `json:"checkpoint_errors"`
	TruncateRuns           uint64 `json:"truncate_runs"`
	TruncateBlocked        uint64 `json:"truncate_blocked"`
	VacuumRuns             uint64 `json:"vacuum_runs"`
	VacuumSkippedRuns      uint64 `json:"vacuum_skipped_runs"`
	LastCheckpointAt       string `json:"last_checkpoint_at,omitempty"`
	LastCheckpointMode     string `json:"last_checkpoint_mode,omitempty"`
	LastCheckpointBusy     int    `json:"last_checkpoint_busy"`
	LastWALFrames          int    `json:"last_wal_frames"`
	LastCheckpointedFrames int    `json:"last_checkpointed_frames"`
	LastCheckpointBacklog  int    `json:"last_checkpoint_backlog_frames"`
	LastCheckpointError    string `json:"last_checkpoint_error,omitempty"`
	LastVacuumAt           string `json:"last_vacuum_at,omitempty"`
	LastVacuumError        string `json:"last_vacuum_error,omitempty"`
}

// MetadataHealthResponse reports metadata connectivity and pool metrics. The
// SQLite section is present only for sqlite; postgres uses the common pool and
// ping measurements.
type MetadataHealthResponse struct {
	Status            string                 `json:"status"`
	DatabaseType      string                 `json:"database_type"`
	PingLatencyMillis int64                  `json:"ping_latency_ms"`
	PingError         string                 `json:"ping_error,omitempty"`
	Pool              DatabasePoolMetrics    `json:"pool"`
	SQLite            *SQLiteMetadataMetrics `json:"sqlite,omitempty"`
}

// CreateSecretRequest is the request body for storing a secret in a writable
// secret provider. Either Name (explicit name) or Prefix (a unique name is
// generated with the prefix) must be set. Encoding "base64" is used to pass
// binary values (file contents); the decoded bytes are stored
type CreateSecretRequest struct {
	Name        string `json:"name"`
	Prefix      string `json:"prefix"`
	Value       string `json:"value"`
	Encoding    string `json:"encoding"` // "" for plain string, "base64" for binary values
	Description string `json:"description"`
	Provider    string `json:"provider"` // secret provider name, default "db"
	SourceFile  string `json:"source_file"`
}

// SecretCreateResponse returns the stored secret name and the template
// reference to use in app params/config values
type SecretCreateResponse struct {
	Name      string `json:"name"`
	Provider  string `json:"provider"`
	SecretRef string `json:"secret_ref"` // ready to use {{secret ...}} reference
	Updated   bool   `json:"updated"`    // true if an existing secret was updated
}

// SecretInfo is the non-sensitive info about a stored secret
type SecretInfo struct {
	Name        string    `json:"name"`
	KeyId       string    `json:"key_id"`
	CreatedBy   string    `json:"created_by"`
	CreateTime  time.Time `json:"create_time"`
	UpdateTime  time.Time `json:"update_time"`
	Description string    `json:"description"`
	SourceFile  string    `json:"source_file"`
}

type SecretListResponse struct {
	Secrets []SecretInfo `json:"secrets"`
}

// SecretGetResponse is the response for getting a secret. Value is set only
// when reveal is requested; binary values are base64 encoded with Encoding
// set to "base64"
type SecretGetResponse struct {
	SecretInfo
	Value    string `json:"value,omitempty"`
	Encoding string `json:"encoding,omitempty"`
}

type SecretDeleteResponse struct {
	Name string `json:"name"`
}

// UserUpdateRequest is the request to create or update one builtin user.
// Password is the plaintext password, hashed by the server; empty on an
// update keeps the stored hash. Groups nil on an update keeps the stored
// groups; an empty (non-nil) list clears them. Disabled nil leaves the
// disabled state unchanged. Unlock clears a login lockout
type UserUpdateRequest struct {
	Password string   `json:"password"`
	Groups   []string `json:"groups"`
	Disabled *bool    `json:"disabled,omitzero"`
	Unlock   bool     `json:"unlock,omitzero"`
}

// MarshalJSONTo preserves the distinction between nil groups (keep the
// existing groups on update) and an empty group list (clear the groups).
func (r UserUpdateRequest) MarshalJSONTo(out *jsontext.Encoder) error {
	type wireUserUpdateRequest UserUpdateRequest
	return json.MarshalEncode(out, wireUserUpdateRequest(r), json.FormatNilSliceAsNull(true))
}

type UserUpdateResponse struct {
	Username string `json:"username"`
	Updated  bool   `json:"updated"` // true if an existing user entry was updated
}

// BuiltinUserInfo is the non-sensitive info about one builtin user (never
// the password hash)
type BuiltinUserInfo struct {
	Username          string     `json:"username"`
	Groups            []string   `json:"groups"`
	Disabled          bool       `json:"disabled"`
	LockedUntil       *time.Time `json:"locked_until,omitempty"` // set while login is locked after repeated failures
	CreatedBy         string     `json:"created_by"`
	CreateTime        time.Time  `json:"create_time"`
	PasswordUpdatedAt time.Time  `json:"password_updated_at"`
	LastLoginAt       *time.Time `json:"last_login_at,omitempty"`
}

type UserListResponse struct {
	Users []BuiltinUserInfo `json:"users"`
}

type UserDeleteResponse struct {
	Username string `json:"username"`
}

// SecretRekeyResponse reports the result of re-encrypting stored secrets with
// the active master key. Skipped counts rows sealed with a key id that is not
// configured for the provider
type SecretRekeyResponse struct {
	Rekeyed int `json:"rekeyed"`
	Skipped int `json:"skipped"`
}

type AppReloadOption string

const (
	AppReloadOptionNone    AppReloadOption = "none"
	AppReloadOptionUpdated AppReloadOption = "updated"
	AppReloadOptionMatched AppReloadOption = "matched"
)

// Replication status states, most severe first: misconfigured (the service
// references an undefined litestream config), sidecar_down (the replication
// companion container is not running), pending (no data replicated yet),
// idle (replica is reachable but has not advanced recently; healthy for a
// quiet app, stale for a busy one), healthy.
const (
	ReplicationStateHealthy       = "healthy"
	ReplicationStateIdle          = "idle"
	ReplicationStatePending       = "pending"
	ReplicationStateSidecarDown   = "sidecar_down"
	ReplicationStateMisconfigured = "misconfigured"
	ReplicationStateSyncing       = "syncing"
	ReplicationStateError         = "error"
)

// ReplicationFileStatus is the replica state of one database file within a
// binding's replica location.
type ReplicationFileStatus struct {
	Path        string    `json:"path"` // relative to the binding data dir, e.g. data.db
	LastSync    time.Time `json:"last_sync,omitzero"`
	ReplicaTXID uint64    `json:"replica_txid,omitempty,omitzero"`
	Size        int64     `json:"size"`
}

// ReplicationStatusEntry is the replication state of one target: a server
// metadata database (kind "metadata") or one sqlite binding environment
// (kind "app", one row per binding per staged/prod environment in use).
type ReplicationStatusEntry struct {
	Kind             string    `json:"kind"` // metadata | app
	Target           string    `json:"target"`
	AppPaths         []string  `json:"app_paths,omitempty"`
	Env              string    `json:"env,omitempty"` // prod | staged (kind app)
	LitestreamConfig string    `json:"litestream_config"`
	Enabled          bool      `json:"enabled"`
	State            string    `json:"state"`
	SidecarRunning   *bool     `json:"sidecar_running,omitempty"` // nil when not determinable (kubernetes)
	LastSync         time.Time `json:"last_sync,omitzero"`
	ReplicaSize      int64     `json:"replica_size,omitempty,omitzero"`
	LocalTXID        uint64    `json:"local_txid,omitempty,omitzero"`   // metadata only
	ReplicaTXID      uint64    `json:"replica_txid,omitempty,omitzero"` // highest replicated TXID
	// Files is the per-database breakdown for app targets: with directory
	// watching a binding can replicate several database files
	Files []ReplicationFileStatus `json:"files,omitempty"`
	Error string                  `json:"error,omitempty"`
}

// ServerInfo is the openrun.in server_info API response: identity and
// runtime facts about this server. Everything here is readable from memory
// (no DB or external calls), so the API is safe on hot paths. The metadata
// replication entries come from the in-process litestream manager (kind
// "metadata" only); per-binding replication needs the full
// replication_status API.
type ServerInfo struct {
	Version             string                   `json:"version"`
	Commit              string                   `json:"commit"`
	Channel             string                   `json:"channel"` // release channel, like tip or stable
	License             string                   `json:"license"` // SPDX license identifier of the server build
	StartTime           time.Time                `json:"start_time"`
	UptimeSecs          int64                    `json:"uptime_secs"`
	MetadataDBType      string                   `json:"metadata_db_type"` // sqlite | postgres
	AuditDBType         string                   `json:"audit_db_type"`
	ContainerCommand    string                   `json:"container_command"` // configured value: "", auto, docker, ...
	ContainerRuntime    string                   `json:"container_runtime"` // resolved: docker | podman | kubernetes | ""
	IsLeader            bool                     `json:"is_leader"`
	MetadataReplication []ReplicationStatusEntry `json:"metadata_replication"`
	// Api is the state of the remote API and MCP surfaces, for the console's
	// MCP page and its API Access settings: what is on, what a login needs
	Api ApiStatus `json:"api"`
}

// ApiStatus describes the remote API surfaces of a server as configured
// (effective config: static plus dynamic): the transport prerequisites an
// enabled surface needs and each surface's state. Config facts only, no
// secrets; readable with config:basic_read like the rest of ServerInfo
type ApiStatus struct {
	// ExternalUrl is the issuer origin (api.external_url, else
	// security.callback_url, else the HTTPS listener on the default
	// domain); the MCP urls below are built from it. Empty when none applies
	ExternalUrl string `json:"external_url"`
	// CallbackUrl is security.callback_url (static config, normalized at load):
	// the origin the OAuth/OIDC/SAML providers call back to, where the
	// console derives the per-provider IdP settings from. Empty when unset
	CallbackUrl string `json:"callback_url"`
	// AuthCallbackDomain is the resolved security.auth_callback_domain (the
	// "auth." prefix combined with system.default_domain, or the full
	// domain): the host of the login page and the OAuth login/consent
	// pages. Empty when none resolves
	AuthCallbackDomain string `json:"auth_callback_domain"`
	// HttpsListener is set when the HTTPS listener is on (https.port is
	// not -1); TrustedProxies when security.trusted_proxies names a TLS
	// terminating proxy. An enabled management surface needs one of them
	HttpsListener  bool `json:"https_listener"`
	TrustedProxies bool `json:"trusted_proxies"`
	// RBACEnforced is false under security.unsafe_disable_rbac: no surface
	// is served then
	RBACEnforced bool `json:"rbac_enforced"`
	// AppDefaultAuth is security.app_default_auth_type, the login of apps
	// with auth default and of the app actions endpoint without ?auth=
	AppDefaultAuth string `json:"app_default_auth"`
	// Logins are the login mechanism names the surfaces and the app actions
	// endpoint can name: none, system, builtin and the [auth.*]/saml_<name>
	// entries, in display order
	Logins []string         `json:"logins"`
	MCP    ApiSurfaceStatus `json:"mcp"`     // the management MCP endpoint (/_openrun/mcp)
	Rest   ApiSurfaceStatus `json:"rest"`    // the management REST API (remote CLI)
	AppMCP AppMCPStatus     `json:"app_mcp"` // the app actions MCP endpoint (/_openrun/app_mcp)
}

// ApiSurfaceStatus is the state of one management surface
type ApiSurfaceStatus struct {
	Enabled bool     `json:"enabled"`
	Auth    []string `json:"auth"`          // login mechanisms ([api.<surface>] auth)
	Url     string   `json:"url,omitempty"` // the endpoint url, when an external url applies
}

// AppMCPStatus is the state of the aggregate app actions MCP endpoint
type AppMCPStatus struct {
	Enabled     bool     `json:"enabled"`       // [api.app_mcp] enable
	Served      bool     `json:"served"`        // enabled and RBAC enforced: the endpoint answers
	Url         string   `json:"url,omitempty"` // the endpoint url, when an external url applies
	AllowedAuth []string `json:"allowed_auth"`  // logins the ?auth= param may name; empty = any configured one
	MaxTools    int      `json:"max_tools"`
}

// Credential types stored in the credentials table
const (
	CredentialTypePAT          = "pat"
	CredentialTypeOAuthAccess  = "oauth_access"
	CredentialTypeOAuthRefresh = "oauth_refresh"
)

// Identity is a principal that credentials map to. PrincipalName is the
// provider:username string RBAC grants match; StableSubject is the provider's
// stable id (equals the username for builtin/admin). Groups is the provider
// group snapshot for federated identities (builtin groups are re-resolved
// live from config on every request instead)
type Identity struct {
	Id               string     `json:"id"`
	Provider         string     `json:"provider"`
	StableSubject    string     `json:"stable_subject"`
	PrincipalName    string     `json:"principal_name"`
	Groups           []string   `json:"groups"`
	GroupsObservedAt *time.Time `json:"groups_observed_at,omitempty"`
	DisabledAt       *time.Time `json:"disabled_at,omitempty"`
	CreateTime       time.Time  `json:"create_time"`
	Email            string     `json:"email,omitempty"` // verified email from the last federated login, "" when unknown
}

// Credential is one stored bearer credential (API key / OAuth token). The
// secret is stored only as a SHA-256 hash. Scopes nil means unscoped (RBAC
// alone governs); non-nil is the ceiling
type Credential struct {
	Id          string   `json:"id"`
	SecretHash  string   `json:"-"`
	Type        string   `json:"type"`
	IdentityId  string   `json:"identity_id"`
	Scopes      []string `json:"scopes,omitempty"`
	Resources   []string `json:"resources,omitempty"`
	Description string   `json:"description,omitempty"`
	// DestructiveConfirm is DestructiveConfirmSkip for a key which runs
	// destructive MCP tools without the confirmation prompt (openrun apikey
	// create --confirm skip), "" otherwise. A key can only relax the ask
	// mode of the surface or the app; it never overrides require
	DestructiveConfirm string     `json:"destructive_confirm,omitempty"`
	OAuthClientId      string     `json:"oauth_client_id,omitempty"`
	GrantId            string     `json:"grant_id,omitempty"`
	FamilyId           string     `json:"family_id,omitempty"`
	ReplacedById       string     `json:"replaced_by_id,omitempty"`
	ConsumedAt         *time.Time `json:"consumed_at,omitempty"`
	RevokedAt          *time.Time `json:"revoked_at,omitempty"`
	RevocationReason   string     `json:"revocation_reason,omitempty"`
	ExpiresAt          *time.Time `json:"expires_at,omitempty"` // nil = never expires
	CreatedBy          string     `json:"created_by"`
	CreateTime         time.Time  `json:"create_time"`
	LastUsedAt         *time.Time `json:"last_used_at,omitempty"`
}

// ApiKeyCreateRequest is the request to create an API key (PAT). User names
// the key's identity (provider:username, like builtin:alice); empty means the
// caller's own identity. Creating a key for another user requires the admin
// permission and audits as create_apikey_other
type ApiKeyCreateRequest struct {
	User        string   `json:"user"`
	ExpiresIn   string   `json:"expires_in"`  // Go duration, "never", or "" for the configured default (90d)
	Scopes      []string `json:"scopes"`      // permission globs; empty = unscoped (RBAC alone governs)
	Resources   []string `json:"resources"`   // "rest", "mcp"; empty = rest
	Description string   `json:"description"` //nolint:misspell
	// DestructiveConfirm is "skip" for a key which runs destructive MCP
	// tools without the confirmation prompt; "" keeps the surface setting
	DestructiveConfirm string `json:"destructive_confirm,omitempty"`
}

// ApiKeyCreateResponse carries the one-time plaintext key. The secret is
// never stored or shown again
type ApiKeyCreateResponse struct {
	Id        string     `json:"id"`
	Key       string     `json:"key"` // orun_pat_<id>_<secret>, shown once
	User      string     `json:"user"`
	Scopes    []string   `json:"scopes,omitempty"`     // applied scope ceiling; empty = unscoped
	Resources []string   `json:"resources,omitempty"`  // surfaces or the app's canonical MCP resource the key is bound to
	ExpiresAt *time.Time `json:"expires_at,omitempty"` // nil = never expires
	// DestructiveConfirm is "skip" when the key runs destructive MCP tools
	// without the confirmation prompt
	DestructiveConfirm string `json:"destructive_confirm,omitempty"`
}

// ApiKeyInfo is one API key's metadata (no secret material)
type ApiKeyInfo struct {
	Id          string   `json:"id"`
	User        string   `json:"user"`
	Type        string   `json:"type"` // pat | oauth_access | oauth_refresh
	Scopes      []string `json:"scopes,omitempty"`
	Resources   []string `json:"resources,omitempty"`
	Description string   `json:"description,omitempty"`
	// DestructiveConfirm is "skip" when the key runs destructive MCP tools
	// without the confirmation prompt
	DestructiveConfirm string     `json:"destructive_confirm,omitempty"`
	ExpiresAt          *time.Time `json:"expires_at,omitempty"`
	CreatedBy          string     `json:"created_by"`
	CreateTime         time.Time  `json:"create_time"`
	LastUsedAt         *time.Time `json:"last_used_at,omitempty"`
}

// ApiKeyListResponse lists API keys: the caller's own, or all with --all (admin)
type ApiKeyListResponse struct {
	Keys []ApiKeyInfo `json:"keys"`
}

// ApiKeyDeleteResponse confirms an API key deletion
type ApiKeyDeleteResponse struct {
	Id   string `json:"id"`
	User string `json:"user"`
}

// GetHTTPHeader returns the first value of the header with the given key.
// The key has to be a HTTP Canonical Header Key (case is important)
func GetHTTPHeader(header http.Header, key string) string {
	val := header[key]
	if len(val) > 0 {
		return val[0]
	}
	return ""
}

// Int64ToInt32 converts an int64 to an int32, returning an error if the value is out of range
func Int64ToInt32(v int64) (int32, error) {
	if v < math.MinInt32 || v > math.MaxInt32 {
		return 0, fmt.Errorf("value %d overflows int32", v)
	}
	return int32(v), nil
}

// PushFile is one file of a dev source push manifest. Name is slash
// separated and relative to the source root
type PushFile struct {
	Name   string `json:"name"`
	Sha256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Mode   uint32 `json:"mode,omitzero"`
}

// PushManifest is the full desired state of a managed dev app's source: the
// request of the push plan API and the manifest part of the push commit API
type PushManifest struct {
	Path     string     `json:"path"`
	Files    []PushFile `json:"files"`
	Approve  bool       `json:"approve,omitzero"`   // commit only: approve new plugin permissions (app:approve)
	NoDelete bool       `json:"no_delete,omitzero"` // commit only: keep files which earlier pushes uploaded and this one omits
}

// PushGenerated is a file the server generated in the app's source dir. For
// a removed file, Sha256 is the hash of its last content
type PushGenerated struct {
	Name   string `json:"name"`
	Sha256 string `json:"sha256"`
	Size   int64  `json:"size,omitzero"`
}

// PushPlanResponse is what a commit of the manifest would do
type PushPlanResponse struct {
	Generation       int             `json:"generation"`
	Missing          []string        `json:"missing"`   // names whose content the client has to upload
	Delete           []string        `json:"delete"`    // names a commit removes
	Conflicts        []string        `json:"conflicts"` // paths blocked by content push did not upload
	Generated        []PushGenerated `json:"generated"`
	GeneratedRemoved []PushGenerated `json:"generated_removed"`
}

// PushFileResponse is the content of one server generated file
type PushFileResponse struct {
	Name    string `json:"name"`
	Sha256  string `json:"sha256"`
	Content []byte `json:"content"`
}

// DevPushInfo describes the last push to a managed dev app
type DevPushInfo struct {
	Time    time.Time `json:"time"`
	User    string    `json:"user"`
	Changed int       `json:"changed"`
	Deleted int       `json:"deleted"`
}

// DevReloadInfo describes the last reload of a dev app
type DevReloadInfo struct {
	Id         int64     `json:"id"`
	Trigger    string    `json:"trigger"` // push, watch (a file change on the server), load (a request) or manual (the reload API)
	Start      time.Time `json:"start"`
	DurationMs int64     `json:"duration_ms"`
	Phase      string    `json:"phase,omitzero"` // of a failed reload: definition, build or container
	Error      string    `json:"error,omitzero"`
}

// DevApprovalInfo lists the plugin loads and permissions waiting for approval
type DevApprovalInfo struct {
	NeedsApproval  bool         `json:"needs_approval"`
	NewLoads       []string     `json:"new_loads"`
	NewPermissions []Permission `json:"new_permissions"`
}

// DevContainerInfo is the state of a dev app's container
type DevContainerInfo struct {
	Id      string `json:"id"`
	Name    string `json:"name"`
	Running bool   `json:"running"`
	State   string `json:"state"`
	Logs    string `json:"logs,omitzero"`
}

// Dev app states reported by DevStatusResponse
const (
	DevStateEmpty         = "empty"          // managed source, nothing pushed yet
	DevStateUnknown       = "unknown"        // no reload since the server started
	DevStateReloading     = "reloading"      // a reload is running
	DevStateOk            = "ok"             // last reload succeeded
	DevStateError         = "error"          // last reload failed
	DevStateNeedsApproval = "needs_approval" // plugin permissions are waiting for approval
)

// DevStatusResponse is the dev status of a dev app: the result of its last
// reload, and for a managed source the push state. The push commit API
// returns it with the Changed and Deleted counts of that push
type DevStatusResponse struct {
	Path             string            `json:"path"`
	Url              string            `json:"url"`
	State            string            `json:"state"`
	ManagedSource    bool              `json:"managed_source"`
	Profile          string            `json:"profile,omitzero"`      // the builder profile of the app
	PublishPath      string            `json:"publish_path,omitzero"` // where openrun app publish last published the app
	Generation       int               `json:"generation"`
	LastPush         *DevPushInfo      `json:"last_push,omitzero"`
	Reload           *DevReloadInfo    `json:"reload,omitzero"`
	Approval         *DevApprovalInfo  `json:"approval,omitzero"`
	Container        *DevContainerInfo `json:"container,omitzero"`
	Generated        []PushGenerated   `json:"generated"`
	GeneratedRemoved []PushGenerated   `json:"generated_removed"`
}

// PushCommitResponse is the result of a push commit
type PushCommitResponse struct {
	DevStatusResponse
	Changed int `json:"changed"`
	Deleted int `json:"deleted"`
}
