// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/openrundev/openrun/internal/system"
	"github.com/openrundev/openrun/internal/types"
)

// API_NAME identifies one management API operation: the audit operation
// name, the MCP tool name and the [api.mcp]/[api.rest] config key
type API_NAME string

const (
	API_STOP_SERVER          API_NAME = "stop_server"
	API_RESTART_SERVER       API_NAME = "restart_server"
	API_SERVER_STATUS        API_NAME = "server_status"
	API_SERVER_VERSION       API_NAME = "server_version"
	API_METADATA_HEALTH      API_NAME = "metadata_health"
	API_LIST_APPS            API_NAME = "list_apps"
	API_GET_APP              API_NAME = "get_app"
	API_CREATE_APP           API_NAME = "create_app"
	API_PUSH_PLAN            API_NAME = "push_plan"
	API_PUSH_APP             API_NAME = "push_app"
	API_PUSH_FILE            API_NAME = "push_file"
	API_DEV_STATUS           API_NAME = "dev_status"
	API_PUBLISH_APP          API_NAME = "publish_app"
	API_LIST_PROFILES        API_NAME = "list_profiles"
	API_GET_PROFILE          API_NAME = "get_profile"
	API_DELETE_APPS          API_NAME = "delete_apps"
	API_APPROVE_APPS         API_NAME = "approve_apps"
	API_RELOAD_APPS          API_NAME = "reload_apps"
	API_PROMOTE_APPS         API_NAME = "promote_apps"
	API_START_APP            API_NAME = "start_app"
	API_CREATE_PREVIEW       API_NAME = "create_preview"
	API_UPDATE_SETTINGS      API_NAME = "update_settings"
	API_UPDATE_METADATA      API_NAME = "update_metadata"
	API_UPDATE_LINKS         API_NAME = "update_links"
	API_UPDATE_PARAMS        API_NAME = "update_params"
	API_LIST_VERSIONS        API_NAME = "list_versions"
	API_LIST_FILES           API_NAME = "list_files"
	API_VERSION_SWITCH       API_NAME = "version_switch"
	API_LIST_WEBHOOKS        API_NAME = "list_webhooks"
	API_TOKEN_CREATE         API_NAME = "token_create"
	API_TOKEN_DELETE         API_NAME = "token_delete"
	API_APPLY                API_NAME = "apply"
	API_APPLY_DELETE         API_NAME = "apply_delete"
	API_EXPORT_APPS          API_NAME = "export_apps"
	API_PRETTY_PRINT         API_NAME = "pretty_print"
	API_SYNC_CREATE          API_NAME = "sync_create"
	API_SYNC_RUN             API_NAME = "sync_run"
	API_SYNC_DELETE          API_NAME = "sync_delete"
	API_LIST_SYNC            API_NAME = "list_sync"
	API_LIST_JOBS            API_NAME = "list_jobs"
	API_RUN_JOB              API_NAME = "run_job"
	API_LIST_JOB_RUNS        API_NAME = "list_job_runs"
	API_JOB_LOGS             API_NAME = "job_logs"
	API_CANCEL_JOB           API_NAME = "cancel_job"
	API_LIST_ACTIONS         API_NAME = "list_actions"
	API_GET_ACTION           API_NAME = "get_action"
	API_RUN_ACTION           API_NAME = "run_action"
	API_SUGGEST_ACTION       API_NAME = "suggest_action"
	API_ACTIONS_OPENAPI      API_NAME = "actions_openapi"
	API_ACTION_FILE          API_NAME = "action_file"
	API_LIST_ACTION_RUNS     API_NAME = "list_action_runs"
	API_GET_ACTION_RUN       API_NAME = "get_action_run"
	API_ACTION_RUN_OUTPUT    API_NAME = "action_run_output"
	API_CANCEL_ACTION_RUN    API_NAME = "cancel_action_run"
	API_SERVICE_CREATE       API_NAME = "service_create"
	API_SERVICE_UPDATE       API_NAME = "service_update"
	API_SERVICE_DELETE       API_NAME = "service_delete"
	API_LIST_SERVICES        API_NAME = "list_services"
	API_SERVICE_HEALTH       API_NAME = "service_health"
	API_PROVIDER_INSTALL     API_NAME = "provider_install"
	API_PROVIDER_UNINSTALL   API_NAME = "provider_uninstall"
	API_LIST_PROVIDERS       API_NAME = "list_providers"
	API_BINDING_CREATE       API_NAME = "binding_create"
	API_BINDING_UPDATE       API_NAME = "binding_update"
	API_BINDING_DELETE       API_NAME = "binding_delete"
	API_BINDING_GET          API_NAME = "binding_get"
	API_LIST_BINDINGS        API_NAME = "list_bindings"
	API_BINDING_SHOW_ACCOUNT API_NAME = "binding_show_account"
	API_BINDING_RUN_COMMAND  API_NAME = "binding_run_command"
	API_BINDING_HEALTH       API_NAME = "binding_health"
	API_REPLICATION_STATUS   API_NAME = "replication_status"
	API_SECRET_CREATE        API_NAME = "secret_create"
	API_SECRET_GET           API_NAME = "secret_get"
	API_SECRET_REVEAL        API_NAME = "secret_reveal"
	API_SECRET_DELETE        API_NAME = "secret_delete"
	API_LIST_SECRETS         API_NAME = "list_secrets"
	API_SECRET_REKEY         API_NAME = "secret_rekey"
	API_USER_ADD             API_NAME = "user_add"
	API_USER_DELETE          API_NAME = "user_delete"
	API_USER_LIST            API_NAME = "user_list"
	API_USER_GET             API_NAME = "user_get"
	API_CONFIG_GET           API_NAME = "config_get"
	API_CONFIG_UPDATE        API_NAME = "config_update"
	API_CREATE_APIKEY        API_NAME = "create_apikey"
	API_CREATE_APIKEY_OTHER  API_NAME = "create_apikey_other"
	API_LIST_APIKEYS         API_NAME = "list_apikeys"
	API_DELETE_APIKEY        API_NAME = "delete_apikey"
	API_DELETE_APIKEY_OTHER  API_NAME = "delete_apikey_other"
)

// The operation registry: every management API operation declared once, with
// its primary permission (used as the credential scope for MCP tool metadata),
// read-only/destructive flags (MCP tool annotations) and per-invoker default
// availability. Operation names are the audit operation vocabulary
// (create_app, list_apps, ...) and are the keys accepted in the
// [api.mcp]/[api.rest] enable_apis/disable_apis config lists.
//
// Dangerous request variants are separate logical operations (secret_reveal
// vs secret_get, create_apikey_other vs create_apikey): the REST adapters
// resolve to the logical op after request validation, so invoker policy and
// audit key on the logical op.

// Invoker type markers stored in the request context (types.API_INVOKER)
const (
	InvokerPlugin = "plugin"
	InvokerUDS    = "uds"
	InvokerRest   = "rest"
	InvokerMCP    = "mcp"
)

type apiOperation struct {
	Scope       types.RBACPermission // primary permission; "" for connectivity ops
	ReadOnly    bool                 // MCP ReadOnlyHint
	Destructive bool                 // MCP DestructiveHint
	MCPDisabled bool                 // disabled by default for the MCP invoker

	// DestructiveWhen decides per call whether the operation is destructive
	// (run_action: the action's own destructive hint), for the MCP
	// confirmation of operations which are not destructive as a whole. The
	// tool annotation stays that of Destructive
	DestructiveWhen func(ctx context.Context, s *Server, in any) bool
	// ConfirmMode resolves the destructive_confirm mode of a DestructiveWhen
	// operation from its target (the app's action.destructive_confirm for
	// run_action): the mode, whether a key relaxed it, and false when the
	// target cannot be resolved (the surface mode then applies)
	ConfirmMode func(ctx context.Context, s *Server, in any) (string, bool, bool)
	// ConfirmMessage builds the confirmation prompt of a DestructiveWhen
	// operation from the input and the dry-run preview, in place of the
	// generic operation prompt
	ConfirmMessage func(ctx context.Context, s *Server, in any, preview any) string
	// PreviewError inspects the dry-run preview of a DestructiveWhen
	// operation: a non-empty message is a validation failure the caller
	// can correct, returned as a tool error instead of the confirmation
	PreviewError func(preview any) string

	// Description documents the operation for consumers of the catalog; it
	// is the MCP tool description
	Description string

	// MCPExcluded, when non-empty, is the reason this operation has no MCP
	// tool (CLI-oriented output, logical resolution of another op, ...).
	// The catalog parity test enforces that every op either registers a
	// tool or carries a reason here
	MCPExcluded string

	// REST route. serveInternal builds the management router from these
	// fields; an entry with an empty Path is a logical operation (resolved
	// inside a handler after request validation, like secret_reveal) and
	// gets no route of its own
	Method            string                                         // http method
	Path              string                                         // route under /_openrun
	ApiFunc           func(h *Handler, r *http.Request) (any, error) // method expression, (*Handler).getApps
	RunVersionCleanup bool                                           // run app version cleanup after success
	MaxBodyBytes      int64                                          // request body cap; 0 = default
}

var apiRegistry map[API_NAME]apiOperation

// Populated in init: several handler methods referenced here transitively
// consult apiRegistry themselves (checkApiOpEnabled), which the compiler
// conservatively reports as an initialization cycle for a direct var literal
func init() {
	apiRegistry = map[API_NAME]apiOperation{
		// Server lifecycle: default-disabled for MCP
		API_STOP_SERVER: {Description: "Stop the OpenRun server (disabled for MCP by default)",
			Scope: types.PermissionServerStop, Destructive: true, MCPDisabled: true,
			Method: http.MethodPost, Path: "/stop", ApiFunc: (*Handler).stopServer},
		API_RESTART_SERVER: {Description: "Zero downtime in-place restart (disabled for MCP by default)",
			Scope: types.PermissionServerStop, Destructive: true, MCPDisabled: true,
			Method: http.MethodPost, Path: "/restart", ApiFunc: (*Handler).restartServer},
		API_SERVER_STATUS: {Description: "Check server connectivity",
			ReadOnly: true,
			Method:   http.MethodGet, Path: "/server_status", ApiFunc: (*Handler).serverStatus},
		API_SERVER_VERSION: {Description: "Get the OpenRun server version",
			ReadOnly: true,
			Method:   http.MethodGet, Path: "/server_version", ApiFunc: (*Handler).serverVersion},
		API_METADATA_HEALTH: {MCPExcluded: "handler-level DB diagnostics, use server_status",
			ReadOnly: true,
			Method:   http.MethodGet, Path: "/metadata_health", ApiFunc: (*Handler).metadataHealth},

		// Apps
		API_LIST_APPS: {Description: "List apps, optionally filtered by a path glob. Returns app metadata including staging/prod state",
			Scope: types.PermissionRead, ReadOnly: true,
			Method: http.MethodGet, Path: "/apps", ApiFunc: (*Handler).getApps},
		API_GET_APP: {Description: "Get one app's details by path",
			Scope: types.PermissionRead, ReadOnly: true,
			Method: http.MethodGet, Path: "/app", ApiFunc: (*Handler).getApp},
		API_CREATE_APP: {Description: "Create a new app from a source url at the given path. The app is live at its path as soon as it is created, with its staging instance at the same version (later reloads land in staging until promote_apps). Its login is the auth value, default security.app_default_auth_type (none unless configured): set auth to protect a new app. " +
			"To develop an app from a local checkout, set dev and leave source_url empty: the server allocates an empty source dir, which the openrun CLI on the developer's machine fills with `openrun app push <sourceDir> <appPath>` (every push reloads the app and prints the result); dev_status then reports reload errors and container logs. Such an app can be given a builder profile (list_profiles): the result then has the profile's instructions and scaffold files. It is released as a prod app with publish_app",
			Scope:  types.PermissionCreate,
			Method: http.MethodPost, Path: "/app", ApiFunc: (*Handler).createApp},
		API_PUSH_PLAN: {MCPExcluded: "part of the source push, which uploads files: use the openrun app push CLI command",
			Scope:  types.PermissionUpdate,
			Method: http.MethodPost, Path: "/app/push/plan", ApiFunc: (*Handler).pushPlan, MaxBodyBytes: maxPushManifestBytes},
		API_PUSH_APP: {MCPExcluded: "uploads files: use the openrun app push CLI command",
			Scope:  types.PermissionUpdate,
			Method: http.MethodPost, Path: "/app/push", ApiFunc: (*Handler).pushApp, MaxBodyBytes: maxPushUploadBytes},
		API_PUSH_FILE: {MCPExcluded: "part of the source push: use the openrun app push CLI command",
			Scope: types.PermissionUpdate, ReadOnly: true,
			Method: http.MethodGet, Path: "/app/push/file", ApiFunc: (*Handler).pushFile},
		API_DEV_STATUS: {Description: "Get the dev status of a dev app: the result of its last reload with the error text (which includes the image build output for a failed build), plugin permissions waiting for approval, and the state of its container with the last log lines (set logs). For an app created with dev and no source_url it also reports the push state; `openrun app push` prints the same after each push",
			Scope: types.PermissionReadDetail, ReadOnly: true,
			Method: http.MethodGet, Path: "/app/dev_status", ApiFunc: (*Handler).devStatus},
		API_PUBLISH_APP: {Description: "Release a dev app which is filled by `openrun app push` as a prod app, from the source the server has for it (push first; nothing is uploaded here). publish_path is the prod app path, needed the first time. Without a git target (no profile, or a profile with publish_to local) the app is created or updated on this server: the first publish is live, a later one lands on its staging app and promote makes it live; approve approves the plugin permissions the source asks for, and without it a publish which needs approval is refused with the list. With a git target (profile with publish_to git) the source and the app declaration are committed to the repo, and a sync entry deploys them: sync runs that entry now. Do not publish, approve or promote unless the user asked for the release",
			Scope: types.PermissionUpdate, Destructive: true, // creates or updates a prod app: an apply, a promote, a git push, a sync run
			Method: http.MethodPost, Path: "/app/publish", ApiFunc: (*Handler).publishApp, RunVersionCleanup: true},
		API_LIST_PROFILES: {Description: "List the builder profiles an app developed from a local checkout can be created with (create_app with dev and profile). A profile sets the app spec, offers services to bind, carries instructions for writing the app and decides where the app is published. required tells whether a dev app needs one",
			Scope: types.PermissionBuilderList, ReadOnly: true,
			Method: http.MethodGet, Path: "/app_profiles", ApiFunc: (*Handler).listAppProfiles},
		API_GET_PROFILE: {Description: "Get one builder profile with its instructions for writing the app (follow them; with replace_guide they stand in place of the general app authoring guidance) and the scaffold files of its spec, to be written into the local source directory before the first push",
			Scope: types.PermissionBuilderList, ReadOnly: true,
			Method: http.MethodGet, Path: "/app_profile", ApiFunc: (*Handler).getAppProfile},
		API_DELETE_APPS: {Description: "Delete the apps matching a path glob",
			Scope: types.PermissionDelete, Destructive: true,
			Method: http.MethodDelete, Path: "/app", ApiFunc: (*Handler).deleteApps, RunVersionCleanup: true},
		API_APPROVE_APPS: {Description: "Approve the plugin permissions of the apps matching a path glob",
			Scope:  types.PermissionApprove,
			Method: http.MethodPost, Path: "/approve", ApiFunc: (*Handler).approveApps},
		API_RELOAD_APPS: {Description: "Reload the apps matching a path glob from their source",
			Scope:  types.PermissionReload,
			Method: http.MethodPost, Path: "/reload", ApiFunc: (*Handler).reloadApps, RunVersionCleanup: true},
		API_PROMOTE_APPS: {Description: "Promote staging to prod for the apps matching a path glob",
			Scope: types.PermissionPromote, Destructive: true,
			Method: http.MethodPost, Path: "/promote", ApiFunc: (*Handler).promoteApps, RunVersionCleanup: true},
		API_START_APP: {MCPExcluded: "for scripts which call an app outside its url; an MCP caller starts an app by using it (run_action)",
			Scope:  types.PermissionAccess,
			Method: http.MethodPost, Path: "/app/start", ApiFunc: (*Handler).startApp},
		API_CREATE_PREVIEW: {Description: "Create a preview app for a git commit",
			Scope:  types.PermissionPreview,
			Method: http.MethodPost, Path: "/preview", ApiFunc: (*Handler).previewApp},
		API_UPDATE_SETTINGS: {Description: "Update app settings: staging and preview write access. Omitted fields are left unchanged. Auth type, git auth and spec are app metadata, updated with update_metadata",
			Scope:  types.PermissionUpdate,
			Method: http.MethodPost, Path: "/app_settings", ApiFunc: (*Handler).updateAppSettings},
		API_UPDATE_METADATA: {Description: "Update app metadata (spec, app config, container options) on the staging version",
			Scope:  types.PermissionUpdate,
			Method: http.MethodPost, Path: "/app_metadata", ApiFunc: (*Handler).updateAppMetadata, RunVersionCleanup: true},
		API_UPDATE_LINKS: {Description: "Link a plugin to an account for the matched apps",
			Scope:  types.PermissionUpdate,
			Method: http.MethodPost, Path: "/link_account", ApiFunc: (*Handler).accountLink, RunVersionCleanup: true},
		API_UPDATE_PARAMS: {Description: "Set or delete one app parameter value on the staging version",
			Scope:  types.PermissionUpdate,
			Method: http.MethodPost, Path: "/update_param", ApiFunc: (*Handler).updateParam, RunVersionCleanup: true},
		API_LIST_VERSIONS: {Description: "List the versions of an app",
			Scope: types.PermissionReadDetail, ReadOnly: true,
			Method: http.MethodGet, Path: "/version", ApiFunc: (*Handler).versionList},
		API_LIST_FILES: {Description: "List the files in an app version",
			Scope: types.PermissionReadDetail, ReadOnly: true,
			Method: http.MethodGet, Path: "/version/files", ApiFunc: (*Handler).versionFiles},
		API_VERSION_SWITCH: {Description: "Switch an app to a different version (rollback/rollforward)",
			Scope: types.PermissionUpdate, Destructive: true,
			Method: http.MethodPost, Path: "/version", ApiFunc: (*Handler).versionSwitch},
		API_LIST_WEBHOOKS: {Description: "List an app's webhook tokens",
			Scope: types.PermissionTokenRead, ReadOnly: true,
			Method: http.MethodGet, Path: "/app_webhook_token", ApiFunc: (*Handler).tokenList},
		API_TOKEN_CREATE: {Description: "Create a webhook token for an app",
			Scope:  types.PermissionTokenManage,
			Method: http.MethodPost, Path: "/app_webhook_token", ApiFunc: (*Handler).tokenCreate},
		API_TOKEN_DELETE: {Description: "Delete a webhook token from an app",
			Scope:  types.PermissionTokenManage,
			Method: http.MethodDelete, Path: "/app_webhook_token", ApiFunc: (*Handler).tokenDelete},
		API_APPLY: {Description: "Declaratively apply an app configuration file (server-local path or git url)",
			Scope:  types.PermissionApply,
			Method: http.MethodPost, Path: "/apply", ApiFunc: (*Handler).apply, RunVersionCleanup: true},
		API_APPLY_DELETE: {Description: "Delete the apps declared in an apply file",
			Scope: types.PermissionApply, Destructive: true,
			Method: http.MethodDelete, Path: "/apply", ApiFunc: (*Handler).applyDelete, RunVersionCleanup: true},
		API_EXPORT_APPS: {MCPExcluded: "produces server-side export files, CLI oriented",
			Scope: types.PermissionReadDetail, ReadOnly: true,
			Method: http.MethodGet, Path: "/export", ApiFunc: (*Handler).export},
		API_PRETTY_PRINT: {MCPExcluded: "CLI formatting helper for apply files",
			ReadOnly: true,
			Method:   http.MethodGet, Path: "/pretty_print", ApiFunc: (*Handler).prettyPrint},

		// Sync
		API_SYNC_CREATE: {Description: "Create a sync entry keeping apps in sync with an apply file",
			Scope:  types.PermissionSyncCreate,
			Method: http.MethodPost, Path: "/sync", ApiFunc: (*Handler).createSyncEntry, RunVersionCleanup: true},
		API_SYNC_RUN: {Description: "Run a sync entry now",
			Scope:  types.PermissionSyncRun,
			Method: http.MethodPost, Path: "/sync/run", ApiFunc: (*Handler).runSyncEntry, RunVersionCleanup: true},
		API_SYNC_DELETE: {Description: "Delete a sync entry",
			Scope: types.PermissionSyncDelete, Destructive: true,
			Method: http.MethodDelete, Path: "/sync", ApiFunc: (*Handler).deleteSyncEntry},
		API_LIST_SYNC: {Description: "List the sync entries (declarative git sync schedules)",
			Scope: types.PermissionSyncRead, ReadOnly: true,
			Method: http.MethodGet, Path: "/sync", ApiFunc: (*Handler).listSyncEntries},

		// Jobs
		API_LIST_JOBS: {Description: "List the jobs (scheduled, manual and before_deploy) of the apps matching a path glob, with their last run",
			Scope: types.PermissionRead, ReadOnly: true,
			Method: http.MethodGet, Path: "/jobs", ApiFunc: (*Handler).listJobs},
		API_RUN_JOB: {Description: "Run a job of an app now, on its prod (or stage) instance; optionally wait for the run to finish",
			Scope:  types.PermissionUpdate,
			Method: http.MethodPost, Path: "/jobs/run", ApiFunc: (*Handler).runJob},
		API_LIST_JOB_RUNS: {Description: "List the job runs of an app (prod and stage instances), newest first",
			Scope: types.PermissionReadDetail, ReadOnly: true,
			Method: http.MethodGet, Path: "/jobs/runs", ApiFunc: (*Handler).listJobRuns},
		API_JOB_LOGS: {Description: "Get the output of a job run, read from its container while it exists",
			Scope: types.PermissionReadDetail, ReadOnly: true,
			Method: http.MethodGet, Path: "/jobs/logs", ApiFunc: (*Handler).jobLogs},
		API_CANCEL_JOB: {Description: "Cancel an active job run",
			Scope: types.PermissionUpdate, Destructive: true,
			Method: http.MethodPost, Path: "/jobs/cancel", ApiFunc: (*Handler).cancelJobRun},

		// App actions. The scope is app:access: a caller runs an action under
		// the checks a browser user of the app gets (the app's login provider,
		// app:access, the action's permit list), see actions.go
		API_LIST_ACTIONS: {Description: "List the actions the caller can run, for the apps matching a path glob. Actions are operations an app exposes (with a form UI), each with typed params",
			Scope: types.PermissionAccess, ReadOnly: true,
			Method: http.MethodGet, Path: "/actions", ApiFunc: (*Handler).listActions},
		API_GET_ACTION: {Description: "Get the param definitions (names, types, defaults, options) and the args JSON schema of an app action",
			Scope: types.PermissionAccess, ReadOnly: true,
			Method: http.MethodGet, Path: "/actions/schema", ApiFunc: (*Handler).getAction},
		API_RUN_ACTION: {Description: "Run an app action with the given args, as the calling user. dry_run=true validates the args without running. Use get_action for the params",
			Scope: types.PermissionAccess, DestructiveWhen: runActionDestructive, ConfirmMode: runActionConfirmMode, ConfirmMessage: runActionConfirmMessage, PreviewError: runActionPreviewError,
			Method: http.MethodPost, Path: "/actions/run", ApiFunc: (*Handler).runAction, MaxBodyBytes: actionMaxBodyBytes},
		API_SUGGEST_ACTION: {Description: "Get suggested arg values for an app action from its suggest handler, given a partial set of args",
			Scope: types.PermissionAccess, ReadOnly: true,
			Method: http.MethodPost, Path: "/actions/suggest", ApiFunc: (*Handler).suggestAction, MaxBodyBytes: actionMaxBodyBytes},
		API_ACTIONS_OPENAPI: {MCPExcluded: "OpenAPI document of the app level REST API, use get_action",
			Scope: types.PermissionAccess, ReadOnly: true,
			Method: http.MethodGet, Path: "/actions/openapi", ApiFunc: (*Handler).actionsOpenAPI},
		API_ACTION_FILE: {MCPExcluded: "file download for the CLI; the MCP tools of an app return result files inline",
			Scope: types.PermissionAccess, ReadOnly: true,
			Method: http.MethodGet, Path: "/actions/file", ApiFunc: (*Handler).actionFile},
		// Async action runs (is_async=True actions): run_action returns the
		// started run, these read and cancel it
		API_LIST_ACTION_RUNS: {Description: "List the background runs of async actions, newest first: those of one app, or of every app matching a path glob (default all); optionally one action, filtered by status. A full page returns next_before, the before cursor of the next page",
			Scope: types.PermissionAccess, ReadOnly: true,
			Method: http.MethodGet, Path: "/actions/runs", ApiFunc: (*Handler).listActionRuns},
		API_GET_ACTION_RUN: {Description: "Get a background action run: its status, args and, once finished, its result values or output summary. wait (seconds) waits for the run to end",
			Scope: types.PermissionAccess, ReadOnly: true,
			Method: http.MethodGet, Path: "/actions/runs/get", ApiFunc: (*Handler).getActionRun},
		API_ACTION_RUN_OUTPUT: {MCPExcluded: "output paging for the CLI; get_action_run returns the output tail of a run",
			Scope: types.PermissionAccess, ReadOnly: true,
			Method: http.MethodGet, Path: "/actions/runs/output", ApiFunc: (*Handler).actionRunOutput},
		API_CANCEL_ACTION_RUN: {Description: "Cancel an active background action run",
			Scope: types.PermissionAccess, Destructive: true,
			Method: http.MethodPost, Path: "/actions/runs/cancel", ApiFunc: (*Handler).cancelActionRun},

		// Services
		API_SERVICE_CREATE: {Description: "Create a managed service (postgres, redis, ...)",
			Scope:  types.PermissionServiceCreate,
			Method: http.MethodPost, Path: "/service", ApiFunc: (*Handler).createService},
		API_SERVICE_UPDATE: {Description: "Update a managed service's configuration",
			Scope:  types.PermissionServiceUpdate,
			Method: http.MethodPut, Path: "/service", ApiFunc: (*Handler).updateService},
		API_SERVICE_DELETE: {Description: "Delete a managed service",
			Scope: types.PermissionServiceDelete, Destructive: true,
			Method: http.MethodDelete, Path: "/service", ApiFunc: (*Handler).deleteService},
		API_LIST_SERVICES: {Description: "List the services (managed backends like postgres, redis)",
			Scope: types.PermissionServiceRead, ReadOnly: true,
			Method: http.MethodGet, Path: "/services", ApiFunc: (*Handler).listServices},
		API_SERVICE_HEALTH: {Description: "Check a service's health (admin connection + no-op operation)",
			Scope: types.PermissionServiceRead, ReadOnly: true,
			Method: http.MethodGet, Path: "/service/health", ApiFunc: (*Handler).serviceHealth},

		// Providers: install/uninstall are RCE-equivalent, MCP default-disabled
		API_PROVIDER_INSTALL: {Description: "Install a binding provider binary (RCE-equivalent, disabled for MCP by default)",
			Scope: types.PermissionProviderManage, MCPDisabled: true,
			Method: http.MethodPost, Path: "/provider", ApiFunc: (*Handler).installProvider},
		API_PROVIDER_UNINSTALL: {Description: "Uninstall a binding provider (disabled for MCP by default)",
			Scope: types.PermissionProviderManage, Destructive: true, MCPDisabled: true,
			Method: http.MethodDelete, Path: "/provider", ApiFunc: (*Handler).uninstallProvider},
		API_LIST_PROVIDERS: {Description: "List the installed binding providers",
			Scope: types.PermissionProviderRead, ReadOnly: true,
			Method: http.MethodGet, Path: "/providers", ApiFunc: (*Handler).listProviders},

		// Bindings; binding_show_account reveals credentials, MCP default-disabled
		API_BINDING_CREATE: {Description: "Create a binding (app to service connection)",
			Scope:  types.PermissionBindingCreate,
			Method: http.MethodPost, Path: "/binding", ApiFunc: (*Handler).createBinding},
		API_BINDING_UPDATE: {Description: "Update a binding's grants",
			Scope:  types.PermissionBindingUpdate,
			Method: http.MethodPut, Path: "/binding", ApiFunc: (*Handler).updateBinding},
		API_BINDING_DELETE: {Description: "Delete a binding",
			Scope: types.PermissionBindingDelete, Destructive: true,
			Method: http.MethodDelete, Path: "/binding", ApiFunc: (*Handler).deleteBinding},
		API_BINDING_GET: {Description: "Get one binding's details",
			Scope: types.PermissionBindingRead, ReadOnly: true,
			Method: http.MethodGet, Path: "/binding", ApiFunc: (*Handler).getBinding},
		API_LIST_BINDINGS: {Description: "List the bindings (app to service connections)",
			Scope: types.PermissionBindingRead, ReadOnly: true,
			Method: http.MethodGet, Path: "/bindings", ApiFunc: (*Handler).listBindings},
		API_BINDING_SHOW_ACCOUNT: {Description: "Reveal a binding's account credentials (disabled for MCP by default)",
			Scope: types.PermissionBindingReveal, ReadOnly: true, MCPDisabled: true,
			Method: http.MethodGet, Path: "/binding/account", ApiFunc: (*Handler).getBindingAccount},
		API_BINDING_RUN_COMMAND: {Description: "Run a provider command through a binding account",
			Scope:  types.PermissionBindingRunCommand,
			Method: http.MethodPost, Path: "/binding/run-command", ApiFunc: (*Handler).runBindingCommand},
		API_BINDING_HEALTH: {Description: "Check a binding account's health",
			Scope: types.PermissionBindingRead, ReadOnly: true,
			Method: http.MethodGet, Path: "/binding/health", ApiFunc: (*Handler).bindingHealth},

		API_REPLICATION_STATUS: {Description: "Get the metadata replication status",
			Scope: types.PermissionConfigBasicRead, ReadOnly: true,
			Method: http.MethodGet, Path: "/replication/status", ApiFunc: (*Handler).replicationStatus},

		// Secrets: reveal and rekey are MCP default-disabled; secret_get is
		// metadata only (the reveal request variant resolves to secret_reveal)
		API_SECRET_CREATE: {Description: "Create or update a secret",
			Scope:  types.PermissionSecretCreate,
			Method: http.MethodPost, Path: "/secret", ApiFunc: (*Handler).createSecret, MaxBodyBytes: MAX_SECRET_UPLOAD_SIZE},
		API_SECRET_GET: {Description: "Get one secret's metadata (never the value; value reveal is a separate operation, disabled for MCP by default)",
			Scope: types.PermissionSecretRead, ReadOnly: true,
			Method: http.MethodGet, Path: "/secret", ApiFunc: (*Handler).getSecret},
		API_SECRET_REVEAL: {Description: "Reveal a secret's value (disabled for MCP by default)",
			Scope: types.PermissionSecretReveal, ReadOnly: true, MCPDisabled: true},
		API_SECRET_DELETE: {Description: "Delete a secret",
			Scope: types.PermissionSecretDelete, Destructive: true,
			Method: http.MethodDelete, Path: "/secret", ApiFunc: (*Handler).deleteSecret},
		API_LIST_SECRETS: {Description: "List secret names and metadata (never values)",
			Scope: types.PermissionSecretRead, ReadOnly: true,
			Method: http.MethodGet, Path: "/secrets", ApiFunc: (*Handler).listSecrets},
		API_SECRET_REKEY: {Description: "Re-encrypt stored secrets with the active master key (disabled for MCP by default)",
			Scope: types.PermissionSecretCreate, MCPDisabled: true,
			Method: http.MethodPost, Path: "/secret/rekey", ApiFunc: (*Handler).rekeySecrets},

		// Builtin user management: the write operations are MCP
		// default-disabled (a user can be created in any group)
		API_USER_ADD: {Description: "Create or update a builtin user: password, groups, disable/enable/unlock (disabled for MCP by default)",
			Scope: types.PermissionUserUpdate, MCPDisabled: true,
			Method: http.MethodPost, Path: "/user", ApiFunc: (*Handler).userUpdate},
		API_USER_DELETE: {Description: "Delete a builtin user and revoke their API keys (disabled for MCP by default)",
			Scope: types.PermissionUserDelete, Destructive: true, MCPDisabled: true,
			Method: http.MethodDelete, Path: "/user", ApiFunc: (*Handler).userDelete},
		API_USER_LIST: {Description: "List the builtin users (no passwords)",
			Scope: types.PermissionUserRead, ReadOnly: true,
			Method: http.MethodGet, Path: "/users", ApiFunc: (*Handler).userList},
		API_USER_GET: {Description: "Get one builtin user: groups, disabled/locked state, last login (no password)",
			Scope: types.PermissionUserRead, ReadOnly: true,
			Method: http.MethodGet, Path: "/user", ApiFunc: (*Handler).userGet},

		// Config: config_update can grant everything else, MCP default-disabled
		API_CONFIG_GET: {Description: "Get the dynamic server configuration (RBAC, config entries)",
			Scope: types.PermissionConfigRead, ReadOnly: true,
			Method: http.MethodGet, Path: "/config", ApiFunc: (*Handler).configGet},
		API_CONFIG_UPDATE: {Description: "Update the dynamic server config (RBAC, entries; disabled for MCP by default)",
			Scope: types.PermissionConfigUpdate, MCPDisabled: true,
			Method: http.MethodPost, Path: "/config", ApiFunc: (*Handler).configUpdate},

		// API keys: creating/deleting another user's key is a separate,
		// prominently audited logical op, MCP default-disabled
		API_CREATE_APIKEY: {Description: "Create an API key. The key is returned once and never stored",
			Scope:  types.PermissionApiKeyManageSelf,
			Method: http.MethodPost, Path: "/apikey", ApiFunc: (*Handler).createApiKey},
		API_CREATE_APIKEY_OTHER: {MCPExcluded: "logical resolution of create_apikey (user != caller)",
			Scope: types.PermissionAdmin, MCPDisabled: true},
		API_LIST_APIKEYS: {Description: "List the caller's API keys (metadata only)",
			Scope: types.PermissionApiKeyManageSelf, ReadOnly: true,
			Method: http.MethodGet, Path: "/apikey", ApiFunc: (*Handler).listApiKeys},
		API_DELETE_APIKEY: {Description: "Delete an API key by id",
			Scope: types.PermissionApiKeyManageSelf, Destructive: true,
			Method: http.MethodDelete, Path: "/apikey", ApiFunc: (*Handler).deleteApiKey},
		API_DELETE_APIKEY_OTHER: {MCPExcluded: "logical resolution of delete_apikey (owner != caller)",
			Scope: types.PermissionAdmin, Destructive: true, MCPDisabled: true},
	}
}

// apiSurfaceEnabled reports whether the surface ("rest"/"mcp") is enabled
// ([api.<surface>] enable)
func apiSurfaceEnabled(config *types.ServerConfig, surface string) bool {
	surfaceConfig, ok := config.Api.Surface(surface)
	return ok && surfaceConfig.Enabled()
}

// apiOpEnabled reports whether the operation is enabled for the invoker,
// combining the registry defaults with the [api.<surface>] enable_apis /
// disable_apis overrides. The uds and plugin invokers are always fully
// enabled: UDS is the recovery path, and the console's in-process plugin
// calls carry the session identity with RBAC as the gate
func (s *Server) apiOpEnabled(invoker string, operation API_NAME) bool {
	var surface types.ApiSurfaceConfig
	var defaultDisabled bool
	switch invoker {
	case InvokerMCP:
		surface = s.Config().Api.MCP
		entry, known := apiRegistry[operation]
		defaultDisabled = known && entry.MCPDisabled
	case InvokerRest:
		surface = s.Config().Api.Rest
	default:
		return true
	}
	if slices.Contains(surface.DisableApis, string(operation)) {
		return false
	}
	if defaultDisabled {
		return slices.Contains(surface.EnableApis, string(operation))
	}
	return true
}

// checkApiOpEnabled returns a RequestError when the operation is disabled
// for the context's invoker. Called at dispatch and again by handlers that
// resolve a request to a more specific logical operation (secret_reveal,
// create_apikey_other)
func (s *Server) checkApiOpEnabled(ctx context.Context, operation API_NAME) error {
	invoker := system.GetContextApiInvoker(ctx)
	if invoker == "" {
		return nil
	}
	if !s.apiOpEnabled(invoker, operation) {
		return types.CreateRequestError(
			fmt.Sprintf("operation %s is disabled for the %s API surface", operation, invoker), http.StatusForbidden)
	}
	return nil
}

// validateApiSurfaceConfig fully validates the [api] section: schema
// (validateApiConfig) plus, when a surface is enabled, the RBAC and transport
// prerequisites and the external url shape. Runs at startup on the static
// config and again on every dynamic config update against the effective
// config (the [api] section is dynamically settable)
func validateApiSurfaceConfig(config *types.ServerConfig) error {
	if err := validateApiConfig(config); err != nil {
		return err
	}
	if err := validateAggMCPConfig(config); err != nil {
		return err
	}
	if !apiSurfaceEnabled(config, string(types.ApiSurfaceRest)) && !apiSurfaceEnabled(config, string(types.ApiSurfaceMCP)) {
		return nil
	}
	if config.Security.UnsafeDisableRBAC {
		return fmt.Errorf("an enabled remote API surface (api.rest / api.mcp enable) requires RBAC enforcement: unset security.unsafe_disable_rbac to use it")
	}
	if config.Https.Port == -1 && len(config.Security.TrustedProxies) == 0 {
		return fmt.Errorf("an enabled remote API surface (api.rest / api.mcp enable) requires an HTTPS listener or security.trusted_proxies for a TLS-terminating proxy")
	}
	// The external url backs token resource URIs and the OAuth metadata; a
	// config that would 404 discovery or fail login only after credentials
	// are typed must be rejected. The management surfaces are https-only
	// (no loopback plaintext exception), so their issuer is too
	external := apiExternalUrlFor(config)
	if external == "" {
		return fmt.Errorf("an enabled remote API surface (api.rest / api.mcp enable) requires api.external_url (or security.callback_url): the canonical https origin for API tokens and OAuth metadata")
	}
	if err := validateApiExternalUrl(external, false); err != nil {
		return err
	}
	for section, surface := range map[string]types.ApiSurfaceConfig{"api.mcp": config.Api.MCP, "api.rest": config.Api.Rest} {
		for _, mechanism := range surface.Auth {
			switch mechanism {
			case "builtin", "admin":
			default:
				// The bare [saml.*] key was accepted here before the prefixed
				// form was: kept, so that a config which validated still does
				_, bareSAML := config.SAML[mechanism]
				if !federatedMechanismConfigured(config, mechanism) && !bareSAML {
					return fmt.Errorf("%s auth: unknown login mechanism %q (valid: builtin, admin, an [auth.*] entry name or saml_<name> for a [saml.*] entry)", section, mechanism)
				}
			}
		}
	}
	return nil
}

// federatedMechanismConfigured reports whether a login mechanism name is a
// configured federated login: an [auth.*] entry by its name, a [saml.*]
// entry as saml_<name>. That is the name the mechanism has at runtime (an
// app's auth setting, the auth url param), while the config map is keyed
// by the bare name
func federatedMechanismConfigured(config *types.ServerConfig, mechanism string) bool {
	if name, ok := strings.CutPrefix(mechanism, SAML_AUTH_PREFIX); ok {
		_, isSAML := config.SAML[name]
		return isSAML
	}
	_, isOAuth := config.Auth[mechanism]
	return isOAuth
}

// validateAggMCPConfig checks the values of the [api.app_mcp] section (the
// aggregate app actions MCP endpoint). The endpoint is on by default, so
// what it needs to be served (RBAC enforcement, see aggMCPEnabled; an
// issuer origin for logins) is not validated here: a server without them
// must still start
func validateAggMCPConfig(config *types.ServerConfig) error {
	appMCP := config.Api.AppMCP
	if appMCP.ListTTL != "" {
		if d, err := time.ParseDuration(appMCP.ListTTL); err != nil || d < 0 {
			return fmt.Errorf("api.app_mcp list_ttl %q is not a valid duration", appMCP.ListTTL)
		}
	}
	if appMCP.MaxTools < 0 {
		return fmt.Errorf("api.app_mcp max_tools must not be negative")
	}
	for _, mechanism := range appMCP.AllowedAuth {
		switch {
		case mechanism == string(types.AppAuthnNone), mechanism == string(types.AppAuthnSystem), mechanism == string(types.AppAuthnBuiltin):
		default:
			if !federatedMechanismConfigured(config, mechanism) {
				return fmt.Errorf("api.app_mcp allowed_auth: unknown login mechanism %q (valid: none, system, builtin, an [auth.*] entry name or saml_<name> for a [saml.*] entry)", mechanism)
			}
		}
	}
	return nil
}

// validateApiExternalUrl checks the shape of the issuer origin. OAuth
// endpoints and resource identifiers are built from it by concatenation,
// so it must be a plain origin (scheme://host[:port], no path, query,
// fragment or userinfo) over https. With allowLoopbackHttp an http origin
// whose host is loopback is accepted as well: MCP apps serve their region,
// the OAuth endpoints and the discovery documents over plaintext on
// loopback for local development, and the issuer must then be reachable
// the same way
func validateApiExternalUrl(external string, allowLoopbackHttp bool) error {
	parsed, err := url.Parse(external)
	if err != nil || parsed.Host == "" || parsed.User != nil ||
		parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return fmt.Errorf("api.external_url must be a plain https origin (https://host[:port], no path/query/fragment/userinfo), got %q", external)
	}
	switch parsed.Scheme {
	case "https":
		return nil
	case "http":
		if allowLoopbackHttp && isLoopbackHost(strings.ToLower(parsed.Hostname())) {
			return nil
		}
		if allowLoopbackHttp {
			return fmt.Errorf("api.external_url must be an https origin; a plain http origin is allowed only on a loopback host (http://localhost[:port]) for local development, got %q", external)
		}
	}
	return fmt.Errorf("api.external_url must be a plain https origin (https://host[:port], no path/query/fragment/userinfo), got %q", external)
}

// validateMCPAppIssuer checks that the effective config carries an issuer
// origin MCP apps can use (apiExternalUrlFor, https or loopback http).
// Applied when an MCP app is created or updated and, while MCP apps are
// deployed, on every dynamic config update: clearing or breaking the origin
// would leave every deployed MCP app advertising discovery documents that
// 404
func validateMCPAppIssuer(config *types.ServerConfig) error {
	external := apiExternalUrlFor(config)
	if external == "" {
		return fmt.Errorf("mcp apps need the OAuth issuer origin: set api.external_url (or security.callback_url) to the server's https origin, " +
			"or enable the HTTPS listener (https.port) so the default https://<system.default_domain>:<https.port> applies")
	}
	return validateApiExternalUrl(external, true)
}

// validateApiConfig checks the [api] section schema: every surface names

// at least one login mechanism (the default is admin), and the
// enable_apis / disable_apis op names are known
func validateApiConfig(config *types.ServerConfig) error {
	for section, surface := range map[string]types.ApiSurfaceConfig{"api.mcp": config.Api.MCP, "api.rest": config.Api.Rest} {
		if len(surface.Auth) == 0 {
			return fmt.Errorf("%s auth: at least one login mechanism is required (builtin, admin, or an [auth.*]/[saml.*] entry name; the default is admin)", section)
		}
		for _, op := range append(append([]string{}, surface.EnableApis...), surface.DisableApis...) {
			if _, ok := apiRegistry[API_NAME(op)]; !ok {
				return fmt.Errorf("%s: unknown operation %q in enable_apis/disable_apis", section, op)
			}
		}
	}
	if config.Api.Rest.SkipDestructiveConfirm || config.Api.Rest.DestructiveConfirm != "" {
		return fmt.Errorf("api.rest: destructive_confirm applies to the mcp surface only")
	}
	if err := types.ValidateDestructiveConfirm(config.Api.MCP.DestructiveConfirm); err != nil {
		return fmt.Errorf("api.mcp: %w", err)
	}
	// The embedded default leaves destructive_confirm unset (the mode is
	// resolved by DestructiveConfirmMode), so a set value here is the
	// user's own and may conflict with the deprecated flag
	if config.Api.MCP.SkipDestructiveConfirm && config.Api.MCP.DestructiveConfirm != "" && config.Api.MCP.DestructiveConfirm != types.DestructiveConfirmSkip {
		return fmt.Errorf("api.mcp: skip_destructive_confirm = true (deprecated, the same as destructive_confirm = \"skip\") conflicts with destructive_confirm = %q", config.Api.MCP.DestructiveConfirm)
	}
	return nil
}
