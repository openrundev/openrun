// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"reflect"
	"runtime/debug"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/openrundev/openrun/internal/app/action"
	"github.com/openrundev/openrun/internal/system"
	"github.com/openrundev/openrun/internal/types"
)

// The MCP surface: management operations exposed as MCP tools over Streamable
// HTTP at /_openrun/mcp. Tools are thin typed wrappers over the same Server
// methods the CLI and console use; RBAC (and the credential scope ceiling)
// are enforced inside those methods from the request context identity, which
// the bearer middleware attaches to the HTTP request context (stateless mode
// propagates it into tool handlers).
//
// Tool annotations (ReadOnlyHint/DestructiveHint) inform client UX only; the
// security model is invoker policy + scopes + RBAC, never annotations.

const mcpServerInstructions = `OpenRun is an app deployment platform. Apps deploy from git or local
sources (a path on the server, not on the client) to a path (like /myapp).
To develop an app from a local checkout: create_app with dev=true and no
source_url, then run "openrun app push <sourceDir> <appPath>" in a shell
after each batch of edits (it uploads the changed files, reloads the app and
prints the result); dev_status shows reload errors and container logs.
Such an app can be created with a builder profile (list_profiles, then
profile on create_app): follow the instructions it returns. It is released
as a prod app with publish_app, when the user asks for the release.
A created app is live at once, prod and staging at the same version; later
reloads land in the staging instance (app.stage.<domain>, stage.<domain> or
path_cl_stage, per system.stage_at) until promote_apps pushes them to prod. Apps may use services (postgres, redis, ...) through
bindings. Sync entries keep apps in sync with git declaratively. Operations
run as the authenticated user; RBAC decides what is allowed. Destructive
tools (delete_apps, promote_apps, version_switch) support dry_run=true to
preview the outcome first, and are confirmed by the user before they run:
a call which cannot confirm (no MCP 2026-07-28 per-request metadata with a
form elicitation capability; the legacy initialize flow cannot) is refused
unless [api.mcp] destructive_confirm is ask or skip. A refusal names what
the request declared.`

// getMCPServer returns the lazily built *mcp.Server; tools not enabled for
// the MCP invoker (registry defaults + [api.mcp] config) are not registered,
// and every tool re-checks invocation-time policy anyway. A dynamic [api]
// config change re-registers the tool set on the same server so it follows
// the effective policy (refreshMCPServer)
func (s *Server) getMCPServer() *mcp.Server {
	s.mcpMu.Lock()
	defer s.mcpMu.Unlock()
	if s.mcpServer == nil {
		s.mcpServer = s.buildMCPServer()
	}
	return s.mcpServer
}

// refreshMCPServer re-registers the tool set of the built MCP server from
// the current effective [api] config: the tools are removed and added on the
// live server, which is what makes the SDK send tools/list_changed to the
// clients holding a subscriptions/listen stream (a server built anew could
// not reach them). A no-op until the server is first built
func (s *Server) refreshMCPServer() {
	s.mcpMu.Lock()
	defer s.mcpMu.Unlock()
	if s.mcpServer == nil {
		return
	}
	s.mcpServer.RemoveTools(s.mcpToolNames...)
	s.mcpToolNames = nil
	s.registerMCPTools(s.mcpServer)
}

// mcpHTTPHandler authenticates the bearer credential for the mcp surface and
// serves the streamable HTTP transport (stateless: no session state, safe
// across zero downtime restarts)
func (s *Server) mcpHTTPHandler() http.Handler {
	streamable := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		return s.getMCPServer()
	}, &mcp.StreamableHTTPOptions{Stateless: true})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The identity context is attached to the HTTP request context; the
		// stateless streamable transport propagates it into tool handlers
		ctx, cred, ok := s.authenticateApiRequest(w, r, ApiResourceMCP, "mcp")
		if !ok {
			return
		}
		// The calls of the request, for the mcp audit events. The body is
		// read and restored; a body which cannot be read as JSON-RPC is
		// left for the transport to refuse
		if r.Method == http.MethodPost && r.ContentLength <= mcpBodySniffLimit {
			ops, status, msg := mcpReadOperations(r)
			if status == http.StatusRequestEntityTooLarge {
				http.Error(w, msg, status)
				return
			}
			if contextShared, ok := ctx.Value(types.SHARED).(*ContextShared); ok {
				contextShared.UserId = system.GetContextUserId(ctx)
			}
			markMCPRequest(ctx, mcpEndpointManagement, ops, cred, "")
		}
		streamable.ServeHTTP(w, r.WithContext(ctx))
	})
}

// mcpServerState holds the lazily built MCP server, embedded in Server. The
// server is rebuilt after dynamic [api] config changes
type mcpServerState struct {
	mcpMu        sync.Mutex
	mcpServer    *mcp.Server
	mcpToolNames []string // the registered tool names, removed on a refresh
}

// addMCPTool registers one typed tool wrapping a management operation. The
// registry is authoritative: the operation must exist there (name,
// description and annotations come from its entry - a mismatch panics at
// server build, like chi does for a bad route). The bridge enforces
// invocation-time invoker policy and writes the audit event (RBAC runs
// inside the Server method)
func addMCPTool[In any](s *Server, srv *mcp.Server, operation API_NAME,
	handler func(ctx context.Context, in In) (any, error)) {
	entry, known := apiRegistry[operation]
	if !known {
		panic("addMCPTool: operation " + string(operation) + " is not in the api registry")
	}
	if entry.MCPExcluded != "" {
		panic("addMCPTool: operation " + string(operation) + " is marked MCP-excluded: " + entry.MCPExcluded)
	}
	if !s.apiOpEnabled(InvokerMCP, operation) {
		return
	}
	destructive := entry.Destructive
	tool := &mcp.Tool{
		Name:        string(operation),
		Description: entry.Description,
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    entry.ReadOnly,
			DestructiveHint: &destructive,
		},
	}
	mcp.AddTool(srv, tool, func(ctx context.Context, req *mcp.CallToolRequest, in In) (*mcp.CallToolResult, any, error) {
		event := types.AuditEvent{
			RequestId:  system.GetContextRequestId(ctx),
			CreateTime: time.Now(),
			UserId:     apiCallerPrincipal(ctx),
			EventType:  types.EventTypeSystem,
			Operation:  string(operation),
			Target:     s.mcpEventTarget(ctx, in),
			Status:     string(types.EventStatusFailure),
			Detail:     apiAuditDetail(ctx),
		}
		// The mcp audit event of the call links to the app the tool is
		// called for, when its target is one app
		setMCPCallApp(ctx, string(operation), s.appIdOfPath(event.Target))
		// Invocation-time policy is authoritative regardless of the cached
		// tool list a client may hold. Refused attempts are audited: "what
		// did MCP try and get refused" is a first-class audit query
		if err := s.checkApiOpEnabled(ctx, operation); err != nil {
			event.Detail += " refused=op_disabled"
			if auditErr := s.InsertAuditEvent(&event); auditErr != nil {
				s.Error().Err(auditErr).Msg("error inserting audit event for refused MCP call")
			}
			return nil, nil, err
		}
		// Attach a ContextShared so the Server methods' logical-op renames
		// (create_apikey_other, secret_reveal) and target updates reach the
		// audit event, matching the REST path
		cs := &ContextShared{}
		ctx = context.WithValue(ctx, types.SHARED, cs)

		// Destructive-op confirmation (SEP-2322 multi round-trip): without an
		// explicit dry_run, capable clients get a dry-run preview and an
		// elicitation to accept before anything changes. The handler runs
		// twice - the first pass is the side-effect-free preview, the retry
		// (carrying the user's answer) is the real run - so nothing with
		// side effects may be added ahead of this block
		mode, byKey := action.MCPConfirmModeForCredential(ctx, s.Config().Api.MCP.DestructiveConfirmMode())
		if entry.ConfirmMode != nil {
			// The app's own action.destructive_confirm (run_action)
			if appMode, appByKey, ok := entry.ConfirmMode(ctx, s, in); ok {
				mode, byKey = appMode, appByKey
			}
		}
		destructive := !mcpInputDryRun(in) && entry.Destructive
		if !destructive && !mcpInputDryRun(in) && entry.DestructiveWhen != nil {
			// Destructive per call (run_action of an action declared
			// destructive=True); errors surface from the handler itself
			destructive = entry.DestructiveWhen(ctx, s, in)
		}
		confirmSupported, confirmSeen := action.MCPConfirmCapability(req)
		confirmable := destructive && mode != types.DestructiveConfirmSkip && confirmSupported
		if destructive && !confirmable {
			// No prompt: what happens is the destructive_confirm mode
			if mode == types.DestructiveConfirmRequire {
				event.Detail += " " + action.MCPConfirmRefusedDetail
				if auditErr := s.InsertAuditEvent(&event); auditErr != nil {
					s.Error().Err(auditErr).Msg("error inserting audit event for refused MCP call")
				}
				return nil, nil, fmt.Errorf("%s", action.MCPConfirmRefusedMessage(string(operation)+" on "+cmp.Or(event.Target, "the server"), confirmSeen))
			}
			event.Detail += " " + action.MCPConfirmAuditDetail(mode, byKey)
		}
		if confirmable {
			if response, answered := req.Params.InputResponses[mcpConfirmKey]; answered {
				elicit, ok := response.(*mcp.ElicitResult)
				if !ok || elicit.Action != "accept" {
					event.Detail += " confirm=declined"
					if auditErr := s.InsertAuditEvent(&event); auditErr != nil {
						s.Error().Err(auditErr).Msg("error inserting audit event for declined MCP call")
					}
					return nil, map[string]any{
						"confirmed": false,
						"detail":    "declined by the user, no changes were made",
					}, nil
				}
				event.Detail += " confirm=accepted"
				// fall through to the real run
			} else {
				// Preview pass: run the operation in dry-run mode when it
				// supports one, then ask for confirmation
				var preview any
				if dryIn, ok := mcpInputWithDryRun(in); ok {
					dryOut, dryErr := handler(ctx, dryIn.(In))
					if dryErr != nil {
						// RBAC/scope/validation failures surface before any
						// confirmation is requested
						if auditErr := s.InsertAuditEvent(&event); auditErr != nil {
							s.Error().Err(auditErr).Msg("error inserting audit event for MCP preview")
						}
						return nil, nil, dryErr
					}
					preview, _ = toJSONValue(dryOut)
					if entry.PreviewError != nil {
						if msg := entry.PreviewError(preview); msg != "" {
							// A validation failure the caller can correct
							// (the param errors of an action): returned as
							// a tool error, nothing to confirm yet
							event.Operation += "_dryrun"
							event.Detail += " confirm=invalid"
							if auditErr := s.InsertAuditEvent(&event); auditErr != nil {
								s.Error().Err(auditErr).Msg("error inserting audit event for MCP preview")
							}
							return &mcp.CallToolResult{IsError: true,
								Content: []mcp.Content{&mcp.TextContent{Text: msg}}}, preview, nil
						}
					}
				}
				event.Operation += "_dryrun"
				event.Detail += " confirm=requested"
				event.Status = string(types.EventStatusSuccess)
				if auditErr := s.InsertAuditEvent(&event); auditErr != nil {
					s.Error().Err(auditErr).Msg("error inserting audit event for MCP preview")
				}
				message := mcpConfirmMessage(operation, entry, event.Target, preview)
				if entry.ConfirmMessage != nil {
					message = entry.ConfirmMessage(ctx, s, in, preview)
				}
				return &mcp.CallToolResult{
					InputRequests: mcp.InputRequestMap{
						mcpConfirmKey: &mcp.ElicitParams{
							Message: message,
							RequestedSchema: map[string]any{
								"type": "object", "properties": map[string]any{},
							},
						},
					},
				}, nil, nil
			}
		}

		out, err := handler(ctx, in)
		if err == nil {
			event.Status = string(types.EventStatusSuccess)
		}
		if cs.Operation != "" {
			event.Operation = cs.Operation
		}
		if cs.Target != "" {
			event.Target = cs.Target
		}
		if cs.DryRun || mcpInputDryRun(in) {
			event.Operation += "_dryrun"
		}
		if auditErr := s.InsertAuditEvent(&event); auditErr != nil {
			s.Error().Err(auditErr).Msg("error inserting audit event for MCP call")
		}
		if err != nil {
			return nil, nil, err
		}
		// Normalize through json/v2 so the API types' custom marshalers
		// apply, matching the REST responses byte for byte; Out is any, so
		// the SDK skips schema inference (the rich DTOs use conditional
		// fields and custom encodings that make poor generated schemas)
		generic, err := toJSONValue(out)
		if err == nil {
			// List tools (inputs carrying a FullOutput field) return a
			// compact projection by default; full_output=true opts out
			if hasFull, full := mcpInputFullOutput(in); hasFull && !full {
				generic = mcpSummarizeOutput(generic)
			}
		}
		return nil, generic, err
	})
	s.mcpToolNames = append(s.mcpToolNames, string(operation))
}

// MCP tool input types. Dedicated slim DTOs: the REST request types lean on
// query params and conditional fields that make poor tool schemas
type (
	mcpAppGlobIn struct {
		PathGlob   string `json:"path_glob,omitzero" jsonschema:"app path glob to match, like /myapp, example.com:/**, or all. Empty matches all apps across all domains"`
		FullOutput bool   `json:"full_output,omitzero" jsonschema:"return complete objects instead of the default compact summary"`
	}
	mcpGetAppIn struct {
		Path  string `json:"path" jsonschema:"the app path, like /myapp or example.com:/myapp"`
		Stage bool   `json:"stage,omitzero" jsonschema:"the staging instance of the app instead of prod"`
	}
	mcpListVersionsIn struct {
		Path       string `json:"path" jsonschema:"the app path, like /myapp or example.com:/myapp"`
		Stage      bool   `json:"stage,omitzero" jsonschema:"the versions of the staging instance instead of prod"`
		FullOutput bool   `json:"full_output,omitzero" jsonschema:"return complete objects instead of the default compact summary"`
	}
	mcpCreateAppIn struct {
		Path      string            `json:"path" jsonschema:"the app path to create, like /myapp"`
		SourceUrl string            `json:"source_url,omitzero" jsonschema:"app source: git url, github shorthand like github.com/org/repo/folder, or server-local directory path. Leave empty together with dev for a dev app filled from a local checkout by openrun app push"`
		Dev       bool              `json:"dev,omitzero" jsonschema:"create a dev app, which serves its source dir directly and reloads on change. With no source_url the server allocates an empty source dir: run the returned push_command on the machine with the source to upload it, after every batch of edits"`
		Spec      string            `json:"spec,omitzero" jsonschema:"app spec name, like image or python-streamlit. Empty auto-detects for known frameworks"`
		Approve   bool              `json:"approve,omitzero" jsonschema:"approve the app's plugin permissions immediately (requires app:approve)"`
		Params    map[string]string `json:"params,omitzero" jsonschema:"app parameter values"`
		Auth      string            `json:"auth,omitzero" jsonschema:"the app's login: none (anonymous), system (the admin account), builtin, or an [auth.*]/saml_<name> entry. Default security.app_default_auth_type. The app is reachable as soon as it is created, so set this for an app which must not be anonymous"`
		GitAuth   string            `json:"git_auth,omitzero" jsonschema:"the [git_auth.*] entry for a private git source"`
		MCP       string            `json:"mcp,omitzero" jsonschema:"the app's MCP setting: an app with actions serves them as MCP tools at <app>/mcp by default; disable turns all MCP off; actions, /upstream_path or a JSON document as for the --mcp flag"`
		Profile   string            `json:"profile,omitzero" jsonschema:"with dev and no source_url: the builder profile of the app, a name from list_profiles. The result then carries the profile's instructions and the scaffold files to write into the local source directory"`
		Services  []string          `json:"services,omitzero" jsonschema:"with profile: the services to bind to the app, out of the ones the profile offers, like postgres/main. Their connection details reach the app as environment variables"`
		DryRun    bool              `json:"dry_run,omitzero" jsonschema:"preview without applying"`
	}
	mcpGetProfileIn struct {
		Name     string   `json:"name" jsonschema:"the profile name, from list_profiles"`
		Services []string `json:"services,omitzero" jsonschema:"services bound to the app, to have their environment variables named in the instructions"`
	}
	mcpPublishAppIn struct {
		Path        string `json:"path" jsonschema:"the dev app to publish, like /myapp_dev"`
		PublishPath string `json:"publish_path,omitzero" jsonschema:"the prod app path, like /myapp or example.com:/. Needed for the first publish; later publishes go to the same path"`
		Profile     string `json:"profile,omitzero" jsonschema:"gives a builder profile to a dev app which was created without one"`
		Approve     bool   `json:"approve,omitzero" jsonschema:"local publish: approve the plugin permissions the source asks for (requires app:approve). Only when the user agreed to the list"`
		Promote     bool   `json:"promote,omitzero" jsonschema:"local publish: promote the update from staging to prod (requires app:promote)"`
		Sync        bool   `json:"sync,omitzero" jsonschema:"git publish: run the sync entry which deploys the repo now, instead of waiting for its schedule (requires sync:run)"`
		Message     string `json:"message,omitzero" jsonschema:"git publish: the commit message"`
	}
	mcpDevStatusIn struct {
		Path string `json:"path" jsonschema:"the dev app path, like /myapp or example.com:/myapp"`
		Logs int    `json:"logs,omitzero" jsonschema:"number of trailing container log lines to include, 0 for none"`
	}
	mcpDeleteAppsIn struct {
		PathGlob string `json:"path_glob" jsonschema:"app path glob to delete"`
		DryRun   bool   `json:"dry_run,omitzero" jsonschema:"preview without applying"`
	}
	mcpStagedUpdateIn struct {
		PathGlob string `json:"path_glob" jsonschema:"app path glob to operate on"`
		Promote  bool   `json:"promote,omitzero" jsonschema:"also promote the staging change to prod"`
		DryRun   bool   `json:"dry_run,omitzero" jsonschema:"preview without applying"`
	}
	mcpReloadAppsIn struct {
		PathGlob string `json:"path_glob" jsonschema:"app path glob to reload"`
		Approve  bool   `json:"approve,omitzero" jsonschema:"approve any new plugin permissions (requires app:approve)"`
		Promote  bool   `json:"promote,omitzero" jsonschema:"promote to prod after reload (requires app:promote)"`
		DryRun   bool   `json:"dry_run,omitzero" jsonschema:"preview without applying"`
	}
	mcpVersionSwitchIn struct {
		Path    string `json:"path" jsonschema:"the app path"`
		Version string `json:"version" jsonschema:"target version number, or previous/next"`
		Stage   bool   `json:"stage,omitzero" jsonschema:"switch the staging instance instead of prod"`
		DryRun  bool   `json:"dry_run,omitzero" jsonschema:"preview without applying"`
	}
	mcpListServicesIn struct {
		Type       string `json:"type,omitzero" jsonschema:"filter by service type, like postgres"`
		Name       string `json:"name,omitzero" jsonschema:"filter by service name"`
		FullOutput bool   `json:"full_output,omitzero" jsonschema:"return complete objects instead of the default compact summary"`
	}
	mcpListBindingsIn struct {
		Source     string `json:"source,omitzero" jsonschema:"filter by binding source"`
		FullOutput bool   `json:"full_output,omitzero" jsonschema:"return complete objects instead of the default compact summary"`
	}
	mcpListSecretsIn struct {
		Provider   string `json:"provider,omitzero" jsonschema:"secret provider name, empty for the default"`
		NameGlob   string `json:"name_glob,omitzero" jsonschema:"secret name glob"`
		FullOutput bool   `json:"full_output,omitzero" jsonschema:"return complete objects instead of the default compact summary"`
	}
	mcpSecretGetIn struct {
		Provider string `json:"provider,omitzero" jsonschema:"secret provider name, empty for the default"`
		Name     string `json:"name" jsonschema:"the secret name"`
	}
	mcpEmptyIn struct{}
	// mcpListIn is the input for parameterless list tools: only the
	// summarization opt-out
	mcpListIn struct {
		FullOutput bool `json:"full_output,omitzero" jsonschema:"return complete objects instead of the default compact summary"`
	}
	// mcpAppPathListIn is the input for per-app list tools (versions,
	// webhooks); get_app keeps the plain path input and full detail output
	mcpAppPathListIn struct {
		Path       string `json:"path" jsonschema:"the app path, like /myapp or example.com:/myapp"`
		FullOutput bool   `json:"full_output,omitzero" jsonschema:"return complete objects instead of the default compact summary"`
	}
	mcpUpdateParamsIn struct {
		PathGlob string `json:"path_glob" jsonschema:"app path glob to update"`
		Name     string `json:"name" jsonschema:"the parameter name"`
		Value    string `json:"value" jsonschema:"the parameter value; use - to delete the parameter"`
		Promote  bool   `json:"promote,omitzero" jsonschema:"promote to prod after the update"`
		DryRun   bool   `json:"dry_run,omitzero" jsonschema:"preview without applying"`
	}
	mcpPreviewIn struct {
		Path    string `json:"path" jsonschema:"the app path"`
		Commit  string `json:"commit" jsonschema:"the git commit id to preview"`
		Approve bool   `json:"approve,omitzero" jsonschema:"approve the preview app's plugin permissions"`
		DryRun  bool   `json:"dry_run,omitzero" jsonschema:"preview without applying"`
	}
	mcpListFilesIn struct {
		Path       string `json:"path" jsonschema:"the app path"`
		Version    string `json:"version,omitzero" jsonschema:"the version to list files of; empty for current"`
		Stage      bool   `json:"stage,omitzero" jsonschema:"the staging instance of the app instead of prod"`
		FullOutput bool   `json:"full_output,omitzero" jsonschema:"return complete objects instead of the default compact summary"`
	}
	mcpWebhookIn struct {
		Path   string `json:"path" jsonschema:"the app path"`
		Type   string `json:"type" jsonschema:"webhook type: reload, reload_promote or promote"`
		DryRun bool   `json:"dry_run,omitzero" jsonschema:"preview without applying"`
	}
	mcpApplyIn struct {
		Path     string `json:"path" jsonschema:"apply file location: server-local path or git url"`
		PathGlob string `json:"path_glob,omitzero" jsonschema:"app path glob to apply, default all"`
		Approve  bool   `json:"approve,omitzero" jsonschema:"approve plugin permissions (requires app:approve)"`
		Promote  bool   `json:"promote,omitzero" jsonschema:"promote changes to prod"`
		Reload   string `json:"reload,omitzero" jsonschema:"which apps to reload: none, updated or matched (default updated)"`
		Clobber  bool   `json:"clobber,omitzero" jsonschema:"overwrite non-declarative changes"`
		DryRun   bool   `json:"dry_run,omitzero" jsonschema:"preview without applying"`
	}
	mcpApplyDeleteIn struct {
		Path     string `json:"path" jsonschema:"apply file location: server-local path or git url"`
		PathGlob string `json:"path_glob,omitzero" jsonschema:"app path glob to delete, default all"`
		DryRun   bool   `json:"dry_run,omitzero" jsonschema:"preview without applying"`
	}
	mcpSyncCreateIn struct {
		Path              string `json:"path" jsonschema:"apply file location: server-local path or git url"`
		ScheduleFrequency int    `json:"schedule_frequency,omitzero" jsonschema:"run every N minutes (scheduled sync)"`
		Approve           bool   `json:"approve,omitzero" jsonschema:"syncs approve plugin permissions"`
		Promote           bool   `json:"promote,omitzero" jsonschema:"syncs promote to prod"`
		DryRun            bool   `json:"dry_run,omitzero" jsonschema:"preview without applying"`
	}
	mcpSyncIdIn struct {
		Id     string `json:"id" jsonschema:"the sync entry id"`
		DryRun bool   `json:"dry_run,omitzero" jsonschema:"preview without applying"`
	}
	mcpJobRunIn struct {
		Path  string            `json:"path" jsonschema:"the app path, like /myapp or example.com:/myapp"`
		Job   string            `json:"job" jsonschema:"the job name"`
		Stage bool              `json:"stage,omitzero" jsonschema:"run on the stage instance instead of prod"`
		Wait  bool              `json:"wait,omitzero" jsonschema:"wait for the run to finish and return its status"`
		Force bool              `json:"force,omitzero" jsonschema:"run a disabled job, or run alongside an active run"`
		Args  map[string]string `json:"args,omitzero" jsonschema:"run arguments, param name to value, for the job's declared params"`
	}
	mcpActionListIn struct {
		PathGlob string `json:"path_glob,omitzero" jsonschema:"app path glob to match, like /myapp, example.com:/**, or all. Empty matches all apps across all domains"`
	}
	mcpActionIn struct {
		Path   string `json:"path" jsonschema:"the app path, like /myapp or example.com:/myapp"`
		Action string `json:"action,omitzero" jsonschema:"the action to use: its tool name from list_actions, or its path like /cancel. Optional when the app has one action"`
		Stage  bool   `json:"stage,omitzero" jsonschema:"use the stage instance of the app instead of prod"`
	}
	mcpActionRunIn struct {
		Path     string         `json:"path" jsonschema:"the app path, like /myapp or example.com:/myapp"`
		Action   string         `json:"action,omitzero" jsonschema:"the action to run: its tool name from list_actions, or its path like /cancel. Optional when the app has one action"`
		Stage    bool           `json:"stage,omitzero" jsonschema:"use the stage instance of the app instead of prod"`
		DryRun   bool           `json:"dry_run,omitzero" jsonschema:"validate the args only: reports the param errors, runs nothing"`
		Args     map[string]any `json:"args,omitzero" jsonschema:"the action args, param name to value, see get_action for the params. Params left out use the app level values"`
		WaitSecs int            `json:"wait_seconds,omitzero" jsonschema:"async actions: wait up to this many seconds (max 60) for the background run to end; otherwise the run id is returned at once"`
	}
	mcpActionRunsIn struct {
		Path   string `json:"path,omitzero" jsonschema:"the app path, like /myapp or example.com:/myapp, or an app path glob like /apps/**; every app when left out"`
		Action string `json:"action,omitzero" jsonschema:"one action: its tool name or path; all async actions when left out"`
		Stage  bool   `json:"stage,omitzero" jsonschema:"the stage instance of the app instead of prod"`
		Status string `json:"status,omitzero" jsonschema:"filter: running, succeeded, failed, timed_out, canceled or lost"`
		Limit  int    `json:"limit,omitzero" jsonschema:"maximum runs to return, default 50"`
		Before string `json:"before,omitzero" jsonschema:"continue a listing: the next_before cursor of the previous page"`
	}
	mcpActionRunIdIn struct {
		RunId    string `json:"run_id" jsonschema:"the run id returned by run_action"`
		WaitSecs int    `json:"wait_seconds,omitzero" jsonschema:"wait up to this many seconds (max 60) for the run to end before answering"`
	}
	mcpActionRunCancelIn struct {
		RunId string `json:"run_id" jsonschema:"the run id"`
	}
	mcpActionSuggestIn struct {
		Path   string         `json:"path" jsonschema:"the app path, like /myapp or example.com:/myapp"`
		Action string         `json:"action,omitzero" jsonschema:"the action: its tool name from list_actions, or its path. Optional when the app has one action"`
		Stage  bool           `json:"stage,omitzero" jsonschema:"use the stage instance of the app instead of prod"`
		Args   map[string]any `json:"args,omitzero" jsonschema:"the args known so far, param name to value"`
	}
	mcpJobRunsIn struct {
		Path   string `json:"path" jsonschema:"the app path, like /myapp or example.com:/myapp"`
		Job    string `json:"job,omitzero" jsonschema:"filter by job name"`
		Status string `json:"status,omitzero" jsonschema:"filter by run status: running, succeeded, failed, timed_out, canceled, lost"`
		Limit  int    `json:"limit,omitzero" jsonschema:"maximum number of runs to return (default 50)"`
	}
	mcpJobRunIdIn struct {
		Id string `json:"id" jsonschema:"the job run id"`
	}
	mcpServiceIn struct {
		Name   string            `json:"name" jsonschema:"the service name"`
		Type   string            `json:"type" jsonschema:"the service type, like postgres"`
		Config map[string]string `json:"config,omitzero" jsonschema:"service configuration values"`
		DryRun bool              `json:"dry_run,omitzero" jsonschema:"preview without applying"`
	}
	mcpServiceRefIn struct {
		Name   string `json:"name" jsonschema:"the service name"`
		Type   string `json:"type" jsonschema:"the service type"`
		DryRun bool   `json:"dry_run,omitzero" jsonschema:"preview without applying"`
	}
	mcpProviderInstallIn struct {
		Name      string `json:"name" jsonschema:"the provider name"`
		SourceUrl string `json:"source_url" jsonschema:"http(s) url ({os}/{arch} placeholders allowed) or server-local path of the provider binary"`
		Version   string `json:"version,omitzero" jsonschema:"provider version"`
		Sha256    string `json:"sha256,omitzero" jsonschema:"expected sha256 of the binary"`
	}
	mcpProviderUninstallIn struct {
		Name  string `json:"name" jsonschema:"the provider name"`
		Force bool   `json:"force,omitzero" jsonschema:"force uninstall even when in use"`
	}
	mcpBindingCreateIn struct {
		Path   string            `json:"path" jsonschema:"the binding path, like /myapp/db"`
		Source string            `json:"source" jsonschema:"the binding source, like a service id (postgres/main)"`
		Grants []string          `json:"grants,omitzero" jsonschema:"grant entries for the binding"`
		Config map[string]string `json:"config,omitzero" jsonschema:"binding configuration values"`
		DryRun bool              `json:"dry_run,omitzero" jsonschema:"preview without applying"`
	}
	mcpBindingUpdateIn struct {
		Path         string   `json:"path" jsonschema:"the binding path"`
		AddGrants    []string `json:"add_grants,omitzero" jsonschema:"grant entries to add"`
		DeleteGrants []string `json:"delete_grants,omitzero" jsonschema:"grant entries to delete"`
		Promote      bool     `json:"promote,omitzero" jsonschema:"promote dependent apps"`
		DryRun       bool     `json:"dry_run,omitzero" jsonschema:"preview without applying"`
	}
	mcpBindingPathIn struct {
		Path   string `json:"path" jsonschema:"the binding path"`
		DryRun bool   `json:"dry_run,omitzero" jsonschema:"preview without applying"`
	}
	mcpBindingNameIn struct {
		Name    string `json:"name" jsonschema:"the binding name/path"`
		Staging bool   `json:"staging,omitzero" jsonschema:"use the staging account"`
	}
	mcpBindingCommandIn struct {
		Name    string `json:"name" jsonschema:"the binding name/path"`
		Staging bool   `json:"staging,omitzero" jsonschema:"use the staging account"`
		Command string `json:"command" jsonschema:"the provider command to run"`
	}
	mcpSecretCreateIn struct {
		Name        string `json:"name" jsonschema:"the secret name"`
		Value       string `json:"value" jsonschema:"the secret value"`
		Provider    string `json:"provider,omitzero" jsonschema:"secret provider name, empty for the default"`
		Description string `json:"description,omitzero" jsonschema:"description for the secret"`
		Update      bool   `json:"update,omitzero" jsonschema:"update an existing secret instead of creating"`
	}
	mcpSecretRefIn struct {
		Provider string `json:"provider,omitzero" jsonschema:"secret provider name, empty for the default"`
		Name     string `json:"name" jsonschema:"the secret name"`
	}
	mcpProviderOnlyIn struct {
		Provider string `json:"provider,omitzero" jsonschema:"secret provider name, empty for the default"`
	}
	mcpUserAddIn struct {
		Username string   `json:"username" jsonschema:"the builtin username"`
		Password string   `json:"password,omitzero" jsonschema:"the user's password (hashed by the server); required to create, empty on an update keeps the current password"`
		Groups   []string `json:"groups,omitzero" jsonschema:"RBAC groups for the user; omit on an update to keep the current groups"`
		Update   bool     `json:"update,omitzero" jsonschema:"update an existing user instead of creating"`
		Disabled *bool    `json:"disabled,omitzero" jsonschema:"disable (true) or enable (false) the user; omit to leave unchanged"`
		Unlock   bool     `json:"unlock,omitzero" jsonschema:"clear a login lockout caused by repeated failed logins"`
	}
	mcpUsernameIn struct {
		Username string `json:"username" jsonschema:"the builtin username"`
	}
	mcpConfigUpdateIn struct {
		ConfigJson string `json:"config_json" jsonschema:"the full dynamic config document as JSON (same shape as config_get returns)"`
		Force      bool   `json:"force,omitzero" jsonschema:"skip the version conflict check"`
	}
	mcpApiKeyCreateIn struct {
		User        string   `json:"user,omitzero" jsonschema:"the key's user identity; empty for the caller. Another user requires admin"`
		ExpiresIn   string   `json:"expires_in,omitzero" jsonschema:"lifetime: Go duration, <N>d, or never. Default 90d"`
		Scopes      []string `json:"scopes,omitzero" jsonschema:"permission glob scopes limiting the key"`
		Resources   []string `json:"resources,omitzero" jsonschema:"what the key is valid for: rest (the management REST API), mcp (the management MCP endpoint), app:<path> or app:<domain>:<path> (one app's MCP endpoint), app_mcp or app_mcp:<auth> (the actions of all apps at /_openrun/app_mcp, for a login mechanism). Default rest"`
		Description string   `json:"description,omitzero" jsonschema:"description for the key"`
	}
	mcpApiKeyIdIn struct {
		Id string `json:"id" jsonschema:"the api key id"`
	}
	mcpUpdateSettingsIn struct {
		PathGlob           string `json:"path_glob" jsonschema:"app path glob to update"`
		StageWriteAccess   *bool  `json:"stage_write_access,omitzero" jsonschema:"staging write plugin access; omit to leave unchanged"`
		PreviewWriteAccess *bool  `json:"preview_write_access,omitzero" jsonschema:"preview write plugin access; omit to leave unchanged"`
		DryRun             bool   `json:"dry_run,omitzero" jsonschema:"preview without applying"`
	}
	mcpUpdateMetadataIn struct {
		PathGlob      string   `json:"path_glob" jsonschema:"app path glob to update"`
		Spec          string   `json:"spec,omitzero" jsonschema:"app spec name; empty leaves unchanged"`
		ConfigType    string   `json:"config_type,omitzero" jsonschema:"metadata config to update: app_config, container_options, container_args, container_volumes, sidecars, auth, git_auth or bindings"`
		ConfigEntries []string `json:"config_entries,omitzero" jsonschema:"entries for the config type, each formatted as key=value"`
		Promote       bool     `json:"promote,omitzero" jsonschema:"promote to prod after the update"`
		DryRun        bool     `json:"dry_run,omitzero" jsonschema:"preview without applying"`
	}
	mcpUpdateLinksIn struct {
		PathGlob string `json:"path_glob" jsonschema:"app path glob to update"`
		Plugin   string `json:"plugin" jsonschema:"the plugin to link, like store.in"`
		Account  string `json:"account" jsonschema:"the account name to link the plugin to"`
		Promote  bool   `json:"promote,omitzero" jsonschema:"promote to prod after the update"`
		DryRun   bool   `json:"dry_run,omitzero" jsonschema:"preview without applying"`
	}
	mcpReplicationIn struct {
		Refresh bool `json:"refresh,omitzero" jsonschema:"refresh the replication status"`
	}
)

// buildMCPServer registers the tool set. Ops disabled for the MCP invoker
// (registry defaults like stop_server/secret_reveal, minus [api.mcp] enable,
// plus [api.mcp] disable) are not registered at all
// mcpRecoverMiddleware turns a panic in an MCP method handler into an error.
// The MCP SDK runs each request on its own goroutine with no recover, so the
// http recover middleware does not cover it and a panic would take down the server
func (s *Server) mcpRecoverMiddleware(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (res mcp.Result, err error) {
		defer func() {
			if r := recover(); r != nil {
				s.Error().Str("method", method).Str("trace", string(debug.Stack())).Msgf("panic in mcp handler: %v", r)
				res, err = nil, fmt.Errorf("internal error: %v", r)
			}
		}()
		return next(ctx, method, req)
	}
}

func (s *Server) buildMCPServer() *mcp.Server {
	srv := mcp.NewServer(&mcp.Implementation{Name: "openrun", Version: types.GetVersion()},
		&mcp.ServerOptions{Instructions: mcpServerInstructions})
	srv.AddReceivingMiddleware(s.mcpRecoverMiddleware)
	srv.AddReceivingMiddleware(mcpAuditMiddleware)
	// The tool list follows the effective [api.mcp] policy and the caller's
	// credential: private to the caller's client, refreshed within the ttl
	// by clients which do not listen for changes
	srv.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			result, err := next(ctx, method, req)
			if listResult, ok := result.(*mcp.ListToolsResult); ok && err == nil {
				listResult.CacheScope = "private"
				listResult.TTLMs = int(mcpListTTL / time.Millisecond)
			}
			return result, err
		}
	})
	s.registerMCPTools(srv)
	return srv
}

// appIdOfPath returns the id of the app at an app path (/app or
// domain:/app), "" when the value is not the path of one app (a glob,
// another kind of target)
func (s *Server) appIdOfPath(appPath string) types.AppId {
	if appPath == "" || isAppPathGlob(appPath) || s.apps == nil {
		return ""
	}
	pathDomain, err := parseAppPath(appPath)
	if err != nil {
		return ""
	}
	apps, err := s.apps.GetAllAppsInfo()
	if err != nil {
		return ""
	}
	for _, info := range apps {
		if info.Path == pathDomain.Path && info.Domain == pathDomain.Domain {
			return info.Id
		}
	}
	return ""
}

// mcpListTTL is the freshness hint of the management tool list
const mcpListTTL = 5 * time.Minute

// registerMCPTools registers the tool set on the server, recording the names
// for refreshMCPServer
func (s *Server) registerMCPTools(srv *mcp.Server) {
	addMCPTool(s, srv, API_SERVER_VERSION,
		func(ctx context.Context, _ mcpEmptyIn) (any, error) {
			return s.ServerVersion(ctx)
		})

	addMCPTool(s, srv, API_LIST_APPS,
		func(ctx context.Context, in mcpAppGlobIn) (any, error) {
			// "all" (like "" and *:**) matches every app on every domain;
			// a bare * would match only root-level default-domain paths
			return s.GetApps(ctx, cmp.Or(in.PathGlob, "all"), false)
		})

	addMCPTool(s, srv, API_GET_APP,
		func(ctx context.Context, in mcpGetAppIn) (any, error) {
			return s.GetAppApi(ctx, in.Path, in.Stage)
		})

	addMCPTool(s, srv, API_LIST_VERSIONS,
		func(ctx context.Context, in mcpListVersionsIn) (any, error) {
			return s.VersionList(ctx, in.Path, in.Stage)
		})

	addMCPTool(s, srv, API_CREATE_APP,
		func(ctx context.Context, in mcpCreateAppIn) (any, error) {
			if in.SourceUrl == "" && !in.Dev {
				return nil, types.CreateRequestError("source_url is required unless dev is set", http.StatusBadRequest)
			}
			req := &types.CreateAppRequest{
				Path:        in.Path,
				SourceUrl:   in.SourceUrl,
				IsDev:       in.Dev,
				Spec:        types.AppSpec(in.Spec),
				ParamValues: in.Params,
				AppAuthn:    types.AppAuthnType(in.Auth),
				GitAuthName: in.GitAuth,
				MCP:         in.MCP,
				Profile:     in.Profile,
				Services:    in.Services,
			}
			if in.MCP != "" {
				doc, err := types.ParseMCPValue(in.MCP)
				if err != nil {
					return nil, types.CreateRequestError("mcp: "+err.Error(), http.StatusBadRequest)
				}
				req.MCP = doc
			}
			return s.CreateApp(ctx, in.Path, DeployOptions{Approve: in.Approve, DryRun: in.DryRun}, req)
		})

	addMCPTool(s, srv, API_DEV_STATUS,
		func(ctx context.Context, in mcpDevStatusIn) (any, error) {
			return s.DevStatus(ctx, in.Path, in.Logs)
		})

	addMCPTool(s, srv, API_PUBLISH_APP,
		func(ctx context.Context, in mcpPublishAppIn) (any, error) {
			return s.PublishApp(ctx, &types.PublishAppRequest{Path: in.Path, PublishPath: in.PublishPath, Profile: in.Profile,
				Approve: in.Approve, Promote: in.Promote, Sync: in.Sync, Message: in.Message})
		})

	addMCPTool(s, srv, API_LIST_PROFILES,
		func(ctx context.Context, in struct{}) (any, error) {
			return s.ListAppProfiles(ctx)
		})

	addMCPTool(s, srv, API_GET_PROFILE,
		func(ctx context.Context, in mcpGetProfileIn) (any, error) {
			return s.GetAppProfile(ctx, in.Name, in.Services)
		})

	addMCPTool(s, srv, API_DELETE_APPS,
		func(ctx context.Context, in mcpDeleteAppsIn) (any, error) {
			return s.DeleteApps(ctx, in.PathGlob, in.DryRun)
		})

	addMCPTool(s, srv, API_APPROVE_APPS,
		func(ctx context.Context, in mcpStagedUpdateIn) (any, error) {
			return s.ApproveApps(ctx, in.PathGlob, DeployOptions{DryRun: in.DryRun, Promote: in.Promote})
		})

	addMCPTool(s, srv, API_RELOAD_APPS,
		func(ctx context.Context, in mcpReloadAppsIn) (any, error) {
			return s.ReloadApps(ctx, in.PathGlob, DeployOptions{Approve: in.Approve, DryRun: in.DryRun, Promote: in.Promote}, GitRef{})
		})

	addMCPTool(s, srv, API_PROMOTE_APPS,
		func(ctx context.Context, in mcpDeleteAppsIn) (any, error) {
			return s.PromoteApps(ctx, in.PathGlob, in.DryRun)
		})

	addMCPTool(s, srv, API_VERSION_SWITCH,
		func(ctx context.Context, in mcpVersionSwitchIn) (any, error) {
			return s.VersionSwitch(ctx, in.Path, in.DryRun, in.Version, in.Stage)
		})

	addMCPTool(s, srv, API_LIST_SERVICES,
		func(ctx context.Context, in mcpListServicesIn) (any, error) {
			return s.ListServices(ctx, in.Type, in.Name)
		})

	addMCPTool(s, srv, API_LIST_BINDINGS,
		func(ctx context.Context, in mcpListBindingsIn) (any, error) {
			return s.ListBindings(ctx, in.Source)
		})

	addMCPTool(s, srv, API_LIST_SYNC,
		func(ctx context.Context, _ mcpListIn) (any, error) {
			return s.ListSyncEntries(ctx)
		})

	addMCPTool(s, srv, API_LIST_SECRETS,
		func(ctx context.Context, in mcpListSecretsIn) (any, error) {
			return s.ListSecrets(ctx, in.Provider, in.NameGlob)
		})

	addMCPTool(s, srv, API_SECRET_GET,
		func(ctx context.Context, in mcpSecretGetIn) (any, error) {
			return s.GetSecret(ctx, in.Provider, in.Name, false)
		})

	addMCPTool(s, srv, API_CONFIG_GET,
		func(ctx context.Context, _ mcpEmptyIn) (any, error) {
			return s.GetConfigResponse(ctx)
		})

	addMCPTool(s, srv, API_LIST_APIKEYS,
		func(ctx context.Context, _ mcpListIn) (any, error) {
			return s.ListApiKeys(ctx, false)
		})

	addMCPTool(s, srv, API_SERVER_STATUS,
		func(ctx context.Context, _ mcpEmptyIn) (any, error) {
			return types.ServerStatusResponse{Status: "ok"}, nil
		})

	addMCPTool(s, srv, API_STOP_SERVER,
		func(ctx context.Context, _ mcpEmptyIn) (any, error) {
			return s.StopServer(ctx)
		})

	addMCPTool(s, srv, API_RESTART_SERVER,
		func(ctx context.Context, _ mcpEmptyIn) (any, error) {
			return s.RestartServer(ctx)
		})

	addMCPTool(s, srv, API_UPDATE_PARAMS,
		func(ctx context.Context, in mcpUpdateParamsIn) (any, error) {
			return s.UpdateAppParams(ctx, in.PathGlob, DeployOptions{DryRun: in.DryRun, Promote: in.Promote}, in.Name, in.Value)
		})

	addMCPTool(s, srv, API_CREATE_PREVIEW,
		func(ctx context.Context, in mcpPreviewIn) (any, error) {
			return s.PreviewApp(ctx, in.Path, in.Commit, DeployOptions{Approve: in.Approve, DryRun: in.DryRun})
		})

	addMCPTool(s, srv, API_LIST_FILES,
		func(ctx context.Context, in mcpListFilesIn) (any, error) {
			return s.VersionFiles(ctx, in.Path, in.Version, in.Stage)
		})

	addMCPTool(s, srv, API_LIST_WEBHOOKS,
		func(ctx context.Context, in mcpAppPathListIn) (any, error) {
			return s.TokenList(ctx, in.Path)
		})

	addMCPTool(s, srv, API_TOKEN_CREATE,
		func(ctx context.Context, in mcpWebhookIn) (any, error) {
			return s.TokenCreate(ctx, in.Path, types.WebhookType(in.Type), in.DryRun)
		})

	addMCPTool(s, srv, API_TOKEN_DELETE,
		func(ctx context.Context, in mcpWebhookIn) (any, error) {
			return s.TokenDelete(ctx, in.Path, types.WebhookType(in.Type), in.DryRun)
		})

	addMCPTool(s, srv, API_APPLY,
		func(ctx context.Context, in mcpApplyIn) (any, error) {
			glob := cmp.Or(in.PathGlob, "all")
			reload := types.AppReloadOption(cmp.Or(in.Reload, string(types.AppReloadOptionUpdated)))
			result, _, err := s.Apply(ctx, types.Transaction{}, in.Path, glob, ApplyOptions{
				DeployOptions: DeployOptions{Approve: in.Approve, DryRun: in.DryRun, Promote: in.Promote},
				Reload:        reload,
				Clobber:       in.Clobber,
			}, nil)
			return result, err
		})

	addMCPTool(s, srv, API_APPLY_DELETE,
		func(ctx context.Context, in mcpApplyDeleteIn) (any, error) {
			return s.ApplyDelete(ctx, in.Path, cmp.Or(in.PathGlob, "all"), in.DryRun, GitRef{})
		})

	addMCPTool(s, srv, API_SYNC_CREATE,
		func(ctx context.Context, in mcpSyncCreateIn) (any, error) {
			sync := &types.SyncMetadata{
				Approve:           in.Approve,
				Promote:           in.Promote,
				ScheduleFrequency: in.ScheduleFrequency,
			}
			return s.CreateSyncEntry(ctx, in.Path, SyncCreateOptions{Scheduled: in.ScheduleFrequency > 0, DryRun: in.DryRun}, sync)
		})

	addMCPTool(s, srv, API_SYNC_RUN,
		func(ctx context.Context, in mcpSyncIdIn) (any, error) {
			return s.RunSync(ctx, in.Id, in.DryRun)
		})

	addMCPTool(s, srv, API_LIST_JOBS,
		func(ctx context.Context, in mcpAppGlobIn) (any, error) {
			return s.ListJobs(ctx, cmp.Or(in.PathGlob, "all"))
		})

	addMCPTool(s, srv, API_RUN_JOB,
		func(ctx context.Context, in mcpJobRunIn) (any, error) {
			return s.RunJob(ctx, in.Path, in.Job, JobRunOptions{Stage: in.Stage, Wait: in.Wait, Force: in.Force, Args: in.Args})
		})

	addMCPTool(s, srv, API_LIST_JOB_RUNS,
		func(ctx context.Context, in mcpJobRunsIn) (any, error) {
			return s.ListJobRuns(ctx, in.Path, in.Job, in.Status, in.Limit)
		})

	addMCPTool(s, srv, API_JOB_LOGS,
		func(ctx context.Context, in mcpJobRunIdIn) (any, error) {
			return s.JobLogs(ctx, in.Id)
		})

	addMCPTool(s, srv, API_CANCEL_JOB,
		func(ctx context.Context, in mcpJobRunIdIn) (any, error) {
			return s.CancelJobRun(ctx, in.Id)
		})

	addMCPTool(s, srv, API_LIST_ACTIONS,
		func(ctx context.Context, in mcpActionListIn) (any, error) {
			return s.ListActions(ctx, cmp.Or(in.PathGlob, "all"))
		})

	addMCPTool(s, srv, API_GET_ACTION,
		func(ctx context.Context, in mcpActionIn) (any, error) {
			return s.GetAction(ctx, in.Path, in.Action, in.Stage)
		})

	addMCPTool(s, srv, API_RUN_ACTION,
		func(ctx context.Context, in mcpActionRunIn) (any, error) {
			return s.mcpInvokeAction(ctx, in.Path, in.Action, in.Stage, in.DryRun, false, in.Args, in.WaitSecs)
		})

	addMCPTool(s, srv, API_SUGGEST_ACTION,
		func(ctx context.Context, in mcpActionSuggestIn) (any, error) {
			return s.mcpInvokeAction(ctx, in.Path, in.Action, in.Stage, false, true, in.Args, 0)
		})

	addMCPTool(s, srv, API_LIST_ACTION_RUNS,
		func(ctx context.Context, in mcpActionRunsIn) (any, error) {
			return s.ListActionRuns(ctx, in.Path, in.Action, in.Status, in.Stage, in.Limit, in.Before)
		})

	addMCPTool(s, srv, API_GET_ACTION_RUN,
		func(ctx context.Context, in mcpActionRunIdIn) (any, error) {
			return s.GetActionRunMCP(ctx, in.RunId, time.Duration(min(in.WaitSecs, mcpRunWaitMaxSecs))*time.Second)
		})

	addMCPTool(s, srv, API_CANCEL_ACTION_RUN,
		func(ctx context.Context, in mcpActionRunCancelIn) (any, error) {
			return s.CancelActionRun(ctx, in.RunId)
		})

	addMCPTool(s, srv, API_SYNC_DELETE,
		func(ctx context.Context, in mcpSyncIdIn) (any, error) {
			return s.DeleteSyncEntry(ctx, in.Id, in.DryRun)
		})

	addMCPTool(s, srv, API_SERVICE_CREATE,
		func(ctx context.Context, in mcpServiceIn) (any, error) {
			service := &types.Service{Name: in.Name, ServiceType: in.Type, Config: in.Config}
			if err := s.CreateService(ctx, service, in.DryRun); err != nil {
				return nil, err
			}
			return service, nil
		})

	addMCPTool(s, srv, API_SERVICE_UPDATE,
		func(ctx context.Context, in mcpServiceIn) (any, error) {
			service := &types.Service{Name: in.Name, ServiceType: in.Type, Config: in.Config}
			if err := s.UpdateService(ctx, service, in.DryRun); err != nil {
				return nil, err
			}
			return service, nil
		})

	addMCPTool(s, srv, API_SERVICE_DELETE,
		func(ctx context.Context, in mcpServiceRefIn) (any, error) {
			if err := s.DeleteService(ctx, in.Name, in.Type, in.DryRun); err != nil {
				return nil, err
			}
			return map[string]any{"name": in.Name, "service_type": in.Type, "status": "deleted"}, nil
		})

	addMCPTool(s, srv, API_SERVICE_HEALTH,
		func(ctx context.Context, in mcpServiceRefIn) (any, error) {
			if err := s.ServiceHealth(ctx, in.Type, in.Name); err != nil {
				return nil, err
			}
			return map[string]any{"name": in.Name, "service_type": in.Type, "status": "healthy"}, nil
		})

	addMCPTool(s, srv, API_PROVIDER_INSTALL,
		func(ctx context.Context, in mcpProviderInstallIn) (any, error) {
			return s.InstallProvider(ctx, &types.ProviderInstallRequest{
				Name: in.Name, SourceURL: in.SourceUrl, Version: in.Version, Sha256: in.Sha256})
		})

	addMCPTool(s, srv, API_PROVIDER_UNINSTALL,
		func(ctx context.Context, in mcpProviderUninstallIn) (any, error) {
			if err := s.UninstallProvider(ctx, in.Name, in.Force); err != nil {
				return nil, err
			}
			return map[string]any{"name": in.Name, "status": "uninstalled"}, nil
		})

	addMCPTool(s, srv, API_LIST_PROVIDERS,
		func(ctx context.Context, _ mcpListIn) (any, error) {
			return s.ListProviders(ctx)
		})

	addMCPTool(s, srv, API_BINDING_CREATE,
		func(ctx context.Context, in mcpBindingCreateIn) (any, error) {
			binding, err := s.CreateBinding(ctx, &types.CreateBindingRequest{
				Path: in.Path, Source: in.Source, Grants: in.Grants, Config: in.Config}, in.DryRun)
			if err != nil {
				return nil, err
			}
			// Account credentials need binding:reveal (binding_show_account),
			// matching the REST handlers' redaction
			return redactBindingAccount(binding), nil
		})

	addMCPTool(s, srv, API_BINDING_UPDATE,
		func(ctx context.Context, in mcpBindingUpdateIn) (any, error) {
			binding, err := s.UpdateBinding(ctx, types.UpdateBindingRequest{
				Path: in.Path, AddGrants: in.AddGrants, DeleteGrants: in.DeleteGrants}, BindingUpdateOptions{DryRun: in.DryRun, Promote: in.Promote})
			if err != nil {
				return nil, err
			}
			return redactBindingAccount(binding), nil
		})

	addMCPTool(s, srv, API_BINDING_DELETE,
		func(ctx context.Context, in mcpBindingPathIn) (any, error) {
			if err := s.DeleteBinding(ctx, in.Path, in.DryRun); err != nil {
				return nil, err
			}
			return map[string]any{"path": in.Path, "status": "deleted"}, nil
		})

	addMCPTool(s, srv, API_BINDING_GET,
		func(ctx context.Context, in mcpBindingPathIn) (any, error) {
			return s.GetBinding(ctx, in.Path)
		})

	addMCPTool(s, srv, API_BINDING_HEALTH,
		func(ctx context.Context, in mcpBindingNameIn) (any, error) {
			if err := s.BindingHealth(ctx, in.Name, in.Staging); err != nil {
				return nil, err
			}
			return map[string]any{"name": in.Name, "staging": in.Staging, "status": "healthy"}, nil
		})

	addMCPTool(s, srv, API_BINDING_RUN_COMMAND,
		func(ctx context.Context, in mcpBindingCommandIn) (any, error) {
			return s.RunBindingCommand(ctx, in.Name, in.Staging, in.Command)
		})

	addMCPTool(s, srv, API_BINDING_SHOW_ACCOUNT,
		func(ctx context.Context, in mcpBindingNameIn) (any, error) {
			return s.GetBindingAccount(ctx, in.Name, in.Staging)
		})

	addMCPTool(s, srv, API_UPDATE_SETTINGS,
		func(ctx context.Context, in mcpUpdateSettingsIn) (any, error) {
			req := types.CreateUpdateAppRequest()
			if in.StageWriteAccess != nil {
				req.StageWriteAccess = boolToBoolValue(*in.StageWriteAccess)
			}
			if in.PreviewWriteAccess != nil {
				req.PreviewWriteAccess = boolToBoolValue(*in.PreviewWriteAccess)
			}
			return s.UpdateAppSettings(ctx, in.PathGlob, in.DryRun, req)
		})

	addMCPTool(s, srv, API_UPDATE_METADATA,
		func(ctx context.Context, in mcpUpdateMetadataIn) (any, error) {
			req := types.CreateUpdateAppMetadataRequest()
			if in.Spec != "" {
				req.Spec = types.StringValue(in.Spec)
			}
			if in.ConfigType != "" {
				req.ConfigType = types.AppMetadataConfigType(in.ConfigType)
				req.ConfigEntries = in.ConfigEntries
			}
			return s.StagedUpdate(ctx, in.PathGlob, DeployOptions{DryRun: in.DryRun, Promote: in.Promote},
				s.updateMetadataHandler(req), "update_metadata")
		})

	addMCPTool(s, srv, API_UPDATE_LINKS,
		func(ctx context.Context, in mcpUpdateLinksIn) (any, error) {
			return s.StagedUpdate(ctx, in.PathGlob, DeployOptions{DryRun: in.DryRun, Promote: in.Promote},
				s.accountLinkHandler(in.Plugin, in.Account), "account-link")
		})

	addMCPTool(s, srv, API_REPLICATION_STATUS,
		func(ctx context.Context, in mcpReplicationIn) (any, error) {
			return s.ReplicationStatus(ctx, in.Refresh)
		})

	addMCPTool(s, srv, API_SECRET_CREATE,
		func(ctx context.Context, in mcpSecretCreateIn) (any, error) {
			return s.CreateSecret(ctx, &types.CreateSecretRequest{
				Name: in.Name, Value: in.Value, Provider: in.Provider, Description: in.Description}, in.Update)
		})

	addMCPTool(s, srv, API_SECRET_REVEAL,
		func(ctx context.Context, in mcpSecretRefIn) (any, error) {
			return s.GetSecret(ctx, in.Provider, in.Name, true)
		})

	addMCPTool(s, srv, API_SECRET_DELETE,
		func(ctx context.Context, in mcpSecretRefIn) (any, error) {
			if err := s.DeleteSecret(ctx, in.Provider, in.Name); err != nil {
				return nil, err
			}
			return map[string]any{"name": in.Name, "status": "deleted"}, nil
		})

	addMCPTool(s, srv, API_SECRET_REKEY,
		func(ctx context.Context, in mcpProviderOnlyIn) (any, error) {
			return s.RekeySecrets(ctx, in.Provider)
		})

	addMCPTool(s, srv, API_USER_ADD,
		func(ctx context.Context, in mcpUserAddIn) (any, error) {
			updated, err := s.CreateUpdateUser(ctx, in.Username, types.UserUpdateRequest{
				Password: in.Password, Groups: in.Groups, Disabled: in.Disabled, Unlock: in.Unlock}, in.Update)
			if err != nil {
				return nil, err
			}
			return map[string]any{"username": in.Username, "updated": updated}, nil
		})

	addMCPTool(s, srv, API_USER_DELETE,
		func(ctx context.Context, in mcpUsernameIn) (any, error) {
			if err := s.DeleteUser(ctx, in.Username); err != nil {
				return nil, err
			}
			return map[string]any{"username": in.Username, "status": "deleted"}, nil
		})

	addMCPTool(s, srv, API_USER_LIST,
		func(ctx context.Context, _ mcpListIn) (any, error) {
			return s.ListUsers(ctx)
		})

	addMCPTool(s, srv, API_USER_GET,
		func(ctx context.Context, in mcpUsernameIn) (any, error) {
			return s.GetUser(ctx, in.Username)
		})

	addMCPTool(s, srv, API_CONFIG_UPDATE,
		func(ctx context.Context, in mcpConfigUpdateIn) (any, error) {
			var dynamicConfig types.DynamicConfig
			if err := json.Unmarshal([]byte(in.ConfigJson), &dynamicConfig); err != nil {
				return nil, types.CreateRequestError(err.Error(), http.StatusBadRequest)
			}
			newConfig, err := s.UpdateDynamicConfig(ctx, &dynamicConfig, in.Force)
			if err != nil {
				return nil, err
			}
			return types.ConfigResponse{DynamicConfig: *newConfig}, nil
		})

	addMCPTool(s, srv, API_CREATE_APIKEY,
		func(ctx context.Context, in mcpApiKeyCreateIn) (any, error) {
			return s.CreateApiKey(ctx, &types.ApiKeyCreateRequest{
				User: in.User, ExpiresIn: in.ExpiresIn, Scopes: in.Scopes,
				Resources: in.Resources, Description: in.Description})
		})

	addMCPTool(s, srv, API_DELETE_APIKEY,
		func(ctx context.Context, in mcpApiKeyIdIn) (any, error) {
			return s.DeleteApiKey(ctx, in.Id)
		})
}

// toJSONValue round-trips a value through json/v2 into generic JSON values,
// so custom marshalers on the API types apply before the MCP layer encodes
// the result
func toJSONValue(v any) (any, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var generic any
	if err := json.Unmarshal(data, &generic); err != nil {
		return nil, err
	}
	return generic, nil
}

// mcpInputTarget extracts a best-effort audit target from a tool's input:
// the first non-empty of the conventional identifying fields
func mcpInputTarget(in any) string {
	value := reflect.ValueOf(in)
	if value.Kind() != reflect.Struct {
		return ""
	}
	for _, name := range []string{"Path", "PathGlob", "Name", "Id", "Username", "User"} {
		field := value.FieldByName(name)
		if field.IsValid() && field.Kind() == reflect.String && field.String() != "" {
			return field.String()
		}
	}
	return ""
}

// mcpEventTarget is the audit target of a tool call: the input's target, or
// for an input whose stage field selects the staging instance of the app at
// its path, that instance's own path (what a call naming it directly
// records), so that the audit event, its app link and the confirmation
// prompt name the instance acted on
func (s *Server) mcpEventTarget(ctx context.Context, in any) string {
	target := mcpInputTarget(in)
	value := reflect.ValueOf(in)
	if value.Kind() != reflect.Struct {
		return target
	}
	stage := value.FieldByName("Stage")
	path := value.FieldByName("Path")
	if stage.IsValid() && stage.Kind() == reflect.Bool && stage.Bool() &&
		path.IsValid() && path.Kind() == reflect.String && path.String() == target {
		return s.stageTargetPath(ctx, target, true)
	}
	return target
}

// mcpConfirmKey is the input-request id used for destructive-op confirmation,
// shared with the per-app action tools
const mcpConfirmKey = action.MCPConfirmKey

// mcpInputWithDryRun returns a copy of the tool input with DryRun set true,
// for the preview pass of a destructive-op confirmation. ok is false when
// the input has no DryRun field (stop_server, delete_apikey, ...)
func mcpInputWithDryRun(in any) (any, bool) {
	value := reflect.ValueOf(in)
	if value.Kind() != reflect.Struct {
		return in, false
	}
	copyValue := reflect.New(value.Type()).Elem()
	copyValue.Set(value)
	field := copyValue.FieldByName("DryRun")
	if !field.IsValid() || field.Kind() != reflect.Bool {
		return in, false
	}
	field.SetBool(true)
	return copyValue.Interface(), true
}

// mcpConfirmMessage builds the elicitation prompt: the operation, its
// target and the list of items the dry run reports as affected (not the raw
// preview JSON)
func mcpConfirmMessage(operation API_NAME, entry apiOperation, target string, preview any) string {
	msg := fmt.Sprintf("Confirm %s", operation)
	if target != "" {
		msg += " on " + target
	}
	msg += ": " + entry.Description
	if summary := mcpConfirmSummary(preview); summary != "" {
		msg += "\n" + "Will affect:" + "\n" + summary
	}
	return msg + "\n" + "Accept to apply the change, decline to leave everything unchanged."
}

// mcpConfirmSummary renders a dry-run preview as the affected items: every
// non-empty array field becomes one "key: item, item, ..." line with items
// identified by their path/name/id, and identifying scalar fields are shown
// as key=value. Returns "" when the preview carries nothing identifiable
func mcpConfirmSummary(preview any) string {
	root, ok := preview.(map[string]any)
	if !ok {
		return ""
	}
	keys := make([]string, 0, len(root))
	for key := range root {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	const maxItems = 8
	var lines []string
	var scalars []string
	for _, key := range keys {
		if key == "dry_run" || key == "DryRun" {
			continue
		}
		switch value := root[key].(type) {
		case []any:
			items := make([]string, 0, len(value))
			for _, element := range value {
				if item := mcpItemIdentifier(element); item != "" {
					items = append(items, item)
				}
			}
			if len(items) == 0 {
				continue
			}
			if len(items) > maxItems {
				items = append(items[:maxItems], fmt.Sprintf("... and %d more", len(items)-maxItems))
			}
			lines = append(lines, "  "+key+": "+strings.Join(items, ", "))
		case string:
			if slices.Contains([]string{"id", "Id", "name", "Name", "path", "Path", "user", "username"}, key) && value != "" {
				scalars = append(scalars, key+"="+value)
			}
		case float64:
			if strings.Contains(key, "version") {
				scalars = append(scalars, fmt.Sprintf("%s=%v", key, value))
			}
		}
	}
	if len(scalars) > 0 {
		lines = append(lines, "  "+strings.Join(scalars, ", "))
	}
	return strings.Join(lines, "\n")
}

// mcpItemIdentifier picks a human identifier out of one preview list
// element: domain-qualified path, name, id or username; plain strings are
// their own identifier
func mcpItemIdentifier(element any) string {
	switch value := element.(type) {
	case string:
		return value
	case map[string]any:
		str := func(keys ...string) string {
			for _, key := range keys {
				if s, ok := value[key].(string); ok && s != "" {
					return s
				}
			}
			return ""
		}
		if path := str("path", "Path"); path != "" {
			if domain := str("domain", "Domain"); domain != "" {
				return domain + ":" + path
			}
			return path
		}
		return str("name", "Name", "id", "Id", "username")
	}
	return ""
}

// mcpInputDryRun reports whether the tool input carries DryRun=true, so
// dry-run MCP calls audit with the _dryrun suffix like the REST path
func mcpInputDryRun(in any) bool {
	value := reflect.ValueOf(in)
	if value.Kind() != reflect.Struct {
		return false
	}
	field := value.FieldByName("DryRun")
	return field.IsValid() && field.Kind() == reflect.Bool && field.Bool()
}

func boolToBoolValue(value bool) types.BoolValue {
	if value {
		return types.BoolValueTrue
	}
	return types.BoolValueFalse
}

// mcpInputFullOutput reports whether the tool input declares a FullOutput
// field (marking it a summarizable list tool) and its value
func mcpInputFullOutput(in any) (bool, bool) {
	value := reflect.ValueOf(in)
	if value.Kind() != reflect.Struct {
		return false, false
	}
	field := value.FieldByName("FullOutput")
	if !field.IsValid() || field.Kind() != reflect.Bool {
		return false, false
	}
	return true, field.Bool()
}

// mcpSummaryFields are the response keys kept by the compact list
// projection: identifiers, type/status and small operational facts. Both
// lowercase-tagged and untagged-capitalized forms appear because some API
// types marshal without json tags
var mcpSummaryFields = map[string]bool{
	"path": true, "Path": true, "domain": true, "Domain": true,
	"id": true, "Id": true, "name": true, "Name": true,
	"username": true, "Username": true, "user": true, "user_id": true, "UserId": true,
	"type": true, "Type": true, "service_type": true, "ServiceType": true,
	"source": true, "Source": true, "source_url": true, "SourceUrl": true,
	"status": true, "Status": true, "error": true, "Error": true,
	"version": true, "Version": true, "active": true, "Active": true,
	"spec": true, "Spec": true, "auth": true, "Auth": true,
	"is_dev": true, "IsDev": true, "main_app": true, "MainApp": true,
	"staging": true, "Staging": true, "is_default": true, "IsDefault": true,
	"url": true, "Url": true, "git_branch": true, "GitBranch": true,
	"schedule_frequency": true, "expires_at": true, "last_used_at": true,
	"created_by": true, "CreatedBy": true, "groups": true, "Groups": true,
	"scopes": true, "resources": true, "description": true, "Description": true,
}

// mcpSummarizeOutput projects a list-tool response to its compact form:
// array elements keep only the mcpSummaryFields scalars (and small string
// lists), nested objects are dropped, and wrapper objects have their array
// fields summarized in place. full_output=true skips this entirely
func mcpSummarizeOutput(value any) any {
	switch typed := value.(type) {
	case []any:
		result := make([]any, 0, len(typed))
		for _, element := range typed {
			result = append(result, mcpSummarizeElement(element))
		}
		return result
	case map[string]any:
		result := make(map[string]any, len(typed))
		for key, field := range typed {
			if list, isList := field.([]any); isList {
				result[key] = mcpSummarizeOutput(list)
			} else if _, isMap := field.(map[string]any); !isMap {
				result[key] = field
			}
		}
		return result
	}
	return value
}

func mcpSummarizeElement(element any) any {
	object, ok := element.(map[string]any)
	if !ok {
		return element
	}
	result := make(map[string]any, len(object))
	for key, field := range object {
		if !mcpSummaryFields[key] {
			continue
		}
		switch typed := field.(type) {
		case map[string]any:
			// nested objects are what makes the full output large
		case []any:
			// keep small scalar lists (groups, scopes), drop object lists
			scalars := true
			for _, item := range typed {
				if _, isMap := item.(map[string]any); isMap {
					scalars = false
					break
				}
			}
			if scalars {
				result[key] = field
			}
		case string:
			if typed != "" {
				result[key] = field
			}
		default:
			result[key] = field
		}
	}
	if len(result) == 0 {
		if id := mcpItemIdentifier(element); id != "" {
			return id
		}
	}
	return result
}
