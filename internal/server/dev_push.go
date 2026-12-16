// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/openrundev/openrun/internal/app"
	"github.com/openrundev/openrun/internal/app/appfs"
	"github.com/openrundev/openrun/internal/devpush"
	"github.com/openrundev/openrun/internal/system"
	"github.com/openrundev/openrun/internal/types"
)

// Managed dev apps: a dev app created with no source url gets a source dir
// which the server allocates ($OPENRUN_HOME/app_src/<app id>) and which a
// client fills through the push API, so an app can be developed against a
// remote server from a local checkout. The caller never names a server
// path. The app exists, empty, before the first push: until then it is not
// loaded and its requests get a placeholder. See internal/devpush for the
// push itself; this file has the server operations around it and the dev
// status of dev apps (the result of the last reload). A dev app becomes a
// prod app through publish (dev_publish.go), never through push.

const (
	maxPushManifestBytes = 16 << 20                      // plan request body cap
	maxPushUploadBytes   = devpush.MaxPushBytes + 64<<20 // commit request body cap: files, tar framing and the manifest

	devPushWaitDefault = 60 * time.Second
	devPushWaitMax     = 150 * time.Second // under the server's write timeout
	devStatusLogsMax   = 2000
	devReloadTimeout   = 30 * time.Minute
)

// devPushManager holds the push stores and the last reload record of the
// dev apps. The zero value is ready to use
type devPushManager struct {
	mu      sync.Mutex
	stores  map[types.AppId]*devpush.Store
	reloads map[types.AppId]*devReloadState
	seq     int64
	// publishMu serializes the publishes of dev apps (dev_publish.go)
	publishMu sync.Mutex
}

// devReloadState is the in-memory reload record of one dev app. It is
// diagnostic only: the serving state of a managed app comes from the durable
// push state
type devReloadState struct {
	last *types.DevReloadInfo
	// pending counts the push reloads started and not finished: a second
	// push can arrive while the reload of the first is still running
	pending int
}

// managedSourceDir is the source dir the server allocates for an app with a managed source
func managedSourceDir(appId types.AppId) string {
	return filepath.Join(os.ExpandEnv("$OPENRUN_HOME"), appSrcDir, string(appId))
}

func (m *devPushManager) store(appId types.AppId, dir string) *devpush.Store {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stores == nil {
		m.stores = map[types.AppId]*devpush.Store{}
	}
	store, ok := m.stores[appId]
	if !ok {
		store = devpush.NewStore(dir)
		m.stores[appId] = store
	}
	return store
}

func (m *devPushManager) forget(appId types.AppId) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.stores, appId)
	delete(m.reloads, appId)
}

func (m *devPushManager) reloadState(appId types.AppId) *devReloadState {
	if m.reloads == nil {
		m.reloads = map[types.AppId]*devReloadState{}
	}
	state, ok := m.reloads[appId]
	if !ok {
		state = &devReloadState{}
		m.reloads[appId] = state
	}
	return state
}

// reloadStarted marks a push reload as running
func (m *devPushManager) reloadStarted(appId types.AppId) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reloadState(appId).pending++
}

// reloadDone records the result of a reload
func (m *devPushManager) reloadDone(appId types.AppId, trigger string, start, end time.Time, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seq++
	info := &types.DevReloadInfo{Id: m.seq, Trigger: trigger, Start: start.UTC(), DurationMs: end.Sub(start).Milliseconds()}
	if err != nil {
		info.Error = err.Error()
		info.Phase = devReloadPhase(info.Error)
	}
	m.reloadState(appId).last = info
}

// reloadFinished ends a push reload marked by reloadStarted. Separate from
// reloadDone: a push reload which a newer reload made redundant records no
// result of its own
func (m *devPushManager) reloadFinished(appId types.AppId) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if state := m.reloadState(appId); state.pending > 0 {
		state.pending--
	}
}

// lastReload returns the last reload record and whether a push reload is running
func (m *devPushManager) lastReload(appId types.AppId) (*types.DevReloadInfo, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	state, ok := m.reloads[appId]
	if !ok {
		return nil, false
	}
	var info *types.DevReloadInfo
	if state.last != nil {
		copied := *state.last
		info = &copied
	}
	return info, state.pending > 0
}

// devReloadPhase names the step a failed reload stopped in, from its error:
// it tells the reader whether to look at the app definition, the image
// build output (which the error carries) or the container logs
func devReloadPhase(errText string) string {
	lower := strings.ToLower(errText)
	switch {
	case strings.Contains(lower, "error building image"):
		return "build"
	case strings.Contains(lower, "container") || strings.Contains(lower, "health check"):
		return "container"
	default:
		return "definition"
	}
}

// wireDevApp connects a dev app object to the dev status and, for a managed
// source, to the push store's inventory of generated files
func (s *Server) wireDevApp(appEntry *types.AppEntry, sourceFS *appfs.SourceFs, application *app.App) {
	appId := appEntry.Id
	application.SetReloadObserver(func(trigger string, start, end time.Time, err error) {
		s.devPush.reloadDone(appId, trigger, start, end, err)
	})
	if !appEntry.Metadata.ManagedSource {
		return
	}
	store := s.devPush.store(appId, appEntry.SourceUrl)
	sourceFS.SetGeneratedHook(func(name string, removed bool, sha string) {
		if removed {
			store.RecordRemoved(name, sha)
		} else {
			store.RecordGenerated(name)
		}
	})
}

// managedSourceEmpty reports whether the app is a managed dev app which has
// not been pushed to yet: it is then not loaded and serves a placeholder
func (s *Server) managedSourceEmpty(application *app.App) bool {
	if !application.IsDev || !application.Metadata.ManagedSource {
		return false
	}
	generation, err := s.devPush.store(application.Id, application.SourceUrl).Generation()
	return err == nil && generation == 0
}

// pushCommandHint is the command which pushes a local dir to the app
func pushCommandHint(pathDomain types.AppPathDomain) string {
	return fmt.Sprintf("openrun app push <sourceDir> %s", pathDomain.String())
}

// managedSourceEmptyMsg is the response for a request to a managed dev app
// with nothing pushed yet. It is served after the app's authentication
func managedSourceEmptyMsg(application *app.App) string {
	return fmt.Sprintf("No source has been pushed to this dev app yet.\nPush a local source directory with: %s",
		pushCommandHint(application.AppPathDomain()))
}

// removeManagedSources deletes the server allocated source dirs of deleted
// apps. The dir is named by the app id, so only a managed app has one
func (s *Server) removeManagedSources(appIds []types.AppId) {
	for _, appId := range appIds {
		if !strings.HasPrefix(string(appId), types.ID_PREFIX_APP_DEV) {
			continue
		}
		s.devPush.forget(appId)
		// Nothing to remove for an app with its own source
		if err := devpush.Remove(managedSourceDir(appId)); err != nil {
			s.Warn().Err(err).Msgf("error removing the managed source of app %s", appId)
		}
	}
}

// devAppEntry returns the entry of the dev app at appPath after checking perm
func (s *Server) devAppEntry(ctx context.Context, appPath string, perm types.RBACPermission) (*types.AppEntry, error) {
	pathDomain, err := parseAppPath(appPath)
	if err != nil {
		return nil, types.CreateRequestError(err.Error(), http.StatusBadRequest)
	}
	pathDomain.Domain, err = s.normalizeRelativeDomain(pathDomain.Domain, "Domain")
	if err != nil {
		return nil, types.CreateRequestError(err.Error(), http.StatusBadRequest)
	}
	entry, err := s.db.GetAppEntry(ctx, pathDomain)
	if err != nil {
		return nil, types.CreateRequestError(err.Error(), http.StatusNotFound)
	}
	if err := s.enforceAppPermEntry(ctx, perm, entry); err != nil {
		return nil, err
	}
	if !entry.IsDev {
		return nil, types.CreateRequestError(fmt.Sprintf(
			"%s is not a dev app: push to a dev app, and release it with openrun app publish", pathDomain), http.StatusBadRequest)
	}
	return entry, nil
}

// managedAppEntry is devAppEntry for the push operations: update permission
// and a managed source. The store is the one of the app's source dir
func (s *Server) managedAppEntry(ctx context.Context, appPath string) (*types.AppEntry, *devpush.Store, error) {
	entry, err := s.devAppEntry(ctx, appPath, types.PermissionUpdate)
	if err != nil {
		return nil, nil, err
	}
	if !entry.Metadata.ManagedSource {
		return nil, nil, types.CreateRequestError(fmt.Sprintf(
			"%s has a source of its own: push works only for dev apps created without a source url (their source dir is allocated by the server)",
			entry.AppPathDomain()), http.StatusBadRequest)
	}
	return entry, s.devPush.store(entry.Id, entry.SourceUrl), nil
}

// PushPlan reports what a push of the manifest to a managed app would do
func (s *Server) PushPlan(ctx context.Context, manifest *types.PushManifest) (*types.PushPlanResponse, error) {
	_, store, err := s.managedAppEntry(ctx, manifest.Path)
	if err != nil {
		return nil, err
	}
	plan, err := store.Plan(manifest)
	if err != nil {
		return nil, types.CreateRequestError(err.Error(), http.StatusBadRequest)
	}
	if plan.Generated, plan.GeneratedRemoved, err = store.GeneratedFiles(); err != nil {
		return nil, err
	}
	return plan, nil
}

// PushFile returns one server generated file of a managed dev app
func (s *Server) PushFile(ctx context.Context, appPath, name string) (*types.PushFileResponse, error) {
	_, store, err := s.managedAppEntry(ctx, appPath)
	if err != nil {
		return nil, err
	}
	content, err := store.ReadGenerated(name)
	if err != nil {
		return nil, types.CreateRequestError(err.Error(), http.StatusNotFound)
	}
	return &types.PushFileResponse{Name: name, Sha256: devpush.HashBytes(content), Content: content}, nil
}

// PushCommit makes the source of a managed dev app match the manifest,
// taking the missing file content from upload (a tar stream), and reloads
// the app once. It waits up to wait for the reload; a longer reload (an
// image build) keeps running and is reported by DevStatus
func (s *Server) PushCommit(ctx context.Context, manifest *types.PushManifest, upload io.Reader, wait time.Duration) (*types.PushCommitResponse, error) {
	entry, store, err := s.managedAppEntry(ctx, manifest.Path)
	if err != nil {
		return nil, err
	}
	pathDomain := entry.AppPathDomain()
	if manifest.Approve {
		if err := s.enforceAppPermEntry(ctx, types.PermissionApprove, entry); err != nil {
			return nil, err
		}
	}

	// The app object, when it is loaded, is told which paths the push
	// changes: its file watcher then leaves the reload to the push
	touch := func(string) {}
	if loaded, loadErr := s.GetApp(ctx, pathDomain, false); loadErr == nil {
		touch = loaded.MarkSelfWrite
	}
	// Marked as reloading before the source changes, so that a publish of
	// the app never takes a pushed source for the one which last loaded
	s.devPush.reloadStarted(entry.Id)
	reloadHandedOff := false
	defer func() {
		if !reloadHandedOff {
			s.devPush.reloadFinished(entry.Id)
		}
	}()
	result, err := store.Commit(manifest, upload, system.GetContextUserId(ctx), touch)
	if err != nil {
		return nil, pushCommitError(err)
	}

	// The source is on disk from here: whatever fails next, the app is
	// reloaded, so that its status is the one of the pushed source and not
	// of the push before it. An approval which fails on a source which does
	// not load is reported by that reload
	var approveErr error
	if manifest.Approve {
		if _, approveErr = s.ApproveApps(ctx, pathDomain.String(), DeployOptions{}); approveErr != nil {
			s.Warn().Err(approveErr).Msgf("approval failed after the push to app %s", pathDomain)
		}
	}

	// One reload for the whole push, detached from the request: an image
	// build can outlast it
	application, err := s.GetApp(ctx, pathDomain, false)
	if err != nil {
		now := time.Now()
		s.devPush.reloadDone(entry.Id, app.ReloadTriggerPush, now, now, err)
		return nil, types.CreateRequestError(fmt.Sprintf("source pushed, but the app could not be loaded: %s", err), http.StatusBadRequest)
	}
	reloadHandedOff = true
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer s.devPush.reloadFinished(entry.Id)
		reloadCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), devReloadTimeout)
		defer cancel()
		start := time.Now()
		defer func() {
			if r := recover(); r != nil {
				s.Error().Msgf("panic reloading app %s after push: %v", pathDomain, r)
				s.devPush.reloadDone(entry.Id, app.ReloadTriggerPush, start, time.Now(), fmt.Errorf("panic during reload: %v", r))
			}
		}()
		_ = application.PushReload(reloadCtx) // recorded through the reload observer
	}()

	response, err := s.pushCommitResponse(ctx, entry, result, done, wait)
	if err != nil {
		return nil, err
	}
	if approveErr != nil && response.State != types.DevStateError && response.State != types.DevStateReloading {
		// The source loads, so the reload did not report why the approval failed
		return nil, types.CreateRequestError(fmt.Sprintf("source pushed and reloaded, but the approval failed: %s", approveErr), http.StatusBadRequest)
	}
	return response, nil
}

// pushCommitError maps a store commit error to its response: a conflict is
// what the client answers with a new plan
func pushCommitError(err error) error {
	var missing *devpush.ErrMissing
	var conflict *devpush.ErrConflict
	if errors.As(err, &missing) || errors.As(err, &conflict) || errors.Is(err, devpush.ErrBusy) || errors.Is(err, devpush.ErrContentMismatch) {
		return types.CreateRequestError(err.Error(), http.StatusConflict)
	}
	return types.CreateRequestError(err.Error(), http.StatusBadRequest)
}

// pushCommitResponse waits up to wait for the reload which a commit started
// and returns the status of the app
func (s *Server) pushCommitResponse(ctx context.Context, entry *types.AppEntry, result *devpush.CommitResult,
	done <-chan struct{}, wait time.Duration) (*types.PushCommitResponse, error) {
	timer := time.NewTimer(min(max(wait, 0), devPushWaitMax)) // zero: do not wait for the reload
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	case <-ctx.Done():
	}

	status, err := s.devStatus(ctx, entry, 0)
	if err != nil {
		return nil, err
	}
	return &types.PushCommitResponse{DevStatusResponse: *status, Changed: result.Changed, Deleted: result.Deleted}, nil
}

// DevStatus reports the dev status of a dev app: its last reload with the
// error, the pending approvals and, for a container app, the container state
// with the last logs lines of its logs
func (s *Server) DevStatus(ctx context.Context, appPath string, logs int) (*types.DevStatusResponse, error) {
	entry, err := s.devAppEntry(ctx, appPath, types.PermissionReadDetail)
	if err != nil {
		return nil, err
	}
	return s.devStatus(ctx, entry, logs)
}

func (s *Server) devStatus(ctx context.Context, entry *types.AppEntry, logs int) (*types.DevStatusResponse, error) {
	status := &types.DevStatusResponse{
		Path:             entry.AppPathDomain().String(),
		Url:              cmp.Or(s.getAppHttpsUrl(entry), s.getAppHttpUrl(entry)),
		ManagedSource:    entry.Metadata.ManagedSource,
		Profile:          entry.Metadata.BuilderProfile,
		PublishPath:      entry.Metadata.PublishPath,
		Generated:        []types.PushGenerated{},
		GeneratedRemoved: []types.PushGenerated{},
	}
	if entry.Metadata.ManagedSource {
		store := s.devPush.store(entry.Id, entry.SourceUrl)
		var err error
		if status.Generation, err = store.Generation(); err != nil {
			return nil, err
		}
		status.LastPush = store.LastPush()
		if status.Generated, status.GeneratedRemoved, err = store.GeneratedFiles(); err != nil {
			return nil, err
		}
		if status.Generation == 0 {
			status.State = types.DevStateEmpty
			return status, nil
		}
	}

	reload, running := s.devPush.lastReload(entry.Id)
	status.Reload = reload
	switch {
	case running:
		status.State = types.DevStateReloading
	case reload != nil && reload.Error != "":
		status.State = types.DevStateError
	case reload != nil:
		status.State = types.DevStateOk
	default:
		status.State = types.DevStateUnknown
	}

	// The pending approvals: a read-only audit of the source as it is now
	current, err := s.db.GetAppEntry(ctx, entry.AppPathDomain())
	if err == nil {
		entry = current
	}
	audit, auditErr := withTemporaryApp(s, ctx, entry, types.Transaction{}, func(application *app.App) (*types.ApproveResult, error) {
		return application.Audit()
	})
	if auditErr == nil && audit != nil {
		status.Approval = &types.DevApprovalInfo{NewLoads: []string{}, NewPermissions: []types.Permission{}}
		if audit.NeedsApproval {
			// The loads and permissions the source declares, to be approved as a set
			status.Approval.NeedsApproval = true
			status.Approval.NewLoads = append(status.Approval.NewLoads, audit.NewLoads...)
			status.Approval.NewPermissions = append(status.Approval.NewPermissions, audit.NewPermissions...)
			if !running {
				status.State = types.DevStateNeedsApproval
			}
		}
	}

	status.Container = s.devContainerInfo(ctx, entry, logs)
	return status, nil
}

// devContainerInfo returns the state of the app's container with the last
// logs lines of its logs, nil when the app has no container
func (s *Server) devContainerInfo(ctx context.Context, entry *types.AppEntry, logs int) *types.DevContainerInfo {
	runtime := s.containerRuntime()
	if runtime == "" || runtime == types.CONTAINER_KUBERNETES {
		return nil // dev containers run on docker or podman only
	}
	containers, err := s.listManagedContainers(ctx)
	if err != nil {
		return nil
	}
	for _, info := range containers {
		if info.AppId != string(entry.Id) || info.Role != "" {
			continue
		}
		result := &types.DevContainerInfo{Id: info.Id, Name: info.Name, State: info.State, Running: info.State == "running"}
		if logs > 0 {
			out, logErr := runContainerCmd(ctx, runtime, "logs", "--tail", fmt.Sprintf("%d", min(logs, devStatusLogsMax)), info.Id)
			if logErr != nil {
				result.Logs = fmt.Sprintf("error reading container logs: %s", logErr)
			} else {
				result.Logs = string(out)
			}
		}
		return result
	}
	return nil
}

// pushPlan is the REST handler of the push plan API
func (h *Handler) pushPlan(r *http.Request) (any, error) {
	var manifest types.PushManifest
	if err := json.UnmarshalRead(r.Body, &manifest); err != nil {
		return nil, types.CreateRequestError(err.Error(), http.StatusBadRequest)
	}
	updateTargetInContext(r, manifest.Path, true)
	updateOperationInContext(r, string(API_PUSH_PLAN))
	return h.server.PushPlan(r.Context(), &manifest)
}

// pushApp is the REST handler of the push commit API: a multipart body with
// the manifest part (JSON) followed by the optional files part (tar)
func (h *Handler) pushApp(r *http.Request) (any, error) {
	wait := devPushWaitDefault
	if value := r.URL.Query().Get("wait"); value != "" {
		seconds, err := strconv.Atoi(value)
		if err != nil || seconds < 0 {
			return nil, types.CreateRequestError("invalid wait value, expected seconds", http.StatusBadRequest)
		}
		wait = time.Duration(seconds) * time.Second
	}
	updateOperationInContext(r, string(API_PUSH_APP))

	reader, err := r.MultipartReader()
	if err != nil {
		return nil, types.CreateRequestError("expected a multipart body: "+err.Error(), http.StatusBadRequest)
	}
	part, err := reader.NextPart()
	if err != nil || part.FormName() != "manifest" {
		return nil, types.CreateRequestError("the first part of the body must be the manifest", http.StatusBadRequest)
	}
	var manifest types.PushManifest
	if err := json.UnmarshalRead(io.LimitReader(part, maxPushManifestBytes), &manifest); err != nil {
		return nil, types.CreateRequestError("invalid manifest: "+err.Error(), http.StatusBadRequest)
	}
	updateTargetInContext(r, manifest.Path, false)

	var upload io.Reader
	part, err = reader.NextPart()
	switch {
	case errors.Is(err, io.EOF):
	case err != nil:
		return nil, types.CreateRequestError(err.Error(), http.StatusBadRequest)
	case part.FormName() != "files":
		return nil, types.CreateRequestError("the second part of the body must be the files", http.StatusBadRequest)
	default:
		upload = part
	}
	return h.server.PushCommit(r.Context(), &manifest, upload, wait)
}

// pushFile is the REST handler returning one server generated file
func (h *Handler) pushFile(r *http.Request) (any, error) {
	appPath := r.URL.Query().Get("appPath")
	updateTargetInContext(r, appPath, false)
	updateOperationInContext(r, string(API_PUSH_FILE))
	return h.server.PushFile(r.Context(), appPath, r.URL.Query().Get("name"))
}

// devStatus is the REST handler of the dev status API
func (h *Handler) devStatus(r *http.Request) (any, error) {
	appPath := r.URL.Query().Get("appPath")
	if appPath == "" {
		return nil, types.CreateRequestError("appPath is required", http.StatusBadRequest)
	}
	logs := 0
	if value := r.URL.Query().Get("logs"); value != "" {
		var err error
		if logs, err = strconv.Atoi(value); err != nil || logs < 0 {
			return nil, types.CreateRequestError("invalid logs value, expected a line count", http.StatusBadRequest)
		}
	}
	updateTargetInContext(r, appPath, false)
	updateOperationInContext(r, string(API_DEV_STATUS))
	return h.server.DevStatus(r.Context(), appPath, logs)
}
