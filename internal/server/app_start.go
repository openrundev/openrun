// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/openrundev/openrun/internal/app"
	"github.com/openrundev/openrun/internal/types"
)

// appStartMaxWait bounds how long a start_app call waits for the app. It is
// below the write timeout of the management API listeners, so that the caller
// gets the timeout error instead of a dropped connection
const appStartMaxWait = 170 * time.Second

// StartApp initializes an app (the staging instance with stage), which starts
// its container when it has one, and returns once the app is ready: the
// container is running and passed its health check. An app which is already
// running is left as it is. This is what a request which passed the app's
// authentication does, for callers which do not go through the app's url:
// since unauthenticated requests no longer start an app (#121), an admin
// script has no request to send to an app behind a login.
//
// The caller needs app:access on the app and has to pass the provider match,
// in that order, as for running an action. A stop-first deploy of the app in
// progress is waited for, as for a request.
//
// The call waits up to timeout (appStartMaxWait when zero or above it). The
// start is not tied to the call: when the wait times out or the caller goes
// away, the app keeps starting, and a later call waits for the same start
func (s *Server) StartApp(ctx context.Context, appPath string, stage bool, timeout time.Duration) (*types.AppStartResponse, error) {
	if appPath == "" {
		return nil, types.CreateRequestError("appPath is required", http.StatusBadRequest)
	}
	entry, err := s.resolveJobInstance(ctx, appPath, stage)
	if err != nil {
		return nil, err
	}
	if err := s.enforceAppPermEntry(ctx, types.PermissionAccess, entry); err != nil {
		return nil, err
	}
	if err := s.actionProviderMatch(ctx, actionTargetOfEntry(entry)); err != nil {
		return nil, err
	}
	if timeout <= 0 || timeout > appStartMaxWait {
		timeout = appStartMaxWait
	}

	type startResult struct {
		resp *types.AppStartResponse
		err  error
	}
	pathDomain := entry.AppPathDomain()
	startCtx := context.WithoutCancel(ctx)
	done := make(chan startResult, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				s.Error().Msgf("Recovered from panic starting app %s: %v", pathDomain, r)
				done <- startResult{err: fmt.Errorf("error starting app %s: %v", pathDomain, r)}
			}
		}()
		application, err := s.startedApp(startCtx, pathDomain)
		if err != nil {
			done <- startResult{err: err}
			return
		}
		// The idle shutdown measures from the last activity: without this a
		// started app which got no request yet counts as idle since forever
		application.RecordActivity()
		resp := &types.AppStartResponse{
			AppPath: pathDomain.String(),
			Id:      application.Id,
			Version: application.Metadata.VersionMetadata.Version,
		}
		// Read here, under the timeout: the app's lock is held by a reload
		// for as long as a container build takes
		if name, state, address, ok := application.ContainerStatus(); ok {
			resp.Container = &types.AppStartContainerState{Name: string(name), State: string(state), Address: address}
		}
		done <- startResult{resp: resp}
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case result := <-done:
		if result.err != nil {
			if errors.Is(result.err, ErrDeployInProgress) {
				return nil, types.CreateRequestError(result.err.Error(), http.StatusServiceUnavailable)
			}
			return nil, types.CreateRequestError(result.err.Error(), http.StatusInternalServerError)
		}
		return result.resp, nil
	case <-timer.C:
		return nil, types.CreateRequestError(
			fmt.Sprintf("app %s did not start within %d seconds, it is still starting: run the command again to wait for it",
				pathDomain, int(timeout.Seconds())), http.StatusGatewayTimeout)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// appStartMaxChecks bounds the passes of startedApp: each pass which does
// not return waited for a deploy to end or closed a stale instance
const appStartMaxChecks = 10

// startedApp returns the initialized app with its container verified to be
// running. Initializing an app which is already initialized does nothing: a
// container which exited or was stopped outside OpenRun is still running as
// far as the instance knows, until the background status check closes it.
// Such an instance is closed here and the app initialized again, which
// starts the container and waits for its health check.
//
// A stop-first deploy which began after the app was initialized has the
// container stopped: the check is done again on the app the deploy leaves
// (GetApp waits for the deploy), a deploy in progress is never reported as
// the app being started
func (s *Server) startedApp(ctx context.Context, pathDomain types.AppPathDomain) (*app.App, error) {
	restarted := false
	for range appStartMaxChecks {
		application, err := s.GetApp(ctx, pathDomain, true)
		if err != nil {
			return nil, err
		}
		running, swapping, err := application.ContainerLiveRunning(ctx)
		if swapping {
			continue
		}
		if err != nil {
			return nil, err
		}
		if running {
			return application, nil
		}
		if restarted {
			return nil, fmt.Errorf("container of app %s is not running after it was started", pathDomain)
		}
		s.Info().Msgf("Container of app %s is not running, starting the app again", pathDomain)
		s.apps.ClearAppIfCurrent(application)
		restarted = true
	}
	return nil, ErrDeployInProgress
}

func (h *Handler) startApp(r *http.Request) (any, error) {
	query := r.URL.Query()
	appPath := query.Get("appPath")
	updateTargetInContext(r, appPath, false)
	stage, err := parseBoolArg(query.Get("stage"), false)
	if err != nil {
		return nil, err
	}
	var timeout time.Duration
	if value := query.Get("timeout"); value != "" {
		secs, err := strconv.Atoi(value)
		if err != nil || secs < 0 {
			return nil, types.CreateRequestError(fmt.Sprintf("invalid timeout %q, expected a number of seconds", value), http.StatusBadRequest)
		}
		timeout = time.Duration(secs) * time.Second
	}
	return h.server.StartApp(r.Context(), appPath, stage, timeout)
}
