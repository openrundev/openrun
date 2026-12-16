// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"net/http"
	"reflect"

	"github.com/openrundev/openrun/internal/app"
	"github.com/openrundev/openrun/internal/types"
)

// appInitFunc initializes the app serving a request: it loads the app
// definition and starts the app's container when it is not running. It
// returns the instance to serve, which is not always the one the request was
// authenticated against (see servedAppInit.ensure)
type appInitFunc func(ctx context.Context) (*app.App, error)

// servedAppInit defers the initialization of the app serving a request until
// the request has passed authentication and authorization. A request which
// is refused must not start the container of an app stopped by the idle
// shutdown: scanner traffic would otherwise keep every auth protected app
// running
type servedAppInit struct {
	server *Server
	// ctx is the request context as it was before authentication. The app is
	// initialized with it: the load must not depend on the identity of the
	// user whose request happens to initialize the app
	ctx     context.Context
	app     *app.App
	initApp appInitFunc // nil when the app is already initialized
	done    bool
}

func (s *Server) newServedAppInit(r *http.Request, application *app.App, initApp appInitFunc) *servedAppInit {
	return &servedAppInit{server: s, ctx: r.Context(), app: application, initApp: initApp, done: initApp == nil}
}

// pending reports whether the app has not been initialized for this request
func (i *servedAppInit) pending() bool {
	return !i.done
}

// ensure initializes the app, once per request, and returns the instance to
// serve. A nil instance means the request can not be served: status and msg
// are the response to write, status is zero when there is nothing to write
// (the client is gone)
func (i *servedAppInit) ensure() (served *app.App, status int, msg string) {
	if i.done {
		return i.app, 0, ""
	}
	if i.server.managedSourceEmpty(i.app) {
		return nil, http.StatusServiceUnavailable, managedSourceEmptyMsg(i.app)
	}
	served, err := i.initApp(i.ctx)
	if err != nil {
		if errors.Is(err, ErrDeployInProgress) {
			return nil, http.StatusServiceUnavailable, err.Error()
		}
		if errors.Is(err, context.Canceled) {
			return nil, 0, "" // client gone while held by a deploy
		}
		i.server.Error().Err(err).Str("app", i.app.AppPathDomain().String()).Msg("Error getting app")
		return nil, http.StatusInternalServerError, err.Error()
	}
	if served != i.app && !sameAuthSurface(served, i.app) {
		// The app was replaced (a deploy, an update of its auth settings)
		// after the request was authenticated against the previous instance.
		// The checks which passed are not the ones the app asks for now
		return nil, http.StatusServiceUnavailable, "app " + i.app.AppPathDomain().String() + " was updated, retry the request"
	}
	i.app = served
	i.done = true
	return served, 0, ""
}

// ensureOrFail is ensure for callers which have no response headers of their
// own to add: the failure response is written here
func (i *servedAppInit) ensureOrFail(w http.ResponseWriter) (*app.App, bool) {
	served, status, msg := i.ensure()
	if served == nil {
		if status != 0 {
			http.Error(w, msg, status)
		}
		return nil, false
	}
	return served, true
}

// sameAuthSurface reports whether two instances of an app ask for the same
// authentication and authorization: a request checked against one can be
// served by the other
func sameAuthSurface(a, b *app.App) bool {
	return a.Id == b.Id &&
		a.IsDev == b.IsDev &&
		a.UserID == b.UserID &&
		a.MainApp == b.MainApp &&
		a.LinkedAppPath == b.LinkedAppPath &&
		a.Metadata.AuthnType == b.Metadata.AuthnType &&
		reflect.DeepEqual(a.Metadata.MCP, b.Metadata.MCP)
}

// loadedMCPRegion returns the MCP config of a loaded app when the request
// path (cleaned, with the app path prefix) is in its MCP region, nil
// otherwise
func loadedMCPRegion(application *app.App, requestPath string) *types.MCPConfig {
	if mcp := application.EffectiveMCP(); mcp != nil && inMCPRegion(requestPath, appMCPRegion(application.Path, mcp)) {
		return mcp
	}
	return nil
}

// storedMCPRegion is loadedMCPRegion for an app whose definition may not be
// loaded yet: the region is worked out from the app metadata, so that the
// authentication a request needs is known without initializing the app.
// known is false when the metadata can not tell, the app has to be
// initialized first then:
//   - a dev app: its source changes without a deploy, the stored action
//     definitions can be behind
//   - an app without an MCP document and a request at the path of the
//     implicit actions endpoint, when the version was stored without the
//     record of whether the endpoint is mounted: that depends on the routes
//     of the app (see App.mountActionsMCP)
func storedMCPRegion(application *app.App, requestPath string) (mcp *types.MCPConfig, known bool) {
	if application.IsLoaded() {
		return loadedMCPRegion(application, requestPath), true
	}
	if application.IsDev {
		return nil, false
	}
	if stored := application.Metadata.MCP; stored != nil {
		// An explicit document is the config the app runs with, or the load
		// fails. A disable document means no region
		if !stored.Disable && inMCPRegion(requestPath, appMCPRegion(application.Path, stored)) {
			return stored, true
		}
		return nil, true
	}
	// Not from the Definition fields of the metadata: a load of the app,
	// which another request may be running now, writes them
	mounted, mountKnown := application.StoredImplicitMCP()
	if mountKnown && !mounted {
		return nil, true // no implicit endpoint: no actions, or a route of the app is at its path
	}
	implicit, _ := types.EffectiveMCP(nil, true)
	if !inMCPRegion(requestPath, appMCPRegion(application.Path, implicit)) {
		return nil, true
	}
	if !mountKnown {
		return nil, false
	}
	return implicit, true
}
