// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/openrundev/openrun/internal/app/action"
	"github.com/openrundev/openrun/internal/app/appfs"
	"github.com/openrundev/openrun/internal/app/apptype"
	"github.com/openrundev/openrun/internal/app/dev"
	"github.com/openrundev/openrun/internal/app/starlark_type"
	"github.com/openrundev/openrun/internal/system"
	"github.com/openrundev/openrun/internal/telemetry"
	"github.com/openrundev/openrun/internal/types"
	sdk "github.com/openrundev/openrun/pkg/plugin"
	"go.starlark.net/starlark"
	"go.starlark.net/starlarkstruct"
)

func (a *App) loadStarlarkConfig(ctx context.Context, dryRun types.DryRun, opts ReloadOptions) error {
	a.Info().Str("path", a.Path).Str("domain", a.Domain).Msg("Loading app")

	buf, err := a.sourceFS.ReadFile(a.getStarPath(apptype.APP_FILE_NAME))
	if err != nil {
		return fmt.Errorf("error reading %s: %w", a.getStarPath(apptype.APP_FILE_NAME), err)
	}

	thread := &starlark.Thread{
		Name:  a.Path,
		Print: func(_ *starlark.Thread, msg string) { a.Info().Msg(msg) },
		Load:  a.loader,
	}
	system.GuardStarlarkThread(thread)
	thread.SetLocal(types.TL_APP_URL, a.appUrl)
	// The load runs under the caller's context (an API request, a sync run,
	// the dev file watcher): when that ends, stop the Starlark thread so a
	// module-level loop or a blocked plugin call cannot hold the app lock
	// and the goroutine indefinitely
	stopCancel := context.AfterFunc(ctx, func() {
		thread.Cancel("app load canceled: " + context.Cause(ctx).Error())
	})
	defer stopCancel()
	// Release the plugin sessions opened by plugin calls done during the load
	defer func() {
		if err := action.RunDeferredCleanup(thread); err != nil {
			a.Warn().Err(err).Msg("error cleaning up plugins after app load")
		}
	}()

	builtin, err := a.createBuiltin()
	if err != nil {
		return err
	}

	a.globals, err = starlark.ExecFileOptions(AppFileOptions(), thread, a.getStarPath(apptype.APP_FILE_NAME), buf, builtin)
	if err != nil {
		if evalErr, ok := err.(*starlark.EvalError); ok {
			a.Error().Err(err).Str("trace", evalErr.Backtrace()).Msg("Error loading app")
		} else {
			a.Error().Err(err).Msg("Error loading app")
		}
		return err
	}

	a.appDef, err = verifyConfig(a.globals)
	if err != nil {
		return err
	}
	a.appDef, err = a.mergeActionsFile(thread, a.appDef, a.starlarkCache)
	if err != nil {
		return err
	}

	a.Name, err = apptype.GetStringAttr(a.appDef, "name")
	if err != nil {
		return err
	}
	a.CustomLayout, err = apptype.GetBoolAttr(a.appDef, "custom_layout")
	if err != nil {
		return err
	}
	a.staticOnly, err = apptype.GetBoolAttr(a.appDef, "static_only")
	if err != nil {
		return err
	}
	redirectBarePath, err := apptype.GetBoolAttr(a.appDef, "redirect_bare_path")
	if err != nil {
		return err
	}
	a.redirectBarePath.Store(redirectBarePath)

	a.jsLibs, err = a.loadLibraryInfo()
	if err != nil {
		return err
	}

	if a.IsDev {
		a.appDev.CustomLayout = a.CustomLayout
		a.appDev.JsLibs = a.jsLibs
	}

	var settingsMap map[string]interface{}
	settings, err := a.appDef.Attr("settings")
	if err == nil {
		var dict *starlark.Dict
		var ok bool
		if dict, ok = settings.(*starlark.Dict); !ok {
			return errors.New("settings is not a starlark dict")
		}
		var converted any
		if converted, err = starlark_type.ToGo(dict); err != nil {
			return err
		}
		if settingsMap, ok = converted.(map[string]interface{}); !ok {
			return errors.New("settings is not a map")
		}
	} else {
		settingsMap = make(map[string]interface{})
	}

	// Update the app config with entries loaded from the settings map
	jsonBytes, err := json.Marshal(settingsMap)
	if err != nil {
		return err
	}
	if err = json.Unmarshal(jsonBytes, a.codeConfig); err != nil {
		return err
	}

	if err = a.applyAppConfigSettings(settingsMap); err != nil {
		return err
	}

	var stripAppPath bool
	if stripAppPath, err = a.checkAppPathStripping(); err != nil {
		return err
	}

	// Load container config. The proxy config in routes depends on this being loaded first
	if err = a.loadContainerManager(ctx, stripAppPath); err != nil {
		return err
	}

	// Load the job definitions; needs the container config (sidecar names)
	// and the params
	if err = a.loadJobs(); err != nil {
		return fmt.Errorf("error loading jobs: %w", err)
	}

	if a.containerHandler != nil {
		// Container handler is present, reload the container
		if a.IsDev {
			// SkipContainer: the deploy pre-pass already built and started
			// the dev container (or the operation does not deploy)
			if !opts.SkipContainer {
				if err = a.containerHandler.DevReload(ctx, bool(dryRun)); err != nil {
					return err
				}
			}
		} else if !opts.SkipContainer && (opts.ReloadContainer || a.containerHandler.IsImageSpec()) {
			// In prod mode, reload when initializing an app. Image-spec apps
			// also need to reload on every admin reload so that the upstream
			// image digest is resolved and the container is recreated if the
			// tag has moved; build-spec apps rely on the source-content hash
			// to detect changes and so only need reload on Initialize.
			if err := a.containerHandler.ProdReload(ctx, bool(dryRun), opts.Verify, opts.Prepare); err != nil {
				return err
			}
		}
	}

	// Initialize the router configuration
	err = a.initRouter()
	if err != nil {
		return err
	}

	return nil
}

func (a *App) createBuiltin() (starlark.StringDict, error) {
	builtin := apptype.CreateBuiltin(a.serverConfig.NodeConfig, a.systemConfig.AllowedEnv)
	if builtin == nil {
		return nil, errors.New("error creating builtin")
	}

	var err error
	if builtin, err = a.addSchemaTypes(builtin); err != nil {
		return nil, err
	}

	if builtin, err = a.addParams(builtin); err != nil {
		return nil, err
	}

	return builtin, nil
}

func (a *App) addSchemaTypes(builtin starlark.StringDict) (starlark.StringDict, error) {
	if a.storeInfo == nil || len(a.storeInfo.Types) == 0 {
		return builtin, nil
	}

	// Create a copy of the builtins, don't modify the original
	newBuiltins := starlark.StringDict{}
	for k, v := range builtin {
		newBuiltins[k] = v
	}

	// Add type module for referencing type names
	typeDict := starlark.StringDict{}
	for _, t := range a.storeInfo.Types {
		tb := starlark_type.TypeBuilder{Name: t.Name, Fields: t.Fields}
		typeDict[t.Name] = starlark.NewBuiltin(t.Name, tb.CreateType)
	}

	docModule := starlarkstruct.Module{
		Name:    apptype.DOC_MODULE,
		Members: typeDict,
	}
	newBuiltins[apptype.DOC_MODULE] = &docModule

	// Add table module for referencing table names
	tableDict := starlark.StringDict{}
	for _, t := range a.storeInfo.Types {
		tableDict[t.Name] = starlark.String(t.Name)
	}

	tableModule := starlarkstruct.Module{
		Name:    apptype.TABLE_MODULE,
		Members: tableDict,
	}
	newBuiltins[apptype.TABLE_MODULE] = &tableModule

	return newBuiltins, nil
}

func (a *App) addParams(builtin starlark.StringDict) (starlark.StringDict, error) {
	// Built in locals and assigned once at the end, job runs read the maps
	// concurrently with a dev mode reload
	paramValuesStr := make(map[string]string)

	// Create a copy of the builtins, don't modify the original
	newBuiltins := starlark.StringDict{}
	for k, v := range builtin {
		newBuiltins[k] = v
	}

	// Add param module for referencing param values
	paramDict := starlark.StringDict{}
	for _, p := range a.allParamInfo() {
		paramDict[p.Name] = p.DefaultValue

		if p.DefaultValue != starlark.None {
			switch p.Type {
			// Set the default value in the paramMap (in the string format)
			case starlark_type.STRING:
				paramValuesStr[p.Name] = string(p.DefaultValue.(starlark.String))
			case starlark_type.INT:
				intVal, ok := p.DefaultValue.(starlark.Int).Int64()
				if !ok {
					return nil, fmt.Errorf("param %s is not an int", p.Name)
				}
				paramValuesStr[p.Name] = fmt.Sprintf("%d", intVal)
			case starlark_type.BOOLEAN:
				paramValuesStr[p.Name] = strconv.FormatBool(bool(p.DefaultValue.(starlark.Bool)))
			case starlark_type.DICT, starlark_type.LIST:
				val, err := starlark_type.ToGo(p.DefaultValue)
				if err != nil {
					return nil, err
				}
				jsonVal, err := json.Marshal(val)
				if err != nil {
					return nil, err
				}
				paramValuesStr[p.Name] = string(jsonVal)
			}
		}

		valueStr, ok := a.Metadata.ParamValues[p.Name]
		_, isActionParam := a.actionParamInfo[p.Name]
		if !ok {
			// no custom value specified. Action params are supplied per
			// invocation, a required one without a value is enforced when the
			// action runs
			if p.Required && p.DefaultValue == starlark.None && !isActionParam {
				return nil, fmt.Errorf("param %s is a required param, a value has to be provided", p.Name)
			}
			continue
		}

		paramValuesStr[p.Name] = valueStr
		value, err := apptype.ParamStringToType(p.Name, p.Type, valueStr)
		if err != nil {
			return nil, fmt.Errorf("error parsing param %s: %w", p.Name, err)
		}
		paramDict[p.Name] = value

		if p.Type == starlark_type.STRING && p.Required && valueStr == "" && !isActionParam {
			return nil, fmt.Errorf("param %s is a required param, value cannot be empty", p.Name)
		}
	}

	// An app level string param value (the params.star default or the
	// configured value, both static and trusted) containing {{ is exposed as
	// a template value, resolved when passed to a plugin. Values a caller
	// supplies at an action or job run overlay these as plain strings. The
	// container env keeps the string form in paramValuesStr
	for name, value := range paramDict {
		if wrapped, changed := wrapParamTemplates(value, 0); changed {
			paramDict[name] = wrapped
		}
	}

	// The param values are shared by every handler, action and job run of
	// the app, so a list or dict value is frozen: a handler mutating it would
	// otherwise leak the change into later requests and race with concurrent
	// ones. The params.star defaults are not frozen by the file evaluation
	// (the param() result is not a module global), so the freeze covers them
	// as well as the configured values
	paramDict.Freeze()

	paramModule := starlarkstruct.Module{
		Name:    apptype.PARAM_MODULE,
		Members: paramDict,
	}

	newBuiltins[apptype.PARAM_MODULE] = &paramModule

	for k, v := range a.Metadata.ParamValues {
		if _, ok := paramDict[k]; !ok {
			paramValuesStr[k] = v // add additional param values to paramMap
		}
	}
	a.paramValuesStr = paramValuesStr
	a.paramDict = paramDict
	return newBuiltins, nil
}

// mergeActionsFile evaluates the optional actions.star file on the given
// thread (the app loader or the audit loader, so plugin loads in the file are
// hooked or recorded like those of app.star) and appends its actions and
// permissions to the app definition. An app without the file is unchanged
func (a *App) mergeActionsFile(thread *starlark.Thread, appDef *starlarkstruct.Struct, cache map[string]*starlarkCacheEntry) (*starlarkstruct.Struct, error) {
	fileName := a.getStarPath(apptype.ACTIONS_FILE_NAME)
	if !fileExists(a.sourceFS, fileName) {
		return appDef, nil
	}
	// loadStarlark applies star_base itself
	globals, err := a.loadStarlark(thread, apptype.ACTIONS_FILE_NAME, cache)
	if err != nil {
		return nil, fmt.Errorf("error loading %s: %w", fileName, err)
	}
	actions, permissions, err := apptype.ReadActionsFile(fileName, globals)
	if err != nil {
		return nil, err
	}
	return apptype.MergeAppDef(appDef, actions, permissions)
}

func verifyConfig(globals starlark.StringDict) (*starlarkstruct.Struct, error) {
	if !globals.Has(apptype.APP_CONFIG_KEY) {
		return nil, fmt.Errorf("%s not defined, check %s, add '%s = ace.app(...)'", apptype.APP_CONFIG_KEY, apptype.APP_FILE_NAME, apptype.APP_CONFIG_KEY)
	}
	appDef, ok := globals[apptype.APP_CONFIG_KEY].(*starlarkstruct.Struct)
	if !ok {
		return nil, fmt.Errorf("%s not of type ace.app in %s", apptype.APP_CONFIG_KEY, apptype.APP_FILE_NAME)
	}
	return appDef, nil
}

// checkAppPathStripping checks if the app path should be stripped from the request path for container proxying
// This is required for container health checks.
func (a *App) checkAppPathStripping() (bool, error) {
	appPathStripping := true
	// Iterate through all the routes
	routes, err := a.appDef.Attr("routes")
	if err != nil {
		return false, err
	}

	var ok bool
	var routeList *starlark.List
	if routeList, ok = routes.(*starlark.List); !ok {
		return false, fmt.Errorf("routes is not a list")
	}

	iter := routeList.Iterate()
	var val starlark.Value
	var count int

	for iter.Next(&val) {
		count += 1
		var pageDef *starlarkstruct.Struct
		if pageDef, ok = val.(*starlarkstruct.Struct); !ok {
			return false, fmt.Errorf("routes entry %d is not a struct", count)
		}

		_, err := pageDef.Attr("config")
		if err == nil {
			// "config" is defined, this must be a proxy config instead of a page definition
			var configAttr starlark.HasAttrs
			if configAttr, err = getProxyConfig(count, pageDef); err != nil {
				return false, err
			}

			var urlValue starlark.Value
			if urlValue, err = configAttr.Attr("url"); err != nil {
				return false, err
			}

			urlStr, ok := urlValue.(starlark.String)
			if !ok {
				return false, fmt.Errorf("proxy config url is not a string")
			}
			if urlStr.GoString() != apptype.CONTAINER_URL {
				// Not proxying to container url, ignore
				continue
			}

			var stripAppValue starlark.Value
			if stripAppValue, err = configAttr.Attr("strip_app"); err != nil {
				return false, err
			}

			stripApp, ok := stripAppValue.(starlark.Bool)
			if !ok {
				return false, fmt.Errorf("proxy config strip_app is not a bool")
			}
			return bool(stripApp), nil
		}
	}

	return appPathStripping, nil
}

func fileExists(fs appfs.ReadableFS, name string) bool {
	_, err := fs.Stat(name)
	return err == nil
}

func (a *App) initRouter() error {
	var defaultHandler starlark.Callable
	if a.globals.Has(apptype.DEFAULT_HANDLER) {
		var ok bool
		defaultHandler, ok = a.globals[apptype.DEFAULT_HANDLER].(starlark.Callable)
		if !ok {
			return fmt.Errorf("%s is not a function", apptype.DEFAULT_HANDLER)
		}
	}

	if a.globals.Has(apptype.ERROR_HANDLER) {
		var ok bool
		a.errorHandler, ok = a.globals[apptype.ERROR_HANDLER].(starlark.Callable)
		if !ok {
			return fmt.Errorf("%s is not a function", apptype.ERROR_HANDLER)
		}
	}

	router := chi.NewRouter()
	if err := a.createInternalRoutes(router); err != nil {
		return err
	}

	// Iterate through all the routes
	routes, err := a.appDef.Attr("routes")
	if err != nil {
		return err
	}

	var ok bool
	var routeList *starlark.List
	if routeList, ok = routes.(*starlark.List); !ok {
		return fmt.Errorf("routes is not a list")
	}
	iter := routeList.Iterate()
	var val starlark.Value
	count := 0
	rootWildcard := false
	for iter.Next(&val) {
		count++

		var rootWildcardSet bool
		if rootWildcardSet, err = a.addRoute(count, router, val, defaultHandler); err != nil {
			return err
		}

		if rootWildcardSet {
			rootWildcard = true // Root wildcard path, static files are not served
		}
	}

	if a.staticOnly && rootWildcard {
		return fmt.Errorf("static_only app cannot have root level wildcard path for proxy")
	}

	if a.staticOnly {
		singleFile, err := apptype.GetBoolAttr(a.appDef, "single_file")
		if err != nil {
			return err
		}

		indexPage, err := apptype.GetStringAttr(a.appDef, "index")
		if err != nil {
			return err
		}

		if indexPage == "" {
			if fileExists(a.sourceFS, "index.html") {
				indexPage = "index.html"
			} else if fileExists(a.sourceFS, "index.htm") {
				indexPage = "index.htm"
			}
		}

		if singleFile && indexPage == "" {
			return fmt.Errorf("single_file static app must have index_page attribute set")
		}

		staticPattern := path.Join("/", "*")
		if singleFile {
			// Single file app
			router.Handle(staticPattern, http.StripPrefix(a.Path, appfs.FileServerSingle(a.sourceFS, indexPage)))
		} else {
			// All app files are served at the root level
			router.Handle(staticPattern, http.StripPrefix(a.Path, appfs.FileServer(a.sourceFS, indexPage)))
		}
	} else {
		// Mount static dir
		if !rootWildcard {
			staticPattern := path.Join("/", "static", "*")
			router.Handle(staticPattern, http.StripPrefix(a.Path, appfs.FileServer(a.sourceFS, "")))
		}

		err = a.addStaticRoot(router)
		if err != nil {
			return fmt.Errorf("error adding static root : %w ", err)
		}
	}

	err = a.initActions(router)
	if err != nil {
		return err
	}

	// Stage the new router; Reload publishes it to appRouter (under renderMu)
	// only after the whole reload has succeeded, together with the parsed
	// templates, so concurrent requests never see a half-built app
	a.newAppRouter = chi.NewRouter()
	a.Trace().Msgf("Mounting app %s at %s", a.Name, a.Path)
	a.newAppRouter.Mount(a.Path, router)

	return nil
}

func (a *App) initActions(router *chi.Mux) error {
	actions, err := a.appDef.Attr("actions")
	if err != nil {
		return err
	}

	a.actions = make([]*action.Action, 0)
	if actions == nil {
		a.Metadata.DefinitionActions = []types.ActionDef{}
		a.Metadata.DefinitionImplicitMCP = new(bool)
		return nil
	}

	var ok bool
	var actionList *starlark.List
	if actionList, ok = actions.(*starlark.List); !ok {
		return fmt.Errorf("actions is not a list")
	}

	iter := actionList.Iterate()
	var val starlark.Value
	count := 0
	for iter.Next(&val) {
		count++

		if err = a.addAction(count, val, router); err != nil {
			return err
		}
	}

	// Set the links for all actions
	allLinks := make([]action.ActionLink, 0, len(a.actions))
	for _, action := range a.actions {
		allLinks = append(allLinks, action.GetLink())
	}
	for _, action := range a.actions {
		action.Links = allLinks
	}

	if len(a.actions) > 0 {
		if err := a.mountActionsAPI(router); err != nil {
			return err
		}
	}
	// Persisted with the version metadata by the deploy transactions (as the
	// definition jobs are), actions are then listed from the database. Never
	// nil: an app without actions is known to have none
	a.Metadata.DefinitionActions = action.Defs(a.actions)

	return a.mountActionsMCP(router)
}

// mountActionsMCP serves the actions as MCP tools in the MCP region, for apps
// with mcp source "actions". The region is reachable through the bearer path
// of the server only (serveMCPApp), which attaches the caller identity
func (a *App) mountActionsMCP(router *chi.Mux) (err error) {
	// The effective config: the stored document, or for an app with actions
	// and no document the implicit actions endpoint at /mcp. Staged here and
	// published with the router (EffectiveMCP)
	a.newMCP = nil
	// Whether the implicit endpoint is mounted for an app without a document,
	// persisted with the version (as the definition actions are). Worked out
	// whatever the document is now: the document can be cleared later without
	// a load of the definition. Before the endpoint is mounted, it is not a
	// route of the app
	implicitMCP, _ := types.EffectiveMCP(nil, len(a.actions) > 0)
	implicitMounted := implicitMCP != nil && !routesTakePath(router, implicitMCP.Path)
	a.Metadata.DefinitionImplicitMCP = &implicitMounted

	mcp, implicit := types.EffectiveMCP(a.Metadata.MCP, len(a.actions) > 0)
	if mcp == nil {
		return nil
	}
	if !mcp.ServesActions() {
		if len(a.actions) > 0 && a.containerHandler == nil && len(a.newProxyTransports) == 0 {
			// Nothing upstream can answer in the region
			return fmt.Errorf("app is an MCP app but has no container or proxy serving MCP: use --mcp=%s to serve the app's actions as MCP tools",
				types.MCPSourceActions)
		}
		a.newMCP = mcp
		return nil
	}
	if len(a.actions) == 0 {
		return fmt.Errorf("mcp source %s needs the app to define actions", types.MCPSourceActions)
	}
	if implicit && !implicitMounted {
		// The endpoint was not asked for: it must not shadow a route or an
		// action of the app, nor fail the load. A catch-all route (a proxy
		// or container app) does not count, the endpoint claims the path
		a.Warn().Msgf("app has a route at %s, its actions are not served as MCP tools there: set an mcp path to serve them", mcp.Path)
		return nil
	}

	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("error mounting actions MCP endpoint at %s: %v", mcp.Path, r)
		}
	}()
	listTTL, err := action.MCPListTTLOf(a.AppConfig.Action)
	if err != nil {
		return err
	}
	handler, err := action.BuildMCPHandler(a.Name, listTTL, a.actions)
	if err != nil {
		return err
	}
	router.Handle(mcp.Path, handler)
	router.Handle(mcp.Path+"/*", handler)
	a.newMCP = mcp
	return nil
}

// routesTakePath reports whether a route of the router overlaps the subtree
// of the path (a single segment, like /mcp): the endpoint mounted there
// would answer requests the route answers now, for any method. A route
// overlaps when its first segment can be that segment: the literal, or a
// param (/{page}, /{page}/status, /{id:[a-z]+}), whatever follows it. The
// root catch-all (the mount of a proxy or container app, the file server of
// a static app) is not counted: what is behind it is not known, the
// endpoint claims the path
func routesTakePath(router chi.Routes, path string) bool {
	segment := strings.TrimPrefix(path, "/")
	taken := false
	_ = chi.Walk(router, func(_ string, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if firstSegmentMatches(route, segment) {
			taken = true
		}
		return nil
	})
	return taken
}

// firstSegmentMatches reports whether the first segment of a chi route
// pattern can match the segment. A bare wildcard does not count
func firstSegmentMatches(route, segment string) bool {
	// The first segment ends at the first "/" outside a {param:regexp}
	first, depth := strings.TrimPrefix(route, "/"), 0
	for i, r := range first {
		if r == '{' {
			depth++
		} else if r == '}' {
			depth--
		} else if r == '/' && depth == 0 {
			first = first[:i]
			break
		}
	}
	if first == "" || first == "*" {
		return false
	}
	// As a regexp: literals quoted, {name} one or more non-slash characters,
	// {name:regexp} the regexp
	var expr strings.Builder
	expr.WriteString("^")
	for len(first) > 0 {
		open := strings.IndexByte(first, '{')
		if open < 0 {
			expr.WriteString(regexp.QuoteMeta(first))
			break
		}
		expr.WriteString(regexp.QuoteMeta(first[:open]))
		end, depth := -1, 0
		for i := open; i < len(first); i++ {
			if first[i] == '{' {
				depth++
			} else if first[i] == '}' {
				if depth--; depth == 0 {
					end = i
					break
				}
			}
		}
		if end < 0 {
			return true // not a pattern this understands: assume it overlaps
		}
		if _, paramExpr, ok := strings.Cut(first[open+1:end], ":"); ok {
			expr.WriteString("(?:" + paramExpr + ")")
		} else {
			expr.WriteString("[^/]+")
		}
		first = first[end+1:]
	}
	expr.WriteString("$")
	compiled, err := regexp.Compile(expr.String())
	if err != nil {
		return true
	}
	return compiled.MatchString(segment)
}

// mountActionsAPI mounts the actions REST API router at the reserved /api path
// under the app path
func (a *App) mountActionsAPI(router *chi.Mux) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("error mounting actions API at %s: %v", action.API_PATH, r)
		}
	}()

	apiRouter := action.BuildAPIRouter(a.Name, a.Path, a.actions)
	router.Mount(action.API_PATH, apiRouter)
	return nil
}

// actionHints reads the side-effect hints of an ace.action definition
// (read_only, destructive, idempotent, open_world); nil when none is declared
func actionHints(actionDef *starlarkstruct.Struct) (*types.ActionHints, error) {
	hints := &types.ActionHints{}
	declared := false
	for key, field := range map[string]**bool{"read_only": &hints.ReadOnly, "destructive": &hints.Destructive,
		"idempotent": &hints.Idempotent, "open_world": &hints.OpenWorld} {
		value, err := apptype.GetBoolPtrAttr(actionDef, key)
		if err != nil {
			return nil, err
		}
		*field = value
		declared = declared || value != nil
	}
	if !declared {
		return nil, nil
	}
	return hints, nil
}

func (a *App) addAction(count int, val starlark.Value, router *chi.Mux) (err error) {
	var ok bool
	var actionDef *starlarkstruct.Struct

	if actionDef, ok = val.(*starlarkstruct.Struct); !ok {
		return fmt.Errorf("actions entry %d is not a struct", count)
	}

	var name, path, description string
	var run, suggest starlark.Callable
	var hidden, permit []string
	var showValidate bool
	if name, err = apptype.GetStringAttr(actionDef, "name"); err != nil {
		return err
	}
	if path, err = apptype.GetStringAttr(actionDef, "path"); err != nil {
		return err
	}
	if description, err = apptype.GetStringAttr(actionDef, "description"); err != nil {
		return err
	}
	if run, err = apptype.GetCallableAttr(actionDef, "run"); err != nil {
		return err
	}
	if hidden, err = apptype.GetListStringAttr(actionDef, "hidden", true); err != nil {
		return err
	}

	if permit, err = apptype.GetListStringAttr(actionDef, "permit", true); err != nil {
		return err
	}

	if showValidate, err = apptype.GetBoolAttr(actionDef, "show_validate"); err != nil {
		return err
	}
	sa, _ := actionDef.Attr("suggest")
	if sa != nil {
		if suggest, err = apptype.GetCallableAttr(actionDef, "suggest"); err != nil {
			return err
		}
	}
	async, err := apptype.GetBoolAttr(actionDef, "is_async")
	if err != nil {
		return err
	}
	timeout, err := apptype.GetOptionalStringAttr(actionDef, "timeout")
	if err != nil {
		return err
	}
	hints, err := actionHints(actionDef)
	if err != nil {
		return err
	}

	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	if path == action.API_PATH || strings.HasPrefix(path, action.API_PATH+"/") {
		return fmt.Errorf("action path %s is not allowed, %s is reserved for the actions API", path, action.API_PATH)
	}
	if mcp := a.Metadata.MCP; mcp.ServesActions() && (path == mcp.Path || strings.HasPrefix(path, mcp.Path+"/")) {
		return fmt.Errorf("action path %s is not allowed, %s is the MCP endpoint of the app", path, mcp.Path)
	}
	if err := a.checkActionHidden(name, hidden); err != nil {
		return err
	}
	containerProxyUrl := ""
	if a.containerHandler != nil {
		containerProxyUrl = a.containerHandler.GetProxyUrl()
	}
	// args of the run and suggest handlers start from the action param set
	actionParamDict := a.paramDict
	if a.actionParamInfo != nil {
		actionParamDict = starlark.StringDict{}
		for name := range a.actionParamInfo {
			actionParamDict[name] = a.paramDict[name]
		}
	}
	action, err := action.NewAction(a.Logger, a.sourceFS, a.IsDev, name, description, a.Name, path, run, suggest,
		a.actionParams(), a.paramValuesStr, actionParamDict, a.Path, a.appStyle.GetStyleType(),
		containerProxyUrl, hidden, showValidate, a.auditInsert, a.containerHandler, a.jsLibs, a.AppPathDomain(),
		a.serverConfig, a.AppConfig.Action, permit, a.rbacApi, async, timeout)
	if err != nil {
		return fmt.Errorf("error creating action %s: %w", name, err)
	}
	action.SetFileFetcher(a.FetchLocal)
	action.SetHints(hints)
	action.SetConfigSource(a.effectiveServerConfig)
	if action.IsAsync() {
		action.SetRunHost(a.runHost())
	}

	r, err := action.BuildRouter()
	if err != nil {
		return fmt.Errorf("error building router for action %s: %w", name, err)
	}

	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("error adding action at path %s: %v", path, r)
			if path == "/" {
				err = fmt.Errorf("%w (a root action cannot share the app root with the proxy route at /, use a sub path)", err)
			}
		}
	}()
	router.Mount(path, r)
	a.actions = append(a.actions, action)
	return nil
}

// addStaticRoot adds the static root directory contents to the router
// Files can be referenced by /<filename>, without /static or /static_root
func (a *App) addStaticRoot(router *chi.Mux) error {
	// static_root files are served under stable names (unlike the hashed
	// /static paths, which cache immutably), so the Cache-Control header
	// comes from app_config static_root_cache_control (empty = no header)
	cacheControl := a.AppConfig.StaticRootCacheControl
	staticFiles := a.sourceFS.StaticFiles()
	for _, rootFile := range staticFiles {
		if !strings.HasPrefix(rootFile, "static_root/") {
			continue
		}
		rootFile := rootFile
		fileName := rootFile[len("static_root/"):]
		router.Get("/"+fileName, func(w http.ResponseWriter, r *http.Request) {
			f, err := a.sourceFS.Open(rootFile)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			defer f.Close() //nolint:errcheck

			seeker, ok := f.(io.ReadSeeker)
			if !ok {
				http.Error(w, "500 Filesystem does not implement Seek interface", http.StatusInternalServerError)
				return
			}

			fi, err := f.Stat()
			if err != nil {
				http.Error(w, "500 Internal Server Error", http.StatusInternalServerError)
				return
			} else if fi.IsDir() {
				http.Error(w, "Directory not supported in static root", http.StatusInternalServerError)
				return
			}

			if cacheControl != "" {
				w.Header().Set("Cache-Control", cacheControl)
			}
			// Sends the stored compressed data directly if the client accepts it
			appfs.ServeFile(w, r, fileName, fi.ModTime(), seeker)
		})

	}
	return nil
}

func (a *App) addRoute(count int, router *chi.Mux, routeVal starlark.Value, defaultHandler starlark.Callable) (bool, error) {
	var ok bool
	var err error
	var pageDef *starlarkstruct.Struct
	rootWildcard := false

	if pageDef, ok = routeVal.(*starlarkstruct.Struct); !ok {
		return rootWildcard, fmt.Errorf("routes entry %d is not a struct", count)
	}

	var pathStr, htmlFile, blockStr, methodStr string
	_, err = pageDef.Attr("config")
	if err == nil {
		// "config" is defined, this must be a proxy config instead of a page definition
		return a.addProxyConfig(count, router, pageDef)
	}

	_, err = pageDef.Attr("full")
	if err != nil {
		// "full" is not defined, this must be a API route instead of a html route
		return rootWildcard, a.addAPIRoute("", router, pageDef, defaultHandler)
	}

	if pathStr, err = apptype.GetStringAttr(pageDef, "path"); err != nil {
		return rootWildcard, err
	}
	if methodStr, err = apptype.GetStringAttr(pageDef, "method"); err != nil {
		return rootWildcard, err
	}
	if htmlFile, err = apptype.GetStringAttr(pageDef, "full"); err != nil {
		return rootWildcard, err
	}
	if blockStr, err = apptype.GetStringAttr(pageDef, "partial"); err != nil {
		return rootWildcard, err
	}

	if a.staticOnly {
		return rootWildcard, fmt.Errorf("static_only app cannot have HTML routes")
	}

	a.usesHtmlTemplate = true
	if htmlFile == "" {
		if a.CustomLayout {
			htmlFile = apptype.INDEX_FILE
		} else {
			htmlFile = apptype.INDEX_GEN_FILE
		}
	}

	handler := defaultHandler // Use app level default handler, which could also be nil
	handlerAttr, _ := pageDef.Attr("handler")
	if handlerAttr != nil {
		if handler, ok = handlerAttr.(starlark.Callable); !ok {
			return rootWildcard, fmt.Errorf("handler for page %s is not a function", pathStr)
		}
	}

	handlerFunc := a.createHandlerFunc(htmlFile, blockStr, handler, apptype.HTML_TYPE)
	if err = a.handleFragments(router, pathStr, count, htmlFile, blockStr, pageDef, handler); err != nil {
		return rootWildcard, err
	}
	a.Trace().Msgf("Adding page route %s <%s>", methodStr, pathStr)
	router.Method(methodStr, pathStr, handlerFunc)
	return rootWildcard, nil
}

// getProxyConfig extracts the proxy config from the proxy definition
func getProxyConfig(count int, proxyDef *starlarkstruct.Struct) (starlark.HasAttrs, error) {
	var err error
	var pathStr string

	if pathStr, err = apptype.GetStringAttr(proxyDef, "path"); err != nil {
		return nil, err
	}

	var ok bool
	var responseAttr starlark.HasAttrs
	pluginResponse, err := proxyDef.Attr("config")
	if err != nil {
		return nil, err
	}
	// The proxy target is permission checked by the proxy.config plugin
	// call, only its unmodified result is accepted
	if responseAttr, err = pluginConfigResponse(pluginResponse, pluginSourceProxyConfig,
		fmt.Sprintf("proxy entry %d:%s config", count, pathStr)); err != nil {
		return nil, err
	}

	errorValue, err := responseAttr.Attr("error")
	if err != nil {
		return nil, fmt.Errorf("error in proxy config: %w", err)
	}

	if errorValue != nil && errorValue != starlark.None {
		var errorString starlark.String
		if errorString, ok = errorValue.(starlark.String); !ok {
			return nil, fmt.Errorf("error in proxy config: %w", err)
		}

		if errorString.GoString() != "" {
			return nil, fmt.Errorf("error in proxy config: %s", errorString.GoString())
		}
	}

	config, err := responseAttr.Attr("value")
	if err != nil {
		return nil, err
	}

	/*
		if config.String() != "ProxyConfig" {
			return nil, fmt.Errorf("proxy entry %d:%s is not a proxy config", count, pathStr)
		}*/

	var configAttr starlark.HasAttrs
	if configAttr, ok = config.(starlark.HasAttrs); !ok {
		return nil, fmt.Errorf("proxy entry %d:%s is not a proxy config attr", count, pathStr)
	}

	return configAttr, nil
}

func (a *App) addProxyConfig(count int, router *chi.Mux, proxyDef *starlarkstruct.Struct) (bool, error) {
	var err error
	var pathStr string
	rootWildcard := false

	if pathStr, err = apptype.GetStringAttr(proxyDef, "path"); err != nil {
		return rootWildcard, err
	}

	if pathStr == "/" {
		rootWildcard = true // Root wildcard path, static files are not served
	}

	var configAttr starlark.HasAttrs
	if configAttr, err = getProxyConfig(count, proxyDef); err != nil {
		return rootWildcard, err
	}

	urlStr, err := apptype.GetStringAttr(configAttr, "url")
	if err != nil {
		return rootWildcard, err
	}

	preserveHost, err := apptype.GetBoolAttr(configAttr, "preserve_host")
	if err != nil {
		return rootWildcard, err
	}

	var canonicalProxyDomain string
	if preserveHost {
		canonicalProxyDomain = a.Domain
		if canonicalProxyDomain == "" {
			canonicalProxyDomain = a.serverConfig.System.DefaultDomain
		}
		if canonicalProxyDomain == "" {
			return rootWildcard, fmt.Errorf("preserve_host requires the app domain or system.default_domain to be configured")
		}
	}

	stripApp, err := apptype.GetBoolAttr(configAttr, "strip_app")
	if err != nil {
		return rootWildcard, err
	}
	stripPath, err := apptype.GetStringAttr(configAttr, "strip_path")
	if err != nil {
		return rootWildcard, err
	}

	responseHeaders, err := apptype.GetDictAttr(configAttr, "response_headers", true)
	if err != nil {
		return rootWildcard, err
	}

	originalUrlStr := urlStr
	if urlStr == apptype.CONTAINER_URL {
		// proxying to container url
		if a.containerHandler == nil {
			return rootWildcard, fmt.Errorf("container handler not initialized")
		}

		urlStr = a.containerHandler.GetProxyUrl()
	}

	urlParsed, err := url.Parse(urlStr)
	if err != nil {
		return rootWildcard, fmt.Errorf("error parsing url %s: %w", urlStr, err)
	}

	proxy := &httputil.ReverseProxy{BufferPool: proxyBufPool}

	customTransport := http.DefaultTransport.(*http.Transport).Clone()
	maxIdleConnCount := a.AppConfig.Proxy.MaxIdleConns
	customTransport.MaxConnsPerHost = maxIdleConnCount * 2
	customTransport.MaxIdleConns = maxIdleConnCount
	customTransport.MaxIdleConnsPerHost = maxIdleConnCount
	customTransport.IdleConnTimeout = time.Duration(a.AppConfig.Proxy.IdleConnTimeoutSecs) * time.Second
	customTransport.DisableCompression = a.AppConfig.Proxy.DisableCompression
	proxy.Transport = telemetry.WrapTransport(customTransport)
	ownedTransport := &proxyTransport{transport: customTransport}
	a.newProxyTransports = append(a.newProxyTransports, ownedTransport)

	// resolveProxyTarget returns the upstream for the current request. For
	// container.URL the container address is re-resolved on every request
	// (matching the http plugin, which reads GetProxyUrl per call), so
	// proxied routes survive container re-creates that change the host port
	resolveProxyTarget := func() *url.URL { return urlParsed }
	if originalUrlStr == apptype.CONTAINER_URL {
		containerHandler := a.containerHandler // a reload can replace or clear the field
		proxy.ErrorHandler = containerProxyErrorHandler(a.Logger, containerHandler)
		resolveProxyTarget = func() *url.URL {
			current, err := url.Parse(containerHandler.GetProxyUrl())
			if err != nil || current.Host == "" {
				// keep the last known address rather than emitting a
				// hostless upstream url
				return urlParsed
			}
			return current
		}
	}

	// MCP app with the whole app as the endpoint and an upstream served
	// elsewhere (--mcp=/mcp): the app root is rewritten to that path, so the
	// public MCP url is the app url regardless of the image's endpoint path
	mcpUpstream := ""
	if mcp := a.Metadata.MCP; mcp != nil && mcp.Path == "/" && mcp.ContainerPath != "" {
		mcpUpstream = mcp.ContainerPath
	}

	proxy.Rewrite = func(req *httputil.ProxyRequest) {
		target := resolveProxyTarget()
		req.SetURL(target)
		if mcpUpstream != "" {
			// path.Join cleans away a trailing slash; keep the client's
			// spelling so an upstream that distinguishes /mcp from /mcp/ sees
			// it. The app-prefix strip turns "<app>" and "<app>/" into the
			// same "/", so the original request line decides
			joined := path.Join(mcpUpstream, req.Out.URL.Path)
			requestPath, _, _ := strings.Cut(req.In.RequestURI, "?")
			if strings.HasSuffix(requestPath, "/") && !strings.HasSuffix(joined, "/") {
				joined += "/"
			}
			req.Out.URL.Path = joined
			req.Out.URL.RawPath = ""
		}
		req.SetXForwarded()
		// The request wrapper has already sanitized these values using the
		// configured trusted proxies. Rewrite removes forwarding headers before
		// this callback, so restore the sanitized host and scheme explicitly.
		req.Out.Header.Set("X-Forwarded-Host", req.In.Header.Get("X-Forwarded-Host"))
		req.Out.Header.Set("X-Forwarded-Proto", req.In.Header.Get("X-Forwarded-Proto"))
		if realIP := req.In.Header.Get("X-Real-IP"); realIP != "" {
			req.Out.Header.Set("X-Real-IP", realIP)
		}
		if prefix := req.In.Header.Get("X-Forwarded-Prefix"); prefix != "" {
			req.Out.Header.Set("X-Forwarded-Prefix", prefix)
		}
		// Connection may nominate arbitrary headers as hop-by-hop. Restore the
		// authoritative OpenRun headers after ReverseProxy has processed those
		// tokens; the request wrapper removed all client-supplied values before
		// generating these headers from the authenticated context.
		for key, values := range req.In.Header {
			if len(key) >= len(types.OPENRUN_HEADER_PREFIX) &&
				strings.EqualFold(key[:len(types.OPENRUN_HEADER_PREFIX)], types.OPENRUN_HEADER_PREFIX) {
				req.Out.Header[key] = slices.Clone(values)
			}
		}
		if req.In.Header.Get("Upgrade") == "websocket" {
			// ReverseProxy restores Connection/Upgrade before Rewrite. Host
			// is intentionally left untouched (even when preserve_host=false):
			// upstream WebSocket frameworks reject the handshake as a
			// "disallowed origin" when the browser-supplied Origin's host
			// doesn't match Host. The Host that reaches this code has already
			// been constrained by MatchApp and system.ValidHostHeader, so it
			// is a registered app domain — not an attacker-controlled value.
			req.Out.Host = req.In.Host
		} else if preserveHost {
			req.Out.Host = req.In.Host
		}
	}

	// stripPath is finalized just before router.Mount below; the closure
	// captures it by reference so the runtime value (including the stripApp
	// join with a.Path) is what gets used when rewriting.
	proxy.ModifyResponse = func(resp *http.Response) error {
		if loc := resp.Header.Get("Location"); loc != "" && a.AppConfig.Proxy.RewriteLocation {
			rewritten, ok := rewriteProxyLocation(loc, resolveProxyTarget(), stripPath, mcpUpstream)
			if !ok {
				rewritten = loc
			}
			// Re-insert _cl_ test URL directives into path-absolute redirects
			// under the app path (no-op unless directives are active)
			if resp.Request != nil && strings.HasPrefix(rewritten, "/") && !strings.HasPrefix(rewritten, "//") {
				rewritten = a.insertTestUrlPrefix(resp.Request.Context(), rewritten)
			}
			if rewritten != loc {
				resp.Header.Set("Location", rewritten)
			}
		}
		return nil
	}

	proxyWrapper := NewTracker(proxy, a.AppConfig.Container.IdleShutdownSecs, a.telemetryIdentityAttrs...)
	if originalUrlStr == apptype.CONTAINER_URL {
		a.containerHandler.proxyTracker = proxyWrapper
	}

	permsHandler := func(handler http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !system.ValidHostHeader(r.Host) {
				http.Error(w, "invalid Host header", http.StatusBadRequest)
				return
			}
			if preserveHost {
				r.Host = canonicalProxyHost(r.Host, canonicalProxyDomain)
			}

			// If write API, check if preview/stage app is allowed access.
			// Treat all methods other than known read-only ones as writes so
			// that PATCH and custom verbs fail closed.
			isWriteRequest := r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions
			// MCP is POST-only; bearer-authenticated MCP calls are governed by
			// RBAC and the app's tool scopes, not the method-level stage rule
			if isWriteRequest && system.GetContextApiInvoker(r.Context()) != types.API_INVOKER_MCP {
				if strings.HasPrefix(string(a.Id), types.ID_PREFIX_APP_PREVIEW) && !a.Settings.PreviewWriteAccess {
					http.Error(w, "Preview app does not have access to proxy write APIs", http.StatusForbidden)
					return
				} else if strings.HasPrefix(string(a.Id), types.ID_PREFIX_APP_STAGE) && !a.Settings.StageWriteAccess {
					http.Error(w, "Stage app does not have access to proxy write APIs", http.StatusForbidden)
					return
				}
			}

			clientIP := a.getRemoteIP(r)
			requestScheme := system.GetRequestScheme(r, a.serverConfig.Security.TrustedProxies)
			for _, key := range proxyForwardHeadersToStrip {
				r.Header.Del(key)
			}
			if clientIP != "" {
				r.Header.Set("X-Real-IP", clientIP)
				r.RemoteAddr = net.JoinHostPort(clientIP, "0")
			}
			r.Header.Set("X-Forwarded-Host", system.GetHostname(r.Host))
			r.Header.Set("X-Forwarded-Proto", requestScheme)
			// effectivePath keeps _cl_ test URL directives in the prefix so
			// prefix-aware upstream frameworks generate directive-preserving URLs
			if effPath := a.effectivePath(r.Context()); effPath != "" && effPath != "/" {
				r.Header.Set("X-Forwarded-Prefix", effPath)
			}

			deleteOpenRunHeaders(r.Header)

			// Add X-Openrun- headers to request
			// Add the user and custom permissions to the request headers
			setOpenRunHeaders(r.Header, r.Context())

			// Set the response headers
			for key, value := range responseHeaders {
				if value == nil {
					continue
				}

				valueStr, ok := value.(string)
				if !ok {
					a.Error().Msgf("response header %s is not a string", key)
					continue
				}
				valueStr = strings.ReplaceAll(valueStr, "$url", r.URL.Path)
				w.Header().Set(key, valueStr)
			}

			// use the reverse proxy to handle the request
			handler.ServeHTTP(w, r)
		})
	}
	if stripApp {
		stripPath = path.Join(a.Path, stripPath)
	}
	router.Mount(pathStr, ownedTransport.wrap(http.StripPrefix(stripPath, permsHandler(proxyWrapper))))
	return rootWildcard, nil
}

// canonicalProxyHost returns the Host value to forward to the upstream when
// preserve_host is set. The client Host is forwarded only when its hostname
// matches canonicalDomain (with localhost/127.0.0.1/::1 treated as aliases)
// and — if canonicalDomain pins a port — the ports match too. Otherwise
// canonicalDomain replaces it, preserving the client port only when
// canonicalDomain does not specify one of its own.
func canonicalProxyHost(requestHost, canonicalDomain string) string {
	requestName := strings.Trim(system.GetHostname(requestHost), "[]")
	canonicalName := strings.Trim(system.GetHostname(canonicalDomain), "[]")
	_, canonicalPort, _ := net.SplitHostPort(canonicalDomain)
	_, requestPort, _ := net.SplitHostPort(requestHost)

	sameHost := strings.EqualFold(requestName, canonicalName) ||
		(isLocalProxyHost(requestName) && isLocalProxyHost(canonicalName))
	if sameHost && (canonicalPort == "" || requestPort == canonicalPort) {
		return requestHost
	}
	if canonicalPort == "" && requestPort != "" {
		return net.JoinHostPort(canonicalName, requestPort)
	}
	return formatProxyHost(canonicalDomain)
}

func isLocalProxyHost(host string) bool {
	return strings.EqualFold(host, "localhost") || host == "127.0.0.1" || host == "::1"
}

func formatProxyHost(host string) string {
	if strings.Count(host, ":") > 1 && !strings.HasPrefix(host, "[") {
		return "[" + host + "]"
	}
	return host
}

// rewriteProxyLocation rewrites an upstream redirect's Location header so the
// upstream URL doesn't leak to the client. Two cases are handled:
//
//   - Location is absolute and its host matches the upstream we proxy to:
//     drop the scheme+host so the client resolves against the public URL.
//     This happens when the upstream builds a Location from its Host header
//     (uvicorn/Starlette's automatic trailing-slash redirect is a common
//     trigger when preserve_host is false).
//
//   - Location is path-absolute ("/foo") and the proxy stripped a prefix
//     before forwarding: re-prepend the stripped prefix so the client's
//     follow-up request hits the same route.
//
// In both cases the returned Location is path-absolute; the client's scheme
// and host come from the original request, keeping the public authority
// intact. Cross-host absolute Locations and truly relative Locations
// ("foo/bar") are passed through unchanged.
// upstreamPrefix is the path prefix the proxy adds when forwarding (MCP
// apps with --mcp=/path): an upstream redirect under it maps back to the
// app root, so /mcp/ becomes <app>/ rather than <app>/mcp/
func rewriteProxyLocation(loc string, upstream *url.URL, stripPath string, upstreamPrefix string) (string, bool) {
	locURL, err := url.Parse(loc)
	if err != nil {
		return "", false
	}

	hasStrip := stripPath != "" && stripPath != "/"
	hasUpstreamPrefix := upstreamPrefix != "" && upstreamPrefix != "/"
	if locURL.IsAbs() {
		if !strings.EqualFold(locURL.Host, upstream.Host) {
			return "", false
		}
	} else if !strings.HasPrefix(loc, "/") {
		// Truly relative reference — the client resolves it against the
		// request URL, so re-prefixing isn't safe and isn't needed.
		return "", false
	} else if !hasStrip && !hasUpstreamPrefix {
		// Path-absolute with no stripped prefix to restore; nothing to do.
		return "", false
	}

	newPath := locURL.EscapedPath()
	if newPath == "" {
		newPath = "/"
	}
	if hasUpstreamPrefix && pathHasPrefix(newPath, upstreamPrefix) {
		newPath = strings.TrimPrefix(newPath, upstreamPrefix)
		if newPath == "" {
			newPath = "/"
		}
	}
	if hasStrip && !pathHasPrefix(newPath, stripPath) {
		newPath = stripPath + newPath
	}

	var sb strings.Builder
	sb.WriteString(newPath)
	if locURL.RawQuery != "" {
		sb.WriteByte('?')
		sb.WriteString(locURL.RawQuery)
	}
	if locURL.Fragment != "" {
		sb.WriteByte('#')
		sb.WriteString(locURL.EscapedFragment())
	}
	return sb.String(), true
}

func pathHasPrefix(p, prefix string) bool {
	if prefix == "" || prefix == "/" {
		return true
	}
	if p == prefix {
		return true
	}
	return strings.HasPrefix(p, strings.TrimRight(prefix, "/")+"/")
}

func (a *App) addAPIRoute(basePath string, router *chi.Mux, apiDef *starlarkstruct.Struct, defaultHandler starlark.Callable) error {
	var err error
	var pathStr, method, rtype string
	if pathStr, err = apptype.GetStringAttr(apiDef, "path"); err != nil {
		return err
	}

	if method, err = apptype.GetStringAttr(apiDef, "method"); err != nil {
		return err
	}

	if rtype, err = apptype.GetStringAttr(apiDef, "type"); err != nil {
		return err
	}

	var ok bool
	handler := defaultHandler // Use app level default handler, which could also be nil
	handlerAttr, _ := apiDef.Attr("handler")
	if handlerAttr != nil {
		if handler, ok = handlerAttr.(starlark.Callable); !ok {
			return fmt.Errorf("handler for API %s is not a function", pathStr)
		}
	}

	handlerFunc := a.createHandlerFunc("", "", handler, rtype)

	fullPath := pathStr
	if basePath != "" {
		fullPath = path.Join(basePath, pathStr)
	}
	router.Method(method, fullPath, handlerFunc)
	return nil
}

func (a *App) handleFragments(router *chi.Mux, pagePath string, pageCount int, htmlFile string, block string, page *starlarkstruct.Struct, handlerCallable starlark.Callable) error {
	// Iterate through all the pages
	var err error
	fragmentAttr, err := page.Attr("fragments")
	if err != nil {
		// No fragments defined
		return nil
	}

	var ok bool
	var fragmentList *starlark.List
	if fragmentList, ok = fragmentAttr.(*starlark.List); !ok {
		return fmt.Errorf("fragments attribute in page %d is not a list", pageCount)
	}
	iter := fragmentList.Iterate()
	var val starlark.Value
	count := 0
	for iter.Next(&val) {
		count++

		var fragmentDef *starlarkstruct.Struct
		if fragmentDef, ok = val.(*starlarkstruct.Struct); !ok {
			return fmt.Errorf("page %d fragment %d is not a struct", pageCount, count)
		}

		_, err = fragmentDef.Attr("partial")
		if err != nil {
			// "partial" is not defined, this must be a API route instead of a html route
			if err = a.addAPIRoute(pagePath, router, fragmentDef, handlerCallable); err != nil {
				return err
			}
			continue
		}

		var pathStr, blockStr, methodStr string
		if pathStr, err = apptype.GetStringAttr(fragmentDef, "path"); err != nil {
			return err
		}
		if methodStr, err = apptype.GetStringAttr(fragmentDef, "method"); err != nil {
			return err
		}
		if blockStr, err = apptype.GetStringAttr(fragmentDef, "partial"); err != nil {
			return err
		}

		if blockStr == "" {
			// Inherit page level block setting
			blockStr = block
		}

		fragmentCallback := handlerCallable
		handler, _ := fragmentDef.Attr("handler")
		if handler != nil {
			// If new handler is defined at fragment level, that is verified. Otherwise the
			// page level handler is used
			if fragmentCallback, ok = handler.(starlark.Callable); !ok {
				return fmt.Errorf("handler for page %d fragment %d is not a function", pageCount, count)
			}
		}
		handlerFunc := a.createHandlerFunc(htmlFile, blockStr, fragmentCallback, apptype.HTML_TYPE)

		fragmentPath := path.Join(pagePath, pathStr)
		a.Trace().Msgf("Adding fragment route %s <%s>", methodStr, fragmentPath)
		router.Method(methodStr, fragmentPath, handlerFunc)
	}

	return nil
}

func (a *App) createInternalRoutes(router *chi.Mux) error {
	if a.IsDev || a.codeConfig.Routing.PushEvents {
		router.Get(types.APP_INTERNAL_URL_PREFIX+"/sse", a.sseHandler)
	}

	router.Get(types.APP_INTERNAL_URL_PREFIX+"/file/{file_id}", a.userFileHandler)
	router.Get(types.APP_INTERNAL_URL_PREFIX+"/verify_file/{file_name}", func(w http.ResponseWriter, r *http.Request) {
		fileName := chi.URLParam(r, "file_name")
		cleanFileName, err := system.CleanRelativePath(fileName)
		if err != nil {
			http.Error(w, "400 Bad Request", http.StatusBadRequest)
			return
		}
		fileName = cleanFileName

		if !fileExists(a.sourceFS, fileName) {
			http.Error(w, "404 Not Found", http.StatusNotFound)
			return
		}
		fileSize, err := a.sourceFS.Stat(fileName)
		if err != nil {
			http.Error(w, "500 Internal Server Error", http.StatusInternalServerError)
			return
		}
		ret := map[string]string{
			"file_path":   fileName,
			"file_exists": "true",
			"file_size":   strconv.FormatInt(fileSize.Size(), 10),
		}
		json.MarshalWrite(w, ret) //nolint:errcheck
	})
	return nil
}

func (a *App) userFileHandler(w http.ResponseWriter, r *http.Request) {
	connectString := a.plugins.pluginConfig["fs.in"]["db_connection"] // this cannot be overridden at the app level
	csStr, ok := connectString.(string)
	if !ok {
		http.Error(w, "500 Internal Server Error", http.StatusInternalServerError)
		return
	}

	err := InitFileStore(csStr)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	fileID := chi.URLParam(r, "file_id")
	fileEntry, err := GetUserFile(r.Context(), fileID)
	if err != nil {
		http.Error(w, "404 Not Found", http.StatusNotFound)
		return
	}
	if time.Now().After(fileEntry.ExpireAt) {
		// The background cleanup deletes expired rows on its next tick; an
		// expired entry must not be served in the window until then
		http.Error(w, "404 Not Found", http.StatusNotFound)
		return
	}
	if fileEntry.AppId != string(a.Id) {
		// The file store is shared by every app on the server: a file is
		// served by the app that registered it only, under that app's
		// authentication, never through another app's route
		http.Error(w, "404 Not Found", http.StatusNotFound)
		return
	}

	// App level visibility: the file is accessible to anyone the app is.
	// Otherwise (user level, the default) only the user who registered it,
	// unless that was an anonymous user on an app without authentication
	if fileEntry.Visibility != string(AppAccess) && fileEntry.CreatedBy != types.ANONYMOUS_USER {
		// Check if the user is authorized to access the file
		reqUser := r.Context().Value(types.USER_ID)
		if reqUser == nil {
			http.Error(w, "401 Unauthorized", http.StatusUnauthorized)
			return
		}

		userStr, ok := reqUser.(string)
		if !ok {
			http.Error(w, "401 Unauthorized", http.StatusUnauthorized)
			return
		}

		if userStr != fileEntry.CreatedBy {
			http.Error(w, "403 Forbidden", http.StatusForbidden)
			return
		}
	}

	switch {
	case strings.HasPrefix(fileEntry.FilePath, "file://"):
		filePath := fileEntry.FilePath[len("file://"):]
		file, err := openServedFile(filePath)
		if err != nil {
			a.Warn().Err(err).Str("file_id", fileID).Msg("served file not opened")
			http.Error(w, "404 Not Found", http.StatusNotFound)
			return
		}
		defer file.Close() //nolint:errcheck

		w.Header().Set("Content-Type", fileEntry.MimeType)
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": fileEntry.FileName}))

		// Copy the file content to the response writer
		// This streams the content and uses chunked transfer encoding
		if _, err := io.Copy(w, file); err != nil {
			http.Error(w, "Error while copying file. "+err.Error(), http.StatusInternalServerError)
			return
		}
	default:
		http.Error(w, "500 Unknown file type", http.StatusNotFound)
		return
	}

	if fileEntry.SingleAccess {
		if strings.HasPrefix(fileEntry.FilePath, "file://") {
			err := removeServedFile(strings.TrimPrefix(fileEntry.FilePath, "file://"))
			if err != nil {
				a.Error().Err(err).Msgf("Error deleting served file %s", fileEntry.FilePath)
			}
		}

		err = DeleteUserFile(r.Context(), fileID)
		if err != nil {
			a.Error().Err(err).Msgf("Error deleting file %s %s", fileID, fileEntry.FilePath)
		}
	}
}

func (a *App) loadLibraryInfo() ([]types.JSLibrary, error) {
	lib, err := a.appDef.Attr("libraries")
	if err != nil {
		return nil, err
	}

	if lib == nil {
		// No libraries defined
		return nil, nil
	}

	var ok bool
	var libList *starlark.List
	if libList, ok = lib.(*starlark.List); !ok {
		return nil, fmt.Errorf("libraries is not a list")
	}

	libraries := []types.JSLibrary{}
	iter := libList.Iterate()
	var libValue starlark.Value
	count := 0
	for iter.Next(&libValue) {
		count++
		libStruct, ok := libValue.(*starlarkstruct.Struct)
		if ok {
			var name, version string
			var esbuildArgs []string
			if name, err = apptype.GetStringAttr(libStruct, "name"); err != nil {
				return nil, err
			}
			if version, err = apptype.GetStringAttr(libStruct, "version"); err != nil {
				return nil, err
			}
			if esbuildArgs, err = apptype.GetListStringAttr(libStruct, "args", true); err != nil {
				return nil, err
			}
			jsLib := dev.NewLibraryESM(name, version, esbuildArgs)
			libraries = append(libraries, *jsLib)
		} else {
			libStr, ok := libValue.(starlark.String)
			if !ok {
				return nil, fmt.Errorf("libraries entry %d is not a string or library", count)
			}
			jsLib := dev.NewLibrary(string(libStr))
			libraries = append(libraries, *jsLib)
		}
	}

	return libraries, nil
}

// wrapParamTemplates returns the app level param value with each string
// containing {{ replaced by a lenient template value: the string itself, or
// the strings inside a list or dict param (dict keys are left alone). A
// collection holding such strings is replaced by a copy, leaving the
// params.star default value untouched. It reports whether anything was wrapped
func wrapParamTemplates(value starlark.Value, depth int) (starlark.Value, bool) {
	if depth > sdk.MaxValueDepth {
		return value, false
	}
	depth++
	switch v := value.(type) {
	case starlark.String:
		if strings.Contains(string(v), "{{") {
			return starlark_type.NewTemplate(string(v), false), true
		}
	case *starlark.List:
		var elems []starlark.Value
		for i := 0; i < v.Len(); i++ {
			wrapped, changed := wrapParamTemplates(v.Index(i), depth)
			if !changed {
				continue
			}
			if elems == nil {
				elems = slices.Collect(v.Elements())
			}
			elems[i] = wrapped
		}
		if elems != nil {
			return starlark.NewList(elems), true
		}
	case *starlark.Dict:
		var copied *starlark.Dict
		items := v.Items()
		for i, item := range items {
			wrapped, changed := wrapParamTemplates(item[1], depth)
			if !changed && copied == nil {
				continue
			}
			if copied == nil {
				copied = starlark.NewDict(len(items))
				for _, orig := range items[:i] {
					copied.SetKey(orig[0], orig[1]) //nolint:errcheck
				}
			}
			copied.SetKey(item[0], wrapped) //nolint:errcheck
		}
		if copied != nil {
			return copied, true
		}
	}
	return value, false
}
