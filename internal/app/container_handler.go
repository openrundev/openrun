// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/openrundev/openrun/internal/app/appfs"
	"github.com/openrundev/openrun/internal/bindings"
	"github.com/openrundev/openrun/internal/container"
	"github.com/openrundev/openrun/internal/system"
	"github.com/openrundev/openrun/internal/types"

	"github.com/moby/buildkit/frontend/dockerfile/parser"
	"golang.org/x/sync/singleflight"
)

type ContainerState string

const (
	ContainerStateUnknown       ContainerState = "unknown"
	ContainerStateRunning       ContainerState = "running"
	ContainerStateIdleShutdown  ContainerState = "idle_shutdown"
	ContainerStateHealthFailure ContainerState = "health_failure"
)

type ContainerHandler struct {
	*types.Logger
	manager         container.ContainerManager
	isKubernetes    bool
	app             *App
	serverConfig    *types.ServerConfig
	containerFile   string
	image           string              // image name as specified
	GenImageName    container.ImageName // generated image name
	port            int32               // Port number within the container
	hostNamePort    string              // host name : port number for the container
	lifetime        string
	scheme          string
	health          string
	buildDir        string
	sourceFS        appfs.ReadableFS
	paramMap        map[string]string
	volumeInfo      []*container.VolumeInfo
	containerConfig types.Container
	excludeGlob     []string

	// closeCh unblocks the idle shutdown and health check goroutines on
	// Close; stopping the tickers alone would leave them blocked forever
	// since a stopped ticker's channel is never closed
	closeCh   chan struct{}
	closeOnce sync.Once

	// idlePaused suspends idle-based container shutdown while set. Set during
	// a zero downtime in-place restart: activity tracking (lastRequestTime,
	// the proxy byte window) is process-local, so the old process's view of
	// "idle" does not account for requests the new process is now serving,
	// and stopping the container on that stale view would take down an app
	// the new process is actively routing to
	idlePaused atomic.Bool

	// Idle shutdown related fields
	idleShutdownTicker *time.Ticker
	stateLock          sync.RWMutex
	currentState       ContainerState
	// healthCheckStartDelay is the wait before the first background health
	// check, 60s when unset (tests shorten it)
	healthCheckStartDelay time.Duration
	// scaledDownCheck dedupes the scale checks of concurrent proxy failures
	scaledDownCheck singleflight.Group
	// closedScaledDown is set once the instance is closed because its
	// workload was scaled to zero outside it
	closedScaledDown    atomic.Bool
	activeContainerName container.ContainerName
	activeVersionHash   string
	// imageDigest is the digest (e.g. "sha256:abc...") resolved by the most
	// recent RefreshImage call during ProdReload. Only set for image-spec
	// apps. Folded into getAppHash so a moved upstream tag forces a recreate
	// and used to digest-pin the running container. Guarded by stateLock.
	imageDigest string

	// Health check related fields
	healthCheckTicker *time.Ticker
	stripAppPath      bool
	mcpHealthPath     string // MCP apps: probe with a JSON-RPC POST to this upstream path instead of GET health (mcp_health.go)
	mountArgs         []string
	cargs             map[string]string
	proxyTracker      *Tracker // Track bytes sent and received by the proxy

	envMap         map[string]string
	envMapHash     string
	bindings       []*types.Binding
	devSettings    *types.DevSettings
	devInferredEnv map[string]string // final stage ENV values missing from the built dev image
	// devMounts are the dev mode source and additional bind mounts, also
	// applied to app image sidecars in dev mode
	devMounts []*container.VolumeInfo

	// sidecars are the app's sidecar definitions (app definition merged with
	// metadata), with parsed volumes. sidecarDigests holds the digests
	// resolved for foreign sidecar images, guarded by its own mutex: it is
	// read on paths that already hold stateLock (the deploy request is built
	// under it) and RWMutex is not reentrant
	sidecars []sidecarConfig
	// activeSwap is the stop-first swap of the reload in progress, which
	// records the containers the reload starts (ensureSidecars reports its
	// starts through it); nil outside a stop-first reload
	activeSwap      *deploySwap
	sidecarDigests  map[string]string
	sidecarDigestMu sync.RWMutex
}

func NewContainerHandler(logger *types.Logger, app *App, containerFile string,
	serverConfig *types.ServerConfig, configPort int32, lifetime, scheme, health, buildDir string, sourceFS appfs.ReadableFS,
	paramMap map[string]string, containerConfig types.Container, stripAppPath bool,
	containerVolumes []string, secretsAllowed [][]string, cargs map[string]any, bindings []*types.Binding,
	devSettings *types.DevSettings, sidecarSpecs []types.SidecarSpec) (*ContainerHandler, error) {

	devStageName := defaultDevStage
	devStageExplicit := false
	devDisabled := !app.IsDev
	if devSettings != nil {
		if devSettings.DevStage != "" {
			devStageName = devSettings.DevStage
			devStageExplicit = true
		}
		if devSettings.Disable {
			devDisabled = true
		}
	}
	if devDisabled {
		// dev_settings apply to dev mode only, prod is unaffected; disable
		// opts out of the fast reload flow
		devSettings = nil
	}
	if devSettings != nil && devSettings.Port > 0 {
		// The dev command can listen on a different port than the prod image
		configPort = devSettings.Port
	}

	var containerManager container.ContainerManager
	var isKubernetes bool
	var err error
	containerManagerKind := "command"
	switch serverConfig.System.ContainerCommand {
	case types.CONTAINER_KUBERNETES:
		containerManagerKind = "kubernetes"
		containerManager, err = container.NewKubernetesCM(logger, serverConfig, &app.AppConfig, app.AppRunPath, app.Id)
		if err != nil {
			return nil, fmt.Errorf("error creating kubernetes container manager: %w", err)
		}
		isKubernetes = true
	default:
		containerManager = container.NewCommandCM(logger, serverConfig, app.Id, app.AppRunPath)
	}
	containerManager = container.WrapContainerManager(containerManager, containerManagerKind)

	buildDir, err = CleanBuildDir(buildDir)
	if err != nil {
		return nil, err
	}

	image := ""
	volumes := []string{}
	var cfParsed *parser.Result
	if strings.HasPrefix(containerFile, types.CONTAINER_SOURCE_IMAGE_PREFIX) {
		// Using an image
		image = containerFile[len(types.CONTAINER_SOURCE_IMAGE_PREFIX):]
		if err := types.ValidateImageRef(image); err != nil {
			return nil, err
		}
	} else {
		// Using a container file. The normalized path is stored so that the
		// file validated here is the same one the build command opens (a
		// backslash is a valid filename character on Unix)
		containerFile, err = system.CleanRelativePath(containerFile)
		if err != nil {
			return nil, fmt.Errorf("invalid container file path: %w", err)
		}
		data, err := sourceFS.ReadFile(containerFile)
		if err != nil {
			return nil, fmt.Errorf("error reading container file %s : %w", containerFile, err)
		}

		result, err := parser.Parse(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("error parsing container file %s : %w", containerFile, err)
		}

		cfParsed = result

		var filePort int32
		// Loop through the parsed result to find the EXPOSE and VOLUME instructions
		for _, child := range result.AST.Children {
			switch strings.ToUpper(child.Value) {
			case "EXPOSE":
				if child.Next == nil {
					continue
				}
				portVal, err := strconv.ParseInt(strings.TrimSpace(child.Next.Value), 10, 32)
				if err != nil {
					// Can fail if value is an arg like $PORT
					logger.Warn().Msgf("Error parsing EXPOSE port %s in container file %s", child.Next.Value, containerFile)
				} else {
					filePort = int32(portVal)
				}
			case "VOLUME":
				v := extractVolumes(child)
				volumes = append(volumes, v...)
			}
		}

		if configPort == 0 {
			// No port configured in app config, use the one from the container file
			configPort = filePort
		}
	}

	volumes = dedupVolumes(append(volumes, containerVolumes...))
	logger.Debug().Msgf("volumes %v %s", volumes, containerFile)

	if configPort == 0 && lifetime != types.CONTAINER_LIFETIME_COMMAND {
		return nil, fmt.Errorf("port not specified in app config and in container file %s. Either "+
			"add a EXPOSE directive in %s or add port number in app config", containerFile, containerFile)
	}

	// Evaluate secrets in the paramMap
	for k, v := range paramMap {
		val, err := app.secretEvalFunc(secretsAllowed, app.AppConfig.Security.DefaultSecretsProvider, v, false, nil)
		if err != nil {
			return nil, secretEvalError(app, "param", k, err)
		}
		paramMap[k] = val
	}

	delete(paramMap, "secrets") // remove the secrets entry, which is a list of secrets the container is allowed to use

	cargs_map := map[string]string{}
	for k, v := range cargs {
		cargs_map[k] = fmt.Sprintf("%v", v)
	}
	for k, v := range app.Metadata.ContainerArgs {
		cargs_map[k] = v
	}

	// Evaluate secrets in the build args
	for k, v := range cargs_map {
		val, err := app.secretEvalFunc(secretsAllowed, app.AppConfig.Security.DefaultSecretsProvider, v, false, nil)
		if err != nil {
			return nil, secretEvalError(app, "build arg", k, err)
		}
		cargs_map[k] = val
	}

	var devInferredEnv map[string]string
	if cfParsed != nil {
		// The Containerfile stage info is collected after the build args are
		// known: global ARGs (and their cargs overrides) expand in FROM values
		cfInfo := collectContainerfileInfo(cfParsed, cargs_map)
		if !app.IsDev {
			if err := checkProdDevStage(cfInfo, devStageName, containerFile); err != nil {
				return nil, err
			}
		} else if !devDisabled && (devSettings != nil || lifetime != types.CONTAINER_LIFETIME_COMMAND) {
			// Resolve unset dev settings from the Containerfile. Settings are
			// synthesized even when none were configured: the fast dev reload
			// flow is the default, resolveDevSettings falls back to the legacy
			// flow when it cannot infer the settings. Command lifetime apps
			// stay on the legacy flow unless dev_settings are configured, the
			// full image is used for running commands
			sourceExists := func(rel string) bool {
				_, statErr := sourceFS.Stat(rel)
				return statErr == nil
			}
			devSettings, devInferredEnv, err = resolveDevSettings(logger, devSettings, devStageName, devStageExplicit,
				cfInfo, cargs_map, containerFile, sourceExists)
			if err != nil {
				return nil, err
			}
		}
	} else if devSettings != nil {
		// Image based app, there is no Containerfile to infer from
		if devStageExplicit {
			return nil, fmt.Errorf("dev_settings dev_stage requires a Containerfile based app")
		}
		if devSettings.Dir == "" {
			return nil, fmt.Errorf("dev_settings dir must be set, it is the directory where the app source is mounted in the container")
		}
	}

	h := &ContainerHandler{
		Logger:          logger,
		app:             app,
		containerFile:   containerFile,
		image:           image,
		serverConfig:    serverConfig,
		port:            configPort,
		lifetime:        lifetime,
		scheme:          scheme,
		buildDir:        buildDir,
		sourceFS:        sourceFS,
		manager:         containerManager,
		isKubernetes:    isKubernetes,
		paramMap:        paramMap,
		containerConfig: containerConfig,
		closeCh:         make(chan struct{}),
		stateLock:       sync.RWMutex{},
		currentState:    ContainerStateUnknown,
		stripAppPath:    stripAppPath,
		cargs:           cargs_map,
		bindings:        bindings,
		devSettings:     devSettings,
		devInferredEnv:  devInferredEnv,
	}

	h.health = h.GetHealthUrl(health)

	excludeGlob := []string{}
	templateFiles, err := fs.Glob(sourceFS, "*.go.html")
	if err != nil {
		return nil, err
	}

	if len(templateFiles) != 0 { // a.UsesHtmlTemplate is set in initRouter, so it cannot be used here
		excludeGlob = app.codeConfig.Routing.ContainerExclude
	}
	h.excludeGlob = excludeGlob

	volumeInfo := make([]*container.VolumeInfo, 0, len(volumes))
	for _, vol := range volumes {
		volInfo, err := h.parseVolumeString(vol)
		if err != nil {
			return nil, fmt.Errorf("error parsing volume %s: %w", vol, err)
		}
		volumeInfo = append(volumeInfo, volInfo)
	}

	// The sqlite binding is backed by a persistent volume at its data
	// directory, created and reused across redeploys like any other named
	// volume. An app-declared volume (Containerfile VOLUME or
	// container.volumes) at the same target is replaced by the binding's
	// volume - two mounts for one target are rejected by the container
	// runtime, and the binding's named volume is the one litestream
	// replication is wired to
	volumeInfo = mergeSqliteVolumes(volumeInfo, sqliteBindingVolumes(bindings,
		strings.HasPrefix(string(app.Id), types.ID_PREFIX_APP_PROD)))

	if devSettings != nil {
		// Bind mount the app source at the dev dir; the image's copy of the
		// source (if any) is shadowed, so source changes do not require an
		// image rebuild
		// The path is resolved as the configured mounts are (see
		// validateVolumeSource): the unchanged check at container start
		// compares against the symlink free path
		devSource := canonicalBindSource(app.SourceUrl)
		devMounts := []*container.VolumeInfo{{
			SourcePath: devSource,
			TargetPath: devSettings.Dir,
		}}
		for _, mount := range devSettings.AdditionalMounts {
			volInfo, err := h.parseVolumeString(mount)
			if err != nil {
				return nil, fmt.Errorf("error parsing dev_settings mount %s: %w", mount, err)
			}
			devMounts = append(devMounts, volInfo)
		}

		// The dev mounts replace any configured volume with the same target
		// (e.g. a Containerfile VOLUME for the app dir); duplicate mounts for
		// one target are rejected by the container runtime
		devTargets := make(map[string]bool, len(devMounts))
		for _, m := range devMounts {
			devTargets[path.Clean(m.TargetPath)] = true
		}
		kept := volumeInfo[:0]
		for _, volInfo := range volumeInfo {
			if !devTargets[path.Clean(volInfo.TargetPath)] {
				kept = append(kept, volInfo)
			}
		}
		volumeInfo = append(kept, devMounts...)
		h.devMounts = devMounts
	}
	h.volumeInfo = volumeInfo

	if h.sidecars, err = h.parseSidecarConfigs(sidecarSpecs); err != nil {
		return nil, err
	}

	// The background checks are started last, an error return above would
	// otherwise leave them running with no handler to close them
	if containerConfig.IdleShutdownSecs > 0 &&
		(!app.IsDev || containerConfig.IdleShutdownDevApps) {
		// Start the idle shutdown check
		h.idleShutdownTicker = time.NewTicker(time.Duration(containerConfig.IdleShutdownSecs) * time.Second)
		go h.idleAppShutdown(context.Background())
	}
	if containerConfig.StatusCheckIntervalSecs > 0 && h.lifetime != types.CONTAINER_LIFETIME_COMMAND {
		// Start the health check goroutine
		h.healthCheckTicker = time.NewTicker(time.Duration(containerConfig.StatusCheckIntervalSecs) * time.Second)
		go h.healthChecker(context.Background())
	}

	return h, nil
}

const (
	VOL_PREFIX_SECRET = "cl_secret:"
)

func dedupVolumes(volumes []string) []string {
	seenStripped := map[string]bool{}
	for _, v := range volumes {
		if strings.HasPrefix(v, VOL_PREFIX_SECRET) {
			stripped := v[len(VOL_PREFIX_SECRET):]
			seenStripped[stripped] = true
		}
	}

	ret := []string{}
	seen := map[string]bool{}
	for _, v := range volumes {
		if seenStripped[v] {
			// skip the stripped string, keep only the unstripped version
			continue
		}
		if seen[v] {
			// already seen, skip
			continue
		}
		seen[v] = true
		ret = append(ret, v)
	}

	return ret
}

// containerStopTimeout bounds the container stop done by the background
// idle and health checks
const containerStopTimeout = 2 * time.Minute

func (h *ContainerHandler) idleAppShutdown(ctx context.Context) {
	defer func() {
		if r := recover(); r != nil {
			h.Error().Msgf("Recovered from panic in idle checker: %s", r)
		}
	}()

	defer h.Debug().Msgf("Idle checker stopped for app %s", h.app.Id)
	for {
		select {
		case <-h.closeCh:
			return
		case <-h.idleShutdownTicker.C:
		}

		h.stateLock.RLock()
		currentState := h.currentState
		versionHash := h.activeVersionHash
		h.stateLock.RUnlock()
		if currentState != ContainerStateRunning {
			continue
		}
		// A stop-first deploy holds this container stopped; its epoch
		// decides below whether a deploy began since this check, in which
		// case the container is the deploy's business (restarted by its
		// rollback, say), not an idle one to stop
		swapping, swapEpoch := h.swapState()
		if h.idlePaused.Load() || swapping {
			h.Trace().Msgf("Idle shutdown paused for app %s", h.app.Id)
			continue
		}
		idleTimeSecs := time.Now().Unix() - h.app.lastRequestTime.Load()
		if idleTimeSecs < int64(h.containerConfig.IdleShutdownSecs) {
			// Not idle
			h.Trace().Msgf("App %s not idle, last request %d seconds ago", h.app.Id, idleTimeSecs)
			continue
		}

		if h.proxyTracker != nil {
			sent, recv := h.proxyTracker.GetRollingTotals()
			totalBytes := sent + recv
			if totalBytes >= uint64(h.containerConfig.IdleBytesHighWatermark) {
				h.Trace().Msgf("App %s not idle, bytes sent %d, bytes received %d, total bytes %d at high watermark %d",
					h.app.Id, sent, recv, totalBytes, h.containerConfig.IdleBytesHighWatermark)
				continue
			}
			h.Info().Msgf("App %s idle, bytes sent %d, bytes received %d, total bytes %d below high watermark %d",
				h.app.Id, sent, recv, totalBytes, h.containerConfig.IdleBytesHighWatermark)
		}

		h.Debug().Msgf("Shutting down idle app %s after %d seconds", h.app.Id, idleTimeSecs)

		fullHash, err := h.getAppHash()
		if err != nil {
			h.Error().Err(err).Msgf("Error getting app hash for %s", h.app.Id)
			return
		}
		containerName := container.GenContainerName(h.app.Id, fullHash, h.manager.SupportsInPlaceUpdate())
		if h.staleInPlaceHandler(ctx, containerName, versionHash) {
			return
		}

		if h.app.notifyClose != nil {
			// Notify the server to close the app so that it gets reinitialized on next API call
			select {
			case h.app.notifyClose <- h.app:
			case <-h.closeCh:
				// Handler closed while waiting for the server to receive:
				// the instance is gone (a deploy replaced it, say) and the
				// container is no longer this checker's to stop
				return
			}
		}

		// Stop the containers only if no deploy began since the check above
		// (and none can begin before the stops are over): a deploy's
		// rollback may have had this very container, or its sidecars,
		// started again for the next instance, and the litestream sidecar
		// is the app's across versions, so a deploy which took the app
		// meanwhile owns them all
		stoppedContainer := false
		h.withoutSwap(swapEpoch, func() {
			h.stateLock.Lock()
			// Re-check right before the point of no return: idlePaused may
			// have been set after the fast-path check above while this
			// goroutine was doing the getAppHash/staleInPlaceHandler/
			// notifyClose work, so a PauseIdleShutdown landing in that
			// window would otherwise be silently missed and the container
			// stopped anyway
			if h.idlePaused.Load() {
				h.stateLock.Unlock()
				return
			}
			h.currentState = ContainerStateIdleShutdown

			// Bounded, stateLock is held: a hung stop would block the app
			stopCtx, stopCancel := context.WithTimeout(ctx, containerStopTimeout)
			if err := h.manager.StopContainer(stopCtx, containerName); err != nil {
				h.Error().Err(err).Msgf("Error stopping idle app %s", h.app.Id)
			}
			stopCancel()
			h.stateLock.Unlock()
			stoppedContainer = true

			// With the app stopped there are no more writes: stop the
			// replication sidecar after its final sync. It is restarted
			// with the app
			if err := h.stopLitestreamSidecar(ctx); err != nil {
				h.Error().Err(err).Msgf("Error stopping litestream sidecar for idle app %s", h.app.Id)
			}
			// App sidecars stop after the app (nothing is mid-request
			// against a vanishing companion); always_on sidecars keep running
			if err := h.stopIdleSidecars(ctx, versionHash); err != nil {
				h.Error().Err(err).Msgf("Error stopping sidecars for idle app %s", h.app.Id)
			}
		})
		if !stoppedContainer {
			h.Trace().Msgf("Idle shutdown paused for app %s, skipping container stop", h.app.Id)
			continue
		}
		return
	}
}

func (h *ContainerHandler) healthChecker(ctx context.Context) {
	defer func() {
		if r := recover(); r != nil {
			h.Error().Msgf("Recovered from panic in health checker: %s", r)
		}
	}()

	defer h.Debug().Msgf("Health checker stopped for app %s", h.app.Id)
	// wait for 1 minute to let the app start up
	startDelay := h.healthCheckStartDelay
	if startDelay <= 0 {
		startDelay = 60 * time.Second
	}
	select {
	case <-h.closeCh:
		return
	case <-time.After(startDelay):
	}
	h.Debug().Msgf("Health checker started for app %s", h.app.Id)
	for {
		select {
		case <-h.closeCh:
			return
		case <-h.healthCheckTicker.C:
		}

		h.stateLock.RLock()
		containerName := h.activeContainerName
		versionHash := h.activeVersionHash
		running := h.currentState == ContainerStateRunning && containerName != ""
		h.stateLock.RUnlock()
		if !running {
			h.Trace().Msgf("Health checker waiting for app %s to start", h.app.Id)
			continue
		}
		// A stop-first deploy of a newer version holds this container
		// stopped: a failure seen while (or since) a swap is in progress is
		// the deploy's doing, not the app's, and must not evict the app
		// (which would restart the previous version mid-deploy) or stop a
		// container the deploy's rollback has just restored
		swapping, swapEpoch := h.swapState()
		if swapping {
			h.Trace().Msgf("Health checker paused for app %s during a deploy", h.app.Id)
			continue
		}
		if h.staleInPlaceHandler(ctx, containerName, versionHash) {
			return
		}

		// The background probe leaves the handler's state alone: a failure
		// may be a deploy's doing (below) and the instance must keep
		// proxying to its container
		err := h.waitForHealth(h.containerConfig.StatusHealthAttempts, containerName, "", false)
		if err == nil {
			continue
		}
		if h.staleInPlaceHandler(ctx, containerName, versionHash) {
			return
		}
		if h.manager.SupportsInPlaceUpdate() {
			if !h.workloadScaledDown(ctx, containerName) {
				h.Info().Msgf("Leaving app %s running after background health failure; Kubernetes readiness controls traffic", h.app.Id)
				continue
			}
			// Scaled to zero outside this instance: another server replica's
			// idle shutdown, or a request that reused the workload in the
			// window before this server's own idle stop landed. Readiness
			// never brings a zero-replica workload back, so drop the instance;
			// the next request reinitializes it and starts the workload
			if h.markScaledDown() {
				h.sendNotifyClose()
			}
			return
		}

		// Stop the container only if no swap began since the probe started
		// (and none can begin before the stop is over): the container is
		// then down for a reason of its own, not stopped (or restored) by
		// a deploy
		stopped := h.withoutSwap(swapEpoch, func() {
			h.Info().Msgf("Health check failed for app %s: %s", h.app.Id, err)
			h.stateLock.Lock()
			defer h.stateLock.Unlock()
			h.currentState = ContainerStateHealthFailure
			stopCtx, stopCancel := context.WithTimeout(ctx, containerStopTimeout)
			defer stopCancel()
			if err := h.manager.StopContainer(stopCtx, containerName); err != nil {
				h.Error().Err(err).Msgf("Error stopping app %s after health failure", h.app.Id)
			}
		})
		if !stopped {
			h.Info().Msgf("Ignoring health check failure for app %s during a deploy: %s", h.app.Id, err)
			continue
		}

		// Notify the server to close the app so that it gets reinitialized on next API call
		h.sendNotifyClose()
		return
	}
}

// workloadScaledDown reports whether the manager reports the container's
// workload as deliberately scaled to zero. False when the manager cannot tell
// or the check fails: the caller then keeps its current behavior
func (h *ContainerHandler) workloadScaledDown(ctx context.Context, containerName container.ContainerName) bool {
	checker, ok := container.AsScaledDownChecker(h.manager)
	if !ok {
		return false
	}
	checkCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	scaledDown, err := checker.ContainerScaledDown(checkCtx, containerName)
	if err != nil {
		h.Warn().Err(err).Msgf("Could not check whether app %s workload is scaled down", h.app.Id)
		return false
	}
	return scaledDown
}

// markScaledDown moves a running instance whose workload was scaled to zero
// outside it out of the running state. Reports whether this call made the
// transition, so that only one of the health checker and the proxy error
// path closes the instance
func (h *ContainerHandler) markScaledDown() bool {
	h.stateLock.Lock()
	defer h.stateLock.Unlock()
	if h.currentState != ContainerStateRunning {
		return false
	}
	h.currentState = ContainerStateUnknown
	h.closedScaledDown.Store(true)
	h.Info().Msgf("App %s workload was scaled to zero outside this instance; closing it so the next request restarts it", h.app.Id)
	return true
}

// proxyDialFailed handles the proxy failing to connect to the running
// container. When the workload was scaled to zero outside this instance (see
// the health checker), the instance is closed right away, so the next request
// restarts the workload instead of failing until the next health check, and
// true is returned. Concurrent failures share one check
func (h *ContainerHandler) proxyDialFailed(ctx context.Context) bool {
	if _, ok := container.AsScaledDownChecker(h.manager); !ok {
		return false // Docker/Podman: the default 502
	}
	if h.closedScaledDown.Load() {
		// Already closed for this: requests which reached the instance
		// before the close get the 503 too
		return true
	}
	h.stateLock.RLock()
	containerName := h.activeContainerName
	running := h.currentState == ContainerStateRunning && containerName != ""
	h.stateLock.RUnlock()
	if !running || h.swapInProgress() {
		return false
	}
	// Shared by the waiting callers: not bound to the first caller's request
	scaledDown, _, _ := h.scaledDownCheck.Do(string(containerName), func() (any, error) {
		return h.workloadScaledDown(context.WithoutCancel(ctx), containerName), nil
	})
	if !scaledDown.(bool) {
		return false
	}
	if h.markScaledDown() {
		// Not on the request: the send waits for the server's close loop
		go h.sendNotifyClose()
	}
	return true
}

// containerProxyErrorHandler is the reverse proxy error handler for
// container.URL routes. A refused connection to a workload scaled to zero
// gets a 503 with Retry-After (browsers and WebSocket clients retry, and the
// retry restarts the app); everything else gets the default 502
func containerProxyErrorHandler(logger *types.Logger, h *ContainerHandler) func(http.ResponseWriter, *http.Request, error) {
	return func(w http.ResponseWriter, r *http.Request, err error) {
		if r.Context().Err() != nil {
			// The client went away, nobody reads the response
			logger.Debug().Err(err).Msgf("proxy request canceled for %s", r.URL.Path)
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		if isDialError(err) && h.proxyDialFailed(r.Context()) {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "The app is restarting, retry shortly", http.StatusServiceUnavailable)
			return
		}
		logger.Warn().Err(err).Msgf("proxy error for %s", r.URL.Path)
		w.WriteHeader(http.StatusBadGateway)
	}
}

// isDialError reports whether err is a failure to connect to the upstream:
// nothing reached the app
func isDialError(err error) bool {
	var opErr *net.OpError
	return errors.As(err, &opErr) && opErr.Op == "dial"
}

// sendNotifyClose asks the server to close this app instance (and, through
// the app update notification, every other replica's), so it is
// reinitialized on the next request. A no-op once the handler is closed: the
// instance is already gone, and a send then could close its replacement
func (h *ContainerHandler) sendNotifyClose() {
	if h.app.notifyClose == nil {
		return
	}
	select {
	case <-h.closeCh:
		return
	default:
	}
	select {
	case h.app.notifyClose <- h.app:
	case <-h.closeCh:
	}
}

func (h *ContainerHandler) staleInPlaceHandler(ctx context.Context, containerName container.ContainerName, versionHash string) bool {
	if !h.manager.SupportsInPlaceUpdate() {
		return false
	}
	if versionHash == "" {
		h.Info().Msgf("App %s has no active deployment version recorded; stopping stale background checker", h.app.Id)
		return true
	}
	vr, ok := container.AsVersionReporter(h.manager)
	if !ok {
		return false
	}
	currentHash, err := vr.CurrentVersionHash(ctx, containerName)
	if err != nil {
		h.Debug().Err(err).Msgf("Could not check current version for app %s; keeping background checker active", h.app.Id)
		return false
	}
	if currentHash == "" || currentHash == container.TrimLabelValue(versionHash) {
		return false
	}
	h.Info().Msgf("App %s is managed by a newer deployment version; stopping stale background checker", h.app.Id)
	return true
}

func extractVolumes(node *parser.Node) []string {
	ret := []string{}
	for node.Next != nil {
		node = node.Next
		ret = append(ret, types.StripQuotes(node.Value))
	}
	return ret
}

func (h *ContainerHandler) GetProxyUrl() string {
	return fmt.Sprintf("%s://%s", h.scheme, h.hostNamePort)
}

func (h *ContainerHandler) GetHealthUrl(appHealthUrl string) string {
	healthUrl := h.containerConfig.HealthUrl
	if appHealthUrl != "" && appHealthUrl != "/" {
		// Health check URL is specified in the app code, use that
		healthUrl = appHealthUrl
	}

	if healthUrl == "" {
		healthUrl = "/"
	} else if healthUrl[0] != '/' {
		healthUrl = "/" + healthUrl
	}
	return healthUrl
}

func getMapHash(input map[string]string) (string, error) {
	keys := []string{}
	for k := range input {
		keys = append(keys, k)
	}
	slices.Sort(keys) // Sort the keys to ensure consistent hash

	hashBuilder := strings.Builder{}
	for _, paramName := range keys {
		paramVal := input[paramName]
		// Default to string
		hashBuilder.WriteString(paramName)
		hashBuilder.WriteByte(0)
		hashBuilder.WriteString(paramVal)
		hashBuilder.WriteByte(0)
	}

	sha := sha256.New()
	if _, err := sha.Write([]byte(hashBuilder.String())); err != nil {
		return "", err
	}
	return hex.EncodeToString(sha.Sum(nil)), nil
}

func getValuesHash(input ...string) (string, error) {
	hashBuilder := strings.Builder{}
	for _, v := range input {
		hashBuilder.WriteString(v)
		hashBuilder.WriteByte(0)
	}

	sha := sha256.New()
	if _, err := sha.Write([]byte(hashBuilder.String())); err != nil {
		return "", err
	}
	return hex.EncodeToString(sha.Sum(nil)), nil
}

func getSliceHash(input []string) (string, error) {
	slices.Sort(input) // Sort the keys to ensure consistent hash

	hashBuilder := strings.Builder{}
	for _, v := range input {
		hashBuilder.WriteString(v)
		hashBuilder.WriteByte(0)
	}

	sha := sha256.New()
	if _, err := sha.Write([]byte(hashBuilder.String())); err != nil {
		return "", err
	}
	return hex.EncodeToString(sha.Sum(nil)), nil
}

func (h *ContainerHandler) getEnvMap() (map[string]string, error) {
	ret := make(map[string]string)
	for paramName, paramVal := range h.paramMap {
		ret[paramName] = paramVal
	}

	pathValue := h.app.Path
	if pathValue == "/" {
		pathValue = ""
	}
	ret["CL_APP_PATH"] = pathValue

	// Add the port number to use into the env
	// Using PORT instead of CL_PORT since that seems to be the most common convention across apps
	ret["PORT"] = strconv.FormatInt(int64(h.port), 10)

	ret["CL_APP_URL"] = types.GetAppUrl(h.app.AppPathDomain(), h.app.serverConfig)

	// Add the binding environment variables to the env map
	bindingEnv, err := h.getBindingEnv()
	if err != nil {
		return nil, err
	}
	for k, v := range bindingEnv {
		ret[k] = v
	}
	return ret, nil
}

func (h *ContainerHandler) getEnvMapAndHash() (map[string]string, string, error) {
	envMap, err := h.getEnvMap()
	if err != nil {
		return nil, "", err
	}
	envMapHash, err := getMapHash(envMap)
	if err != nil {
		return nil, "", err
	}
	return envMap, envMapHash, nil
}

func (h *ContainerHandler) createSpecFiles() ([]string, error) {
	// Create the spec files if they are not already present
	created := []string{}
	for name, data := range *h.app.Metadata.SpecFiles {
		diskFile := path.Join(h.app.SourceUrl, name)
		_, err := os.Stat(diskFile)
		if err != nil {
			if err = os.WriteFile(diskFile, []byte(data), 0644); err != nil {
				return nil, fmt.Errorf("error writing spec file %s: %w", diskFile, err)
			}
			created = append(created, diskFile)
		}
	}

	return created, nil
}

func (h *ContainerHandler) createVolumes(ctx context.Context) error {
	volumes := append([]*container.VolumeInfo{}, h.volumeInfo...)
	for _, sc := range h.sidecars {
		volumes = append(volumes, sc.volumes...)
	}
	created := map[container.VolumeName]bool{}
	for _, volInfo := range volumes {
		if volInfo.VolumeName == "" {
			// bind mount
			continue
		}
		dir := volInfo.VolumeName
		if dir == container.UNNAMED_VOLUME {
			// unnamed volume, use the path for generating the volume name
			dir = volInfo.TargetPath
		}

		genVolumeName := container.GenVolumeName(h.app.Id, dir)
		if created[genVolumeName] {
			continue
		}
		created[genVolumeName] = true
		h.Info().Msgf("Applying volume %s for app %s dir %s", genVolumeName, h.app.Id, dir)
		if h.manager.VolumeExists(ctx, genVolumeName) {
			h.Warn().Msgf("Reusing existing volume %s for app %s dir %s; previous data will be mounted", genVolumeName, h.app.Id, dir)
		} else {
			err := h.manager.VolumeCreate(ctx, genVolumeName, volInfo.Size)
			if err != nil {
				return fmt.Errorf("error creating volume %s: %w", genVolumeName, err)
			}
			// A fresh docker volume mount dir is root-owned; sqlite binding
			// volumes must be writable by the app image's (possibly non-root)
			// user. Kubernetes handles this with a pod init container instead
			if permsImage := h.sqlitePermsImage(); volInfo.InitPerms && permsImage != "" {
				if initializer, ok := container.AsVolumeInitializer(h.manager); ok {
					if err := initializer.InitVolumePermissions(ctx, permsImage, genVolumeName, volInfo.TargetPath); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

// sqliteBindingServiceConfig returns the binding's service config for the
// app's environment: staged (and dev/preview) apps use the linked staging
// service's config when one is set, so e.g. a staging litestream config
// replicates staged data to its own location.
func sqliteBindingServiceConfig(binding *types.Binding, useProdAccount bool) map[string]string {
	if !useProdAccount && binding.StagingServiceConfig != nil {
		return binding.StagingServiceConfig
	}
	return binding.ServiceConfig
}

// sqliteBindingAccountDir returns the mount directory recorded in the sqlite
// binding's account (resolved from the binding's "path" config at create
// time), falling back to the default for older accounts.
func sqliteBindingAccountDir(binding *types.Binding, useProdAccount bool) string {
	account := binding.StagedMetadata.Account
	if useProdAccount {
		account = binding.Metadata.Account
	}
	if dir := account["dir"]; dir != "" {
		return dir
	}
	return bindings.SqliteDefaultDir
}

// canonicalBindSource resolves the symlinks in an absolute bind mount source
// generated by the server. A path which cannot be resolved is returned as is
func canonicalBindSource(src string) string {
	if !filepath.IsAbs(src) {
		return src
	}
	resolved, err := system.ResolveExistingPath(src)
	if err != nil {
		return src
	}
	return resolved
}

// CleanBuildDir validates the build_dir config value and returns it as a local
// path relative to the app source root. An empty value, "." and "/" all mean
// the source root and are returned as "". A leading slash is accepted (the
// source root is the root for build_dir), path traversal is not
func CleanBuildDir(buildDir string) (string, error) {
	if strings.ContainsRune(buildDir, 0) {
		return "", fmt.Errorf("invalid build_dir: path cannot contain NUL bytes")
	}
	trimmed := strings.TrimLeft(strings.ReplaceAll(buildDir, "\\", "/"), "/")
	if trimmed == "" {
		return "", nil
	}
	// Checked before the "." shortcut below, so that values like "a/.." or
	// "C:/.." are rejected instead of collapsing to the source root
	if slices.Contains(strings.Split(trimmed, "/"), "..") {
		return "", fmt.Errorf("invalid build_dir %q, it has to be a directory within the app source: path must not contain parent directory elements", buildDir)
	}
	if path.Clean(trimmed) == "." {
		return "", nil
	}
	localPath, err := system.CleanRelativeLocalPath(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid build_dir %q, it has to be a directory within the app source: %w", buildDir, err)
	}
	return localPath, nil
}

// resolveBuildDir returns the image build context directory for the given
// source root. Symlinks are resolved and the build context (and the container
// file as seen from it) has to stay within the source root, so that a build
// cannot read host files outside the app source
func (h *ContainerHandler) resolveBuildDir(sourceRoot string) (string, error) {
	relBuildDir, err := CleanBuildDir(h.buildDir)
	if err != nil {
		return "", err
	}
	if sourceRoot == "" {
		return "", fmt.Errorf("source dir is not set, cannot resolve build_dir")
	}
	absRoot, err := filepath.Abs(sourceRoot)
	if err != nil {
		return "", fmt.Errorf("error resolving source dir %s: %w", sourceRoot, err)
	}
	resolvedRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return "", fmt.Errorf("error resolving source dir %s: %w", sourceRoot, err)
	}
	if relBuildDir == "" {
		if err := h.checkContainerFileInSource(resolvedRoot, resolvedRoot); err != nil {
			return "", err
		}
		return resolvedRoot, nil
	}

	resolvedBuildDir, err := filepath.EvalSymlinks(filepath.Join(resolvedRoot, relBuildDir))
	if err != nil {
		return "", fmt.Errorf("error resolving build_dir %s: %w", h.buildDir, err)
	}
	inside, err := system.PathWithinDir(resolvedRoot, resolvedBuildDir)
	if err != nil {
		return "", fmt.Errorf("error checking build_dir %s: %w", h.buildDir, err)
	}
	if !inside {
		return "", fmt.Errorf("build_dir %s is not within the app source directory", h.buildDir)
	}
	info, err := os.Stat(resolvedBuildDir)
	if err != nil {
		return "", fmt.Errorf("error reading build_dir %s: %w", h.buildDir, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("build_dir %s is not a directory", h.buildDir)
	}
	if err := h.checkContainerFileInSource(resolvedRoot, resolvedBuildDir); err != nil {
		return "", err
	}
	return resolvedBuildDir, nil
}

// checkContainerFileInSource verifies that the container file, which the build
// command reads relative to the build dir, does not resolve to a file outside
// the source root. A missing file is left for the build to report
func (h *ContainerHandler) checkContainerFileInSource(resolvedRoot, resolvedBuildDir string) error {
	if h.image != "" || h.containerFile == "" {
		return nil
	}
	relFile, err := system.CleanRelativeLocalPath(h.containerFile)
	if err != nil {
		return fmt.Errorf("invalid container file %s: %w", h.containerFile, err)
	}
	if filepath.ToSlash(relFile) != h.containerFile {
		// The build command is passed h.containerFile, the path checked here
		// has to be the same one
		return fmt.Errorf("invalid container file %s: path is not normalized", h.containerFile)
	}
	resolvedFile, err := filepath.EvalSymlinks(filepath.Join(resolvedBuildDir, relFile))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("error resolving container file %s: %w", h.containerFile, err)
	}
	inside, err := system.PathWithinDir(resolvedRoot, resolvedFile)
	if err != nil {
		return fmt.Errorf("error checking container file %s: %w", h.containerFile, err)
	}
	if !inside {
		return fmt.Errorf("container file %s is not within the app source directory", h.containerFile)
	}
	return nil
}

func parseBindPaths(vol string) (string, string, bool) {
	vol, readOnly := strings.CutSuffix(vol, ":ro")
	p1, p2, ok := strings.Cut(vol, ":")
	if ok {
		return p1, p2, readOnly
	}
	return "", p1, readOnly
}

func (h *ContainerHandler) validateVolumeSource(src string, sourceRelative bool) (string, error) {
	expanded := os.ExpandEnv(src)
	if !filepath.IsAbs(expanded) {
		localPath, err := system.CleanRelativeLocalPath(expanded)
		if err != nil {
			return "", err
		}
		if sourceRelative {
			return localPath, nil
		}
		return "." + string(filepath.Separator) + localPath, nil
	}

	sourcePath, err := system.CleanAbsolutePath(expanded)
	if err != nil {
		return "", err
	}
	// Resolve symlinks even when the leaf does not exist yet, so that the
	// check below is done on the path the container runtime will mount
	sourcePath, err = system.ResolveExistingPath(sourcePath)
	if err != nil {
		return "", err
	}

	// The app run directory is not an allowed source: the server writes
	// generated files (rendered secrets, litestream config) there and mounts
	// them by path, so a container must not be able to write to it
	allowedRoots := []string{}
	allowedRoots = append(allowedRoots, h.serverConfig.Security.AllowedMounts...)
	if h.app.SourceUrl != "" && h.app.SourceUrl != types.NO_SOURCE && !system.IsGit(h.app.SourceUrl) {
		allowedRoots = append(allowedRoots, h.app.SourceUrl)
	}

	for _, root := range allowedRoots {
		cleanRoot, err := system.CleanAbsolutePath(os.ExpandEnv(root))
		if err != nil {
			return "", fmt.Errorf("invalid allowed mount path %s: %w", root, err)
		}
		cleanRoot, err = system.ResolveExistingPath(cleanRoot)
		if err != nil {
			return "", fmt.Errorf("invalid allowed mount path %s: %w", root, err)
		}
		inside, err := system.PathWithinDir(cleanRoot, sourcePath)
		if err != nil {
			return "", err
		}
		if inside {
			return sourcePath, nil
		}
	}
	return "", fmt.Errorf("source path %s is not within an allowed mount directory", sourcePath)
}

func (h *ContainerHandler) parseVolumeString(vol string) (*container.VolumeInfo, error) {
	vol, hasSecretPrefix := strings.CutPrefix(vol, VOL_PREFIX_SECRET)
	if hasSecretPrefix {
		// Secret passed through bind mount
		src, dst, readOnly := parseBindPaths(vol)
		if src == "" || dst == "" {
			return nil, fmt.Errorf("expected bind mount (source:target) for cl_secret volume %s", vol)
		}
		sourcePath, err := h.validateVolumeSource(src, true)
		if err != nil {
			return nil, fmt.Errorf("secret volume source %s is not allowed: %w", src, err)
		}
		return &container.VolumeInfo{
			IsSecret:   hasSecretPrefix,
			VolumeName: "",
			SourcePath: sourcePath,
			TargetPath: dst,
			ReadOnly:   readOnly,
		}, nil
	}

	src, dst, readOnly := parseBindPaths(vol)
	expandedSrc := os.ExpandEnv(src)
	if filepath.IsAbs(expandedSrc) || strings.HasPrefix(expandedSrc, "./") || strings.HasPrefix(expandedSrc, "../") {
		// Bind mount
		sourcePath, err := h.validateVolumeSource(src, false)
		if err != nil {
			return nil, fmt.Errorf("bind volume source %s is not allowed: %w", src, err)
		}
		return &container.VolumeInfo{
			VolumeName: "",
			SourcePath: sourcePath,
			TargetPath: dst,
			ReadOnly:   readOnly,
		}, nil
	}

	if src != "" {
		// Named volume
		return &container.VolumeInfo{
			VolumeName: src,
			SourcePath: "",
			TargetPath: dst,
			ReadOnly:   readOnly,
		}, nil

	} else {
		// Unnamed volume
		return &container.VolumeInfo{
			VolumeName: container.UNNAMED_VOLUME,
			SourcePath: "",
			TargetPath: dst,
			ReadOnly:   readOnly,
		}, nil
	}
}

func (h *ContainerHandler) DevReload(ctx context.Context, dryRun bool) error {
	devCM, ok := h.manager.(container.DevContainerManager)
	if !ok {
		return fmt.Errorf("container manager does not support dev operations")
	}
	var err error

	if dryRun {
		// The image could be rebuild in case of a dry run, without touching the container.
		// But a temp image id will have to be used to avoid conflict with the existing image.
		// Dryrun is a no-op for now for containers
		return nil
	}

	if strings.HasPrefix(h.serverConfig.Builder.Mode, "delegate:") {
		return fmt.Errorf("delegated builds are not supported in dev mode")
	}
	if h.serverConfig.Registry.URL != "" {
		return fmt.Errorf("remote registry is not supported in dev mode")
	}

	if h.devSettings != nil {
		// Fast reload flow: image is built once, source is mounted, a source
		// change restarts the container instead of rebuilding the image
		return h.devReloadFast(ctx, devCM)
	}

	h.envMap, h.envMapHash, err = h.getEnvMapAndHash()
	if err != nil {
		return fmt.Errorf("error getting env map hash: %w", err)
	}

	h.GenImageName = container.ImageName(h.image)
	if h.GenImageName == "" {
		h.GenImageName = container.GenImageName(h.app.Id, "")
	}
	containerName := container.GenContainerName(h.app.Id, "", h.manager.SupportsInPlaceUpdate())

	_, running, err := devCM.GetContainerState(ctx, containerName, "")
	if err != nil {
		return fmt.Errorf("error checking container status: %w", err)
	}

	if running {
		err := h.manager.StopContainer(ctx, containerName)
		if err != nil {
			return fmt.Errorf("error stopping container: %w", err)
		}
	}

	if h.image == "" {
		// Using a container file, rebuild the image
		_ = devCM.RemoveImage(ctx, h.GenImageName)

		_, err := h.createSpecFiles()
		if err != nil {
			return err
		}
		buildDir, err := h.resolveBuildDir(h.app.SourceUrl)
		if err != nil {
			return err
		}
		err = h.manager.BuildImage(ctx, h.GenImageName, buildDir, h.containerFile, h.cargs)
		if err != nil {
			return err
		}
		// Don't remove the spec files, it is good if they are checked into the source repo
		// Makes the app independent of changes in the spec files
	}

	_ = devCM.RemoveContainer(ctx, containerName)

	if err = h.createVolumes(ctx); err != nil {
		// Create named volumes for the container
		return err
	}

	h.stateLock.Lock()
	defer h.stateLock.Unlock()

	if h.lifetime == types.CONTAINER_LIFETIME_COMMAND {
		// Command lifetime, service is not started, commands will be run with the image
		return nil
	}
	if err = h.ensureSidecars(ctx, "", h.app.SourceUrl, containerName, true); err != nil {
		return err
	}
	err = devCM.RunContainer(ctx, h.app.AppEntry, h.app.SourceUrl, containerName,
		h.GenImageName, h.port, h.withSidecarAddrEnv(h.envMap, ""), h.volumeInfo, h.app.Metadata.ContainerOptions, h.paramMap, "", h.IsImageSpec(), nil)
	if err != nil {
		return fmt.Errorf("error running container: %w", err)
	}

	hostNamePort, running, err := devCM.GetContainerState(ctx, containerName, "")
	if err != nil {
		return fmt.Errorf("error getting running containers: %w", err)
	}
	if hostNamePort == "" || !running {
		logs, _ := devCM.GetContainerLogs(ctx, containerName, h.containerConfig.LogLinesToShow)
		return fmt.Errorf("container %s not running. Logs\n %s", containerName, logs)
	}
	h.currentState = ContainerStateRunning
	h.activeContainerName = containerName
	h.hostNamePort = hostNamePort

	if h.health != "" {
		err = h.WaitForHealth(h.containerConfig.HealthAttemptsAfterStartup, containerName, "")
		if err != nil {
			logs, _ := h.manager.GetContainerLogs(ctx, containerName, h.containerConfig.LogLinesToShow)
			return fmt.Errorf("error waiting for health: %w. Logs\n %s", err, logs)
		}
	}

	return nil
}

// devReloadFast is the dev_settings based dev reload flow. The dev image is
// built only when its identity hash (Containerfile, cargs, build target, env
// files) changes; the app source is bind mounted into the container, so a
// source change restarts the existing container instead of rebuilding.
func (h *ContainerHandler) devReloadFast(ctx context.Context, devCM container.DevContainerManager) error {
	var err error
	if h.image == "" {
		// Spec files must be on disk for the image build and at runtime (the
		// dev command runs spec scripts from the bind-mounted source). Done
		// on every reload, not just when building: removing them from the
		// source dir (e.g. a git clean) changes no hash since sourceFS serves
		// the metadata copy, so the reuse paths below would otherwise restart
		// a container whose mounted source lacks its startup script
		if _, err := h.createSpecFiles(); err != nil {
			return err
		}
	}
	h.envMap, h.envMapHash, err = h.getEnvMapAndHash()
	if err != nil {
		return fmt.Errorf("error getting env map hash: %w", err)
	}
	if len(h.devInferredEnv) > 0 {
		// The dev command was inferred from the final stage's entry command;
		// the final stage ENV values it depends on are not present in the
		// built dev image. App configured env wins on conflict
		merged := make(map[string]string, len(h.envMap)+len(h.devInferredEnv))
		for k, v := range h.devInferredEnv {
			merged[k] = v
		}
		for k, v := range h.envMap {
			merged[k] = v
		}
		h.envMap = merged
		if h.envMapHash, err = getMapHash(merged); err != nil {
			return fmt.Errorf("error getting env map hash: %w", err)
		}
	}

	imageHash, err := h.devImageHash()
	if err != nil {
		return fmt.Errorf("error computing dev image hash: %w", err)
	}
	if h.image != "" {
		h.GenImageName = container.ImageName(h.image)
	} else {
		h.GenImageName = container.GenImageName(h.app.Id, "dev-"+imageHash)
	}
	runHash, err := h.devRunHash(imageHash)
	if err != nil {
		return fmt.Errorf("error computing dev run hash: %w", err)
	}
	containerName := container.GenContainerName(h.app.Id, "", h.manager.SupportsInPlaceUpdate())

	exists, matches, hostPort, running, err := devCM.GetDevContainerInfo(ctx, containerName, runHash)
	if err != nil {
		return fmt.Errorf("error checking dev container: %w", err)
	}

	if matches && h.devSettings.Reload != types.DEV_RELOAD_RECREATE {
		// Sidecars are (re)started and ready before the app container; app
		// image sidecars restart on a source change like the app does
		if err := h.ensureSidecars(ctx, "", h.app.SourceUrl, containerName, running); err != nil {
			return err
		}
		if running && h.devSettings.Reload == types.DEV_RELOAD_NONE {
			// The app handles source changes itself (framework hot reload),
			// just refresh the handler state
			return h.finishDevContainerStart(ctx, devCM, containerName, hostPort, true, false)
		}

		// Restart the existing container with no stop grace period (also starts
		// a stopped container, e.g. after idle shutdown or server restart).
		restartErr := devCM.RestartDevContainer(ctx, containerName)
		if restartErr == nil {
			return h.finishDevContainerStart(ctx, devCM, containerName, hostPort, true, true)
		}
		// Restart failed (e.g. image removed manually), fall back to recreate
		h.Warn().Err(restartErr).Msgf("Error restarting dev container %s, recreating", containerName)
	}

	// (Re)create the container, building the image only if it is missing
	if h.image == "" {
		imageExists, err := devCM.ImageExists(ctx, h.GenImageName)
		if err != nil {
			return fmt.Errorf("error checking image: %w", err)
		}
		if !imageExists {
			buildDir, err := h.resolveBuildDir(h.app.SourceUrl)
			if err != nil {
				return err
			}
			if err := devCM.BuildImageTarget(ctx, h.GenImageName, buildDir, h.containerFile, h.cargs, h.devSettings.Target); err != nil {
				return err
			}
		}
	}

	if exists {
		// Force removal avoids the container runtime's graceful-stop timeout on
		// recreate and on runtime configuration changes.
		if err := devCM.RemoveContainer(ctx, containerName); err != nil {
			return fmt.Errorf("error removing dev container: %w", err)
		}
	}

	if h.image == "" {
		// Images built for previous image hashes are never used again; remove
		// them (best effort) now that no container of this app references them
		if err := devCM.RemoveSupersededImages(ctx, h.GenImageName); err != nil {
			h.Warn().Err(err).Msg("Error removing superseded dev images")
		}
	}

	if err = h.createVolumes(ctx); err != nil {
		return err
	}

	if h.lifetime == types.CONTAINER_LIFETIME_COMMAND {
		// Command lifetime, service is not started, commands will be run with the image
		return nil
	}

	if err = h.ensureSidecars(ctx, "", h.app.SourceUrl, containerName, false); err != nil {
		return err
	}
	err = devCM.RunDevContainer(ctx, h.app.AppEntry, h.app.SourceUrl, containerName,
		h.GenImageName, h.port, h.withSidecarAddrEnv(h.envMap, ""), h.volumeInfo, h.app.Metadata.ContainerOptions, h.paramMap,
		container.DevRunOptions{RunHash: runHash, WorkDir: h.devSettings.Dir, Command: h.devSettings.Command})
	if err != nil {
		return h.devInferredHint(fmt.Errorf("error running container: %w", err))
	}

	return h.finishDevContainerStart(ctx, devCM, containerName, "", false, true)
}

// devInferredHint annotates dev container failures with the auto-inference
// escape hatches when the dev command was inferred from the Containerfile.
func (h *ContainerHandler) devInferredHint(err error) error {
	if err == nil || h.devSettings == nil || !h.devSettings.Inferred {
		return err
	}
	return fmt.Errorf("%w\n(the dev mode command %q was auto-inferred from %s; if it is wrong, add a \"dev\" stage "+
		"to the container file with the dev run command as its CMD, set dev_settings command explicitly, or opt out "+
		"of fast dev reload with dev_settings {\"disable\": True})",
		err, h.devSettings.Command, h.containerFile)
}

// finishDevContainerStart updates the handler state from the running dev
// container and optionally waits for the health check to pass.
func (h *ContainerHandler) finishDevContainerStart(ctx context.Context, devCM container.DevContainerManager,
	containerName container.ContainerName, hostNamePort string, running, waitHealth bool) error {
	h.stateLock.Lock()
	defer h.stateLock.Unlock()

	if hostNamePort == "" || !running {
		var err error
		hostNamePort, running, err = devCM.GetContainerState(ctx, containerName, "")
		if err != nil {
			return fmt.Errorf("error getting running containers: %w", err)
		}
	}
	if hostNamePort == "" || !running {
		logs, _ := devCM.GetContainerLogs(ctx, containerName, h.containerConfig.LogLinesToShow)
		return h.devInferredHint(fmt.Errorf("container %s not running. Logs\n %s", containerName, logs))
	}
	h.currentState = ContainerStateRunning
	h.activeContainerName = containerName
	h.hostNamePort = hostNamePort

	if waitHealth && h.health != "" {
		err := h.WaitForHealth(h.containerConfig.HealthAttemptsAfterStartup, containerName, "")
		if err != nil {
			logs, _ := h.manager.GetContainerLogs(ctx, containerName, h.containerConfig.LogLinesToShow)
			return h.devInferredHint(fmt.Errorf("error waiting for health: %w. Logs\n %s", err, logs))
		}
	}

	return nil
}

// devImageHash identifies the dev image contents: the Containerfile, build
// args, build target/dir and the declared environment files (dependency
// manifests like pom.xml). App source content is deliberately excluded, a
// source change must not trigger an image rebuild.
func (h *ContainerHandler) devImageHash() (string, error) {
	if h.image != "" {
		return getValuesHash(h.image)
	}
	data, err := h.sourceFS.ReadFile(h.containerFile)
	if err != nil {
		return "", fmt.Errorf("error reading container file %s: %w", h.containerFile, err)
	}
	cargHash, err := getMapHash(h.cargs)
	if err != nil {
		return "", fmt.Errorf("error getting carg hash: %w", err)
	}
	parts := []string{string(data), cargHash, h.devSettings.Target, h.buildDir}
	for _, envFile := range h.devSettings.EnvFiles {
		fdata, err := h.sourceFS.ReadFile(envFile)
		if err != nil {
			// Missing files are folded in by name so that adding the file
			// later changes the hash and triggers a rebuild
			parts = append(parts, envFile+":absent")
		} else {
			parts = append(parts, envFile+":"+string(fdata))
		}
	}
	return getValuesHash(parts...)
}

// devRunHash identifies the full runtime config of the dev container. When
// unchanged, the running container is reused (restarted or left alone).
func (h *ContainerHandler) devRunHash(imageHash string) (string, error) {
	coptHash, err := getMapHash(h.app.Metadata.ContainerOptions)
	if err != nil {
		return "", fmt.Errorf("error getting copt hash: %w", err)
	}
	mounts := make([]string, 0, len(h.volumeInfo))
	for _, volInfo := range h.volumeInfo {
		mounts = append(mounts, fmt.Sprintf("%+v", *volInfo))
	}
	mountsHash, err := getSliceHash(mounts)
	if err != nil {
		return "", fmt.Errorf("error getting mounts hash: %w", err)
	}
	sidecarsHash, err := h.sidecarsHash(h.envMap)
	if err != nil {
		return "", fmt.Errorf("error getting sidecars hash: %w", err)
	}
	return getValuesHash(imageHash, h.envMapHash, coptHash, mountsHash,
		h.devSettings.Command, h.devSettings.Dir, strconv.Itoa(int(h.port)), h.lifetime, sidecarsHash)
}

// healthRetryBudget returns how long the original exponential-backoff health
// loop would wait between attempts. Fast dev polling uses this as a deadline,
// retaining the same startup tolerance while checking readiness more often.
func healthRetryBudget(attempts int, maxSleepMillis float64) time.Duration {
	sleepMillis := 50.0
	totalMillis := 0.0
	for attempt := 1; attempt < attempts; attempt++ {
		sleepMillis = math.Min(sleepMillis*2, maxSleepMillis)
		totalMillis += sleepMillis
	}
	return time.Duration(totalMillis) * time.Millisecond
}

func (h *ContainerHandler) WaitForHealth(attempts int, containerName container.ContainerName, expectHash string) error {
	return h.waitForHealth(attempts, containerName, expectHash, true)
}

// waitForHealth is WaitForHealth with the state update optional: the deploy
// waits record the container's state and address on the handler, the
// background status check (whose result may be discarded) does not
func (h *ContainerHandler) waitForHealth(attempts int, containerName container.ContainerName, expectHash string, updateState bool) error {
	if attempts <= 0 {
		return fmt.Errorf("health check did not complete")
	}
	client := &http.Client{
		Timeout: time.Duration(h.containerConfig.HealthTimeoutSecs) * time.Second,
	}

	var err error
	var resp *http.Response
	var hostNamePort string
	var running bool
	sleepMillis := 50
	maxSleepMillis := 2000.0
	var retryDeadline time.Time
	if h.devSettings != nil {
		// Fast dev reload: keep polling frequent so a ready container is
		// detected promptly instead of sleeping out a backoff step. Retain the
		// original backoff's overall startup tolerance for slower commands.
		maxSleepMillis = 250
		retryDeadline = time.Now().Add(healthRetryBudget(attempts, 2000))
	}
	sleepBeforeRetry := func(attempt int, retryErr error) bool {
		if attempt >= attempts && (retryDeadline.IsZero() || !time.Now().Before(retryDeadline)) {
			return false
		}
		sleepMillis *= 2
		sleepMillis = int(math.Min(float64(sleepMillis), maxSleepMillis))
		sleepTime := time.Duration(sleepMillis) * time.Millisecond
		if !retryDeadline.IsZero() && attempt >= attempts {
			remaining := time.Until(retryDeadline)
			if remaining <= 0 {
				return false
			}
			if sleepTime > remaining {
				sleepTime = remaining
			}
		}
		h.Debug().Msgf("Sleeping for %s, attempt %d, err %v", sleepTime, attempt, retryErr)
		time.Sleep(sleepTime)
		return true
	}

	attempt := 1
	for {
		hostNamePort, running, err = h.manager.GetContainerState(context.Background(), containerName, expectHash)
		if err != nil {
			return fmt.Errorf("error getting running containers: %w", err)
		}
		if updateState {
			if running {
				h.currentState = ContainerStateRunning
				h.hostNamePort = hostNamePort
			} else {
				h.currentState = ContainerStateUnknown
				h.hostNamePort = ""
			}
		}

		if !running {
			// Command managed containers run without a restart policy; once
			// exited they never become healthy, so retrying just burns the
			// remaining attempt budget (up to minutes for deploy waits)
			if checker, ok := container.AsContainerExitChecker(h.manager); ok {
				exited, status, exitErr := checker.ContainerExited(context.Background(), containerName)
				if exitErr == nil && exited {
					h.Error().Msgf("Health check aborted for app %s: container %s exited (%s)", h.app.Id, containerName, status)
					return fmt.Errorf("container %s exited (%s)", containerName, status)
				}
			}
		}

		var proxyUrl *url.URL
		proxyUrl, err = url.Parse(h.GetProxyUrl())
		if err != nil || !running || proxyUrl.Host == "" {
			if err == nil {
				err = fmt.Errorf("could not find container proxy url")
			}
			if !sleepBeforeRetry(attempt, err) {
				break
			}
			attempt++
			continue
		}
		if !h.stripAppPath {
			// Apps like Streamlit require the app path to be present
			proxyUrl = proxyUrl.JoinPath(h.app.Path)
		}

		statusCode := "N/A"
		var healthy bool
		if h.mcpHealthPath != "" {
			healthy, statusCode, err = mcpHealthProbe(client, proxyUrl.JoinPath(h.mcpHealthPath).String())
		} else {
			proxyUrl = proxyUrl.JoinPath(h.health)
			resp, err = client.Get(proxyUrl.String())
			if err == nil {
				healthy = resp.StatusCode == http.StatusOK
				statusCode = strconv.Itoa(resp.StatusCode)
			}
		}
		if err == nil {
			if healthy {
				if resp != nil {
					resp.Body.Close() //nolint:errcheck
				}
				return nil
			}
			err = fmt.Errorf("health check returned status %s", statusCode)
		}

		if resp != nil {
			resp.Body.Close() //nolint:errcheck
		}

		h.Debug().Msgf("Attempt %d failed on %s : status %s err %v", attempt, proxyUrl, statusCode, err)
		if !sleepBeforeRetry(attempt, err) {
			break
		}
		attempt++
	}

	if err == nil {
		err = fmt.Errorf("health check did not complete")
	}
	h.Error().Msgf("Health check failed for app %s after %d attempts: %v", h.app.Id, attempt, err)
	return err
}

func (h *ContainerHandler) getAppHash() (string, error) {
	if h.app.IsDev {
		return "", nil
	}

	sourceHash, err := h.sourceFS.FileHash(h.excludeGlob)
	if err != nil {
		return "", fmt.Errorf("error getting file hash: %w", err)
	}

	coptHash, err := getMapHash(h.app.Metadata.ContainerOptions)
	if err != nil {
		return "", fmt.Errorf("error getting copt hash: %w", err)
	}
	cargHash, err := getMapHash(h.cargs)
	if err != nil {
		return "", fmt.Errorf("error getting carg hash: %w", err)
	}
	cvolHash, err := getSliceHash(h.app.Metadata.ContainerVolumes)
	if err != nil {
		return "", fmt.Errorf("error getting cvol hash: %w", err)
	}
	// For image-spec apps where RefreshImage has resolved a digest, fold the
	// digest into the identity hash so that a moved tag (e.g.
	// mycompany/jp-app:latest pointing to new content) yields a different
	// deployment version.
	//
	// The digest is only appended when non-empty so that:
	//   1. non-image apps produce the exact same hash as before this change
	//      (no spurious container rebuild on upgrade), and
	//   2. image-spec apps whose manager cannot resolve a digest also keep
	//      their existing hash and container lifecycle.
	imageDigest := ""
	if h.image != "" {
		h.stateLock.RLock()
		imageDigest = h.imageDigest
		h.stateLock.RUnlock()
	}
	fullHashVal := fmt.Sprintf("%s-%s-%s-%s-%s", sourceHash, h.envMapHash, coptHash, cargHash, cvolHash)
	if imageDigest != "" {
		fullHashVal += "-" + imageDigest
	}
	// Litestream replication config (rendered config, credentials, image) is
	// part of the app version identity so config changes roll the containers
	if lsSpec := h.litestreamSpec(); lsSpec != nil {
		fullHashVal += "-ls" + lsSpec.ConfigHash
	}
	// Sidecars are part of the version: a sidecar change rolls the app (and
	// its sidecars, which are named per version)
	sidecarsHash, err := h.sidecarsHash(h.envMap)
	if err != nil {
		return "", fmt.Errorf("error getting sidecars hash: %w", err)
	}
	if sidecarsHash != "" {
		fullHashVal += "-sc" + sidecarsHash
	}
	sha := sha256.New()
	if _, err := sha.Write([]byte(fullHashVal)); err != nil {
		return "", err
	}
	fullHash := hex.EncodeToString(sha.Sum(nil))
	h.Debug().Msgf("Source hash %s Env hash %s copt hash %s args hash %s cvol hash %s image digest %q Full hash %s",
		sourceHash, h.envMapHash, coptHash, cargHash, cvolHash, imageDigest, fullHash)
	return fullHash, nil
}

func (h *ContainerHandler) getBuildImageHash() (string, error) {
	if h.app.IsDev {
		return "", nil
	}

	sourceHash, err := h.sourceFS.FileHash(h.excludeGlob)
	if err != nil {
		return "", fmt.Errorf("error getting file hash: %w", err)
	}
	cargHash, err := getMapHash(h.cargs)
	if err != nil {
		return "", fmt.Errorf("error getting carg hash: %w", err)
	}

	fullHash, err := getValuesHash(sourceHash, cargHash, h.containerFile, h.buildDir)
	if err != nil {
		return "", err
	}
	h.Debug().Msgf("Build image hash source %s args %s container file %s build dir %s full hash %s",
		sourceHash, cargHash, h.containerFile, h.buildDir, fullHash)
	return fullHash, nil
}

func (h *ContainerHandler) sharedStageProdImageAppID() types.AppId {
	appID := h.app.Id
	if h.app.IsDev || h.app.codeConfig == nil || h.app.codeConfig.Container.SeparateStageProdImages {
		return appID
	}

	id := string(appID)
	for _, prefix := range []string{types.ID_PREFIX_APP_PROD, types.ID_PREFIX_APP_STAGE} {
		if strings.HasPrefix(id, prefix) {
			stripped := strings.TrimPrefix(id, prefix)
			if stripped != "" {
				return types.AppId(stripped)
			}
			return appID
		}
	}
	return appID
}

func (h *ContainerHandler) buildImageName(fullHash string) (container.ImageName, error) {
	appID := h.sharedStageProdImageAppID()
	if appID != h.app.Id {
		imageHash, err := h.getBuildImageHash()
		if err != nil {
			return "", err
		}
		return container.GenImageName(appID, imageHash), nil
	}
	return container.GenImageName(appID, fullHash), nil
}

func (h *ContainerHandler) allVolumes() []*container.VolumeInfo {
	volumes := append([]*container.VolumeInfo{}, h.volumeInfo...)
	for _, sc := range h.sidecars {
		volumes = append(volumes, sc.volumes...)
	}
	return volumes
}

func (h *ContainerHandler) needsRuntimeSourceDir() bool {
	for _, volInfo := range h.allVolumes() {
		if volInfo.IsSecret {
			return true
		}
	}
	return false
}

func (h *ContainerHandler) needsKubernetesDeploySourceDir() bool {
	for _, volInfo := range h.allVolumes() {
		if volInfo.IsSecret || volInfo.VolumeName == "" {
			return true
		}
	}
	return false
}

// IsImageSpec reports whether this container handler was configured with an
// upstream image reference (i.e. `--spec image` / `container.source = "image:..."`).
// Such apps need ProdReload to run on every admin reload so that RefreshImage
// can resolve the current digest and recreate the container when the upstream
// tag has moved; build-spec apps only need ProdReload on Initialize since
// their image identity is captured by the source-content hash.
func (h *ContainerHandler) IsImageSpec() bool {
	return h.image != ""
}

// ActiveContainerName returns the last container this handler successfully started or reused.
func (h *ContainerHandler) ActiveContainerName() (container.ContainerName, bool) {
	h.stateLock.RLock()
	defer h.stateLock.RUnlock()
	if h.activeContainerName == "" {
		return "", false
	}
	return h.activeContainerName, true
}

// Status returns the active container's name, the state this handler tracks
// for it and the host:port app requests are proxied to. The name is empty
// when the handler has not started or reused a container
func (h *ContainerHandler) Status() (container.ContainerName, ContainerState, string) {
	h.stateLock.RLock()
	defer h.stateLock.RUnlock()
	return h.activeContainerName, h.currentState, h.hostNamePort
}

// LiveRunning asks the container manager whether the active container is
// running now. The handler's own state is what it last saw: a container which
// exited or was stopped outside OpenRun stays "running" there until the
// background status check notices. running is true when there is no
// container to check (none started by this handler).
//
// swapping reports a stop-first deploy of the app in progress. The deploy
// owns the container and has it stopped on purpose, so running says nothing
// then: the caller has to wait for the deploy and check the app it leaves.
// The swap state is read after the container state, so a deploy which began
// while the container was looked at is reported
func (h *ContainerHandler) LiveRunning(ctx context.Context) (running, swapping bool, err error) {
	h.stateLock.RLock()
	containerName := h.activeContainerName
	h.stateLock.RUnlock()
	running = true
	if containerName != "" {
		var hostNamePort string
		hostNamePort, running, err = h.manager.GetContainerState(ctx, containerName, "")
		if err != nil {
			return false, h.swapInProgress(), fmt.Errorf("error getting container state: %w", err)
		}
		running = running && hostNamePort != ""
	}
	return running, h.swapInProgress(), nil
}

// BuildPlan captures the state needed to build an app image after the DB
// transaction backing the app's source FS has been closed. PrepareBuild does
// all source reads (image identity hash and temp source dir extraction);
// ExecuteBuild only runs the container build and touches no DB state.
type BuildPlan struct {
	ImageName  container.ImageName
	SourceDir  string // temp source dir, already extracted; set only when NeedsBuild
	NeedsBuild bool
}

// PrepareBuild mirrors the image-build portion of ProdReload without any
// container side effects. The image name is content-hashed, so a later
// ProdReload for the same source finds the built image via its ImageExists
// check and skips the build. Returns nil for apps with no image to build
// (dev apps build through DevReload, image-spec apps pull rather than build).
func (h *ContainerHandler) PrepareBuild(ctx context.Context) (*BuildPlan, error) {
	if h.app.IsDev || h.image != "" {
		return nil, nil
	}

	// Foreign sidecar image digests are folded into the identity hash (via
	// the sidecars hash), so resolve them before hashing - mirroring
	// ProdReload. With empty digests the prebuild would compute a different
	// hash than the reload does after its own refresh, miss the prebuilt
	// image and build a second time
	if err := h.refreshSidecarImages(ctx); err != nil {
		return nil, err
	}

	var err error
	h.envMap, h.envMapHash, err = h.getEnvMapAndHash()
	if err != nil {
		return nil, fmt.Errorf("error getting env map hash: %w", err)
	}

	fullHash, err := h.getAppHash()
	if err != nil {
		return nil, err
	}
	imageName, err := h.buildImageName(fullHash)
	if err != nil {
		return nil, err
	}
	// Recorded on the version like ProdReload does (see there): a version
	// created without a container start (app create) is then tracked too
	h.app.Metadata.VersionMetadata.ImageName = string(imageName)

	imageExists, release, err := container.PinImageAndCheck(ctx, h.manager, imageName)
	if err != nil {
		return nil, fmt.Errorf("error getting images: %w", err)
	}
	// The operation's pin (when there is an operation) outlives this call,
	// through the build and until the operation is over
	h.registerDeployImage(ctx, imageName)
	release()
	if imageExists {
		return &BuildPlan{ImageName: imageName}, nil
	}

	sourceDir, err := h.sourceFS.CreateTempSourceDir()
	if err != nil {
		return nil, fmt.Errorf("error creating temp source dir: %w", err)
	}
	return &BuildPlan{ImageName: imageName, SourceDir: sourceDir, NeedsBuild: true}, nil
}

// ExecuteBuild builds the image described by a plan from PrepareBuild. It
// reads only from the plan's temp source dir, never the DB, so callers can
// (and should) close their DB transaction before invoking it.
func (h *ContainerHandler) ExecuteBuild(ctx context.Context, plan *BuildPlan) error {
	if plan == nil || !plan.NeedsBuild {
		return nil
	}
	defer func() {
		if err := os.RemoveAll(plan.SourceDir); err != nil {
			h.Warn().Err(err).Msgf("error removing temp source dir for app %s", h.app.Id)
		}
	}()

	buildDir, err := h.resolveBuildDir(plan.SourceDir)
	if err != nil {
		return fmt.Errorf("error building image: %w", err)
	}
	if err := h.manager.BuildImage(ctx, plan.ImageName, buildDir, h.containerFile, h.cargs); err != nil {
		return fmt.Errorf("error building image: %w", err)
	}
	return nil
}

// registerDeployTxn registers this (command-managed) deploy on the
// operation-level deploy transaction, when one is active. On rollback the
// newly started container is stopped again — traffic never switched to it,
// since the app store is only refreshed after the DB transaction commits. On
// commit the app's superseded version containers are removed immediately
// instead of lingering until the periodic stale container sweeper. Registering
// also shields the container from the sweeper while the operation is in
// flight. No-op outside an operation (e.g. lazy app initialization). The
// pre-pass (prepare) registers no commit action: the operation's
// in-transaction reload of the same version does
func (h *ContainerHandler) registerDeployTxn(ctx context.Context, containerName container.ContainerName, stopOnRollback, prepare bool) {
	dt := container.DeployTxnFromContext(ctx)
	if dt == nil {
		return
	}
	var onRollback func(context.Context) error
	if stopOnRollback {
		onRollback = func(c context.Context) error {
			return h.manager.StopContainer(c, containerName)
		}
	}
	var onCommit func(context.Context) error
	if remover, ok := container.AsSupersededContainerRemover(h.manager); ok && !prepare {
		onCommit = func(c context.Context) error {
			return remover.RemoveSupersededContainers(c, h.app.Id, containerName)
		}
	}
	dt.Register(h.app.Id, containerName, onRollback, onCommit)
}

// registerDeployImage pins the generated image the deploy builds or runs
// from on the operation in ctx (its deploy transaction, or the pin set of a
// lazy start, see container.RegisterImage), so the superseded image cleanup
// of a concurrent operation leaves it alone until the version row recording
// the image is committed. No-op outside an operation
func (h *ContainerHandler) registerDeployImage(ctx context.Context, imageName container.ImageName) {
	container.RegisterImage(ctx, imageName)
}

// ProdReload reloads the prod container. verify indicates the caller wants the
// update to be verified and rollback-capable; for in-place managers this makes
// a snapshot failure fatal (we refuse to mutate the live Deployment when we
// cannot capture the state needed to roll it back), rather than proceeding with
// an irreversible update. prepare marks the deploy pre-pass (see
// ReloadOptions.Prepare): the version is started and registered for rollback
// only, the later reload of the same version registers the commit actions
func (h *ContainerHandler) ProdReload(ctx context.Context, dryRun bool, verify bool, prepare bool) (retErr error) {
	// finishSwap ends a stop-first deploy without a deploy transaction (a
	// lazy start): restarts the previous version on failure, releases the
	// held requests either way. Deferred first, so it runs after stateLock
	// is released below
	var finishSwap func(error)
	defer func() {
		if finishSwap != nil {
			finishSwap(retErr)
		}
	}()

	var err error

	// For image-spec apps (where the operator supplied an upstream image
	// reference via `--spec image`/`image:`), resolve the current digest
	// from the registry before computing the identity hash. This both
	// ensures the latest content is cached locally (a `docker pull` for the
	// command-based managers) and yields a stable identifier that is folded
	// into fullHash so a moved tag forces a container recreate. Skipped on
	// dry-run since it has external side effects.
	if !dryRun && h.image != "" {
		digest, err := h.manager.RefreshImage(ctx, container.ImageName(h.image))
		if err != nil {
			return fmt.Errorf("error refreshing image %s: %w", h.image, err)
		}
		if digest != "" {
			h.stateLock.Lock()
			h.imageDigest = digest
			h.stateLock.Unlock()
			// Persisted with the reload's metadata write; job runs use it
			h.app.Metadata.VersionMetadata.ImageDigest = digest
		} else {
			h.stateLock.RLock()
			prevDigest := h.imageDigest
			h.stateLock.RUnlock()
			if prevDigest != "" {
				h.Warn().Msgf("could not resolve a fresh digest for image %s; reusing last known digest %s", h.image, prevDigest)
			}
		}
	}

	if !dryRun {
		if err := h.refreshSidecarImages(ctx); err != nil {
			return err
		}
	}

	h.envMap, h.envMapHash, err = h.getEnvMapAndHash()
	if err != nil {
		return fmt.Errorf("error getting env map hash: %w", err)
	}

	fullHash, err := h.getAppHash()
	if err != nil {
		return err
	}

	h.GenImageName = container.ImageName(h.image)
	if h.GenImageName == "" {
		h.GenImageName, err = h.buildImageName(fullHash)
		if err != nil {
			return err
		}
		// Persisted with the reload's metadata write (apps and app_versions
		// rows), or by the server after a lazy start: the superseded image
		// cleanup keeps the images recorded on the retained versions
		h.app.Metadata.VersionMetadata.ImageName = string(h.GenImageName)
	} else if h.imageDigest != "" {
		// Digest-pin the image reference we pass to RunContainer/the pod
		// template. Subsequent pod restarts or scale-ups will fetch the
		// exact digest the operator approved at refresh time, not whatever
		// the upstream tag points to at that future moment.
		h.GenImageName = container.ImageName(container.DigestPinned(h.image, h.imageDigest))
	}

	if dryRun {
		// The image could be rebuild in case of a dry run, without touching the container.
		// But a temp image id will have to be used to avoid conflict with the existing image.
		// Dryrun is a no-op for now for containers
		return nil
	}

	if h.isKubernetes {
		return h.prodReloadKubernetes(ctx, fullHash, verify, prepare)
	}

	containerName := container.GenContainerName(h.app.Id, fullHash, false)
	startedExisting := false
	var swap *deploySwap
	if h.lifetime != types.CONTAINER_LIFETIME_COMMAND {
		// Stop-first deploy: this deploy owns the app from before it looks
		// at the version's container, so an overlapping deploy neither
		// reuses a container this one is still verifying nor replaces the
		// containers this one replaces
		if swap, finishSwap, err = h.beginDeploySwap(ctx, containerName, fullHash); err != nil {
			return err
		}
		h.activeSwap = swap
		defer func() { h.activeSwap = nil }()
		hostNamePort, running, err := h.manager.GetContainerState(ctx, containerName, fullHash)
		if err != nil {
			return fmt.Errorf("error getting running containers: %w", err)
		}
		if hostNamePort != "" && running {
			h.stateLock.Lock()
			h.currentState = ContainerStateRunning
			h.activeContainerName = containerName
			h.activeVersionHash = fullHash
			h.hostNamePort = hostNamePort
			h.stateLock.Unlock()
			h.Debug().Msgf("app %s already on version %s, reusing", h.app.Id, fullHash)
			// The sidecar may be missing even when the app container is
			// current (server restart after a manual removal, sidecar crash);
			// the app is healthy, so a sidecar failure only warns here
			if err := h.ensureLitestream(ctx, false); err != nil {
				h.Warn().Err(err).Msgf("error ensuring litestream sidecar for app %s", h.app.Id)
			}
			if err := h.ensureSidecars(ctx, fullHash, "", containerName, false); err != nil {
				h.Warn().Err(err).Msgf("error ensuring sidecars for app %s", h.app.Id)
			}
			// Nothing was started, so nothing to roll back; still register so
			// superseded version containers are removed at operation commit
			h.registerDeployTxn(ctx, containerName, false, prepare)
			swap.registerCommitEnd(ctx)
			return nil
		}
		if hostNamePort != "" && !running {
			if err := swap.stopPrevious(ctx); err != nil {
				return err
			}
			// Sidecars come up (and become ready) before the app container,
			// the app may depend on them at startup
			if err := h.ensureSidecars(ctx, fullHash, "", containerName, false); err != nil {
				return err
			}
			if err := h.manager.StartContainer(ctx, containerName); err != nil {
				return fmt.Errorf("error starting stopped container: %w", err)
			}
			swap.markStarted(containerName)
			startedExisting = true
			// Register before the health wait below, so a later failure in
			// this operation stops the container again on rollback
			h.registerDeployTxn(ctx, containerName, true, prepare)
		}
	}

	sourceDir := ""
	if h.image == "" {
		// Using a container file, build the image if required. The image is
		// pinned against the superseded image cleanup from the existence
		// check until this reload is over (the container then references
		// it); the operation's pin, when there is one, lasts until commit
		imageExists, release, err := container.PinImageAndCheck(ctx, h.manager, h.GenImageName)
		if err != nil {
			return fmt.Errorf("error getting images: %w", err)
		}
		defer release()
		h.registerDeployImage(ctx, h.GenImageName)

		if !imageExists || h.needsRuntimeSourceDir() {
			sourceDir, err = h.sourceFS.CreateTempSourceDir()
			if err != nil {
				return fmt.Errorf("error creating temp source dir: %w", err)
			}
			defer func() {
				if err := os.RemoveAll(sourceDir); err != nil {
					h.Warn().Err(err).Msgf("error removing temp source dir for app %s", h.app.Id)
				}
			}()
		}

		if !imageExists {
			buildDir, buildErr := h.resolveBuildDir(sourceDir)
			if buildErr == nil {
				buildErr = h.manager.BuildImage(ctx, h.GenImageName, buildDir, h.containerFile, h.cargs)
			}

			if buildErr != nil {
				return fmt.Errorf("error building image: %w", buildErr)
			}
		}
	}

	if err = h.createVolumes(ctx); err != nil {
		// Create named volumes for the container
		return err
	}

	if !startedExisting && h.lifetime != types.CONTAINER_LIFETIME_COMMAND {
		// Stop-first deploy: the previous version leaves the volumes before
		// the new version's sidecars and container start on them
		if err := swap.stopPrevious(ctx); err != nil {
			return err
		}
	}

	// Restore any replicated sqlite databases missing from the volumes and
	// start the replication sidecar, before the app container starts
	if err = h.ensureLitestream(ctx, true); err != nil {
		return err
	}

	if !startedExisting && h.lifetime != types.CONTAINER_LIFETIME_COMMAND {
		// App sidecars start, in order, and are ready before the app container
		if err = h.ensureSidecars(ctx, fullHash, sourceDir, containerName, false); err != nil {
			return err
		}
	}

	h.stateLock.Lock()
	defer h.stateLock.Unlock()

	if h.lifetime == types.CONTAINER_LIFETIME_COMMAND {
		// Command lifetime: no service is started, commands run with the image.
		return nil
	}

	if !startedExisting {
		if err := h.manager.RunContainer(ctx, h.app.AppEntry, sourceDir, containerName,
			h.GenImageName, h.port, h.withSidecarAddrEnv(h.envMap, fullHash), h.volumeInfo, h.app.Metadata.ContainerOptions, h.paramMap, fullHash, h.IsImageSpec(),
			nil); err != nil {
			return fmt.Errorf("error starting container after update: %w", err)
		}
		swap.markStarted(containerName)
		// Register before the health wait, so a health failure (or a later
		// app's failure in the same operation) stops this container on rollback
		h.registerDeployTxn(ctx, containerName, true, prepare)
	}

	if h.health != "" {
		if err := h.WaitForHealth(h.containerConfig.DeployHealthAttempts, containerName, fullHash); err != nil {
			if h.containerConfig.ShowLogsForFailure {
				logs, _ := h.manager.GetContainerLogs(ctx, containerName, h.containerConfig.LogLinesToShow)
				return fmt.Errorf("error waiting for health: %w. Logs\n %s", err, logs)
			}
			return fmt.Errorf("error waiting for health: %w", err)
		}
	}

	hostNamePort, running, err := h.manager.GetContainerState(ctx, containerName, fullHash)
	if err != nil {
		return fmt.Errorf("error getting running containers: %w", err)
	}
	if hostNamePort == "" || !running {
		if h.containerConfig.ShowLogsForFailure {
			logs, _ := h.manager.GetContainerLogs(ctx, containerName, h.containerConfig.LogLinesToShow)
			return fmt.Errorf("container not running. Logs\n %s", logs)
		}
		return fmt.Errorf("container not running")
	}

	h.currentState = ContainerStateRunning
	h.activeContainerName = containerName
	h.activeVersionHash = fullHash
	h.hostNamePort = hostNamePort

	if container.DeployTxnFromContext(ctx) == nil && !startedExisting {
		// Standalone reload (lazy initialization after a promote or a
		// version switch): nothing defers the cleanup to a commit, so remove
		// the superseded version's containers (and their sidecars) now
		// rather than leaving them to the stale sweeper - which must leave
		// always_on sidecars of existing apps alone and would otherwise keep
		// an old worker running
		if remover, ok := container.AsSupersededContainerRemover(h.manager); ok {
			if err := remover.RemoveSupersededContainers(ctx, h.app.Id, containerName); err != nil {
				h.Warn().Err(err).Msgf("error removing superseded containers for app %s", h.app.Id)
			}
		}
	}
	// After the container's registration: the release of the app on commit
	// runs after the container's cleanup of the superseded versions
	swap.registerCommitEnd(ctx)
	return nil
}

// deploySwap is a stop-first deploy's ownership of its app on Docker/Podman
// (container.blue_green_deploy = false, or auto with a persistent volume):
// the running containers of the app's previous version (app and sidecars,
// not the per app litestream companion) are stopped before the new
// version's containers start, so the app's volumes never have two running
// versions on them. The server's DeploySwapGate (when wired) holds the
// app's requests from the begin until the swap is over, the live
// instance's background checks stand down meanwhile, and an overlapping
// deploy of the app waits for the end: the ownership is taken before the
// reload decides whether the version's container runs already, so no
// deploy reuses a container another deploy is still verifying, and
// released after the deploy's cleanup of the superseded versions, so no
// deploy removes a container another deploy started.
//
// A failed deploy does not restart the previous version itself: its undo
// stops what the deploy started and, with a deploy transaction, the
// rollback drops the app's cached live instance. The next request then
// initializes the app on the version the metadata names (the previous
// one after a rollback), whose own reload finds its container stopped and
// starts it, waiting with that version's own health configuration. With
// a deploy transaction the undo is registered on it before the version's
// container, so the rollback runs after the transaction stopped the new
// version's containers; the release on commit is registered at the end of
// the reload, after the container's cleanup. Without one (a lazy start),
// the finish returned by beginDeploySwap runs at the end of the reload:
// on failure it undoes the swap, then releases the gate
type deploySwap struct {
	h             *ContainerHandler
	containerName container.ContainerName
	versionHash   string
	stopper       container.SupersededContainerStopper
	// stopped is the previous version's containers this deploy stopped;
	// empty when nothing of the previous version ran
	stopped []container.SupersededContainer
	// started is the containers this deploy started, in start order: the
	// undo of a lazy start stops them, and nothing else (a deploy
	// transaction's entries do the same for an operation). A container the
	// reload found running and reused (the version's own, an always_on
	// sidecar) is not this deploy's to stop, nor is anything when the
	// reload failed before starting
	started []container.ContainerName
	endOnce sync.Once
}

// beginDeploySwap takes ownership of the app for a stop-first deploy: nil
// (and a nil finish) in blue-green mode and with a manager that cannot
// stop by version (Kubernetes, test fakes). The swap is owned by the
// operation (its deploy transaction: the pre-pass and the in-transaction
// reload nest) or by this lazy start. An operation waits for an
// overlapping deploy of the app to end; a lazy start fails instead, the
// request is refused and retried (a commit of that deploy closes this
// instance, and waits for this reload to return)
func (h *ContainerHandler) beginDeploySwap(ctx context.Context, containerName container.ContainerName, versionHash string) (*deploySwap, func(error), error) {
	if !h.stopFirstDeploy() {
		return nil, nil, nil
	}
	stopper, ok := container.AsSupersededContainerStopper(h.manager)
	if !ok {
		return nil, nil, nil
	}
	s := &deploySwap{h: h, containerName: containerName, versionHash: versionHash, stopper: stopper}
	dt := container.DeployTxnFromContext(ctx)
	if gate := h.app.deploySwapGate; gate != nil {
		var owner any = dt
		if dt == nil {
			owner = standaloneSwapOwners.Add(1)
		}
		if err := gate.BeginSwap(ctx, h.app.AppPathDomain(), owner, h.swapWaitBudget(), dt != nil); err != nil {
			return nil, nil, fmt.Errorf("error deploying app %s: %w", h.app.Id, err)
		}
	}
	if dt != nil {
		// The transaction's own entries stop the containers this reload
		// starts (registered as they start, see registerDeployTxn and
		// registerSidecarDeployTxn), before this rollback runs
		dt.Register(h.app.Id, "", func(c context.Context) error {
			defer s.end()
			if len(s.stopped) > 0 && h.app.deploySwapGate != nil {
				// The live instance's container is stopped: drop the
				// instance, the next request starts the previous version
				// again (a restarted container publishes a new host port)
				h.app.deploySwapGate.PreviousVersionStopped(h.app.AppPathDomain())
			}
			return nil
		}, nil)
		return s, nil, nil
	}
	return s, func(reloadErr error) {
		if reloadErr != nil {
			s.undo(context.WithoutCancel(ctx))
		}
		s.end()
	}, nil
}

// stopPrevious stops the previous version's containers before the new
// version's start. No-op without a swap
func (s *deploySwap) stopPrevious(ctx context.Context) error {
	if s == nil {
		return nil
	}
	stopped, err := s.stopper.StopSupersededContainers(ctx, s.h.app.Id, s.containerName)
	s.stopped = stopped
	if err != nil {
		return fmt.Errorf("error stopping previous version of app %s: %w", s.h.app.Id, err)
	}
	return nil
}

// markStarted records a container this deploy started. No-op without a swap
func (s *deploySwap) markStarted(name container.ContainerName) {
	if s != nil {
		s.started = append(s.started, name)
	}
}

// undo stops the containers a failed lazy start started, the app
// container before the sidecars it may depend on: a failed one must not
// be found running, and reused without a health check, by the next start
// of the version (an operation's deploy transaction does this). Each is
// stopped whatever state the manager reports: a crashed sidecar about to
// restart is not running, and the stop cancels the restart. Nothing to
// undo when the deploy started nothing (a reused container, a failure
// before the start), which may be the healthy container serving the app.
// The previous version is not restarted here: the next start of the app
// does that, on that version's own reload, and refuses to while a
// container of this version still runs
func (s *deploySwap) undo(ctx context.Context) {
	for i := len(s.started) - 1; i >= 0; i-- {
		name := s.started[i]
		if err := s.h.manager.StopContainer(ctx, name); err != nil {
			s.h.Warn().Err(err).Msgf("error stopping new version container %s of app %s after a failed deploy", name, s.h.app.Id)
		}
	}
}

// registerCommitEnd registers the release of the app on the deploy
// transaction's commit, after the entries registered so far (the version's
// container, whose commit removes the superseded containers). No-op
// without a swap or a transaction
func (s *deploySwap) registerCommitEnd(ctx context.Context) {
	if s == nil {
		return
	}
	if dt := container.DeployTxnFromContext(ctx); dt != nil {
		dt.Register(s.h.app.Id, "", nil, func(context.Context) error {
			s.end()
			return nil
		})
	}
}

// end releases the app, once
func (s *deploySwap) end() {
	s.endOnce.Do(func() {
		if gate := s.h.app.deploySwapGate; gate != nil {
			gate.EndSwap(s.h.app.AppPathDomain())
		}
	})
}

// standaloneSwapOwners numbers the swaps of lazy starts, each its own owner
var standaloneSwapOwners atomic.Uint64

// stopFirstDeploy reports whether the app deploys stop-first on
// Docker/Podman: container.blue_green_deploy "false", or "auto" (the
// default) with a persistent volume on the app or a sidecar, the rule the
// Kubernetes manager applies to choose the Recreate strategy. A sqlite
// binding's volume is a named volume of the app
func (h *ContainerHandler) stopFirstDeploy() bool {
	switch h.containerConfig.BlueGreenDeploy {
	case types.BlueGreenDeployFalse:
		return true
	case types.BlueGreenDeployTrue:
		return false
	default:
		return container.HasPersistentVolume(h.allVolumes())
	}
}

// swapWaitBudget bounds how long requests are held during a stop-first
// deploy: the health wait of the app container and of each sidecar at the
// slowest backoff, plus a margin for the container starts. The gate is
// released as soon as the swap is over; this only limits a hung deploy
func (h *ContainerHandler) swapWaitBudget() time.Duration {
	attempts := max(h.containerConfig.DeployHealthAttempts, 1)
	perAttempt := 2*time.Second + time.Duration(max(h.containerConfig.HealthTimeoutSecs, 1))*time.Second
	return time.Duration(1+len(h.sidecars))*time.Duration(attempts)*perAttempt + 30*time.Second
}

func (h *ContainerHandler) prodReloadKubernetes(ctx context.Context, fullHash string, verify bool, prepare bool) error {
	containerName := container.GenContainerName(h.app.Id, fullHash, true)

	sourceDir := ""
	if h.image == "" {
		imageExists, err := h.manager.ImageExists(ctx, h.GenImageName)
		if err != nil {
			return fmt.Errorf("error getting images: %w", err)
		}
		if !imageExists || h.needsKubernetesDeploySourceDir() {
			sourceDir, err = h.sourceFS.CreateTempSourceDir()
			if err != nil {
				return fmt.Errorf("error creating temp source dir: %w", err)
			}
		}
		if !imageExists {
			buildDir, err := h.resolveBuildDir(sourceDir)
			if err == nil {
				err = h.manager.BuildImage(ctx, h.GenImageName, buildDir, h.containerFile, h.cargs)
			}
			if err != nil {
				if rmErr := os.RemoveAll(sourceDir); rmErr != nil {
					h.Warn().Err(rmErr).Msgf("error removing temp source dir for app %s", h.app.Id)
				}
				return fmt.Errorf("error building image: %w", err)
			}
		}
	}

	if err := h.createVolumes(ctx); err != nil {
		if sourceDir != "" {
			if rmErr := os.RemoveAll(sourceDir); rmErr != nil {
				h.Warn().Err(rmErr).Msgf("error removing temp source dir for app %s", h.app.Id)
			}
		}
		return err
	}

	h.stateLock.Lock()
	defer h.stateLock.Unlock()

	if h.lifetime == types.CONTAINER_LIFETIME_COMMAND {
		if sourceDir != "" {
			if rmErr := os.RemoveAll(sourceDir); rmErr != nil {
				h.Warn().Err(rmErr).Msgf("error removing temp source dir for app %s", h.app.Id)
			}
		}
		return nil
	}

	litestreamSpec := h.litestreamSpec()
	if litestreamSpec != nil {
		if err := h.buildLitestreamRestores(ctx, litestreamSpec); err != nil {
			if sourceDir != "" {
				if rmErr := os.RemoveAll(sourceDir); rmErr != nil {
					h.Warn().Err(rmErr).Msgf("error removing temp source dir for app %s", h.app.Id)
				}
			}
			return err
		}
	}

	result, err := h.manager.DeployContainer(ctx, container.DeployRequest{
		AppEntry:           h.app.AppEntry,
		SourceDir:          sourceDir,
		ContainerName:      containerName,
		ImageName:          h.GenImageName,
		Port:               h.port,
		EnvMap:             h.envMap,
		Volumes:            h.volumeInfo,
		ContainerOptions:   h.app.Metadata.ContainerOptions,
		ParamMap:           h.paramMap,
		VersionHash:        fullHash,
		IsImageSpec:        h.IsImageSpec(),
		HealthProbe:        h.buildHealthProbe(),
		VerifyVersion:      h.mcpVerifyVersion(),
		Verify:             verify,
		Prepare:            prepare,
		DeployAttempts:     h.containerConfig.DeployHealthAttempts,
		LogLinesToShow:     h.containerConfig.LogLinesToShow,
		ShowLogsForFailure: h.containerConfig.ShowLogsForFailure,
		Litestream:         litestreamSpec,
		Sidecars:           h.buildSidecars(h.envMap),
		SidecarAddrEnv:     h.sidecarAddrEnv(fullHash),
	})
	if err != nil {
		return err
	}

	h.currentState = ContainerStateRunning
	h.activeContainerName = result.ContainerName
	h.activeVersionHash = result.VersionHash
	h.hostNamePort = result.HostNamePort
	return nil
}

// buildHealthProbe constructs the native readiness/startup probe config from
// the handler's health URL and configured timings. Returns nil when there is no
// health URL or for command-lifetime apps (which have no service).
// SetMCPHealth switches the health check to the MCP JSON-RPC probe against
// the upstream path (an MCP endpoint does not answer GET)
func (h *ContainerHandler) SetMCPHealth(upstreamPath string) {
	h.mcpHealthPath = upstreamPath
}

func (h *ContainerHandler) buildHealthProbe() *container.HealthProbe {
	if h.health == "" || h.lifetime == types.CONTAINER_LIFETIME_COMMAND {
		return nil
	}
	if h.mcpHealthPath != "" {
		// An MCP endpoint answers GET with 405 and a native probe cannot
		// POST: use a TCP probe on the port; the deploy still waits for
		// OpenRun's own JSON-RPC probe before traffic flips
		return &container.HealthProbe{
			TCP:              true,
			Port:             h.port,
			PeriodSecs:       max(int32(h.containerConfig.DeployProbePeriodSecs), 1),
			TimeoutSecs:      max(int32(h.containerConfig.HealthTimeoutSecs), 1),
			FailureThreshold: max(int32(h.containerConfig.StatusHealthAttempts), 1),
			StartupFailures:  max(int32(h.containerConfig.HealthAttemptsAfterStartup), 1),
		}
	}
	scheme := "HTTP"
	if strings.EqualFold(h.scheme, "https") {
		scheme = "HTTPS"
	}
	// Mirror WaitForHealth's URL construction: when the app path is not
	// stripped, the container serves the health endpoint under the app path
	// (e.g. Streamlit), so the native probe must hit the same path or it will
	// 404 and the pod will never become Ready.
	probePath := h.health
	if !h.stripAppPath {
		probePath = path.Join("/", h.app.Path, h.health)
	}
	period := int32(h.containerConfig.DeployProbePeriodSecs)
	if period <= 0 {
		period = 1
	}
	timeout := int32(h.containerConfig.HealthTimeoutSecs)
	if timeout <= 0 {
		timeout = 1
	}
	failureThreshold := int32(h.containerConfig.StatusHealthAttempts)
	if failureThreshold <= 0 {
		failureThreshold = 1
	}
	startupFailures := int32(h.containerConfig.HealthAttemptsAfterStartup)
	if startupFailures <= 0 {
		startupFailures = 1
	}
	return &container.HealthProbe{
		Path:             probePath,
		Port:             h.port,
		Scheme:           scheme,
		PeriodSecs:       period,
		TimeoutSecs:      timeout,
		FailureThreshold: failureThreshold,
		// StartupFailures × period bounds total startup time (default ~30s).
		StartupFailures: startupFailures,
	}
}

// PauseIdleShutdown suspends idle-based container shutdown for this app. See
// idlePaused. Blocks until any idle shutdown already committed past its
// final pause recheck has finished: the idle runner holds stateLock from
// that recheck through the container stop, so acquiring it here joins an
// in-progress stop instead of returning while the container is still being
// stopped concurrently (the caller proceeds with a restart handoff on
// return). Any iteration that has not yet taken stateLock observes the flag
// at the recheck
func (h *ContainerHandler) PauseIdleShutdown() {
	h.idlePaused.Store(true)
	h.stateLock.Lock()
	_ = h.currentState // the critical section exists only for the join
	h.stateLock.Unlock()
}

// ResumeIdleShutdown re-enables idle-based container shutdown for this app
func (h *ContainerHandler) ResumeIdleShutdown() {
	h.idlePaused.Store(false)
}

// swapState reports whether a stop-first deploy of this app is in progress
// and the swap epoch, see DeploySwapGate; never swapping without a server
func (h *ContainerHandler) swapState() (bool, uint64) {
	if h.app == nil || h.app.deploySwapGate == nil {
		return false, 0
	}
	return h.app.deploySwapGate.SwapState(h.app.AppPathDomain())
}

func (h *ContainerHandler) swapInProgress() bool {
	swapping, _ := h.swapState()
	return swapping
}

// withoutSwap runs fn unless a deploy swap is in progress or one happened
// since epoch, see DeploySwapGate.WithoutSwap; always runs it without a
// server
func (h *ContainerHandler) withoutSwap(epoch uint64, fn func()) bool {
	if h.app == nil || h.app.deploySwapGate == nil {
		fn()
		return true
	}
	return h.app.deploySwapGate.WithoutSwap(h.app.AppPathDomain(), epoch, fn)
}

func (h *ContainerHandler) Close() error {
	h.Debug().Msgf("Closing container handler for app %s", h.app.Id)
	h.closeOnce.Do(func() {
		close(h.closeCh)
	})
	if h.idleShutdownTicker != nil {
		h.idleShutdownTicker.Stop()
	}

	if h.healthCheckTicker != nil {
		h.healthCheckTicker.Stop()
	}
	return nil
}

func (h *ContainerHandler) Run(ctx context.Context, path string, cmdArgs []string, env []string) (*exec.Cmd, error) {
	args := []string{"run", "--rm"}

	envMap, _, err := h.getEnvMapAndHash()
	if err != nil {
		return nil, fmt.Errorf("error getting env map hash: %w", err)
	}

	// Add env args
	for k, v := range envMap {
		args = append(args, "--env", fmt.Sprintf("%s=%s", k, v))
	}

	// Add container related args
	commandOptions, err := container.ParseCommandOptions(h.serverConfig.System.ContainerCommand, h.app.Metadata.ContainerOptions)
	if err != nil {
		return nil, err
	}
	args = append(args, container.LocalhostHostGatewayArgs(h.serverConfig.System.ContainerCommand)...)
	commandOptionArgs, err := container.CommandOptionArgs(commandOptions, h.serverConfig.Security.AllowedContainerArgs)
	if err != nil {
		return nil, err
	}
	args = append(args, commandOptionArgs...)

	if len(h.mountArgs) > 0 {
		args = append(args, h.mountArgs...)
	}

	args = append(args, string(h.GenImageName), path)
	args = append(args, cmdArgs...)
	h.Debug().Msgf("Running command with args: %v", container.RedactEnvArgs(args))

	cmd := exec.CommandContext(ctx, h.serverConfig.System.ContainerCommand, args...)
	return cmd, nil
}

func (h *ContainerHandler) getBindingEnv() (map[string]string, error) {
	// stage, dev and preview apps use staging binding
	useProdAccount := strings.HasPrefix(string(h.app.Id), types.ID_PREFIX_APP_PROD)
	return h.bindingEnvForAccount(useProdAccount), nil
}

// bindingEnvForAccount returns the binding env vars for the prod or the
// staging account of each binding
func (h *ContainerHandler) bindingEnvForAccount(useProdAccount bool) map[string]string {
	env := make(map[string]string)
	serviceTypeCount := make(map[string]int)
	for _, binding := range h.bindings {
		serviceTypeCount[binding.ServiceType]++

		countSuffix := ""
		// first binding of postgres type will use POSTGRES_URL, second will use POSTGRES2_URL, etc.
		if serviceTypeCount[binding.ServiceType] > 1 {
			countSuffix = strconv.Itoa(serviceTypeCount[binding.ServiceType])
		}
		envPrefix := strings.ToUpper(binding.ServiceType) + countSuffix
		account := binding.StagedMetadata.Account
		if useProdAccount {
			account = binding.Metadata.Account
		}

		for k, v := range account {
			env[envPrefix+"_"+strings.ToUpper(k)] = v
		}
	}
	return env
}

// sqliteVolumeKey is the volume naming key for one sqlite binding. Keyed by
// the binding id, not the positional mount directory: removing or reordering
// bindings changes which binding mounts at /openrun/sqlite vs /openrun/sqlite2,
// and a position-keyed volume would hand one binding another binding's
// database (and replicate it under the wrong replica prefix).
func sqliteVolumeKey(bindingId string) string {
	return "sqlite-" + bindingId
}

// mergeSqliteVolumes appends the sqlite binding volumes to the app's volume
// list, dropping any app-declared volume whose target path collides with a
// binding's data directory: the container runtime rejects duplicate mount
// targets, and the binding's named volume must win so the data lands on the
// volume litestream replication is configured for.
func mergeSqliteVolumes(volumeInfo, sqliteVols []*container.VolumeInfo) []*container.VolumeInfo {
	if len(sqliteVols) == 0 {
		return volumeInfo
	}
	sqliteTargets := make(map[string]bool, len(sqliteVols))
	for _, vol := range sqliteVols {
		sqliteTargets[path.Clean(vol.TargetPath)] = true
	}
	kept := volumeInfo[:0]
	for _, vol := range volumeInfo {
		if !sqliteTargets[path.Clean(vol.TargetPath)] {
			kept = append(kept, vol)
		}
	}
	return append(kept, sqliteVols...)
}

// sqliteBindingVolumes synthesizes the persistent volume mount backing the
// app's sqlite binding (at most one per app, enforced at binding attach) at
// the data directory recorded in the binding account (the binding's "path"
// config, default /data). The volume name follows the binding identity, so a
// binding swap never inherits the previous binding's database.
func sqliteBindingVolumes(appBindings []*types.Binding, useProdAccount bool) []*container.VolumeInfo {
	var vols []*container.VolumeInfo
	for _, binding := range appBindings {
		if binding.ServiceType != bindings.SqliteServiceType {
			continue
		}
		vols = append(vols, &container.VolumeInfo{
			VolumeName: sqliteVolumeKey(binding.Id),
			TargetPath: sqliteBindingAccountDir(binding, useProdAccount),
			Size:       sqliteBindingServiceConfig(binding, useProdAccount)[bindings.SqliteConfigVolumeSize],
			InitPerms:  true,
		})
	}
	return vols
}

// secretEvalError wraps a secret evaluation failure for a param or build arg
// of the container. A missing secret access (the app's container.in config
// permission grants none, or not the one referenced) gets the fix: the
// secrets are granted by approving the app with them declared on its
// permission, or by allowing them in the server config
func secretEvalError(app *App, kind, name string, err error) error {
	if errors.Is(err, system.ErrNoSecretAccess) || errors.Is(err, system.ErrSecretNotAllowed) {
		return fmt.Errorf("error evaluating secret in %s %s: %w. The app's container.in config permission does not grant the secret: "+
			"declare the secrets on the permission (the secrets param for spec based apps, e.g. --param secrets='[[\"regex:.*\"]]') and "+
			"approve the app with `openrun app approve %s`, or allow them in the server config [[permissions.allow]] entry for container.in config",
			kind, name, err, app.mainAppPath())
	}
	return fmt.Errorf("error evaluating secret for %s: %w", name, err)
}
