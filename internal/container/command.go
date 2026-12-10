// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package container

import (
	"bufio"
	"bytes"
	"container/ring"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-viper/mapstructure/v2"

	"github.com/openrundev/openrun/internal/system"
	"github.com/openrundev/openrun/internal/types"
)

var mu sync.Mutex
var buildLockChannel chan string // channel to hold the build ids, max size is MaxConcurrentBuilds

// acquireBuildLock acquires a build lock for the given build id. If the lock is not available,
// it will wait for the lock to be available or the context to be done.
// The lock is released when the returned function is called.
func acquireBuildLock(ctx context.Context, config *types.SystemConfig, buildId string) (func(), error) {
	mu.Lock()
	if buildLockChannel == nil {
		buildLockChannel = make(chan string, max(1, config.MaxConcurrentBuilds))
	}
	mu.Unlock()

	timer := time.NewTimer(time.Duration(config.MaxBuildWaitSecs) * time.Second)
	defer timer.Stop()

	select {
	case buildLockChannel <- buildId:
		return func() { <-buildLockChannel }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
		return nil, context.DeadlineExceeded
	}
}

type CommandOptions struct {
	Cpus   string         `mapstructure:"cpus"`
	Memory string         `mapstructure:"memory"`
	Other  map[string]any `mapstructure:",remain"`
}

func parseCommandOptions(command string, options map[string]string) (CommandOptions, error) {
	var ret CommandOptions
	updatedOptions := make(map[string]string)
	commandPrefix := command + "."

	for k, v := range options {
		if strings.HasPrefix(k, "command.") {
			updatedOptions[strings.TrimPrefix(k, "command.")] = v
		} else if strings.HasPrefix(k, commandPrefix) {
			updatedOptions[strings.TrimPrefix(k, commandPrefix)] = v
		} else if slices.Contains(KNOWN_OPTIONS, k) {
			updatedOptions[k] = v
		}
	}

	config := &mapstructure.DecoderConfig{
		WeaklyTypedInput: true,
		Result:           &ret,
	}
	decoder, err := mapstructure.NewDecoder(config)
	if err != nil {
		return CommandOptions{}, err
	}
	err = decoder.Decode(updatedOptions)
	if err != nil {
		return CommandOptions{}, err
	}
	return ret, nil
}

func ParseCommandOptions(containerCommand string, options map[string]string) (CommandOptions, error) {
	return parseCommandOptions(containerCommandName(containerCommand), options)
}

type CommandCM struct {
	*types.Logger
	appRunDir string
	appId     types.AppId
	config    *types.ServerConfig
	// appNetwork is the app's private network once EnsureSidecarNetwork has
	// run: app containers started by this manager join it so they reach the
	// sidecars by name. The manager instance is per app handler
	appNetwork string
}

var _ DevContainerManager = (*CommandCM)(nil)

func NewCommandCM(logger *types.Logger, config *types.ServerConfig, appId types.AppId, appRunDir string) *CommandCM {
	return &CommandCM{
		Logger:    logger,
		config:    config,
		appId:     appId,
		appRunDir: appRunDir,
	}
}

func (k *CommandCM) SupportsInPlaceUpdate() bool {
	return false
}

func (c *CommandCM) RemoveImage(ctx context.Context, name ImageName) error {
	cmd := exec.CommandContext(ctx, c.config.System.ContainerCommand, "rmi", string(name))
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("error removing image: %s : %s", output, err)
	}

	return nil
}

// RemoveSupersededImages removes the app's generated images other than keep,
// cleaning up dev images left behind by image hash changes.
func (c *CommandCM) RemoveSupersededImages(ctx context.Context, keep ImageName) error {
	return c.removeAppImages(ctx, c.appId, map[ImageName]bool{keep: true}, 0)
}

// RemoveRepoImagesExcept removes the generated images of the repository keyed
// by repoAppId (cli-<repoAppId>, see GenImageName) that are not in keep and
// are not referenced by any container. The superseded image cleanup calls it
// with the images of the retained app versions as keep, computed at image
// generation (ImageGeneration): the sweep stops with ErrImagesChanged, before
// removing anything else, once the generation has moved, as a deploy may
// have committed an image keep does not list.
func (c *CommandCM) RemoveRepoImagesExcept(ctx context.Context, repoAppId types.AppId, keep map[ImageName]bool, generation uint64) error {
	return c.removeAppImages(ctx, repoAppId, keep, generation)
}

// removeAppImages removes the generated (cli-<appId>) images of the app other
// than those in keep, those pinned by a deploy in progress (see PinImage) and
// those referenced by an existing container (running or stopped; the runtime
// refuses to remove those anyway, listing them first keeps the errors out of
// the logs). An empty keep removes all unreferenced images. A non-zero
// generation is the image generation keep was computed at (see
// RemoveRepoImagesExcept). Foreign images (sidecars, image specs) never match
// the generated repository and are not touched.
func (c *CommandCM) removeAppImages(ctx context.Context, appId types.AppId, keep map[ImageName]bool, generation uint64) error {
	repo := string(GenImageName(appId, ""))
	cmd := exec.CommandContext(ctx, c.config.System.ContainerCommand, "images",
		"--filter", "reference="+repo, "--format", "{{.Repository}}:{{.Tag}}")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("error listing images: %s : %s", output, err)
	}

	var candidates []string
	for _, line := range strings.Split(string(output), "\n") {
		name := strings.TrimSpace(line)
		if name == "" || strings.Contains(name, "<none>") {
			continue
		}
		candidates = append(candidates, name)
	}
	if len(candidates) == 0 {
		return nil
	}

	// Images in use by a container (any app, any state) stay
	referenced, err := c.containerImages(ctx)
	if err != nil {
		return err
	}
	isKept := func(name string) bool {
		for kept := range keep {
			// Podman reports local images with a localhost/ repository prefix
			if kept != "" && (name == string(kept) || strings.HasSuffix(name, "/"+string(kept))) {
				return true
			}
		}
		for ref := range referenced {
			if name == ref || strings.HasSuffix(name, "/"+ref) || strings.HasSuffix(ref, "/"+name) {
				return true
			}
		}
		return false
	}

	var errs []error
	for _, name := range candidates {
		if isKept(name) {
			continue
		}
		if err := c.removeUnpinnedImage(ctx, name, generation); err != nil {
			errs = append(errs, err)
			if errors.Is(err, ErrImagesChanged) {
				break
			}
		}
	}
	return errors.Join(errs...)
}

// removeUnpinnedImage removes the image unless a deploy pinned it, under the
// sweep lock so a deploy's pin and existence check cannot interleave with
// the removal (see PinImageAndCheck). With a non-zero generation, it is
// ErrImagesChanged (and nothing is removed) when the image generation moved
// since: a pin was released, possibly of an image the caller's keep set
// predates
func (c *CommandCM) removeUnpinnedImage(ctx context.Context, name string, generation uint64) error {
	imageSweepMu.Lock()
	defer imageSweepMu.Unlock()
	if generation != 0 && ImageGeneration() != generation {
		return ErrImagesChanged
	}
	if imagePinned(name) {
		c.Debug().Msgf("Keeping image %s pinned by a deploy in progress", name)
		return nil
	}
	c.Info().Msgf("Removing superseded image %s", name)
	return c.RemoveImage(ctx, ImageName(name))
}

// containerImages returns the image references of all containers on the
// host, running or stopped, as the runtime reports them. A plain format
// listing: the json listing's port parsing expects the published port
// mapping of OpenRun containers, which unrelated containers need not have
func (c *CommandCM) containerImages(ctx context.Context) (map[string]bool, error) {
	cmd := exec.CommandContext(ctx, c.config.System.ContainerCommand, "ps", "-a", "--format", "{{.Image}}")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("error listing container images: %s : %s", output, err)
	}
	images := map[string]bool{}
	for _, line := range strings.Split(string(output), "\n") {
		if image := strings.TrimSpace(line); image != "" {
			images[image] = true
		}
	}
	return images, nil
}

func (c *CommandCM) BuildImage(ctx context.Context, imgName ImageName, sourceUrl, containerFile string, containerArgs map[string]string) error {
	targetUrl, found := strings.CutPrefix(c.config.Builder.Mode, "delegate:")
	if found {
		if c.config.System.BuilderAuthToken == "" {
			return fmt.Errorf("system.builder_auth_token must be set when using delegated builds")
		}
		err := sendDelegateBuild(ctx, targetUrl, DelegateRequest{
			ImageTag:       string(imgName),
			ContainerFile:  containerFile,
			ContainerArgs:  containerArgs,
			RegistryConfig: &c.config.Registry,
		}, sourceUrl, c.config.System.BuilderAuthToken)
		if err != nil {
			return fmt.Errorf("error sending delegate build: %w", err)
		}
		return nil
	}

	if c.config.Builder.Mode != "command" && c.config.Builder.Mode != "auto" {
		return fmt.Errorf("invalid builder mode for command based container manager: %s", c.config.Builder.Mode)
	}

	return buildImageCommand(ctx, c.Logger, c.config, imgName, sourceUrl, containerFile, containerArgs, "", c.config.System.ContainerCommand)
}

// BuildImageTarget builds the image up to the named Containerfile stage
// (docker build --target). Used by dev mode to build the toolchain stage of a
// multi stage Containerfile instead of the runtime stage.
func (c *CommandCM) BuildImageTarget(ctx context.Context, imgName ImageName, sourceUrl, containerFile string,
	containerArgs map[string]string, buildTarget string) error {
	if strings.HasPrefix(c.config.Builder.Mode, "delegate:") {
		return fmt.Errorf("delegated builds are not supported in dev mode")
	}
	if c.config.Builder.Mode != "command" && c.config.Builder.Mode != "auto" {
		return fmt.Errorf("invalid builder mode for command based container manager: %s", c.config.Builder.Mode)
	}

	return buildImageCommand(ctx, c.Logger, c.config, imgName, sourceUrl, containerFile, containerArgs, buildTarget, c.config.System.ContainerCommand)
}

func buildImageCommand(ctx context.Context, logger *types.Logger, config *types.ServerConfig,
	imgName ImageName, sourceUrl, containerFile string, containerArgs map[string]string, buildTarget, containerCommand string) error {
	releaseLock, err := acquireBuildLock(ctx, &config.System, string(imgName))
	if err != nil {
		return fmt.Errorf("error acquiring build lock: %w", err)
	}
	defer releaseLock()

	containerFile, err = system.CleanRelativeLocalPath(containerFile)
	if err != nil {
		return fmt.Errorf("invalid container file path: %w", err)
	}
	logger.Debug().Msgf("Building image %s from %s with %s", imgName, containerFile, sourceUrl)
	args := []string{containerCommand, "build", "-t", string(imgName), "-f", containerFile}
	if buildTarget != "" {
		args = append(args, "--target", buildTarget)
	}

	for k, v := range containerArgs {
		args = append(args, "--build-arg", fmt.Sprintf("%s=%s", k, v))
	}

	args = append(args, ".")
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)

	logger.Debug().Msgf("Running command: %s", strings.Join(RedactEnvArgs(args), " "))
	cmd.Dir = sourceUrl
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("error building image: %s : %s", output, err)
	}
	if config.Registry.URL != "" {
		err = pushToRemoteRegistry(ctx, logger, config, string(imgName), &config.Registry)
		if err != nil {
			return fmt.Errorf("error pushing image to remote registry: %w", err)
		}
	}

	return nil
}

func (c *CommandCM) RemoveContainer(ctx context.Context, name ContainerName) error {
	c.Debug().Msgf("Force removing container %s", name)
	cmd := exec.CommandContext(ctx, c.config.System.ContainerCommand, "rm", "--force", string(name))
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("error removing container: %s : %s", output, err)
	}

	return nil
}

// GetContainerState returns the host:port of the running container, "" if not running. running is true if the container is running.
func (c *CommandCM) GetContainerState(ctx context.Context, name ContainerName, expectHash string) (string, bool, error) {
	// expectedHash is ignored for command based container manager, since it does not do in place updates
	containers, err := c.getContainers(ctx, name, true)
	if err != nil {
		return "", false, fmt.Errorf("error getting containers: %w", err)
	}
	if len(containers) == 0 {
		return "", false, nil
	}

	// version hash is not used for command based container manager, since it does not do in place updates
	return "127.0.0.1:" + strconv.Itoa(containers[0].Port), containers[0].State == "running", nil
}

// ContainerExited reports whether the named container is in a terminal state.
// Containers are run without a restart policy, so an exited container never
// recovers on its own and callers waiting on health can fail fast.
func (c *CommandCM) ContainerExited(ctx context.Context, name ContainerName) (bool, string, error) {
	containers, err := c.getContainers(ctx, name, true)
	if err != nil {
		return false, "", fmt.Errorf("error getting containers: %w", err)
	}
	if len(containers) == 0 {
		return false, "", nil
	}
	switch containers[0].State {
	case "exited", "dead", "stopped":
		return true, containers[0].Status, nil
	}
	return false, "", nil
}

func (c *CommandCM) getContainers(ctx context.Context, name ContainerName, getAll bool) ([]Container, error) {
	c.Debug().Msgf("Getting containers with name %s, getAll %t", name, getAll)
	var filters []string
	if name != "" {
		filters = append(filters, fmt.Sprintf("name=%s", name))
	}
	return c.listContainers(ctx, filters, getAll)
}

// ListOpenRunContainers returns running containers started by THIS server
// installation, matched by the server.home ownership label. Scoping matters
// on a shared container daemon: the stale-container sweeper must never stop
// containers owned by another server (another OPENRUN_HOME, a test server,
// or a kubernetes-managed install whose pod containers carry the app.id
// label too). Containers started before the label existed are not returned
func (c *CommandCM) ListOpenRunContainers(ctx context.Context) ([]Container, error) {
	return c.listContainers(ctx, []string{fmt.Sprintf("label=%sserver.home=%s", LABEL_PREFIX, serverHomeLabelValue())}, false)
}

// listContainers runs `<containerCommand> ps --format json` with the given
// filters and parses the result. Handles both Podman (JSON array, Names/Ports
// as arrays) and Docker (newline-separated JSON objects).
func (c *CommandCM) listContainers(ctx context.Context, filters []string, getAll bool) ([]Container, error) {
	args := []string{"ps", "--format", "json"}
	for _, f := range filters {
		args = append(args, "--filter", f)
	}
	if getAll {
		args = append(args, "--all")
	}
	cmd := exec.CommandContext(ctx, c.config.System.ContainerCommand, args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("error listing containers: %s : %s", output, err)
	}

	resp := []Container{}
	if len(output) == 0 {
		c.Debug().Msg("No containers found")
		return resp, nil
	}

	if output[0] == '[' { //nolint:staticcheck
		// Podman format (Names and Ports are arrays)
		type Port struct {
			// only HostPort is needed
			HostPort int `json:"host_port"`
		}

		type ContainerPodman struct {
			ID     string            `json:"ID"`
			Names  []string          `json:"Names"`
			Image  string            `json:"Image"`
			State  string            `json:"State"`
			Status string            `json:"Status"`
			Ports  []Port            `json:"Ports"`
			Labels map[string]string `json:"Labels"`
		}
		result := []ContainerPodman{}

		// JSON output (podman)
		err = json.Unmarshal(output, &result)
		if err != nil {
			return nil, err
		}

		for _, c := range result {
			port := 0
			if len(c.Ports) > 0 {
				port = c.Ports[0].HostPort
			}
			name := ""
			if len(c.Names) > 0 {
				name = c.Names[0]
			}
			resp = append(resp, Container{
				ID:     c.ID,
				Names:  name,
				Image:  c.Image,
				State:  c.State,
				Status: c.Status,
				Port:   port,
				Labels: c.Labels,
			})
		}
	} else if output[0] == '{' {
		// Newline separated JSON (Docker)
		decoder := jsontext.NewDecoder(bytes.NewReader(output))
		for {
			var c Container
			if err := json.UnmarshalDecode(decoder, &c); err == io.EOF {
				break
			} else if err != nil {
				return nil, fmt.Errorf("error decoding container output: %v", err)
			}

			if c.PortString != "" {
				// "Ports":"127.0.0.1:55000-\u003e5000/tcp"
				_, v, ok := strings.Cut(c.PortString, ":")
				if !ok {
					return nil, fmt.Errorf("error parsing \":\" from port string: %s", c.PortString)
				}
				v, _, ok = strings.Cut(v, "-")
				if !ok {
					return nil, fmt.Errorf("error parsing \"-\" from port string: %s", v)
				}

				c.Port, err = strconv.Atoi(v)
				if err != nil {
					return nil, fmt.Errorf("error converting to int port string: %s", v)
				}
			}

			resp = append(resp, c)
		}
	} else {
		return nil, fmt.Errorf("\"%s ps\" returned unknown output: %s", c.config.System.ContainerCommand, output)
	}

	c.Debug().Msgf("Found containers: %+v", resp)
	return resp, nil
}

func (c *CommandCM) GetContainerLogs(ctx context.Context, name ContainerName, linesToShow int) (string, error) {
	c.Debug().Msgf("Getting container logs %s", name)
	lines, err := c.ExecTailN(ctx, c.config.System.ContainerCommand, []string{"logs", string(name)}, linesToShow)
	if err != nil {
		return "", fmt.Errorf("error getting container %s logs: %s", name, err)
	}

	return strings.Join(lines, "\n"), nil
}

func (c *CommandCM) StopContainer(ctx context.Context, name ContainerName) error {
	c.Debug().Msgf("Stopping container %s", name)
	cmd := exec.CommandContext(ctx, c.config.System.ContainerCommand, "stop", "-t", "1", string(name))
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("error stopping container: %s : %s", output, err)
	}

	return nil
}

// RemoveSupersededContainers removes all containers of the given app other
// than keep, running (stopped first, with the stop grace period, so the app
// and its sidecars shut down cleanly) or stopped. Containers are content-hash
// named, so after a committed update the previous version keeps running under
// its own name; this removes those superseded versions at operation commit
// instead of leaving them for the periodic stale container sweeper, which only
// stops them. A stopped superseded container would pin its image, so removing
// it is what lets the superseded image cleanup reclaim the image. Left alone:
// the per app litestream sidecar, the kept version's sidecars and job
// containers (removed by the job runner after their run).
func (c *CommandCM) RemoveSupersededContainers(ctx context.Context, appId types.AppId, keep ContainerName) error {
	containers, err := c.listContainers(ctx, []string{fmt.Sprintf("label=%sapp.id=%s", LABEL_PREFIX, appId)}, true)
	if err != nil {
		return err
	}
	var errs []error
	for _, cont := range containers {
		name := ContainerName(cont.Names)
		if name == "" || name == keep {
			continue
		}
		if cont.HasLabel(LABEL_PREFIX+litestreamRoleLabel, litestreamRoleValue) {
			// The litestream sidecar is per app, not per version; it outlives
			// version container swaps
			continue
		}
		if cont.HasLabel(LABEL_PREFIX+sidecarAppLabel, string(keep)) {
			// App sidecars belong to the version of their app container; the
			// active version's sidecars stay up with it
			continue
		}
		if cont.LabelValue(LABEL_PREFIX+JobRunLabel) != "" {
			// Job containers run in the foreground for a run record, on the
			// version that started them; the job runner removes them
			continue
		}
		if containerActive(cont.State) {
			c.Info().Msgf("Stopping superseded container %s for app %s", name, appId)
			if err := c.StopContainer(ctx, name); err != nil {
				errs = append(errs, err)
			}
		}
		c.Info().Msgf("Removing superseded container %s for app %s", name, appId)
		errs = append(errs, c.RemoveContainer(ctx, name))
	}
	return errors.Join(errs...)
}

// containerActive reports whether a listed container runs, or is about to
// again: a sidecar runs with a restart policy, and one listed as
// restarting (crashed, the daemon about to start it again) is as much on
// the app's volumes as a running one. A stop cancels the pending restart
func containerActive(state string) bool {
	return state == "running" || state == "restarting"
}

// StopSupersededContainers implements SupersededContainerStopper: the app
// containers of the other versions are stopped first, then their sidecars
// (the reverse of the start order, an app may depend on its sidecars). The
// stopped containers are returned sidecars first, the order to restart them
func (c *CommandCM) StopSupersededContainers(ctx context.Context, appId types.AppId, keep ContainerName) ([]SupersededContainer, error) {
	containers, err := c.listContainers(ctx, []string{fmt.Sprintf("label=%sapp.id=%s", LABEL_PREFIX, appId)}, true)
	if err != nil {
		return nil, err
	}
	var apps, sidecars []ContainerName
	for _, cont := range containers {
		name := ContainerName(cont.Names)
		if name == "" || name == keep || !containerActive(cont.State) {
			continue
		}
		if cont.HasLabel(LABEL_PREFIX+litestreamRoleLabel, litestreamRoleValue) ||
			cont.LabelValue(LABEL_PREFIX+JobRunLabel) != "" {
			// Per app (litestream) or per run (jobs), not per version
			continue
		}
		if sidecarApp := cont.LabelValue(LABEL_PREFIX + sidecarAppLabel); sidecarApp != "" {
			if sidecarApp == string(keep) {
				continue // the new version's own sidecar
			}
			sidecars = append(sidecars, name)
			continue
		}
		apps = append(apps, name)
	}

	var errs []error
	stopped := make([]SupersededContainer, 0, len(apps)+len(sidecars))
	stop := func(name ContainerName, sidecar bool) {
		c.Info().Msgf("Stopping previous version container %s of app %s before the new version starts", name, appId)
		// Stopped or not, the container is reported: a failed stop may have
		// left it running
		stopped = append(stopped, SupersededContainer{Name: name, IsSidecar: sidecar})
		if err := c.StopContainer(ctx, name); err != nil {
			errs = append(errs, err)
		}
	}
	for _, name := range apps {
		stop(name, false)
	}
	for _, name := range sidecars {
		stop(name, true)
	}
	return stopped, errors.Join(errs...)
}

// RemoveAppContainers force-removes every container of a deleted app: all
// versions, sidecars and litestream, running or stopped. Callers remove the
// containers of every app being deleted before removing any app's other
// assets (RemoveAppAssets): stage and prod apps share one generated image
// repository, and docker refuses to remove an image still referenced by the
// linked app's (even stopped) containers. Best effort: keeps going past
// individual failures and returns them joined.
func (c *CommandCM) RemoveAppContainers(ctx context.Context, appId types.AppId) error {
	var errs []error
	containers, err := c.listContainers(ctx, []string{fmt.Sprintf("label=%sapp.id=%s", LABEL_PREFIX, appId)}, true)
	if err != nil {
		errs = append(errs, err)
	}
	for _, cont := range containers {
		name := ContainerName(cont.Names)
		if name == "" {
			continue
		}
		c.Info().Msgf("Removing container %s of deleted app %s", name, appId)
		if err := c.RemoveContainer(ctx, name); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// RemoveAppAssets removes a deleted app's remaining local runtime assets: its
// generated images, its named volumes and its per app network. Called after
// RemoveAppContainers has run for every app being deleted, so nothing
// references them anymore. Sidecar images are not removed: foreign images are
// user pulled and may be shared across apps, and app image sidecars use the
// app image, which is removed. Images pushed to a remote registry are not
// touched. Best effort: keeps going past individual failures and returns them
// joined.
func (c *CommandCM) RemoveAppAssets(ctx context.Context, appId types.AppId) error {
	var errs []error
	for _, imageId := range appImageIds(appId) {
		if err := c.removeAppImages(ctx, imageId, nil, 0); err != nil {
			errs = append(errs, err)
		}
	}
	if err := c.removeAppVolumes(ctx, appId); err != nil {
		errs = append(errs, err)
	}
	if err := c.RemoveSidecarNetwork(ctx, appId); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// appImageIds returns the app id forms that key an app's generated images:
// the id itself (dev images, container.separate_stage_prod_images) and, for
// stage/prod apps, the shared stage/prod form with the env prefix stripped
// (the default image naming, see sharedStageProdImageAppID in the app
// package). Stage and prod apps are always deleted together, so removing the
// shared repository is safe.
func appImageIds(appId types.AppId) []types.AppId {
	ids := []types.AppId{appId}
	id := string(appId)
	for _, prefix := range []string{types.ID_PREFIX_APP_PROD, types.ID_PREFIX_APP_STAGE} {
		if rest := strings.TrimPrefix(id, prefix); rest != id && rest != "" {
			ids = append(ids, types.AppId(rest))
		}
	}
	return ids
}

// removeAppVolumes removes the app's named volumes (clv-<appId>-<dir hash>).
// Callers remove the app's containers first so the volumes are unreferenced.
func (c *CommandCM) removeAppVolumes(ctx context.Context, appId types.AppId) error {
	// The volume name filter is a substring match; app ids are fixed length so
	// one app's prefix cannot match another app's volumes
	cmd := exec.CommandContext(ctx, c.config.System.ContainerCommand, "volume", "ls", "-q",
		"--filter", "name=clv-"+string(appId)+"-")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("error listing volumes: %s : %s", output, err)
	}
	var errs []error
	for _, line := range strings.Split(string(output), "\n") {
		name := strings.TrimSpace(line)
		if name == "" {
			continue
		}
		c.Info().Msgf("Removing volume %s of deleted app %s", name, appId)
		rm := exec.CommandContext(ctx, c.config.System.ContainerCommand, "volume", "rm", name)
		if out, err := rm.CombinedOutput(); err != nil {
			errs = append(errs, fmt.Errorf("error removing volume %s: %s : %s", name, out, err))
		}
	}
	return errors.Join(errs...)
}

func (c *CommandCM) StartContainer(ctx context.Context, name ContainerName) error {
	c.Debug().Msgf("Starting container %s", name)
	cmd := exec.CommandContext(ctx, c.config.System.ContainerCommand, "start", string(name))
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("error starting container: %s : %s", output, err)
	}

	return nil
}

const LABEL_PREFIX = "dev.openrun."

// serverHomeLabelValue identifies the server installation that started a
// container: the absolute OPENRUN_HOME. Stable across server restarts
// (unlike the per-process server id), and distinct per installation on a
// shared container daemon
func serverHomeLabelValue() string {
	home := os.Getenv(types.OPENRUN_HOME)
	if abs, err := filepath.Abs(home); err == nil {
		home = abs
	}
	return home
}

// DEV_HASH_LABEL is the label key (under LABEL_PREFIX) stamped on dev mode
// containers with the run hash of their full runtime config
const DEV_HASH_LABEL = "dev.hash"

func (c *CommandCM) RunContainer(ctx context.Context, appEntry *types.AppEntry, sourceDir string, containerName ContainerName,
	imageName ImageName, port int32, envMap map[string]string, volumes []*VolumeInfo,
	containerOptions map[string]string, paramMap map[string]string, versionHash string, isImageSpec bool,
	_ *HealthProbe) error {
	return c.runContainer(ctx, appEntry, sourceDir, containerName, imageName, port, envMap, volumes,
		containerOptions, paramMap, versionHash, nil)
}

// RunDevContainer runs a dev mode container with the fast reload options
// applied: run hash label, working dir override and app command override.
func (c *CommandCM) RunDevContainer(ctx context.Context, appEntry *types.AppEntry, sourceDir string, containerName ContainerName,
	imageName ImageName, port int32, envMap map[string]string, volumes []*VolumeInfo,
	containerOptions map[string]string, paramMap map[string]string, devOpts DevRunOptions) error {
	return c.runContainer(ctx, appEntry, sourceDir, containerName, imageName, port, envMap, volumes,
		containerOptions, paramMap, "", &devOpts)
}

// GetDevContainerInfo reports whether a container with the given name exists,
// whether it carries the given run hash label, its published host port and
// whether it is currently running, using a single listing call.
func (c *CommandCM) GetDevContainerInfo(ctx context.Context, name ContainerName, runHash string) (bool, bool, string, bool, error) {
	containers, err := c.listContainers(ctx, []string{"name=" + string(name)}, true)
	if err != nil {
		return false, false, "", false, fmt.Errorf("error checking dev container: %w", err)
	}
	for _, cont := range containers {
		// The name filter is a substring match, verify exact name
		if cont.Names != string(name) {
			continue
		}
		matches := cont.HasLabel(LABEL_PREFIX+DEV_HASH_LABEL, runHash)
		hostPort := ""
		if cont.Port > 0 {
			hostPort = "127.0.0.1:" + strconv.Itoa(cont.Port)
		}
		return true, matches, hostPort, strings.EqualFold(cont.State, "running"), nil
	}
	return false, false, "", false, nil
}

// RestartDevContainer restarts (or starts, if stopped) a dev mode container
// with no stop grace period, prioritizing the dev feedback loop.
func (c *CommandCM) RestartDevContainer(ctx context.Context, name ContainerName) error {
	c.Debug().Msgf("Restarting dev container %s", name)
	cmd := exec.CommandContext(ctx, c.config.System.ContainerCommand, "restart", "-t", "0", string(name))
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("error restarting container: %s : %s", output, err)
	}
	return nil
}

func (c *CommandCM) runContainer(ctx context.Context, appEntry *types.AppEntry, sourceDir string, containerName ContainerName,
	imageName ImageName, port int32, envMap map[string]string, volumes []*VolumeInfo,
	containerOptions map[string]string, paramMap map[string]string, versionHash string, devOpts *DevRunOptions) error {
	c.Debug().Msgf("Running container %s from image %s with port %d env %+v mountArgs %+v",
		containerName, imageName, port, slices.Collect(maps.Keys(envMap)), volumes)
	publish := fmt.Sprintf("127.0.0.1::%d", port)

	imageUrl := string(imageName)
	if strings.HasPrefix(string(imageName), IMAGE_NAME_PREFIX) && c.config.Registry.URL != "" {
		if c.config.Registry.Project != "" {
			imageUrl = c.config.Registry.URL + "/" + c.config.Registry.Project + "/" + string(imageName)
		} else {
			imageUrl = c.config.Registry.URL + "/" + string(imageName)
		}
	}

	args := []string{"run", "--name", string(containerName), "--detach", "--publish", publish}
	if c.appNetwork != "" {
		args = append(args, "--network", c.appNetwork)
	}
	mountArgs, err := c.genMountArgs(sourceDir, volumes, paramMap)
	if err != nil {
		return fmt.Errorf("error generating mount args: %w", err)
	}
	if len(mountArgs) > 0 {
		args = append(args, mountArgs...)
	}

	args = append(args, "--label", LABEL_PREFIX+"app.id="+string(appEntry.Id))
	args = append(args, "--label", LABEL_PREFIX+"app.path="+appEntry.Path)
	args = append(args, "--label", LABEL_PREFIX+"server.home="+serverHomeLabelValue())
	if devOpts != nil {
		if devOpts.RunHash != "" {
			args = append(args, "--label", fmt.Sprintf("%s%s=%s", LABEL_PREFIX, DEV_HASH_LABEL, devOpts.RunHash))
		}
		if devOpts.WorkDir != "" {
			args = append(args, "--workdir", devOpts.WorkDir)
		}
		if devOpts.Command != "" {
			// Bypass the image entrypoint so the dev command runs as specified
			args = append(args, "--entrypoint", "sh")
		}
	}
	if appEntry.IsDev {
		args = append(args, "--label", LABEL_PREFIX+"dev=true")
	} else {
		args = append(args, "--label", LABEL_PREFIX+"dev=false")
		args = append(args, "--label", LABEL_PREFIX+"app.version="+strconv.Itoa(appEntry.Metadata.VersionMetadata.Version))
		args = append(args, "--label", LABEL_PREFIX+"git.sha="+appEntry.Metadata.VersionMetadata.GitCommit)
		args = append(args, "--label", LABEL_PREFIX+"git.message="+appEntry.Metadata.VersionMetadata.GitMessage)
		args = append(args, "--label", LABEL_PREFIX+"version.hash="+versionHash)
	}

	// Add env args
	for k, v := range envMap {
		args = append(args, "--env", fmt.Sprintf("%s=%s", k, v))
	}

	// Add container related args
	commandOptions, err := ParseCommandOptions(c.config.System.ContainerCommand, containerOptions)
	if err != nil {
		return fmt.Errorf("error parsing command options: %w", err)
	}
	args = append(args, LocalhostHostGatewayArgs(c.config.System.ContainerCommand)...)
	commandOptionArgs, err := CommandOptionArgs(commandOptions, c.config.Security.AllowedContainerArgs)
	if err != nil {
		return err
	}
	args = append(args, commandOptionArgs...)

	args = append(args, imageUrl)
	if devOpts != nil && devOpts.Command != "" {
		args = append(args, "-c", devOpts.Command)
	}

	c.Debug().Msgf("Running container with args: %v", RedactEnvArgs(args))
	cmd := exec.CommandContext(ctx, c.config.System.ContainerCommand, args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("error running container: %s : %s", output, err)
	}

	return nil
}

func (c *CommandCM) DeployContainer(ctx context.Context, req DeployRequest) (DeployResult, error) {
	if err := c.RunContainer(ctx, req.AppEntry, req.SourceDir, req.ContainerName,
		req.ImageName, req.Port, req.EnvMap, req.Volumes, req.ContainerOptions, req.ParamMap,
		req.VersionHash, req.IsImageSpec, req.HealthProbe); err != nil {
		return DeployResult{}, err
	}
	hostNamePort, _, err := c.GetContainerState(ctx, req.ContainerName, req.VersionHash)
	if err != nil {
		return DeployResult{}, err
	}
	return DeployResult{
		ContainerName: req.ContainerName,
		VersionHash:   req.VersionHash,
		HostNamePort:  hostNamePort,
	}, nil
}

// RefreshImage pulls the named image and returns its content-addressable
// digest. It first attempts to extract the manifest digest from RepoDigests
// (which is stable across container managers and matches the digest the
// registry advertises); it falls back to the image config digest (.Id) when
// the local image has no associated RepoDigests entry (e.g. it was built
// locally rather than pulled).
func (c *CommandCM) RefreshImage(ctx context.Context, name ImageName) (string, error) {
	c.Debug().Msgf("Pulling image %s", name)
	pullCmd := exec.CommandContext(ctx, c.config.System.ContainerCommand, "pull", string(name))
	if output, err := pullCmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("error pulling image %s: %s : %w", name, output, err)
	}

	inspectCmd := exec.CommandContext(ctx, c.config.System.ContainerCommand,
		"image", "inspect",
		"--format", "{{if .RepoDigests}}{{index .RepoDigests 0}}{{else}}{{.Id}}{{end}}",
		string(name))
	output, err := inspectCmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("error inspecting image %s: %s : %w", name, output, err)
	}

	value := strings.TrimSpace(string(output))
	if value == "" {
		return "", fmt.Errorf("empty digest from inspect of image %s", name)
	}
	// RepoDigests entries are "repo/name@sha256:abc..."; strip the repo prefix.
	if idx := strings.LastIndex(value, "@"); idx != -1 {
		value = value[idx+1:]
	}
	if value == "" {
		return "", fmt.Errorf("invalid digest from inspect of image %s", name)
	}
	c.Debug().Msgf("Refreshed image %s digest %s", name, value)
	return value, nil
}

func (c *CommandCM) ImageExists(ctx context.Context, name ImageName) (bool, error) {
	if c.config.Registry.URL != "" {
		return ImageExists(ctx, c.Logger, string(name), &c.config.Registry)
	}

	c.Debug().Msgf("Getting images with name %s", name)
	args := []string{"image", "ls", "--quiet", string(name)}
	cmd := exec.CommandContext(ctx, c.config.System.ContainerCommand, args...)
	output, err := cmd.Output()
	if err != nil {
		var stderr string
		if exitErr, ok := err.(*exec.ExitError); ok {
			stderr = string(exitErr.Stderr)
		}
		if ctx.Err() != nil {
			return false, fmt.Errorf("error listing images: %s : %w", stderr, ctx.Err())
		}
		return false, fmt.Errorf("error listing images: %s : %s", stderr, err)
	}

	return strings.TrimSpace(string(output)) != "", nil
}

// ExecTailN executes a command and returns the last n lines of output
func (c *CommandCM) ExecTailN(ctx context.Context, command string, args []string, n int) ([]string, error) {
	if n <= 0 {
		return nil, fmt.Errorf("line count must be positive")
	}
	cmd := exec.CommandContext(ctx, command, args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("error creating stdout pipe: %s", err)
	}

	// Share one pipe so stderr is drained even while stdout remains open.
	// Reading separate pipes sequentially can deadlock a child writing stderr.
	cmd.Stderr = cmd.Stdout

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("error starting command: %s", err)
	}

	// Create a ring buffer to hold the last n lines of output
	ringBuffer := ring.New(n)

	scanner := bufio.NewScanner(stdout)
	for scanner.Scan() {
		// Push the latest line into the ring buffer, displacing the oldest line if necessary
		ringBuffer.Value = scanner.Text()
		ringBuffer = ringBuffer.Next()
	}

	if err := scanner.Err(); err != nil {
		// Reap the process before returning so it does not linger as a zombie
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, fmt.Errorf("error scanning output: %s", err)
	}

	if err := cmd.Wait(); err != nil {
		return nil, fmt.Errorf("error waiting for command: %s", err)
	}

	ret := make([]string, 0, n)
	ringBuffer.Do(func(p any) {
		if line, ok := p.(string); ok {
			ret = append(ret, line)
		}
	})

	return ret, nil
}

func (c CommandCM) VolumeExists(ctx context.Context, name VolumeName) bool {
	c.Debug().Msgf("Checking volume exists %s", name)
	cmd := exec.CommandContext(ctx, c.config.System.ContainerCommand, "volume", "inspect", string(name))
	output, err := cmd.CombinedOutput()
	if err != nil {
		c.Debug().Msgf("volume exists check failed %s %s %s", name, err, output)
	}
	c.Debug().Msgf("volume exists %s %t", name, err == nil)
	return err == nil
}

func (c CommandCM) VolumeCreate(ctx context.Context, name VolumeName, size string) error {
	// docker/podman named volumes are not sized, size is ignored
	c.Debug().Msgf("Creating volume %s", name)
	cmd := exec.CommandContext(ctx, c.config.System.ContainerCommand, "volume", "create", string(name))
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("error creating volume %s: %w %s", name, err, output)
	}
	return nil
}

// checkBindSourceUnchanged is run when a bind mount is passed to the container
// runtime. The source was resolved and checked against the allowed mount
// directories when the app was loaded; a container with write access to a
// mounted directory could since have replaced a path component with a symlink,
// which the runtime would follow to a host path outside the allowed
// directories. An absolute source has to still resolve to itself, a source
// relative path has to stay inside the source directory
func checkBindSourceUnchanged(sourceDir, configured, sourcePath string) error {
	if !filepath.IsAbs(sourcePath) {
		return nil
	}
	resolved, err := system.ResolveExistingPath(sourcePath)
	if err != nil {
		return fmt.Errorf("error resolving bind mount source %s: %w", sourcePath, err)
	}
	if filepath.IsAbs(configured) {
		if resolved != filepath.Clean(sourcePath) {
			return fmt.Errorf("bind mount source %s now resolves to %s through a symlink, refusing to mount", sourcePath, resolved)
		}
		return nil
	}
	if sourceDir == "" {
		return nil
	}
	resolvedDir, err := system.ResolveExistingPath(sourceDir)
	if err != nil {
		return fmt.Errorf("error resolving source dir %s: %w", sourceDir, err)
	}
	inside, err := system.PathWithinDir(resolvedDir, resolved)
	if err != nil {
		return err
	}
	if !inside {
		return fmt.Errorf("bind mount source %s resolves to %s outside the app source, refusing to mount", configured, resolved)
	}
	return nil
}

func (c *CommandCM) genMountArgs(sourceDir string, volumeInfo []*VolumeInfo, paramMap map[string]string) ([]string, error) {
	args := make([]string, 0, len(volumeInfo))

	for _, volInfo := range volumeInfo {
		if volInfo.IsSecret {
			// For cl_secret:file.prop:/data/file.prop, pass file.prop through the template
			// processor, write output to file.prop.gen and then bind mount it as
			// /source_dir/file.prop.gen:/data/file.prop
			tmplFileName := volInfo.SourcePath
			srcFile := makeAbsolute(sourceDir, tmplFileName)
			destFile := path.Join(c.appRunDir, path.Base(tmplFileName)+".gen")
			data := map[string]any{"params": paramMap}
			if sourceDir != "" {
				err := renderTemplate(srcFile, destFile, data)
				if err != nil {
					return nil, fmt.Errorf("error rendering template %s: %w", srcFile, err)
				}
			} else if info, err := os.Lstat(destFile); err == nil && !info.Mode().IsRegular() {
				// Not rendered in this run: only a file left by an earlier
				// render is mounted, never a symlink or directory
				return nil, fmt.Errorf("generated secret file %s is not a regular file", destFile)
			}
			volStr := fmt.Sprintf("%s:%s", destFile, volInfo.TargetPath)
			if volInfo.ReadOnly {
				volStr += ":ro"
			}
			c.Info().Msgf("Mounting secret %s for app %s src %s dest %s", volStr, c.appId, srcFile, destFile)
			args = append(args, fmt.Sprintf("--volume=%s", volStr))
			continue
		}

		if volInfo.VolumeName == "" {
			// bind mount
			sourcePath := makeAbsolute(sourceDir, volInfo.SourcePath)
			if !filepath.IsAbs(sourcePath) {
				// Without a source dir a relative source would be passed as
				// is, and the runtime would take it as the name of a volume
				// shared by every app on the host
				return nil, fmt.Errorf("bind mount source %s is relative to the app source, which is not available for this app", volInfo.SourcePath)
			}
			if err := checkBindSourceUnchanged(sourceDir, volInfo.SourcePath, sourcePath); err != nil {
				return nil, err
			}
			volStr := fmt.Sprintf("%s:%s", sourcePath, volInfo.TargetPath)
			if volInfo.ReadOnly {
				volStr += ":ro"
			}
			args = append(args, fmt.Sprintf("--volume=%s", volStr))
			continue
		}

		dir := volInfo.VolumeName
		if dir == UNNAMED_VOLUME {
			// unnamed volume, use the path for generating the volume name
			dir = volInfo.TargetPath
		}

		genVolumeName := GenVolumeName(c.appId, dir)
		volStr := fmt.Sprintf("%s:%s", genVolumeName, volInfo.TargetPath)
		if volInfo.SourcePath != "" {
			volStr = fmt.Sprintf("%s:%s:%s", genVolumeName, volInfo.SourcePath, volInfo.TargetPath)
		}

		if volInfo.ReadOnly {
			volStr += ":ro"
		}

		c.Info().Msgf("Mounting volume %s for app %s dir %s, mount arg %s", genVolumeName, c.appId, dir, volStr)
		args = append(args, fmt.Sprintf("--volume=%s", volStr))
	}
	return args, nil
}

const (
	DOCKER_COMMAND = "docker"
	PODMAN_COMMAND = "podman"

	kubeHostEnv = "KUBERNETES_SERVICE_HOST"
	kubePortEnv = "KUBERNETES_SERVICE_PORT"
)

func LookupContainerCommand(checkKubernetes bool) string {
	if checkKubernetes {
		// Check if running in Kubernetes
		_, hasHost := os.LookupEnv(kubeHostEnv)
		_, hasPort := os.LookupEnv(kubePortEnv)
		if hasHost || hasPort {
			return types.CONTAINER_KUBERNETES
		}
	}

	// Each lookup walks PATH (several milliseconds on a long PATH), so the
	// two run concurrently. podman is preferred when both are installed
	podmanExec := make(chan string, 1)
	go func() {
		podmanExec <- system.FindExec(PODMAN_COMMAND)
	}()
	dockerExec := system.FindExec(DOCKER_COMMAND)
	if podman := <-podmanExec; podman != "" {
		return podman
	}
	return dockerExec
}
