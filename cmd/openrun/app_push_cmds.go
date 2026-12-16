// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/openrundev/openrun/internal/devpush"
	"github.com/openrundev/openrun/internal/system"
	"github.com/openrundev/openrun/internal/types"
	"github.com/urfave/cli/v2"
)

const (
	pushExitReloadError   = 1 // the app did not reload
	pushExitNeedsApproval = 2 // plugin permissions are waiting for approval

	pushServerWaitSecs  = 60 // the longest one commit request waits for the reload
	pushRetries         = 3  // plan/commit rounds when the source or the server changed in between
	pushPollInterval    = 2 * time.Second
	pushWatchDebounce   = 300 * time.Millisecond
	pushPlanPath        = "/_openrun/app/push/plan"
	pushCommitPath      = "/_openrun/app/push"
	pushFilePath        = "/_openrun/app/push/file"
	pushDevStatusPath   = "/_openrun/app/dev_status"
	pushCreateAppPath   = "/_openrun/app"
	pushDefaultWaitSecs = 900
)

func appPushCommand(commonFlags []cli.Flag, clientConfig *types.ClientConfig) *cli.Command {
	flags := make([]cli.Flag, 0, len(commonFlags)+10)
	flags = append(flags, commonFlags...)
	flags = append(flags, newBoolFlag("watch", "w", "Keep running and push again whenever a source file changes", false))
	flags = append(flags, newBoolFlag("create", "", "Create the dev app if it does not exist", false))
	flags = append(flags, newStringFlag("profile", "", "With --create: the builder profile of the dev app (openrun app profile list)", ""))
	flags = append(flags, &cli.StringSliceFlag{Name: "service", Usage: "With --create --profile: a service to bind to the app, out of the ones the profile offers, like postgres/main"})
	flags = append(flags, newStringFlag("from", "", "With --create: the published app the dev app starts from, to change that app. Its source is written into an empty <sourceDir>", ""))
	flags = append(flags, newBoolFlag("approve", "a", "Approve the plugin permissions the pushed source needs", false))
	flags = append(flags, newBoolFlag("no-delete", "", "Do not delete files on the server which are gone locally", false))
	flags = append(flags, newIntFlag("wait", "", "Seconds to wait for the app reload (an image build can take minutes)", pushDefaultWaitSecs))
	flags = append(flags, newStringFlag("format", "f", "Output format: text or json", "text"))
	flags = append(flags, dryRunFlag())

	return &cli.Command{
		Name:      "push",
		Usage:     "Push a local source directory to a dev app and reload it",
		Flags:     flags,
		ArgsUsage: "<sourceDir> <appPath>",
		UsageText: `args: <sourceDir> <appPath>

<sourceDir> is the local directory with the app source. <appPath> is the dev app to push to, a dev app
created without a source (openrun app push --create, or the create_app MCP tool with dev set), whose
source directory is allocated by the server.

The push uploads the files which differ from the server's copy, deletes the files which an earlier push
uploaded and which are gone locally, reloads the app once and prints the result. Files the server generates
in the source directory (config_gen.lock, *_gen.go.html, static/gen) are downloaded into <sourceDir>, so
that the local directory is complete and can be committed to git.

With --create --profile the dev app gets a builder profile (openrun app profile list): its spec, the
services picked with --service, and instructions for writing the app, which are printed. The scaffold files
of the spec are written into <sourceDir> when it is empty.

With --create --from the dev app is made to change a published app: it gets the settings of that app (spec,
auth, params, bindings), the source of the app is written into <sourceDir> when it is empty, and a publish of
the dev app updates the app. The app is read from where the profile publishes: the git repo of the profile,
or the app on this server. An app which was not published there is copied, to be published at a new path.

A dev app is released as a prod app with openrun app publish, from the source the server has.

Files excluded from the push: .git, node_modules, .venv, __pycache__ and editor temp files, what the
.gitignore files exclude, and the patterns in an optional .openrunignore file in <sourceDir> (gitignore
syntax; a !pattern line includes a path which the other rules exclude).

Exit status: 0 the app reloaded, 1 the reload failed (the error is printed), 2 plugin permissions need approval.

Examples:
  Create the dev app and push: openrun app push --create ./myapp /myapp
  Create it with a builder profile and a database: openrun app push --create --profile team --service postgres ./myapp /myapp
  Change a published app: openrun app push --create --from /team/myapp ./myapp /dev/me/myapp
  Push after editing: openrun app push ./myapp /myapp
  Push and approve new plugin permissions: openrun app push --approve ./myapp /myapp
  Push on every save: openrun app push --watch ./myapp /myapp
  Show what a push would change: openrun app push --dry-run ./myapp /myapp
  Release the dev app as a prod app: openrun app publish /myapp /myapp_prod`,

		Action: func(cCtx *cli.Context) error {
			if cCtx.NArg() != 2 {
				return fmt.Errorf("expected two arguments: <sourceDir> <appPath>")
			}
			format := cCtx.String("format")
			if format != "text" && format != FORMAT_JSON {
				return fmt.Errorf("invalid format %q, expected text or json", format)
			}
			// Resolved before the client is created, which changes the working directory
			sourceDir, err := filepath.Abs(cCtx.Args().Get(0))
			if err != nil {
				return err
			}
			if info, err := os.Stat(sourceDir); err != nil || !info.IsDir() {
				return fmt.Errorf("source directory %s does not exist", sourceDir)
			}
			// A symlinked source dir is used at its target: a directory walk
			// (the scan, the watch) does not descend into a symlinked root
			if sourceDir, err = filepath.EvalSymlinks(sourceDir); err != nil {
				return err
			}

			client := newHttpClient(clientConfig)
			defer client.CloseIdleConnections()
			pusher := &sourcePusher{
				cCtx:      cCtx,
				client:    client,
				sourceDir: sourceDir,
				appPath:   cCtx.Args().Get(1),
				approve:   cCtx.Bool("approve"),
				noDelete:  cCtx.Bool("no-delete"),
				create:    cCtx.Bool("create"),
				profile:   cCtx.String("profile"),
				services:  cCtx.StringSlice("service"),
				from:      cCtx.String("from"),
				dryRun:    cCtx.Bool(DRY_RUN_FLAG),
				wait:      time.Duration(cCtx.Int("wait")) * time.Second,
				json:      format == FORMAT_JSON,
			}
			if pusher.wait < 0 {
				return fmt.Errorf("--wait is a number of seconds, zero or more")
			}
			if (pusher.profile != "" || len(pusher.services) > 0 || pusher.from != "") && !pusher.create {
				return fmt.Errorf("--profile, --service and --from are used with --create: they are set when the dev app is created")
			}
			if pusher.from != "" && len(pusher.services) > 0 {
				return fmt.Errorf("--service is not used with --from: the dev app is bound to the services of the app it starts from")
			}
			if len(pusher.services) > 0 && pusher.profile == "" && pusher.from == "" {
				return fmt.Errorf("--service picks from the services a profile offers: name the profile with --profile")
			}

			ctx, stop := signal.NotifyContext(cCtx.Context, os.Interrupt)
			defer stop()
			if cCtx.Bool("watch") {
				if pusher.dryRun {
					return fmt.Errorf("--watch and --%s cannot be used together", DRY_RUN_FLAG)
				}
				return pusher.watch(ctx)
			}
			result, err := pusher.push(ctx)
			if err != nil {
				return err
			}
			return pusher.report(result)
		},
	}
}

func appDevStatusCommand(commonFlags []cli.Flag, clientConfig *types.ClientConfig) *cli.Command {
	flags := make([]cli.Flag, 0, len(commonFlags)+2)
	flags = append(flags, commonFlags...)
	flags = append(flags, newIntFlag("logs", "l", "Number of trailing container log lines to show", 0))
	flags = append(flags, newStringFlag("format", "f", "Output format: text or json", "text"))

	return &cli.Command{
		Name:      "dev-status",
		Usage:     "Show the last reload result of a dev app, with its error and container logs",
		Flags:     flags,
		ArgsUsage: "<appPath>",
		UsageText: `args: <appPath>

<appPath> is a dev app. Shows the result of its last reload with the error (which includes the image build
output for a failed build), the plugin permissions waiting for approval and, with --logs, the last lines of
its container's logs.

Exit status: 0 the app reloaded, 1 the reload failed, 2 plugin permissions need approval.

Examples:
  Status of a dev app: openrun app dev-status /myapp
  With the last 100 container log lines: openrun app dev-status --logs 100 /myapp`,

		Action: func(cCtx *cli.Context) error {
			if cCtx.NArg() != 1 {
				return fmt.Errorf("expected one argument: <appPath>")
			}
			format := cCtx.String("format")
			if format != "text" && format != FORMAT_JSON {
				return fmt.Errorf("invalid format %q, expected text or json", format)
			}
			client := newHttpClient(clientConfig)
			defer client.CloseIdleConnections()
			pusher := &sourcePusher{cCtx: cCtx, client: client, appPath: cCtx.Args().Get(0), json: format == FORMAT_JSON}
			status, err := pusher.status(cCtx.Int("logs"))
			if err != nil {
				return err
			}
			return pusher.report(&pushResult{status: status, statusOnly: true})
		},
	}
}

// sourcePusher pushes a local source dir to a dev app with a managed source
type sourcePusher struct {
	cCtx      *cli.Context
	client    *system.HttpClient
	sourceDir string
	appPath   string
	approve   bool
	noDelete  bool
	create    bool
	profile   string   // with create: the builder profile of the dev app
	services  []string // with create and profile: services to bind
	from      string   // with create: the published app the dev app starts from
	dryRun    bool
	wait      time.Duration
	json      bool
	// created is the profile of the dev app this pusher created, with the
	// scaffold files it wrote: kept over the retries of the push
	created  *types.AppProfile
	scaffold []string
	// startedFrom is set when this pusher created the dev app from a
	// published app, with the source files it wrote
	startedFrom *types.AppFromInfo
	fromWritten []string
}

// pushResult is the outcome of one push
type pushResult struct {
	status     *types.DevStatusResponse
	plan       *types.PushPlanResponse // dry run only
	skipped    []devpush.Skipped
	changed    int
	deleted    int
	committed  bool
	profile    *types.AppProfile  // the push created the app with this profile
	from       *types.AppFromInfo // the push created the app from this app
	fromFiles  []string           // source files of that app written into the source dir
	scaffold   []string           // scaffold files written into the source dir
	reloadOnly bool               // committed with nothing to send, to reload the app
	statusOnly bool
	downloaded []string // server generated files written into the source dir
	removed    []string // stale generated files removed from the source dir
	// files is the manifest the server has after the push: what was
	// scanned before it, not what the source dir holds when it returns
	files []types.PushFile
}

func (p *sourcePusher) status(logs int) (*types.DevStatusResponse, error) {
	values := url.Values{}
	values.Add("appPath", p.appPath)
	if logs > 0 {
		values.Add("logs", strconv.Itoa(logs))
	}
	var status types.DevStatusResponse
	if err := p.client.Get(pushDevStatusPath, values, &status); err != nil {
		return nil, err
	}
	return &status, nil
}

// push runs one push: scan, plan, sync the generated files, upload, wait
// for the reload. The plan and commit are repeated when the source or the
// server's copy changed between them
func (p *sourcePusher) push(ctx context.Context) (*pushResult, error) {
	var lastErr error
	for attempt := 0; attempt < pushRetries; attempt++ {
		result, retry, err := p.pushOnce(ctx)
		if err == nil {
			return result, nil
		}
		if !retry {
			return nil, err
		}
		lastErr = err
	}
	return nil, lastErr
}

func (p *sourcePusher) pushOnce(ctx context.Context) (_ *pushResult, retry bool, _ error) {
	scan, err := devpush.ScanDir(p.sourceDir)
	if err != nil {
		return nil, false, err
	}
	manifest := &types.PushManifest{Path: p.appPath, Files: scan.Files, Approve: p.approve, NoDelete: p.noDelete}
	if manifest.Files == nil {
		manifest.Files = []types.PushFile{}
	}

	var plan types.PushPlanResponse
	err = p.client.Post(pushPlanPath, nil, manifest, &plan)
	if err == nil && p.from != "" && len(scan.Files) == 0 {
		// the empty dir was meant to receive the source of the --from app:
		// pushed to an app which exists, it would delete that app's source
		return nil, false, fmt.Errorf("dev app %s exists and %s is empty: --from applies when the app is created, so the source of %s was not written. Use another dev app path",
			p.appPath, p.sourceDir, p.from)
	}
	if isStatus(err, http.StatusNotFound) && p.create {
		if p.dryRun {
			return nil, false, fmt.Errorf("app %s does not exist; it would be created by --create", p.appPath)
		}
		// The source of the app starts an empty source dir only: a dir
		// with files is pushed as it is
		request := types.CreateAppRequest{Path: p.appPath, IsDev: true, Profile: p.profile, Services: p.services,
			From: p.from, FromSource: p.from != "" && len(scan.Files) == 0}
		var created types.AppCreateResponse
		if err := p.client.Post(pushCreateAppPath, nil, request, &created); err != nil {
			return nil, false, fmt.Errorf("error creating dev app %s: %w", p.appPath, err)
		}
		if !p.json {
			printStdout(p.cCtx, "Created dev app %s\n", p.appPath)
		}
		if p.startedFrom = created.From; p.startedFrom != nil {
			if p.fromWritten, err = writeSourceFiles(p.sourceDir, p.startedFrom.Files); err != nil {
				return nil, false, fmt.Errorf("error writing the source of %s: %w", p.from, err)
			}
			p.startedFrom.Files = nil
			if scan, err = devpush.ScanDir(p.sourceDir); err != nil {
				return nil, false, err
			}
			if manifest.Files = scan.Files; manifest.Files == nil {
				manifest.Files = []types.PushFile{}
			}
		}
		if p.created = created.Profile; p.created != nil {
			// The scaffold of the profile's spec starts an empty source dir,
			// and is part of this push
			if len(scan.Files) == 0 && len(p.created.Files) > 0 {
				if p.scaffold, err = writeScaffold(p.sourceDir, p.created.Files); err != nil {
					return nil, false, fmt.Errorf("error writing the scaffold files: %w", err)
				}
				if scan, err = devpush.ScanDir(p.sourceDir); err != nil {
					return nil, false, err
				}
				if manifest.Files = scan.Files; manifest.Files == nil {
					manifest.Files = []types.PushFile{}
				}
			}
		}
		err = p.client.Post(pushPlanPath, nil, manifest, &plan)
	}
	if err != nil {
		if isStatus(err, http.StatusNotFound) {
			return nil, false, fmt.Errorf("%w (use --create to create the dev app)", err)
		}
		return nil, false, err
	}

	result := &pushResult{skipped: scan.Skipped, profile: p.created, scaffold: p.scaffold, from: p.startedFrom, fromFiles: p.fromWritten}
	if p.dryRun {
		result.plan = &plan
		return result, false, nil
	}
	if len(plan.Conflicts) > 0 {
		return nil, false, fmt.Errorf("push is blocked by content on the server which push did not upload: %s. "+
			"Rename the local path, or delete the app and push again", strings.Join(plan.Conflicts, ", "))
	}

	// Outputs the server removed are removed locally before the commit, so
	// that they are not pushed back
	result.removed = p.removeStaleGenerated(plan.GeneratedRemoved)
	if len(result.removed) > 0 {
		manifest.Files = slices.DeleteFunc(manifest.Files, func(file types.PushFile) bool {
			return slices.Contains(result.removed, file.Name)
		})
	}

	var status *types.DevStatusResponse
	if len(plan.Missing) == 0 && len(plan.Delete) == 0 && plan.Generation > 0 && !p.approve {
		// Nothing to send. The commit is skipped only while the app is fine:
		// after a failed reload (say the image registry was unreachable) or
		// a server restart, pushing the same source reloads the app again
		if status, err = p.status(0); err != nil {
			return nil, false, err
		}
		if status.State != types.DevStateOk && status.State != types.DevStateReloading {
			status = nil
		}
	}
	// --wait covers the commit request and the polling after it
	deadline := time.Now().Add(p.wait)
	if status == nil {
		commit, err := p.commit(ctx, manifest, plan.Missing)
		if err != nil {
			return nil, isStatus(err, http.StatusConflict) || errors.Is(err, devpush.ErrSourceChanged), err
		}
		result.committed, result.changed, result.deleted = true, commit.Changed, commit.Deleted
		status = &commit.DevStatusResponse
	}

	// A reload which outlasts the commit request (an image build)
	for status.State == types.DevStateReloading && time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return nil, false, ctx.Err()
		case <-time.After(pushPollInterval):
		}
		if status, err = p.status(0); err != nil {
			return nil, false, err
		}
	}

	result.files = manifest.Files
	if result.downloaded, err = p.downloadGenerated(status.Generated); err != nil {
		return nil, false, err
	}
	result.removed = append(result.removed, p.removeStaleGenerated(status.GeneratedRemoved)...)
	result.reloadOnly = result.committed && result.changed == 0 && result.deleted == 0
	result.status = status
	return result, false, nil
}

func isStatus(err error, code int) bool {
	var reqErr types.RequestError
	return errors.As(err, &reqErr) && reqErr.Code == code
}

// commit uploads the manifest and the missing files as one multipart request
func (p *sourcePusher) commit(ctx context.Context, manifest *types.PushManifest, missing []string) (*types.PushCommitResponse, error) {
	wanted := make(map[string]bool, len(missing))
	for _, name := range missing {
		wanted[name] = true
	}
	var upload []types.PushFile
	for _, file := range manifest.Files {
		if wanted[file.Name] {
			upload = append(upload, file)
		}
	}

	pipeReader, pipeWriter := io.Pipe()
	writer := multipart.NewWriter(pipeWriter)
	bodyErr := make(chan error, 1) // the error which ended the request body
	go func() {
		err := func() error {
			part, err := writer.CreateFormField("manifest")
			if err != nil {
				return err
			}
			if err := json.MarshalWrite(part, manifest); err != nil {
				return err
			}
			if len(upload) > 0 {
				if part, err = writer.CreateFormFile("files", "files.tar"); err != nil {
					return err
				}
				if err := devpush.WriteTar(part, p.sourceDir, upload); err != nil {
					return err
				}
			}
			return writer.Close()
		}()
		bodyErr <- err
		pipeWriter.CloseWithError(err) //nolint:errcheck
	}()
	// A source file which shrank or went away during the upload ends the
	// body early: whatever the request then fails with, the push is retried
	// from a new scan
	sourceChanged := func() error {
		select {
		case err := <-bodyErr:
			if errors.Is(err, devpush.ErrSourceChanged) {
				return err
			}
		default:
		}
		return nil
	}

	values := url.Values{}
	values.Add("wait", strconv.Itoa(min(int(p.wait/time.Second), pushServerWaitSecs)))
	resp, err := p.client.PostRaw(ctx, pushCommitPath, values, writer.FormDataContentType(), pipeReader)
	if err != nil {
		_ = pipeReader.CloseWithError(err)
		if changed := sourceChanged(); changed != nil {
			return nil, changed
		}
		return nil, err
	}
	defer resp.Body.Close() //nolint:errcheck
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		if changed := sourceChanged(); changed != nil {
			return nil, changed
		}
		return nil, p.client.ResponseError(resp.StatusCode, body)
	}
	var commit types.PushCommitResponse
	if err := json.Unmarshal(body, &commit); err != nil {
		return nil, fmt.Errorf("error parsing response: %w", err)
	}
	return &commit, nil
}

// downloadGenerated writes the server generated files which differ locally
// into the source dir. The writes are confined to the dir: a symlink in the
// checkout is not followed out of it
func (p *sourcePusher) downloadGenerated(generated []types.PushGenerated) ([]string, error) {
	if len(generated) == 0 {
		return nil, nil
	}
	local, err := devpush.OpenLocalDir(p.sourceDir)
	if err != nil {
		return nil, err
	}
	defer local.Close() //nolint:errcheck
	var downloaded []string
	for _, file := range generated {
		if devpush.ValidName(file.Name) != nil {
			continue
		}
		if sha, ok := local.Hash(file.Name); ok && sha == file.Sha256 {
			continue
		}
		values := url.Values{}
		values.Add("appPath", p.appPath)
		values.Add("name", file.Name)
		var content types.PushFileResponse
		if err := p.client.Get(pushFilePath, values, &content); err != nil {
			if isStatus(err, http.StatusNotFound) {
				continue // removed since it was listed
			}
			return downloaded, fmt.Errorf("error downloading generated file %s: %w", file.Name, err)
		}
		if err := local.Write(file.Name, content.Content); err != nil {
			return downloaded, fmt.Errorf("error writing generated file %s: %w", file.Name, err)
		}
		downloaded = append(downloaded, file.Name)
	}
	return downloaded, nil
}

// removeStaleGenerated deletes the local copies of outputs the server has
// removed. Only an unmodified copy is deleted: a file with other content is
// the user's own. Confined to the source dir like downloadGenerated
func (p *sourcePusher) removeStaleGenerated(removed []types.PushGenerated) []string {
	if len(removed) == 0 {
		return nil
	}
	local, err := devpush.OpenLocalDir(p.sourceDir)
	if err != nil {
		return nil
	}
	defer local.Close() //nolint:errcheck
	var deleted []string
	for _, file := range removed {
		if devpush.ValidName(file.Name) != nil {
			continue
		}
		if sha, ok := local.Hash(file.Name); !ok || sha != file.Sha256 {
			continue
		}
		if err := local.Remove(file.Name); err == nil {
			deleted = append(deleted, file.Name)
		}
	}
	return deleted
}

// report prints the result of a push or a status check and returns the exit
// status as an error
func (p *sourcePusher) report(result *pushResult) error {
	if result.plan != nil {
		return p.reportPlan(result)
	}
	status := result.status
	if p.json {
		doc := map[string]any{"status": status}
		if !result.statusOnly {
			doc["committed"] = result.committed
			doc["changed"] = result.changed
			doc["deleted"] = result.deleted
			doc["downloaded"] = append([]string{}, result.downloaded...)
			doc["removed_locally"] = append([]string{}, result.removed...)
			if result.from != nil {
				doc["from"] = result.from
				doc["from_written"] = append([]string{}, result.fromFiles...)
				p.startedFrom, p.from = nil, "" // reported once: a later push (--watch) is to the app which exists
			}
			if result.profile != nil {
				doc["profile"] = result.profile
				doc["scaffold_written"] = append([]string{}, result.scaffold...)
				p.created = nil // reported once
			}
		}
		if err := json.MarshalEncode(newJSONEncoder(p.cCtx.App.Writer, true), doc, deterministicJSON); err != nil {
			return err
		}
		printStdout(p.cCtx, "\n")
		return pushExit(status)
	}

	if from := result.from; from != nil {
		p.startedFrom, p.from = nil, "" // reported once: a later push (--watch) is to the app which exists
		where := "this server"
		if from.Origin == "git" {
			where = "the profile's git repo"
		}
		if len(result.fromFiles) > 0 {
			printStdout(p.cCtx, "Started from %s (read from %s): wrote %d source file(s) into %s\n", from.App, where, len(result.fromFiles), p.sourceDir)
		} else {
			printStdout(p.cCtx, "Started from %s (read from %s): the source directory is not empty, so the source of the app was not written and the directory is pushed as it is\n", from.App, where)
		}
		if from.PublishPath == "" {
			printStdout(p.cCtx, "%s is not published where this dev app publishes: the dev app is a copy, publish it to a new path\n", from.App)
		}
	} else if p.from != "" && !result.statusOnly {
		printStdout(p.cCtx, "Note: the app exists: --from applies when the app is created\n")
	}
	if profile := result.profile; profile != nil {
		p.created = nil // reported once
		printStdout(p.cCtx, "Profile %s", profile.Name)
		if len(profile.BoundServices) > 0 {
			printStdout(p.cCtx, ", bound to %s", strings.Join(profile.BoundServices, ", "))
		}
		printStdout(p.cCtx, "\n")
		switch {
		case len(result.scaffold) > 0:
			printStdout(p.cCtx, "Wrote %d scaffold file(s) of the %s spec: %s\n", len(result.scaffold), profile.Spec, strings.Join(result.scaffold, ", "))
		case len(profile.Files) > 0 && result.from == nil:
			printStdout(p.cCtx, "The source directory is not empty: the scaffold files of the %s spec were not written (%s)\n",
				profile.Spec, strings.Join(sortedKeys(profile.Files), ", "))
		}
		printProfileInstructions(p.cCtx, profile)
	} else if p.profile != "" && !result.statusOnly && status.Profile != p.profile {
		has := "no profile"
		if status.Profile != "" {
			has = "the profile " + status.Profile
		}
		printStdout(p.cCtx, "Note: the app exists, with %s: --profile applies when the app is created\n", has)
	}

	switch {
	case result.statusOnly:
		printStdout(p.cCtx, "App %s", status.Path)
		if status.ManagedSource {
			printStdout(p.cCtx, " (push generation %d)", status.Generation)
		}
		printStdout(p.cCtx, "\n")
	case result.reloadOnly:
		printStdout(p.cCtx, "Nothing to push to %s: the server has the same source; reloaded the app\n", status.Path)
	case result.committed:
		printStdout(p.cCtx, "Pushed to %s: %d file(s) changed, %d deleted\n", status.Path, result.changed, result.deleted)
	default:
		printStdout(p.cCtx, "Nothing to push to %s: the server has the same source\n", status.Path)
	}
	if len(result.downloaded) > 0 {
		printStdout(p.cCtx, "Downloaded %d generated file(s): %s\n", len(result.downloaded), strings.Join(result.downloaded, ", "))
	}
	if len(result.removed) > 0 {
		printStdout(p.cCtx, "Removed %d stale generated file(s) locally: %s\n", len(result.removed), strings.Join(result.removed, ", "))
	}

	switch status.State {
	case types.DevStateEmpty:
		printStdout(p.cCtx, "No source has been pushed yet\n")
	case types.DevStateReloading:
		printStdout(p.cCtx, "Reload is still running; check with: openrun app dev-status %s\n", status.Path)
	case types.DevStateUnknown:
		printStdout(p.cCtx, "No reload since the server started; the app loads on its next request or push\n")
	default:
		if status.Reload != nil {
			if status.Reload.Error == "" {
				printStdout(p.cCtx, "Reload ok in %dms\n", status.Reload.DurationMs)
			} else {
				printStdout(p.cCtx, "Reload FAILED (%s) after %dms:\n%s\n", status.Reload.Phase, status.Reload.DurationMs, status.Reload.Error)
			}
		}
	}
	if status.Approval != nil && status.Approval.NeedsApproval {
		if len(status.Approval.NewLoads) > 0 {
			printStdout(p.cCtx, "Needs approval: plugins %v, permissions:\n", status.Approval.NewLoads)
		} else {
			printStdout(p.cCtx, "Needs approval: permissions:\n")
		}
		for _, perm := range status.Approval.NewPermissions {
			printStdout(p.cCtx, "  %s.%s %v\n", perm.Plugin, perm.Method, perm.Arguments)
		}
		printStdout(p.cCtx, "Approve with: openrun app push --approve <sourceDir> %s (or openrun app approve %s)\n", status.Path, status.Path)
	}
	if status.Container != nil {
		printStdout(p.cCtx, "Container %s: %s\n", status.Container.Name, status.Container.State)
		if status.Container.Logs != "" {
			printStdout(p.cCtx, "--- container logs ---\n%s\n", strings.TrimRight(status.Container.Logs, "\n"))
		}
	}
	if status.Url != "" {
		printStdout(p.cCtx, "URL: %s\n", status.Url)
	}
	if status.PublishPath != "" {
		printStdout(p.cCtx, "Published as %s; publish this source with: openrun app publish %s\n", status.PublishPath, status.Path)
	}
	return pushExit(status)
}

func (p *sourcePusher) reportPlan(result *pushResult) error {
	plan := result.plan
	if p.json {
		doc := map[string]any{"plan": plan, "skipped": result.skipped}
		if err := json.MarshalEncode(newJSONEncoder(p.cCtx.App.Writer, true), doc, deterministicJSON); err != nil {
			return err
		}
		printStdout(p.cCtx, "\n")
		return nil
	}
	printStdout(p.cCtx, "Dry run for %s (push generation %d)\n", p.appPath, plan.Generation)
	printList := func(title string, names []string) {
		printStdout(p.cCtx, "%s: %d\n", title, len(names))
		for _, name := range names {
			printStdout(p.cCtx, "  %s\n", name)
		}
	}
	printList("Upload", plan.Missing)
	printList("Delete on the server", plan.Delete)
	if len(plan.Conflicts) > 0 {
		printList("Blocked by content push did not upload", plan.Conflicts)
	}
	printStdout(p.cCtx, "Skipped locally: %d\n", len(result.skipped))
	for _, skipped := range result.skipped {
		printStdout(p.cCtx, "  %s (%s)\n", skipped.Name, skipped.Reason)
	}
	return nil
}

// pushExit maps the app state to the command's exit status
func pushExit(status *types.DevStatusResponse) error {
	switch status.State {
	case types.DevStateNeedsApproval:
		return cli.Exit("", pushExitNeedsApproval)
	case types.DevStateError:
		return cli.Exit("", pushExitReloadError)
	}
	return nil
}

// syncedFiles returns the manifest of the source dir as the push left it:
// the committed files, with the generated files the push downloaded or
// removed locally taken from the dir
func (p *sourcePusher) syncedFiles(result *pushResult) []types.PushFile {
	files := slices.DeleteFunc(slices.Clone(result.files), func(file types.PushFile) bool {
		return slices.Contains(result.downloaded, file.Name) || slices.Contains(result.removed, file.Name)
	})
	if len(result.downloaded) > 0 {
		if scan, err := devpush.ScanDir(p.sourceDir); err == nil {
			for _, file := range scan.Files {
				if slices.Contains(result.downloaded, file.Name) {
					files = append(files, file)
				}
			}
		}
	}
	slices.SortFunc(files, func(a, b types.PushFile) int { return strings.Compare(a.Name, b.Name) })
	return files
}

// watch pushes once, then again after each change in the source dir
func (p *sourcePusher) watch(ctx context.Context) error {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	defer watcher.Close() //nolint:errcheck
	addDirs := func(root string) {
		_ = filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
			if err != nil || !entry.IsDir() {
				return nil
			}
			switch entry.Name() {
			case ".git", "node_modules", ".venv", "__pycache__":
				return filepath.SkipDir
			}
			_ = watcher.Add(path)
			return nil
		})
	}
	addDirs(p.sourceDir)

	// synced is the source the last push left in place: the manifest it
	// committed (scanned before the push, so an edit made while it ran is
	// not part of it) with the generated files the push itself wrote or
	// removed locally. A scan which equals it starts no push
	var synced []types.PushFile
	pushed := false
	inSync := func() bool {
		scan, err := devpush.ScanDir(p.sourceDir)
		return err == nil && pushed && slices.Equal(scan.Files, synced)
	}
	runPush := func() bool {
		result, err := p.push(ctx)
		if err != nil {
			if ctx.Err() == nil {
				fmt.Fprintf(p.cCtx.App.ErrWriter, "push failed: %s\n", err) //nolint:errcheck
			}
			return false
		}
		synced, pushed = p.syncedFiles(result), true
		_ = p.report(result) // the exit status applies to the one-shot push only
		return true
	}
	runPush()
	if !p.json {
		printStdout(p.cCtx, "Watching %s for changes, Ctrl-C to stop\n", p.sourceDir)
	}

	var timer *time.Timer
	var fire <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return nil
		case event, ok := <-watcher.Events:
			if !ok {
				return nil
			}
			if event.Has(fsnotify.Create) {
				if info, statErr := os.Stat(event.Name); statErr == nil && info.IsDir() {
					addDirs(event.Name)
				}
			}
			if timer == nil {
				timer = time.NewTimer(pushWatchDebounce)
			} else {
				timer.Reset(pushWatchDebounce)
			}
			fire = timer.C
		case <-fire:
			fire = nil
			// An edit made during a push is checked for again, whether or
			// not its event is still queued. A failed push is not retried
			// by itself: the next change in the source dir starts one
			if !inSync() && runPush() {
				timer.Reset(pushWatchDebounce)
				fire = timer.C
			}
		case watchErr, ok := <-watcher.Errors:
			if !ok {
				return nil
			}
			fmt.Fprintf(p.cCtx.App.ErrWriter, "watch error: %s\n", watchErr) //nolint:errcheck
		}
	}
}
