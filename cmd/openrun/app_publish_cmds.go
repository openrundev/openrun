// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json/v2"
	"fmt"
	"net/url"
	"strings"

	"github.com/openrundev/openrun/internal/devpush"
	"github.com/openrundev/openrun/internal/types"
	"github.com/urfave/cli/v2"
)

const (
	publishAppPath   = "/_openrun/app/publish"
	listProfilesPath = "/_openrun/app_profiles"
	getProfilePath   = "/_openrun/app_profile"
)

func appPublishCommand(commonFlags []cli.Flag, clientConfig *types.ClientConfig) *cli.Command {
	flags := make([]cli.Flag, 0, len(commonFlags)+6)
	flags = append(flags, commonFlags...)
	flags = append(flags, newBoolFlag("approve", "a", "Local publish: approve the plugin permissions the source needs", false))
	flags = append(flags, newBoolFlag("promote", "p", "Local publish: promote the update from staging to prod", false))
	flags = append(flags, newBoolFlag("sync", "", "Git publish: run the sync entry which deploys the repo now", false))
	flags = append(flags, newStringFlag("message", "m", "Git publish: the commit message", ""))
	flags = append(flags, newStringFlag("profile", "", "Give a builder profile to a dev app which was created without one", ""))
	flags = append(flags, newStringFlag("format", "f", "Output format: text or json", "text"))

	return &cli.Command{
		Name:      "publish",
		Usage:     "Release a dev app filled by app push as a prod app",
		Flags:     flags,
		ArgsUsage: "<devAppPath> [<publishPath>]",
		UsageText: `args: <devAppPath> [<publishPath>]

<devAppPath> is a dev app which is filled by openrun app push. <publishPath> is the path of the prod app:
needed for the first publish, later publishes go to the same path. The publish runs on the server, from the
source the last push left there (the pushed files and the files OpenRun generated); nothing is uploaded.

Where the app is published depends on the builder profile of the dev app:
  No profile, or a profile with no git target: the app is created on this server. The first publish is live.
    A later publish lands on the staging app; --promote (or openrun app promote) makes it live. A publish
    which needs new plugin permissions is refused, with the list, unless --approve is given.
  A profile with a git target: the source and the app declaration are committed to the repo. A sync entry on
    the repo deploys them, on its schedule or now with --sync.

Examples:
  First publish: openrun app publish --approve /myapp_dev /myapp
  Publish an update to staging: openrun app publish /myapp_dev
  Publish an update and make it live: openrun app publish --promote /myapp_dev
  Publish to git and deploy now: openrun app publish --sync -m "Add the report page" /myapp_dev`,

		Action: func(cCtx *cli.Context) error {
			if cCtx.NArg() < 1 || cCtx.NArg() > 2 {
				return fmt.Errorf("expected: <devAppPath> [<publishPath>]")
			}
			format := cCtx.String("format")
			if format != "text" && format != FORMAT_JSON {
				return fmt.Errorf("invalid format %q, expected text or json", format)
			}
			request := types.PublishAppRequest{
				Path:        cCtx.Args().Get(0),
				PublishPath: cCtx.Args().Get(1),
				Profile:     cCtx.String("profile"),
				Approve:     cCtx.Bool("approve"),
				Promote:     cCtx.Bool("promote"),
				Sync:        cCtx.Bool("sync"),
				Message:     cCtx.String("message"),
			}
			client := newHttpClient(clientConfig)
			defer client.CloseIdleConnections()
			var response types.PublishAppResponse
			if err := client.Post(publishAppPath, nil, request, &response); err != nil {
				return err
			}
			if format == FORMAT_JSON {
				return json.MarshalEncode(newJSONEncoder(cCtx.App.Writer, true), response, deterministicJSON)
			}
			printPublish(cCtx, &response)
			return nil
		},
	}
}

func printPublish(cCtx *cli.Context, response *types.PublishAppResponse) {
	verb := "Published"
	if response.Created {
		verb = "Created"
	}
	if response.Mode == "git" {
		printStdout(cCtx, "%s app %s from %s: commit %s on %s (%s), %d file(s)\n", verb, response.PublishPath, response.Path,
			response.CommitSha, response.Repo, response.Branch, response.Files)
		switch {
		case response.SyncRun != nil:
			printStdout(cCtx, "Sync run done, at commit %s\n", response.SyncRun.CommitId)
		case len(response.SyncEntries) == 0:
			printStdout(cCtx, "No sync entry on this server applies the repo's apps file: the app is deployed where the repo is synced\n")
		}
		if response.SyncRun == nil {
			for _, entry := range response.SyncEntries {
				when := "on its webhook"
				if entry.Scheduled {
					when = fmt.Sprintf("every %d minute(s)", entry.FrequencyMinutes)
				}
				printStdout(cCtx, "Sync entry %s deploys it %s; run it now with: openrun sync run %s (or publish with --sync)\n", entry.Id, when, entry.Id)
			}
		}
	} else {
		printStdout(cCtx, "%s app %s from %s: %d file(s)\n", verb, response.PublishPath, response.Path, response.Files)
	}
	if response.Url == "" {
		return
	}
	printStdout(cCtx, "URL: %s\n", response.Url)
	if response.StagingUrl == "" {
		return
	}
	printStdout(cCtx, "Staging URL: %s\n", response.StagingUrl)
	if response.Promoted {
		printStdout(cCtx, "Prod and staging are at version %d\n", response.ProdVersion)
		return
	}
	printStdout(cCtx, "Staging is at version %d, prod at version %d. Promote with: openrun app promote %s\n",
		response.StagingVersion, response.ProdVersion, response.ResolvedPath)
}

func appProfileCommand(commonFlags []cli.Flag, clientConfig *types.ClientConfig) *cli.Command {
	return &cli.Command{
		Name:  "profile",
		Usage: "Show the builder profiles a dev app can be created with",
		Subcommands: []*cli.Command{
			appProfileListCommand(commonFlags, clientConfig),
			appProfileShowCommand(commonFlags, clientConfig),
		},
	}
}

func appProfileListCommand(commonFlags []cli.Flag, clientConfig *types.ClientConfig) *cli.Command {
	flags := make([]cli.Flag, 0, len(commonFlags)+1)
	flags = append(flags, commonFlags...)
	flags = append(flags, newStringFlag("format", "f", "Output format: text or json", "text"))

	return &cli.Command{
		Name:  "list",
		Usage: "List the builder profiles",
		Flags: flags,
		UsageText: `A builder profile sets the spec of a dev app, offers services to bind, carries instructions for writing
the app and decides where openrun app publish releases it. Create a dev app with one using
openrun app push --create --profile <name> <sourceDir> <appPath>.`,
		Action: func(cCtx *cli.Context) error {
			if cCtx.NArg() != 0 {
				return fmt.Errorf("no arguments expected")
			}
			format := cCtx.String("format")
			if format != "text" && format != FORMAT_JSON {
				return fmt.Errorf("invalid format %q, expected text or json", format)
			}
			client := newHttpClient(clientConfig)
			defer client.CloseIdleConnections()
			var response types.AppProfileListResponse
			if err := client.Get(listProfilesPath, nil, &response); err != nil {
				return err
			}
			if format == FORMAT_JSON {
				return json.MarshalEncode(newJSONEncoder(cCtx.App.Writer, true), response, deterministicJSON)
			}
			if len(response.Profiles) == 0 {
				printStdout(cCtx, "No builder profiles are configured\n")
			}
			for _, profile := range response.Profiles {
				printStdout(cCtx, "%s\n", profileSummary(&profile))
			}
			if response.Required {
				printStdout(cCtx, "A profile is required on this server\n")
			}
			return nil
		},
	}
}

// profileSummary is the one line description of a profile
func profileSummary(profile *types.AppProfileInfo) string {
	parts := []string{}
	if profile.Spec != "" {
		parts = append(parts, "spec "+profile.Spec)
	}
	if len(profile.Services) > 0 {
		parts = append(parts, "services "+strings.Join(profile.Services, ","))
	}
	publish := "publishes locally"
	if profile.PublishTo == "git" {
		publish = "publishes to " + profile.GitRepo
	}
	switch profile.PublishMode {
	case "subdomain":
		publish += " as a subdomain of " + profile.PublishTarget
	case "path":
		publish += " under " + profile.PublishTarget
	case "glob":
		publish += " at " + profile.PublishTarget
	}
	parts = append(parts, publish)
	line := profile.Name
	if profile.Default {
		line += " (default)"
	}
	line += ": " + strings.Join(parts, "; ")
	if profile.Description != "" {
		line += "\n    " + profile.Description
	}
	return line
}

func appProfileShowCommand(commonFlags []cli.Flag, clientConfig *types.ClientConfig) *cli.Command {
	flags := make([]cli.Flag, 0, len(commonFlags)+2)
	flags = append(flags, commonFlags...)
	flags = append(flags, &cli.StringSliceFlag{Name: "service", Usage: "A service bound to the app, to have its environment variables named in the instructions"})
	flags = append(flags, newStringFlag("format", "f", "Output format: text or json (json has the scaffold file contents)", "text"))

	return &cli.Command{
		Name:      "show",
		Usage:     "Show a builder profile with its instructions for writing the app",
		Flags:     flags,
		ArgsUsage: "<profileName>",
		Action: func(cCtx *cli.Context) error {
			if cCtx.NArg() != 1 {
				return fmt.Errorf("expected one argument: <profileName>")
			}
			format := cCtx.String("format")
			if format != "text" && format != FORMAT_JSON {
				return fmt.Errorf("invalid format %q, expected text or json", format)
			}
			values := url.Values{"name": {cCtx.Args().Get(0)}, "service": cCtx.StringSlice("service")}
			client := newHttpClient(clientConfig)
			defer client.CloseIdleConnections()
			var profile types.AppProfile
			if err := client.Get(getProfilePath, values, &profile); err != nil {
				return err
			}
			if format == FORMAT_JSON {
				return json.MarshalEncode(newJSONEncoder(cCtx.App.Writer, true), profile, deterministicJSON)
			}
			printStdout(cCtx, "%s\n", profileSummary(&profile.AppProfileInfo))
			if len(profile.Files) > 0 {
				printStdout(cCtx, "Scaffold files: %s\n", strings.Join(sortedKeys(profile.Files), ", "))
			}
			printProfileInstructions(cCtx, &profile)
			return nil
		},
	}
}

// printProfileInstructions prints what the profile tells the developer's
// coding agent
func printProfileInstructions(cCtx *cli.Context, profile *types.AppProfile) {
	if profile.Instructions == "" {
		return
	}
	title := "Profile instructions"
	if profile.ReplaceGuide {
		title += " (these replace the general app authoring guidance)"
	}
	printStdout(cCtx, "--- %s ---\n%s\n---\n", title, profile.Instructions)
}

// writeScaffold writes the scaffold files of a profile's spec into the
// source dir. The writes are confined to the dir: a symlink in it is not
// followed out of it, and is not written over. It returns the names written
func writeScaffold(sourceDir string, files map[string]string) ([]string, error) {
	local, err := devpush.OpenLocalDir(sourceDir)
	if err != nil {
		return nil, err
	}
	defer local.Close() //nolint:errcheck
	written := []string{}
	for _, name := range sortedKeys(files) {
		if err := local.Write(name, []byte(files[name])); err != nil {
			return written, err
		}
		written = append(written, name)
	}
	return written, nil
}

// writeSourceFiles writes the source of an app into the source dir
func writeSourceFiles(sourceDir string, files []types.SourceFile) ([]string, error) {
	written := []string{}
	if len(files) == 0 {
		return written, nil
	}
	local, err := devpush.OpenLocalDir(sourceDir)
	if err != nil {
		return nil, err
	}
	defer local.Close() //nolint:errcheck
	for _, file := range files {
		if err := local.Write(file.Name, file.Content); err != nil {
			return written, err
		}
		if file.Executable {
			if err := local.SetExecutable(file.Name); err != nil {
				return written, err
			}
		}
		written = append(written, file.Name)
	}
	return written, nil
}
