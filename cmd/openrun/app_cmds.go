// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"cmp"
	"encoding/json/v2"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/openrundev/openrun/internal/types"
	"github.com/urfave/cli/v2"
)

var DRY_RUN_MESSAGE = "\n" + YELLOW + "*** dry-run mode, changes have NOT been committed. ***" + RESET + "\n"

const (
	DRY_RUN_FLAG   = "dry-run"
	DRY_RUN_ARG    = "dryRun"
	PATH_SPEC_HELP = `The (optional) domain and path are separated by a ":". appPathGlob supports a glob pattern.
In the glob, * matches any number of characters, ** matches any number of characters including /.
all is a shortcut for "*:**", which matches all apps across all domains, including no domain.
To prevent shell expansion for *, placing the path in quotes is recommended.
`
	PROMOTE_FLAG = "promote"
	PROMOTE_ARG  = "promote"
)

func initAppCommand(commonFlags []cli.Flag, clientConfig *types.ClientConfig) *cli.Command {
	return &cli.Command{
		Name:  "app",
		Usage: "Manage OpenRun apps",
		Subcommands: []*cli.Command{
			appCreateCommand(commonFlags, clientConfig),
			appListCommand(commonFlags, clientConfig),
			appDeleteCommand(commonFlags, clientConfig),
			appApproveCommand(commonFlags, clientConfig),
			appReloadCommand(commonFlags, clientConfig),
			appPromoteCommand(commonFlags, clientConfig),
			appStartCommand(commonFlags, clientConfig),
			appPushCommand(commonFlags, clientConfig),
			appDevStatusCommand(commonFlags, clientConfig),
			appPublishCommand(commonFlags, clientConfig),
			appProfileCommand(commonFlags, clientConfig),
			appUpdateSettingsCommand(commonFlags, clientConfig),
			appUpdateMetadataCommand(commonFlags, clientConfig),
		},
	}
}

func dryRunFlag() *cli.BoolFlag {
	return newBoolFlag(DRY_RUN_FLAG, "", "Verify command but don't commit any changes", false)
}

func appCreateCommand(commonFlags []cli.Flag, clientConfig *types.ClientConfig) *cli.Command {
	flags := make([]cli.Flag, 0, len(commonFlags)+2)
	flags = append(flags, commonFlags...)
	flags = append(flags, newBoolFlag("dev", "d", "Is the application in development mode", false))
	flags = append(flags, newBoolFlag("approve", "a", "Approve the app permissions", false))
	flags = append(flags, newStringFlag("auth", "", "The authentication mode for the app: can be default or none or system or an OAuth account config", "default"))
	flags = append(flags, newStringFlag("branch", "b", "The branch to checkout if using git source", "main"))
	flags = append(flags, newStringFlag("commit", "c", "The commit SHA to checkout if using git source. This takes precedence over branch", ""))
	flags = append(flags, newStringFlag("git-auth", "g", "The name of the git_auth entry in server config to use", ""))
	flags = append(flags, newStringFlag("spec", "", "The spec to use for the app", ""))
	flags = append(flags, newStringFlag("stage-at", "", `Where to create the staging app: "domain_suffix" (app.stage.example.com), "domain" (stage.app.example.com), "path", or a staging domain. Defaults to system stage_at ("domain_suffix" by default)`, ""))
	flags = append(flags,
		&cli.StringSliceFlag{
			Name:    "param",
			Aliases: []string{"p"},
			Usage:   "Set a parameter value. Format is paramName=paramValue",
		})
	flags = append(flags,
		&cli.StringSliceFlag{
			Name:    "container-option",
			Aliases: []string{"copt"},
			Usage:   "Set a container option. Format is opt[=optValue]",
		})
	flags = append(flags,
		&cli.StringSliceFlag{
			Name:    "container-arg",
			Aliases: []string{"carg"},
			Usage:   "Set an argument for building the container image. Format is argKey=argValue",
		})

	flags = append(flags,
		&cli.StringSliceFlag{
			Name:    "container-volume",
			Aliases: []string{"cvol"},
			Usage:   "Set container volume entries",
		})
	flags = append(flags,
		&cli.StringSliceFlag{
			Name:    "sidecar",
			Aliases: []string{"sc"},
			Usage:   "Add a sidecar container: a JSON object with name, image (image:<ref>, omit for the app image), command, args, env, port, health, volumes, inherit_env, always_on, options; or @file holding an object or a list",
		})
	flags = append(flags,
		&cli.StringSliceFlag{
			Name:    "job",
			Aliases: []string{"jb"},
			Usage:   "Add a job: a JSON object with name, command, args, image (image:<ref>, omit for the app image), env, inherit_env, volumes, options, trigger ({\"type\": \"cron\", \"schedule\": ..., \"timezone\": ...}, {\"type\": \"before_deploy\"} or {\"type\": \"manual\"}), timeout, enabled, params, description; or @file holding an object or a list",
		})
	flags = append(flags,
		&cli.StringSliceFlag{
			Name:    "binding",
			Aliases: []string{"bindings", "bind"},
			Usage:   "Link a binding path to the app. Repeat to preserve binding order",
		})
	flags = append(flags,
		&cli.GenericFlag{
			Name:  "mcp",
			Value: &mcpFlagValue{},
			Usage: "MCP for the app. Default (flag not given): an app with actions serves them as MCP tools at <app>/mcp. --mcp=disable: all MCP off for the app. Bare --mcp: the app is an MCP server protected by OpenRun OAuth, the whole app is the endpoint, served at the upstream root; --mcp=actions: the app's actions are served as MCP tools at <app>/mcp (the default, as an explicit setting); --mcp=/mcp: the whole app is the endpoint, rewritten to that upstream path; --mcp='{\"path\":\"/mcp\",\"scopes\":[...],\"default_scope\":...,\"tools\":{...},\"allowed_origins\":[...]}' or --mcp=@file: a region within the app with scopes and tool policy",
		})
	flags = append(flags,
		&cli.StringSliceFlag{
			Name:    "app-config",
			Aliases: []string{"conf"},
			Usage:   "Set a default config option for the app. Format is configKey=configValue, where value has to be encoded in toml formal",
		})

	flags = append(flags,
		&cli.StringSliceFlag{
			Name:  "conf-str",
			Usage: "Set a default config string value for the app. Format is configKey=configValue",
		})

	flags = append(flags, dryRunFlag())

	return &cli.Command{
		Name:      "create",
		Usage:     "Create a new app",
		Flags:     flags,
		ArgsUsage: "<appSourceUrl> <appPath>",
		UsageText: `args: <appSourceUrl> <appPath>

<appSourceUrl> is required first argument. The source url can be a git url or a local disk path on the OpenRun server. If no source is required, use "-" as the
 source url. For local path, the path can be absolute or relative to the OpenRun server home directory OPENRUN_HOME. If using a non public git repo, the git_auth flag must be
 specified, which points to the git key as configured in the OpenRun server config file.

<appPath> is a required second argument. The optional domain and path are separated by a ":". If no domain is specified, the app is created for the default domain.

Examples:
  Create app from github source: openrun app create --approve github.com/openrundev/openrun/examples/memory_usage/ /memory_usage
  Create app from local disk: openrun app create --approve $HOME/openrun_source/openrun/examples/memory_usage/ /memory_usage
  Create app for development (source has to be disk): openrun app create --approve --dev $HOME/openrun_source/openrun/examples/memory_usage/ /memory_usage
  Create app from a git commit: openrun app create --approve --commit 1234567890  github.com/openrundev/openrun/examples/memory_usage/ /memory_usage
  Create app from a git branch: openrun app create --approve --branch main github.com/openrundev/openrun/examples/memory_usage/ /memory_usage
  Create app using git url: openrun app create --approve git@github.com:openrundev/openrun.git/examples/disk_usage /disk_usage
  Create app using git url, with git private key auth: openrun app create --approve --git-auth mykey git@github.com:openrundev/privaterepo.git/examples/disk_usage /disk_usage
  Create app for specified domain, no auth : openrun app create --approve --auth=none github.com/openrundev/openrun/examples/memory_usage/ openrun.example.com:/
  Create app with a memcached sidecar and a worker running the app image:
    openrun app create --spec python-flask --sidecar '{"name":"cache","image":"image:memcached:1.6-alpine","port":11211}' \
      --sidecar '{"name":"worker","command":["python","worker.py"]}' ./myapp /myapp`,
		Action: func(cCtx *cli.Context) error {
			if cCtx.NArg() != 2 {
				return fmt.Errorf("expected two arguments: <appSourceUrl> <appPath>")
			}

			values := url.Values{}
			values.Add("approve", strconv.FormatBool(cCtx.Bool("approve")))
			values.Add(DRY_RUN_ARG, strconv.FormatBool(cCtx.Bool(DRY_RUN_FLAG)))

			params := cCtx.StringSlice("param")
			paramValues := make(map[string]string)
			for _, param := range params {
				key, value, ok := strings.Cut(param, "=")
				if !ok {
					return fmt.Errorf("invalid param format: %s", param)
				}
				paramValues[key] = value
			}

			containerOptions := cCtx.StringSlice("container-option")
			coptMap := make(map[string]string)
			for _, param := range containerOptions {
				key, value, _ := strings.Cut(param, "=")
				coptMap[key] = value // value can be empty string
			}

			containerArgs := cCtx.StringSlice("container-arg")
			cargMap := make(map[string]string)
			for _, param := range containerArgs {
				key, value, ok := strings.Cut(param, "=")
				if !ok {
					return fmt.Errorf("invalid container arg format: %s", param)
				}
				cargMap[key] = value
			}

			containerVolumes := cCtx.StringSlice("container-volume")
			if err := validateNoFlagLikeValues("--cvol", "container volume", containerVolumes); err != nil {
				return err
			}
			bindings := cCtx.StringSlice("binding")
			sidecars, err := parseSidecarArgs(cCtx.StringSlice("sidecar"))
			if err != nil {
				return err
			}
			jobs, err := parseJobArgs(cCtx.StringSlice("job"))
			if err != nil {
				return err
			}

			appConfig := cCtx.StringSlice("app-config")
			confMap := make(map[string]string)
			for _, def := range appConfig {
				key, value, ok := strings.Cut(def, "=")
				if !ok {
					return fmt.Errorf("invalid app config format: %s", def)
				}
				confMap[key] = value
			}

			appConfigStr := cCtx.StringSlice("conf-str")
			for _, def := range appConfigStr {
				key, value, ok := strings.Cut(def, "=")
				if !ok {
					return fmt.Errorf("invalid app config format: %s", def)
				}
				confMap[key] = "\"" + value + "\""
			}

			sourceUrl, err := makeAbsolute(cCtx.Args().Get(0))
			if err != nil {
				return err
			}
			mcp, err := mcpFlagDoc(cCtx)
			if err != nil {
				return err
			}

			body := types.CreateAppRequest{
				Path:             cCtx.Args().Get(1),
				SourceUrl:        sourceUrl,
				IsDev:            cCtx.Bool("dev"),
				AppAuthn:         types.AppAuthnType(cCtx.String("auth")),
				GitBranch:        cCtx.String("branch"),
				GitCommit:        cCtx.String("commit"),
				GitAuthName:      cCtx.String("git-auth"),
				Spec:             types.AppSpec(cCtx.String("spec")),
				ParamValues:      paramValues,
				ContainerOptions: coptMap,
				ContainerArgs:    cargMap,
				ContainerVolumes: containerVolumes,
				Sidecars:         sidecars,
				Jobs:             jobs,
				AppConfig:        confMap,
				Bindings:         bindings,
				MCP:              mcp,
				StageAt:          cCtx.String("stage-at"),
			}
			var createResult types.AppCreateResponse
			client := newHttpClient(clientConfig)
			defer client.CloseIdleConnections()
			err = client.Post("/_openrun/app", values, body, &createResult)
			if err != nil {
				return err
			}

			printCreateResult(cCtx, createResult)
			if createResult.DryRun {
				printStdout(cCtx, "%s", DRY_RUN_MESSAGE)
			}

			return nil
		},
	}
}

// parseSidecarArgs expands --sidecar values: a JSON object, or @file holding
// a JSON object or list of objects. Each entry is validated client side and
// returned in canonical form.
func parseSidecarArgs(values []string) ([]string, error) {
	return parseSpecArgs(values, "sidecar", func(doc string) (string, error) {
		spec, err := types.ParseSidecarSpec(doc)
		if err != nil {
			return "", err
		}
		return spec.String(), nil
	})
}

func printCreateResult(cCtx *cli.Context, createResult types.AppCreateResponse) {
	printStdout(cCtx, "      App: %s\n", &createResult.AppPathDomain)
	if createResult.HttpUrl != "" {
		printStdout(cCtx, " HTTP Url: %s\n", createResult.HttpUrl)
	}
	if createResult.HttpsUrl != "" {
		printStdout(cCtx, "HTTPS Url: %s\n", createResult.HttpsUrl)
	}
	if createResult.OrigSourceUrl != "" {
		printStdout(cCtx, "   Source: %s (created from %s)\n", createResult.SourceUrl, createResult.OrigSourceUrl)
	}
	approveResult := createResult.ApproveResults[0]
	printApproveResult(cCtx, approveResult)

	if approveResult.NeedsApproval {
		if cCtx.Bool("approve") {
			printStdout(cCtx, "App created. Permissions have been approved\n")
		} else {
			printStdout(cCtx, "App created. Permissions need to be approved\n")
		}
	} else if approveResult.Approved && approveResult.Changed {
		// Allowed by the server config, recorded on the app since --approve was passed
		printStdout(cCtx, "App created. Permissions have been approved\n")
	} else {
		printStdout(cCtx, "App created. No approval required\n")
	}
	printSecretAccessWarning(cCtx, approveResult)
}

// printSecretAccessWarning prints the advisory for an app which declares
// secret access it does not have: the audit allowed the deploy (the plugin
// call is allowed by the server config) but the secrets are neither approved
// on the app nor allowed by the server config, so they will not resolve
func printSecretAccessWarning(cCtx *cli.Context, approveResult types.ApproveResult) {
	if approveResult.Approved || len(approveResult.UngrantedSecrets) == 0 {
		return
	}
	appPath := approveResult.MainAppPath
	if appPath == "" {
		appPath = approveResult.AppPathDomain.MainPath().String()
	}
	printWarnings(cCtx, []string{types.UngrantedSecretsWarning(appPath, "", approveResult.UngrantedSecrets)})
}

// printWarnings prints advisories on stderr, as the other commands do, so
// the command's stdout (and any formatted output) stays as it was
func printWarnings(cCtx *cli.Context, warnings []string) {
	for _, warning := range warnings {
		fmt.Fprintf(cCtx.App.ErrWriter, "warning: %s\n", warning) //nolint:errcheck
	}
}

// printApproveOutcome prints the outcome of an audit for one app of a reload,
// apply or approve: whether the declared permissions were recorded, and the
// secret access advisory when they were not and the app declares secret
// access it does not have. Returns whether the app was approved
func printApproveOutcome(cCtx *cli.Context, approveResult types.ApproveResult) bool {
	switch {
	case approveResult.Approved && approveResult.Changed:
		printStdout(cCtx, "App permissions have been approved %s - %s\n", approveResult.AppPathDomain, approveResult.Id)
		printApproveResult(cCtx, approveResult)
		return true
	case approveResult.Approved:
		// Approved with nothing to record: the declared permissions are the approved ones
		printStdout(cCtx, "No approval required. %s - %s\n", approveResult.AppPathDomain, approveResult.Id)
	case approveResult.NeedsApproval:
		printStdout(cCtx, "App permissions need to be approved %s - %s\n", approveResult.AppPathDomain, approveResult.Id)
		printApproveResult(cCtx, approveResult)
	default:
		printStdout(cCtx, "No approval required. %s - %s\n", approveResult.AppPathDomain, approveResult.Id)
	}
	printSecretAccessWarning(cCtx, approveResult)
	return false
}

func appListCommand(commonFlags []cli.Flag, clientConfig *types.ClientConfig) *cli.Command {
	flags := make([]cli.Flag, 0, len(commonFlags)+2)
	flags = append(flags, commonFlags...)
	flags = append(flags, newBoolFlag("internal", "i", "Include internal apps", false))
	flags = append(flags, newFormatFlag())

	return &cli.Command{
		Name:      "list",
		Usage:     "List apps",
		Flags:     flags,
		ArgsUsage: "[<appPathGlob>]",
		UsageText: `args: [<appPathGlob>]

<appPathGlob> defaults to "*:**" (same as "all") for the list command.
` + PATH_SPEC_HELP +
			`
Examples:
  List all apps, across domains: openrun app list
  List apps at the top level with no domain specified: openrun app list "*"
  List all apps in the domain openrun.example.com: openrun app list "openrun.example.com:**"
  List all apps with no domain specified: openrun app list "**"
  List all apps with no domain, under the /utils folder: openrun app list "/utils/**"
  List all apps with no domain, including staging apps, under the /utils folder: openrun app list --internal "/utils/**"
  List apps at the top level with no domain specified, with jsonl format: openrun app list --format jsonl "*"`,
		Action: func(cCtx *cli.Context) error {
			if cCtx.NArg() > 1 {
				return fmt.Errorf("expected at most one argument: [<appPathGlob>]")
			}
			values := url.Values{}
			values.Add("internal", fmt.Sprintf("%t", cCtx.Bool("internal")))
			if cCtx.NArg() == 1 {
				values.Add("appPathGlob", cCtx.Args().Get(0))
			}

			client := newHttpClient(clientConfig)
			defer client.CloseIdleConnections()
			var appListResponse types.AppListResponse
			err := client.Get("/_openrun/apps", values, &appListResponse)
			if err != nil {
				return err
			}
			return printAppList(cCtx, appListResponse.Apps, cmp.Or(cCtx.String("format"), clientConfig.Client.DefaultFormat))
		},
	}
}

func printAppList(cCtx *cli.Context, apps []types.AppResponse, format string) error {
	if isTemplateFormat(format) {
		return printTemplate(cCtx, format, apps)
	}
	switch format {
	case FORMAT_JSON:
		enc := newJSONEncoder(cCtx.App.Writer, true)
		json.MarshalEncode(enc, apps, deterministicJSON) //nolint:errcheck
	case FORMAT_JSONL:
		enc := newJSONEncoder(cCtx.App.Writer, false)
		for _, app := range apps {
			json.MarshalEncode(enc, app, deterministicJSON) //nolint:errcheck
		}
	case FORMAT_JSONL_PRETTY:
		enc := newJSONEncoder(cCtx.App.Writer, true)
		for _, app := range apps {
			json.MarshalEncode(enc, app, deterministicJSON) //nolint:errcheck
		}
	case FORMAT_BASIC:
		formatStrHead := "%-30s %-5s %4s %-7s %-s\n"
		formatStrData := "%-30s %-5s %4d %-7s %-s\n"
		printStdout(cCtx, formatStrHead, "Name", "Type", "Ver", "Auth", "AppPath")

		for _, app := range apps {
			printStdout(cCtx, formatStrData, app.Metadata.Name, appType(app), app.Metadata.VersionMetadata.Version, authType(app),
				app.AppPathDomain())
		}
	case FORMAT_TABLE:
		formatStrHead := "%-30s %-35s %-5s %-7s %-15s %-60s %-40s %-30s %-30s\n"
		formatStrData := "%-30s %-35s %-5s %7d %-15s %-60s %-40s %-30s %-30s\n"
		printStdout(cCtx, formatStrHead, "Name", "Id", "Type", "Version", "Auth",
			"AppPath", "SourceUrl", "Spec", "GitInfo")

		for _, app := range apps {
			gitInfo := ""
			if app.Metadata.VersionMetadata.GitBranch != "" || app.Metadata.VersionMetadata.GitCommit != "" {
				gitInfo = fmt.Sprintf("%s:%.20s", app.Metadata.VersionMetadata.GitBranch, app.Metadata.VersionMetadata.GitCommit)
			}
			printStdout(cCtx, formatStrData, app.Metadata.Name, app.Id, appType(app), app.Metadata.VersionMetadata.Version, authType(app),
				app.AppPathDomain(), app.SourceUrl, app.Metadata.Spec, gitInfo)
		}
	case FORMAT_CSV:
		for _, app := range apps {
			printStdout(cCtx, "\"%s\",%s,%s,%d,%s,\"%s\",\"%s\",%s,%s,%s\n", app.Metadata.Name, app.Id, appType(app),
				app.Metadata.VersionMetadata.Version, authType(app), app.AppPathDomain(), app.SourceUrl, app.Metadata.Spec,
				app.Metadata.VersionMetadata.GitBranch, app.Metadata.VersionMetadata.GitCommit)
		}
	default:
		panic(fmt.Errorf("unknown format %s", format))
	}
	return nil
}

func appType(app types.AppResponse) string {
	if app.IsDev {
		return "DEV"
	} else {
		if strings.HasPrefix(string(app.Id), types.ID_PREFIX_APP_PROD) {
			if app.StagedChanges {
				return "PROD*"
			} else {
				return "PROD"
			}
		} else if strings.HasPrefix(string(app.Id), types.ID_PREFIX_APP_PREVIEW) {
			return "VIEW"
		} else if strings.HasPrefix(string(app.Id), types.ID_PREFIX_APP_STAGE) {
			return "STG"
		} else {
			return "----"
		}
	}
}

func authType(app types.AppResponse) string {
	switch app.Metadata.AuthnType {
	case types.AppAuthnNone:
		return "NONE"
	case types.AppAuthnSystem:
		return "SYSTEM"
	case types.AppAuthnDefault, "":
		return "DEFAULT"
	default:
		return string(app.Metadata.AuthnType)
	}
}

func permType(perm types.Permission) string {
	permType := ""
	if perm.IsRead != nil {
		if *perm.IsRead {
			permType = "<READ>"
		} else {
			permType = "<WRITE>"
		}
	}
	return permType
}

func printApproveResult(cCtx *cli.Context, approveResult types.ApproveResult) {
	printStdout(cCtx, "  Plugins :\n")
	for _, load := range approveResult.NewLoads {
		printStdout(cCtx, "    %s\n", load)
	}
	printStdout(cCtx, "  Permissions:\n")
	for _, perm := range approveResult.NewPermissions {
		secrets := ""
		if len(perm.Secrets) > 0 {
			secrets = fmt.Sprintf(" secrets=%s", perm.SecretsString())
		}
		permit := ""
		if len(perm.Permit) > 0 {
			permit = fmt.Sprintf(" permit=%s", strings.Join(perm.Permit, ","))
		}
		printStdout(cCtx, "    %s.%s %s %s%s%s\n", perm.Plugin, perm.Method, perm.Arguments, permType(perm), secrets, permit)
	}
}

func appDeleteCommand(commonFlags []cli.Flag, clientConfig *types.ClientConfig) *cli.Command {
	flags := make([]cli.Flag, 0, len(commonFlags)+2)
	flags = append(flags, commonFlags...)
	flags = append(flags, dryRunFlag())

	return &cli.Command{
		Name:      "delete",
		Usage:     "Delete an app",
		Flags:     flags,
		ArgsUsage: "<appPathGlob>",

		UsageText: `args: <appPathGlob>

<appPathGlob> is a required argument. ` + PATH_SPEC_HELP + `

Examples:
  Delete all apps, across domains, in dry-run mode: openrun app delete --dry-run all
  Delete apps in the example.com domain: openrun app delete "example.com:**"`,

		Action: func(cCtx *cli.Context) error {
			if cCtx.NArg() != 1 {
				return fmt.Errorf("expected one argument: <appPathGlob>")
			}

			client := newHttpClient(clientConfig)
			defer client.CloseIdleConnections()
			values := url.Values{}
			values.Add("appPathGlob", cCtx.Args().Get(0))
			values.Add(DRY_RUN_ARG, strconv.FormatBool(cCtx.Bool(DRY_RUN_FLAG)))

			var deleteResult types.AppDeleteResponse
			err := client.Delete("/_openrun/app", values, &deleteResult)
			if err != nil {
				return err
			}

			for _, appInfo := range deleteResult.AppInfo {
				printStdout(cCtx, "Deleting %s - %s\n", appInfo.AppPathDomain, appInfo.Id)
			}
			printStdout(cCtx, "%d app(s) deleted.\n", len(deleteResult.AppInfo))

			if deleteResult.DryRun {
				printStdout(cCtx, "%s", DRY_RUN_MESSAGE)
			}
			return nil
		},
	}
}

func appApproveCommand(commonFlags []cli.Flag, clientConfig *types.ClientConfig) *cli.Command {
	flags := make([]cli.Flag, 0, len(commonFlags)+2)
	flags = append(flags, commonFlags...)
	flags = append(flags, dryRunFlag())
	flags = append(flags, newBoolFlag(PROMOTE_FLAG, "p", "Promote the change from stage to prod", false))

	return &cli.Command{
		Name:      "approve",
		Usage:     "Approve app permissions",
		Flags:     flags,
		ArgsUsage: "<appPathGlob>",

		UsageText: `args: <appPathGlob>

<appPathGlob> is a required argument. ` + PATH_SPEC_HELP + `

Examples:
  Approve all apps, across domains: openrun app approve all
  Approve apps in the example.com domain: openrun app approve "example.com:**"
`,

		Action: func(cCtx *cli.Context) error {
			if cCtx.NArg() != 1 {
				return fmt.Errorf("expected one argument: <appPathGlob>")
			}

			client := newHttpClient(clientConfig)
			defer client.CloseIdleConnections()
			values := url.Values{}
			values.Add("appPathGlob", cCtx.Args().Get(0))
			values.Add(DRY_RUN_ARG, strconv.FormatBool(cCtx.Bool(DRY_RUN_FLAG)))
			values.Add(PROMOTE_ARG, strconv.FormatBool(cCtx.Bool(PROMOTE_FLAG)))

			var approveResponse types.AppApproveResponse
			err := client.Post("/_openrun/approve", values, nil, &approveResponse)
			if err != nil {
				return err
			}

			approvedCount := 0
			for _, approveResult := range approveResponse.StagedUpdateResults {
				if printApproveOutcome(cCtx, approveResult) {
					approvedCount += 1
				}
			}

			if len(approveResponse.PromoteResults) > 0 {
				printStdout(cCtx, "Promoted apps: ")
				for i, promoteResult := range approveResponse.PromoteResults {
					if i > 0 {
						printStdout(cCtx, ", ")
					}
					printStdout(cCtx, "%s", promoteResult)
				}
				printStdout(cCtx, "\n")
			}

			printStdout(cCtx, "%d app(s) audited, %d app(s) approved, %d app(s) promoted.\n",
				len(approveResponse.StagedUpdateResults), approvedCount, len(approveResponse.PromoteResults))

			if approveResponse.DryRun {
				printStdout(cCtx, "%s", DRY_RUN_MESSAGE)
			}

			return nil
		},
	}
}

func appReloadCommand(commonFlags []cli.Flag, clientConfig *types.ClientConfig) *cli.Command {
	flags := make([]cli.Flag, 0, len(commonFlags)+2)
	flags = append(flags, commonFlags...)
	flags = append(flags, newBoolFlag("approve", "a", "Approve the app permissions", false))
	flags = append(flags, newBoolFlag("promote", "p", "Promote the change from stage to prod", false))
	flags = append(flags, newBoolFlag("verify", "", "Verify reload by reloading the app container", false))
	flags = append(flags, newBoolFlag("force-reload", "f", "Force reload even if there is no new commit", false))
	flags = append(flags, newStringFlag("branch", "b", "The branch to checkout if using git source", ""))
	flags = append(flags, newStringFlag("commit", "c", "The commit SHA to checkout if using git source. This takes precedence over branch", ""))
	flags = append(flags, newStringFlag("git-auth", "g", "The name of the git_auth entry to use", ""))
	flags = append(flags, dryRunFlag())

	return &cli.Command{
		Name:      "reload",
		Usage:     "Reload the app source code",
		Flags:     flags,
		ArgsUsage: "<appPathGlob>",

		UsageText: `args: <appPathGlob>

<appPathGlob> is a required argument. ` + PATH_SPEC_HELP + `
Dev apps are reloaded from disk. For prod apps, the stage app is reloaded from git (or from local disk if git is not used).
If --approve option is specified, the app permissions are audited and approved. If --approve is not specified and the app needs additional
permissions, the reload will fail. If --promote is specified, the stage app is promoted to prod after reload. If --promote is not specified,
the stage app is reloaded but not promoted. If --approve and --promote are both specified, the stage app is promoted to prod after approval.
If --verify is specified, containers are reloaded during verification. If verification fails for any app, promotion is skipped.

Examples:
  Reload all apps, across domains: openrun app reload all
  Reload apps in the example.com domain: openrun app reload "example.com:**"
  Reload and promote apps in the example.com domain: openrun app reload --promote "example.com:**"
  Reload, verify and promote apps in the example.com domain: openrun app reload --verify --promote "example.com:**"
  Reload, approve and promote apps in the example.com domain: openrun app reload --approve --promote "example.com:**"
  Reload all apps from main branch: openrun app reload --branch main all
  Reload an app from particular commit: openrun app reload --commit 1c119e7c5845e19845dd1d794268b350ced5b71b /myapp1`,

		Action: func(cCtx *cli.Context) error {
			if cCtx.NArg() != 1 {
				return fmt.Errorf("expected one argument: <appPathGlob>")
			}

			client := newHttpClient(clientConfig)
			defer client.CloseIdleConnections()
			values := url.Values{}
			values.Add("appPathGlob", cCtx.Args().First())
			values.Add("approve", strconv.FormatBool(cCtx.Bool("approve")))
			values.Add("promote", strconv.FormatBool(cCtx.Bool("promote")))
			values.Add("verify", strconv.FormatBool(cCtx.Bool("verify")))
			values.Add("forceReload", strconv.FormatBool(cCtx.Bool("force-reload")))
			values.Add("branch", cCtx.String("branch"))
			values.Add("commit", cCtx.String("commit"))
			values.Add("gitAuth", cCtx.String("git-auth"))
			values.Add(DRY_RUN_ARG, strconv.FormatBool(cCtx.Bool(DRY_RUN_FLAG)))

			var reloadResponse types.AppReloadResponse
			err := client.Post("/_openrun/reload", values, nil, &reloadResponse)
			if err != nil {
				return err
			}

			if len(reloadResponse.ReloadResults) > 0 {
				printStdout(cCtx, "Reloaded apps: ")
				for i, reloadResult := range reloadResponse.ReloadResults {
					if i > 0 {
						printStdout(cCtx, ", ")
					}
					printStdout(cCtx, "%s", reloadResult)
				}
				printStdout(cCtx, "\n")
			}

			if len(reloadResponse.SkippedResults) > 0 {
				printStdout(cCtx, "Skipped apps: ")
				for i, skipResult := range reloadResponse.SkippedResults {
					if i > 0 {
						printStdout(cCtx, ", ")
					}
					printStdout(cCtx, "%s", skipResult)
				}
				printStdout(cCtx, "\n")
			}

			approvedCount := 0
			if len(reloadResponse.ApproveResults) > 0 {
				// The server returns the audit results of the apps approved with a
				// change and of the apps declaring secret access they do not have
				printStdout(cCtx, "Audited apps:\n")
				for _, approveResult := range reloadResponse.ApproveResults {
					if printApproveOutcome(cCtx, approveResult) {
						approvedCount += 1
					}
				}
			}

			if len(reloadResponse.PromoteResults) > 0 {
				printStdout(cCtx, "Promoted apps: ")
				for i, promoteResult := range reloadResponse.PromoteResults {
					if i > 0 {
						printStdout(cCtx, ", ")
					}
					printStdout(cCtx, "%s", promoteResult)
				}
				printStdout(cCtx, "\n")
			}

			printStdout(cCtx, "%d app(s) reloaded, %d app(s) skipped, %d app(s) approved, %d app(s) promoted.\n",
				len(reloadResponse.ReloadResults), len(reloadResponse.SkippedResults), approvedCount, len(reloadResponse.PromoteResults))

			if reloadResponse.DryRun {
				printStdout(cCtx, "%s", DRY_RUN_MESSAGE)
			}

			return nil
		},
	}
}

func appPromoteCommand(commonFlags []cli.Flag, clientConfig *types.ClientConfig) *cli.Command {
	flags := make([]cli.Flag, 0, len(commonFlags)+2)
	flags = append(flags, commonFlags...)
	flags = append(flags, dryRunFlag())

	return &cli.Command{
		Name:      "promote",
		Usage:     "Promote the app from staging to production",
		Flags:     flags,
		ArgsUsage: "<appPathGlob>",
		UsageText: `args: <appPathGlob>

<appPathGlob> is a required argument. ` + PATH_SPEC_HELP + `

Examples:
  Promote all apps, across domains: openrun app promote all
  Promote apps in the example.com domain: openrun app promote "example.com:**"`,

		Action: func(cCtx *cli.Context) error {
			if cCtx.NArg() != 1 {
				return fmt.Errorf("expected one argument: <appPathGlob>")
			}

			client := newHttpClient(clientConfig)
			defer client.CloseIdleConnections()
			values := url.Values{}
			values.Add("appPathGlob", cCtx.Args().First())
			values.Add(DRY_RUN_ARG, strconv.FormatBool(cCtx.Bool(DRY_RUN_FLAG)))

			var promoteResponse types.AppPromoteResponse
			err := client.Post("/_openrun/promote", values, nil, &promoteResponse)
			if err != nil {
				return err
			}

			for _, approveResult := range promoteResponse.PromoteResults {
				printStdout(cCtx, "Promoting %s\n", approveResult)
			}
			printStdout(cCtx, "%d app(s) promoted.\n", len(promoteResponse.PromoteResults))

			if promoteResponse.DryRun {
				printStdout(cCtx, "%s", DRY_RUN_MESSAGE)
			}
			return nil
		},
	}
}

func appStartCommand(commonFlags []cli.Flag, clientConfig *types.ClientConfig) *cli.Command {
	flags := make([]cli.Flag, 0, len(commonFlags)+3)
	flags = append(flags, commonFlags...)
	flags = append(flags, newBoolFlag("stage", "", "Start the staging instance of the app", false))
	flags = append(flags, newIntFlag("timeout", "t", "Seconds to wait for the app to start. The default 0 waits as long as the server allows (170 seconds)", 0))
	flags = append(flags, newFormatFlag())

	return &cli.Command{
		Name:      "start",
		Usage:     "Start an app which is not running, such as one stopped by the idle shutdown",
		Flags:     flags,
		ArgsUsage: "<appPath>",
		UsageText: `args: <appPath>

<appPath> is a required argument: the path of one app, like /myapp or example.com:/myapp. Glob patterns are not supported.

The command returns once the app is ready: for a container app, the container is running and has passed its health check.
An app which is already running is left as it is. If the app does not start within the timeout, the command fails and the
app keeps starting on the server. Run the command again to wait for it.

Examples:
  Start an app: openrun app start /myapp
  Start the staging instance: openrun app start --stage /myapp
  Wait up to 60 seconds, print the container details as JSON: openrun app start --timeout 60 --format json example.com:/myapp`,

		Action: func(cCtx *cli.Context) error {
			if cCtx.NArg() != 1 {
				return fmt.Errorf("expected one argument: <appPath>")
			}
			if cCtx.Int("timeout") < 0 {
				return fmt.Errorf("timeout cannot be negative")
			}

			client := newHttpClient(clientConfig)
			defer client.CloseIdleConnections()
			values := url.Values{}
			values.Add("appPath", cCtx.Args().First())
			values.Add("stage", strconv.FormatBool(cCtx.Bool("stage")))
			values.Add("timeout", strconv.Itoa(cCtx.Int("timeout")))

			var response types.AppStartResponse
			if err := client.Post("/_openrun/app/start", values, nil, &response); err != nil {
				return err
			}
			return printAppStart(cCtx, &response, cmp.Or(cCtx.String("format"), clientConfig.Client.DefaultFormat))
		},
	}
}

func printAppStart(cCtx *cli.Context, response *types.AppStartResponse, format string) error {
	if isTemplateFormat(format) {
		return printTemplate(cCtx, format, []*types.AppStartResponse{response})
	}
	if format == FORMAT_JSON || format == FORMAT_JSONL || format == FORMAT_JSONL_PRETTY {
		enc := newJSONEncoder(cCtx.App.Writer, format != FORMAT_JSONL)
		return json.MarshalEncode(enc, response, deterministicJSON)
	}
	if response.Container == nil {
		printStdout(cCtx, "App %s started, version %d (no container).\n", response.AppPath, response.Version)
		return nil
	}
	printStdout(cCtx, "App %s started, version %d: container %s is %s at %s.\n", response.AppPath, response.Version,
		response.Container.Name, response.Container.State, response.Container.Address)
	return nil
}

// mcpFlagValue backs --mcp: a bool-shaped flag (bare --mcp works, no value
// consumed) that also accepts --mcp=<upstream path>, --mcp=<json> and
// --mcp=@file. Go's flag parser only allows an optional value for flags
// reporting IsBoolFlag, so valued forms need the = syntax
type mcpFlagValue struct {
	value string
	set   bool
}

func (m *mcpFlagValue) Set(value string) error {
	m.value = value
	m.set = true
	return nil
}

func (m *mcpFlagValue) String() string   { return m.value }
func (m *mcpFlagValue) IsBoolFlag() bool { return true }

// mcpFlagDoc returns the canonical mcp JSON document for the --mcp flag,
// "" when the flag was not given
func mcpFlagDoc(cCtx *cli.Context) (string, error) {
	generic, ok := cCtx.Generic("mcp").(*mcpFlagValue)
	if !ok || !generic.set {
		return "", nil
	}
	doc, err := types.ParseMCPArg(generic.value)
	if err != nil {
		return "", fmt.Errorf("--mcp: %w", err)
	}
	return doc, nil
}
