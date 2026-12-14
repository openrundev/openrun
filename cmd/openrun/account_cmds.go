// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"io"
	"maps"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/openrundev/openrun/internal/types"
	"github.com/urfave/cli/v2"
)

func initAccountCommand(commonFlags []cli.Flag, clientConfig *types.ClientConfig) *cli.Command {
	return &cli.Command{
		Name:  "account",
		Usage: "Manage OpenRun accounts",
		Subcommands: []*cli.Command{
			accountLinkCommand(commonFlags, clientConfig),
			accountListCommand(commonFlags, clientConfig),
		},
	}
}

func accountLinkCommand(commonFlags []cli.Flag, clientConfig *types.ClientConfig) *cli.Command {
	flags := make([]cli.Flag, 0, len(commonFlags)+2)
	flags = append(flags, commonFlags...)
	flags = append(flags, dryRunFlag())
	flags = append(flags, newBoolFlag(PROMOTE_FLAG, "p", "Promote the change from stage to prod", false))

	return &cli.Command{
		Name:      "link",
		Usage:     "Link an app to use specific account for a plugin",
		Flags:     flags,
		ArgsUsage: "<pluginName> <accountName> <appPathGlob>",
		UsageText: `args: <pluginName> <accountName> <appPathGlob>

<pluginName> is the first required argument. This is the name of the plugin, like store.in or http.in#google.
<accountName> is the second required argument. This is the name of the account to link to for the plugin. Use "-" to unlink the existing account.
<appPathGlob> is the third required argument. ` + PATH_SPEC_HELP + `
Examples:
  Link db plugin: openrun account link store.in temp /myapp
  Link in dryrun mode: openrun account link --dry-run rest.in testaccount example.com:/
  Unlink the account: openrun account link store.in - /myapp`,
		Action: func(cCtx *cli.Context) error {
			if cCtx.NArg() != 3 {
				return fmt.Errorf("expected three arguments: <pluginName> <accountName> <appPathGlob>")
			}

			client := newHttpClient(clientConfig)
			defer client.CloseIdleConnections()
			values := url.Values{}
			values.Add("plugin", cCtx.Args().Get(0))
			values.Add("account", cCtx.Args().Get(1))
			values.Add("appPathGlob", cCtx.Args().Get(2))
			values.Add(DRY_RUN_ARG, strconv.FormatBool(cCtx.Bool(DRY_RUN_FLAG)))
			values.Add(PROMOTE_ARG, strconv.FormatBool(cCtx.Bool(PROMOTE_FLAG)))

			var linkResponse types.AppLinkAccountResponse
			err := client.Post("/_openrun/link_account", values, nil, &linkResponse)
			if err != nil {
				return err
			}

			for _, linkedApp := range linkResponse.StagedUpdateResults {
				printStdout(cCtx, "Linked app %s\n", linkedApp)
			}

			if len(linkResponse.PromoteResults) > 0 {
				printStdout(cCtx, "Promoted apps: ")
				for i, promoteResult := range linkResponse.PromoteResults {
					if i > 0 {
						printStdout(cCtx, ", ")
					}
					printStdout(cCtx, "%s", promoteResult)
				}
				fmt.Fprintln(cCtx.App.Writer) //nolint:errcheck
			}

			printStdout(cCtx, "%d app(s) linked, %d app(s) promoted.\n", len(linkResponse.StagedUpdateResults), len(linkResponse.PromoteResults))

			if linkResponse.DryRun {
				printStdout(cCtx, "%s", DRY_RUN_MESSAGE)
			}

			return nil
		},
	}
}

func accountListCommand(commonFlags []cli.Flag, clientConfig *types.ClientConfig) *cli.Command {
	flags := make([]cli.Flag, 0, len(commonFlags)+2)
	flags = append(flags, commonFlags...)
	flags = append(flags, stageFlag("List the account links of the staging instance of the app instead of prod"))

	return &cli.Command{
		Name:      "list",
		Usage:     "List the accounts linked to an app",
		Flags:     flags,
		ArgsUsage: "<appPath>",
		UsageText: `args: <appPath>

<appPath> is a required argument. The optional domain and path are separated by a ":". This is the app for which the accounts are to be listed.
With --stage, the staging instance of the app is listed, which holds links not yet promoted.

Examples:
  List account links for app: openrun account list /myapp
  List the staged account links: openrun account list --stage example.com:/`,
		Action: func(cCtx *cli.Context) error {
			if cCtx.NArg() != 1 {
				return fmt.Errorf("expected one argument: <appPath>")
			}

			client := newHttpClient(clientConfig)
			defer client.CloseIdleConnections()
			values := url.Values{}
			values.Add("appPath", cCtx.Args().First())
			values.Add(STAGE_FLAG, strconv.FormatBool(cCtx.Bool(STAGE_FLAG)))

			var response types.AppGetResponse
			err := client.Get("/_openrun/app", values, &response)
			if err != nil {
				return err
			}

			appInfo := response.AppEntry
			if len(appInfo.Metadata.Accounts) == 0 {
				printStdout(cCtx, "No account links for app %s : %s\n", appInfo.AppPathDomain(), appInfo.Id)
				return nil
			}
			printStdout(cCtx, "Account links for app %s : %s\n", appInfo.AppPathDomain(), appInfo.Id)
			for _, plugin := range appInfo.Metadata.Accounts {
				printStdout(cCtx, "  %s: %s\n", plugin.Plugin, plugin.AccountName)
			}

			return nil
		},
	}
}

func initParamCommand(commonFlags []cli.Flag, clientConfig *types.ClientConfig) *cli.Command {
	return &cli.Command{
		Name:  "param",
		Usage: "Manage app parameter values",
		Subcommands: []*cli.Command{
			updateParamsCommand(commonFlags, clientConfig),
			paramListCommand(commonFlags, clientConfig),
		},
	}
}

const PARAM_VALUE_FILE_FLAG = "value-file"

// readParamValue reads a param value from the file at path, or from stdin
// when path is "-". One trailing newline (as added by echo or an editor) is
// dropped. An empty value is an error: it would clear a value the caller
// meant to set
func readParamValue(path string, stdin io.Reader) (string, error) {
	var data []byte
	var err error
	source := path
	if path == "-" {
		source = "stdin"
		data, err = io.ReadAll(stdin)
	} else {
		data, err = os.ReadFile(path)
	}
	if err != nil {
		return "", fmt.Errorf("error reading param value from %s: %w", source, err)
	}
	value := strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
	if value == "" {
		return "", fmt.Errorf("param value read from %s is empty", source)
	}
	return value, nil
}

func updateParamsCommand(commonFlags []cli.Flag, clientConfig *types.ClientConfig) *cli.Command {
	flags := make([]cli.Flag, 0, len(commonFlags)+3)
	flags = append(flags, commonFlags...)
	flags = append(flags, dryRunFlag())
	flags = append(flags, newBoolFlag(PROMOTE_FLAG, "p", "Promote the change from stage to prod", false))
	flags = append(flags, newStringFlag(PARAM_VALUE_FILE_FLAG, "", "Read the param value from this file, - reads it from stdin. The <paramValue> argument is then left out", ""))

	return &cli.Command{
		Name:      "update",
		Usage:     "Update parameter value for the app",
		Flags:     flags,
		ArgsUsage: "<paramName> <paramValue> <appPathGlob>",
		UsageText: `args: <paramName> <paramValue> <appPathGlob>

<paramName> is the first required argument. This is the parameter name.
<paramValue> is the second required argument. This is the value to set the param to. Use "-" to unset the parameter.
<appPathGlob> is the third required argument. ` + PATH_SPEC_HELP + `

With --value-file, the value is read from a file or from stdin and the <paramValue> argument is left out.
Use this for a secret value, it keeps the value out of the command line and the shell history.

Examples:
  Update parameter value: openrun param update port 8888 /myapp
  Delete parameter value: openrun param update port - /myapp
  Value from stdin:       echo -n "s3cret" | openrun param update --value-file - api_key /myapp
  Value from a file:      openrun param update --value-file ./key.txt api_key /myapp`,
		Action: func(cCtx *cli.Context) error {
			var paramValue, appPathGlob string
			if valueFile := cCtx.String(PARAM_VALUE_FILE_FLAG); valueFile != "" {
				if cCtx.NArg() != 2 {
					return fmt.Errorf("expected two arguments with --%s: <paramName> <appPathGlob>", PARAM_VALUE_FILE_FLAG)
				}
				var err error
				if paramValue, err = readParamValue(valueFile, os.Stdin); err != nil {
					return err
				}
				appPathGlob = cCtx.Args().Get(1)
			} else {
				if cCtx.NArg() != 3 {
					return fmt.Errorf("expected three arguments: <paramName> <paramValue> <appPathGlob>")
				}
				paramValue = cCtx.Args().Get(1)
				appPathGlob = cCtx.Args().Get(2)
			}

			client := newHttpClient(clientConfig)
			defer client.CloseIdleConnections()
			// The name and value go in the request body, the url is written to
			// the server logs
			updateRequest := types.UpdateParamRequest{ParamName: cCtx.Args().Get(0), ParamValue: paramValue}
			values := url.Values{}
			values.Add("appPathGlob", appPathGlob)
			values.Add(DRY_RUN_ARG, strconv.FormatBool(cCtx.Bool(DRY_RUN_FLAG)))
			values.Add(PROMOTE_ARG, strconv.FormatBool(cCtx.Bool(PROMOTE_FLAG)))

			var updateResponse types.AppLinkAccountResponse
			err := client.Post("/_openrun/update_param", values, &updateRequest, &updateResponse)
			if err != nil {
				return err
			}

			for _, app := range updateResponse.StagedUpdateResults {
				printStdout(cCtx, "Updated app %s\n", app)
			}
			printWarnings(cCtx, updateResponse.Warnings)

			if len(updateResponse.PromoteResults) > 0 {
				printStdout(cCtx, "Promoted apps: ")
				for i, promoteResult := range updateResponse.PromoteResults {
					if i > 0 {
						printStdout(cCtx, ", ")
					}
					printStdout(cCtx, "%s", promoteResult)
				}
				printStdout(cCtx, "\n")
			}

			printStdout(cCtx, "%d app(s) updated, %d app(s) promoted.\n", len(updateResponse.StagedUpdateResults), len(updateResponse.PromoteResults))

			if updateResponse.DryRun {
				printStdout(cCtx, "%s", DRY_RUN_MESSAGE)
			}

			return nil
		},
	}
}

func paramListCommand(commonFlags []cli.Flag, clientConfig *types.ClientConfig) *cli.Command {
	flags := make([]cli.Flag, 0, len(commonFlags)+2)
	flags = append(flags, commonFlags...)
	flags = append(flags, stageFlag("List the params of the staging instance of the app instead of prod"))

	return &cli.Command{
		Name:      "list",
		Usage:     "List the params for an app",
		Flags:     flags,
		ArgsUsage: "<appPath>",
		UsageText: `args: <appPath>

<appPath> is a required argument. The optional domain and path are separated by a ":". This is the app for which the params are to be listed.
With --stage, the staging instance of the app is listed, which holds param updates not yet promoted.

Examples:
  List params for app: openrun param list /myapp
  List the staged params: openrun param list --stage example.com:/`,
		Action: func(cCtx *cli.Context) error {
			if cCtx.NArg() != 1 {
				return fmt.Errorf("expected one argument: <appPath>")
			}

			client := newHttpClient(clientConfig)
			defer client.CloseIdleConnections()
			values := url.Values{}
			values.Add("appPath", cCtx.Args().First())
			values.Add(STAGE_FLAG, strconv.FormatBool(cCtx.Bool(STAGE_FLAG)))

			var response types.AppGetResponse
			err := client.Get("/_openrun/app", values, &response)
			if err != nil {
				return err
			}

			appInfo := response.AppEntry
			if len(appInfo.Metadata.ParamValues) == 0 {
				printStdout(cCtx, "No param values for app %s : %s\n", appInfo.AppPathDomain(), appInfo.Id)
				return nil
			}
			printStdout(cCtx, "Param values for app %s : %s\n", appInfo.AppPathDomain(), appInfo.Id)
			for _, name := range slices.Sorted(maps.Keys(appInfo.Metadata.ParamValues)) {
				printStdout(cCtx, "  %s: %s\n", name, appInfo.Metadata.ParamValues[name])
			}

			return nil
		},
	}
}
