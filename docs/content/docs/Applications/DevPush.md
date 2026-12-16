---
title: "Develop from a Local Checkout"
linkTitle: "Dev Push"
weight: 370
description: "Develop an OpenRun app against a remote server from a local source directory: create a managed dev app, push local edits with openrun app push, and read reload errors and container logs. Works with AI coding agents like Claude Code."
summary: "Create a dev app without a source, push a local directory to it with openrun app push, and check the reload result"
---

A [dev app]({{< ref "lifecycle" >}}) serves its source directory directly and reloads when the source changes. That directory is on the OpenRun server. To develop against a server on another machine, create the dev app **without a source**: the server allocates the source directory, and `openrun app push` fills it from a directory on your machine. Every push uploads the files which changed, reloads the app once and prints the result.

This is also the way an AI coding agent like Claude Code develops an app on your server: the agent edits files locally and runs the push after each batch of edits. The [openrun-dev skill](#coding-agents) packages the workflow.

## The loop

```shell
# Once: log in to the server
export OPENRUN_SERVER_URI=https://openrun.example.com
openrun login --server https://openrun.example.com

# Create the dev app and push the source
openrun app push --create ./myapp /myapp

# After editing
openrun app push ./myapp /myapp
```

```text
Pushed to /myapp: 2 file(s) changed, 0 deleted
Reload ok in 12ms
URL: https://openrun.example.com/myapp
```

A push which does not load prints the error and exits with status 1:

```text
Pushed to /myapp: 1 file(s) changed, 0 deleted
Reload FAILED (definition) after 1ms:
error during initial setup: app.star:4:4: got identifier, want '}'
```

`--watch` keeps the command running and pushes on every save. `--dry-run` lists what a push would upload and delete, and what it skips.

## Creating the app

A dev app created with no source is a _managed_ dev app. Its source directory is `$OPENRUN_HOME/app_src/<app id>` on the server; the caller never names a server path, so this works over the [remote API]({{< ref "remoteaccess" >}}) without `security.unsafe_enable_remote_disk_read`. There are three ways to create one:

- `openrun app push --create <sourceDir> <appPath>` creates the app when it does not exist, then pushes.
- The `create_app` tool of the [management MCP endpoint]({{< ref "remoteaccess" >}}), with `dev` set and no `source_url`.
- The REST API, `POST /_openrun/app` with `is_dev` set and an empty `source_url`.

Until the first push the app is not loaded and answers requests with a 503 naming the push command. Deleting the app deletes its source directory. Push works for managed dev apps only: a dev app created over a directory you named is updated by editing that directory.

## What a push does

1. The CLI hashes the files in the source directory and sends the list to the server, which answers with the files it does not have.
2. The CLI uploads those files. The server checks each against its hash, then installs them.
3. The server deletes the files which an earlier push uploaded and which are no longer in the list. Files the server generated and files a container wrote into the source directory (build output, `node_modules`) are never deleted.
4. The app is reloaded once. For a [containerized app]({{< ref "devreload" >}}) the container is restarted, or the image is rebuilt when its inputs changed.
5. Files the server generates into the source (`config_gen.lock`, `*_gen.go.html`, `static/gen/`) are downloaded into the local directory, so that it is complete and can be committed to git.

A reload which outlasts a minute (an image build) keeps running on the server; the CLI polls until it finishes, up to `--wait` seconds.

### Excluded files

These are not pushed:

- `.git`, `node_modules`, `.venv`, `__pycache__`, `*.pyc` and editor temp files,
- what the `.gitignore` files in the source directory exclude,
- the patterns in an optional `.openrunignore` file at the root of the source directory.

`.openrunignore` uses gitignore syntax and has the last word: a `!pattern` line includes a path which the other rules exclude.

### Limits

A file can be up to 64 MiB, a source directory up to 512 MiB and 20,000 files.

## Plugin permissions

A dev app needs its plugin [permissions approved]({{< ref "appsecurity" >}}) like any other app. A push whose source declares new plugins or permissions applies the files, lists what needs approval and exits with status 2:

```text
Needs approval: plugins [exec.in], permissions:
  exec.in.run [ls]
Approve with: openrun app push --approve <sourceDir> /myapp (or openrun app approve /myapp)
```

`--approve` needs the `app:approve` permission.

## Status

`openrun app dev-status <appPath>` shows the last reload of a dev app, whatever triggered it:

```shell
openrun app dev-status --logs 100 /myapp
```

It reports the reload result with the error text (which includes the image build output for a failed build), the plugin permissions waiting for approval, the container state and, with `--logs`, the last lines of the container's logs. `--format json` prints the full status document. The `dev_status` MCP tool returns the same. The exit status is 0 when the app reloaded, 1 when the reload failed and 2 when permissions need approval.

## Builder profiles

A managed dev app can be created with a [builder profile]({{< ref "appbuilder" >}}), the same `[builder_profile.<name>]` entries the App Builder uses. The profile's `agent` is not used: the developer's own coding agent writes the app.

```shell
openrun app profile list
openrun app push --create --profile team --service postgres ./myapp /myapp_dev
```

- `spec` becomes the spec of the app. Its scaffold files are written into the local directory when that is empty.
- `services` are offered for binding. `--service` picks from the offer (repeatable); nothing is bound unless asked. The connection details reach the app as environment variables.
- `prompt` is printed as instructions for writing the app, with the environment variables of the bound services. `openrun app profile show <name>` prints them again.
- `publish_mode`, `publish_target` and `git_config` decide where the app is published (below).

The `create_app` MCP tool takes `profile` and `services`, and returns the instructions and the scaffold file contents; `list_profiles` and `get_profile` read the profiles. Reading profiles needs `builder:list`.

A profile is optional. With `app_builder.require_profile = true` a dev app is created only with one (the default profile, or the only one, when none is named) and an app without a profile is not published. The same setting removes the built-in default profile of the App Builder.

## Publishing

`openrun app publish` releases a dev app as a prod app. It runs on the server, from the source the last push left there: the pushed files and the files OpenRun generated. Nothing is uploaded, and files a container wrote into the source directory are left out. The dev app has to load.

```shell
# First publish: creates the prod app, its first version is live
openrun app publish --approve /myapp_dev /myapp

# A later publish lands on the staging app of /myapp
openrun app push ./myapp /myapp_dev
openrun app publish /myapp_dev

# Publish and promote
openrun app publish --promote /myapp_dev
```

The publish path is needed the first time and remembered on the dev app. Naming a different path later publishes a new app there. The prod app gets the settings of the dev app (auth, params, container options) and the same services, through bindings of its own. This is the only way a pushed app becomes a prod app: push itself never targets one.

Where the app is published depends on the profile:

- **No profile, or a profile with no `git_config`**: the source is copied to `$OPENRUN_HOME/app_src/<name>`, the app is declared in `$OPENRUN_HOME/app_src/apps.star` and applied, as for an App Builder publish. A publish which needs new plugin permissions is refused with the list, before anything changes, unless `--approve` is given.
- **A profile with a `git_config`**: the source is committed to `<source_dir>/<name>` in the repo and the app declaration to its apps file, on the configured branch, with the server's `git_auth` credentials and the user as author. A [sync]({{< ref "docs/applications/overview/#automated-sync" >}}) entry on the repo creates and updates the app. The publish prints the commit and the sync entries of this server which apply the repo; `--sync` runs the entry now and reports the app. `--approve` and `--promote` do not apply: the sync entry's options decide.

An app published this way can be edited in the App Builder, and deleted like any app. Deleting a locally published app leaves its source copy and its declaration in `app_src`.

## Changing a published app

When the dev app an app was published from is still there, push to it and publish again. Otherwise create a new dev app from the published app:

```shell
openrun app push --create --from /myapp ./myapp /myapp_dev2
```

```text
Created dev app /myapp_dev2
Started from /myapp (read from this server): wrote 4 source file(s) into /home/alice/myapp
Pushed to /myapp_dev2: 4 file(s) changed, 0 deleted
Reload ok in 1ms
URL: https://openrun.example.com/myapp_dev2
Published as /myapp; publish this source with: openrun app publish /myapp_dev2
```

The dev app gets the settings of the published app (spec, auth, params, container options, bindings to the same services) and the app as its publish path, so `openrun app publish /myapp_dev2` updates `/myapp`. The source of the app is written into `<sourceDir>` when that directory is empty. A directory with files is pushed as it is: use this when you already have the source, from a checkout of your own.

The app is read from where the dev app's profile publishes:

- **A profile with a `git_config`**: from the repo, the declaration a publish wrote into the apps file and the app's source folder. The app need not be deployed on this server.
- **No profile, or a profile which publishes locally**: from the app on this server.

The profile is the one named with `--profile`, else the default profile. An app which was not published there (an app created with `openrun app create`, or one declared in the repo by hand) is copied instead: the dev app has its source and settings and no publish path, and its first publish creates a new app at the path you give.

Creating a dev app from an app needs `app:read` and `app:update` on that app, besides `app:create` on the dev app path. Two dev apps can publish to the same app; the last publish wins, there is no check that the app changed in between.

## Permissions

| Operation                  | RBAC permission                  |
| -------------------------- | -------------------------------- |
| Create the dev app         | `app:create`                     |
| Push                       | `app:update`                     |
| Push with `--approve`      | `app:update` and `app:approve`   |
| Dev status                 | `app:read_detail`                |
| List and show profiles     | `builder:list`                   |
| Bind a service at create   | `service:bind` on the service    |
| Publish                    | `app:update` on the dev app; on the publish path `app:create` the first time, `app:update` after |
| Local publish              | also `app:apply`, with `app:approve` for `--approve` and `app:promote` for `--promote` |
| Git publish                | also `builder:publish`, with `sync:run` for `--sync` |

Two developers pushing to the same dev app overwrite each other: use one dev app per developer.

## Limitations

- The source directory is on the disk of one server. On a multi-node install, dev apps need a shared `$OPENRUN_HOME` volume.
- Containerized dev apps need a server running Docker or Podman; they are not supported on Kubernetes installs.
- A dev app is for development. To release, publish it (above), or commit the source to git yourself and create the app [from the git url]({{< ref "lifecycle" >}}).
- A publish reads the source directory of the dev app: on a multi-node install without a shared `$OPENRUN_HOME`, publish through the node which took the pushes.

## Coding agents

The [openrundev/skills](https://github.com/openrundev/skills) repository has the `openrun-dev` skill, which teaches a coding agent this loop, with an app authoring reference. It is a plain [Agent Skills](https://agentskills.io) folder, usable from any harness which reads skills, and a Claude Code plugin:

```text
/plugin marketplace add openrundev/skills
/plugin install openrun-dev@openrun
```

The agent needs the `openrun` CLI on the machine it runs on, logged in to the server. Connecting the management MCP endpoint lets it create the app and read the status as tools; pushing always goes through the CLI, since MCP does not carry files.
