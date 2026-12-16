---
title: "Team Web Apps Built by Coding Agents, Deployed with GitOps"
linkTitle: "Agent-Built Apps with GitOps"
weight: 250
description: "Set up a self-hosted OpenRun server where team members build web apps with their own coding agent and release them through a git repository, with RBAC, builder profiles and scheduled sync."
summary: "Let team members build web apps with their coding agent against a shared server and release them through git."
---

Team members increasingly build internal web apps by asking a coding agent (Claude Code, Codex, Cursor and others) for them. The app then has to run somewhere the rest of the team can reach it, with login and access control, and the team needs a record of what is deployed. This guide sets up an OpenRun server for that:

- A team member's agent writes the app on their machine and runs it on the shared server as a **dev app**, pushing each change with `openrun app push`.
- When the app is ready, `openrun app publish` commits its source and its declaration to a **git repository** owned by the team.
- A **sync** entry on the server deploys what the repository declares. Git is the record of every deployed app and every change to it.

The admin decides once where apps may be published, what the agents are told and who may do what. Team members need the `openrun` CLI and a login; they never get shell access to the server, a git token for the apps repository or the right to approve what runs in production.

What you will set up on this page:

- The [apps repository](#the-apps-repository) and the server's access to it
- A [builder profile](#builder-profile) that sends published apps to that repository, under one path
- [RBAC grants](#rbac-grants) for developers
- The [sync entry](#sync-entry) that deploys the repository
- The [developer's side](#the-developers-side): the CLI, the agent skill and the build, push, publish loop

## Scenario

This use case covers the scenario where you want to:

- Let team members create and update web apps from a coding agent on their own machine, without server access
- Run each app in development on the shared server, so that it is built against the real environment
- Release apps through a git repository, with a commit per release in the developer's name
- Keep production changes under the admin's control: where apps are published, which plugin permissions they get and when changes go live

It assumes a running OpenRun server with login configured. See [Self-Hosted Internal Tools for Teams]({{< ref "team" >}}) for the installation, TLS and SSO setup.

## How it fits together

| Piece | Owned by | What it does |
| --- | --- | --- |
| Dev app, like `/dev/alice/expenses` | Developer | Serves the source the developer's agent pushes. Reloads on every push and reports errors back |
| Builder profile | Admin | Says where apps are published, what the agent is told, which services an app may bind |
| Apps repository | Team | One folder per published app and an `apps.star` file declaring them |
| Sync entry | Admin | Applies `apps.star` on a schedule: creates new apps, updates changed ones |
| Published app, like `/team/expenses` | Team | The app everyone uses, created from the repository |

A publish runs on the server, from the source the last push left there. The server commits to the repository with its own credentials and the developer as the commit author.

## The apps repository

{{% steps %}}

### Create the repository

Create a repository for the published apps, for example `github.com/myorg/openrun-apps`. It needs a first commit with an `apps.star` file before the sync entry can be created: a sync on a repository with no commits fails with `remote repository is empty`.

```sh
git clone https://github.com/myorg/openrun-apps && cd openrun-apps
echo "# Apps published from OpenRun" > apps.star
git add apps.star && git commit -m "Start the apps repo" && git push origin HEAD:main
```

### Give the server access

Create a [personal access token](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens) with read and write access to the repository contents, and add it to the server config as a [git auth entry]({{< ref "docs/configuration/security/#private-repository-access" >}}):

```toml {filename="openrun.toml"}
[git_auth.appsrepo]
user_id = "myorg-bot"
password = "github_pat_11A7FXXXXXXX"
```

{{% /steps %}}

## Builder profile

A [builder profile]({{< ref "appbuilder" >}}) combines a publish destination with rules for the apps built under it. Add a git target and a profile to the server config:

```toml {filename="openrun.toml"}
[app_builder]
require_profile = true          # a dev app is created, and published, only with a profile

[builder_git.team]
repo = "github.com/myorg/openrun-apps"
branch = "main"
auth = "appsrepo"

[builder_profile.team]
agent = "opencode"              # used by the console App Builder only
git_config = "team"             # publish to the repository above
publish_mode = "path"           # published apps go under one path
publish_target = "/team"
description = "Internal tools for the team"
prompt = """
Apps are internal tools. Keep pages simple and server rendered.
Do not store credentials in the source."""
```

- `git_config` makes a publish commit to the repository. Without it a publish creates the app directly on the server.
- `publish_mode` and `publish_target` restrict where apps are published. A publish to any other path is refused.
- `prompt` is given to the developer's agent as instructions when it creates the app.
- `require_profile` makes the profile mandatory. With one profile configured it is used automatically; with several, the developer names one.
- `agent` is required in every profile. It names the agent of the console [App Builder]({{< ref "appbuilder" >}}) and is not used when developers build with their own agent. The App Builder does not need to be enabled for this setup.

The remote API has to be enabled for the CLI on the developers' machines, see [Remote Access]({{< ref "remoteaccess" >}}):

```toml {filename="openrun.toml"}
[api.rest]
enable = true
auth = ["myoidc"]     # the login developers use: an [auth.*] or [saml.*] entry, or "builtin"
```

Restart the server after changing `openrun.toml`. Check the profile from the server:

```sh
openrun app profile list
```

```text
team (default): publishes to github.com/myorg/openrun-apps under /team
    Internal tools for the team
A profile is required on this server
```

## RBAC grants

Developers need to create and update dev apps, publish under `/team` and approve the plugin permissions of their own dev apps. The built-in `openrun-builder` role has the app, service binding and publish permissions; approving plugin permissions is never part of a built-in developer role, so it is granted separately and only on the dev area.

Save the current [dynamic config]({{< ref "docs/configuration/overview/#dynamic-config" >}}), set its `rbac` section and apply it:

```sh
openrun server show-config > /tmp/config.json
# edit the rbac section of /tmp/config.json
openrun server update-config /tmp/config.json
```

Use an absolute path for the file.

```json {filename="config.json"}
{
  "version_id": "ver_3NUbwNBBxdYcWASKbMUO6KbOxA5",
  "rbac": {
    "roles": {
      "dev-approver": ["app:approve"]
    },
    "grants": [
      {
        "description": "Every logged in user can open and list apps",
        "users": ["*"],
        "roles": ["openrun-user"],
        "targets": ["all"]
      },
      {
        "description": "Developers build dev apps under /dev and publish under /team",
        "users": ["group:developers"],
        "roles": ["openrun-builder"],
        "targets": ["/dev/**", "/team/**"]
      },
      {
        "description": "Developers approve plugin permissions of their dev apps",
        "users": ["group:developers"],
        "roles": ["dev-approver"],
        "targets": ["/dev/**"]
      }
    ]
  }
}
```

`group:developers` is a group from your identity provider, or the group of a [builtin user]({{< ref "docs/configuration/rbac/" >}}) (`openrun user add alice --groups developers`). With these grants:

- A developer creates dev apps under `/dev/`, by convention `/dev/<user>/<app>`, and publishes under `/team/`.
- A user outside the group can open published apps and nothing else: listing profiles, creating a dev app and publishing someone else's dev app are refused.
- A developer cannot approve plugin permissions under `/team/`. The sync entry does that, below.

## Sync entry

Create the [sync]({{< ref "docs/applications/overview/#automated-sync" >}}) entry as the admin, on the server:

```sh
openrun sync schedule --approve --promote --minutes 5 --git-auth appsrepo \
    github.com/myorg/openrun-apps/apps.star
```

```text
0 app(s) created, 0 app(s) updated, 0 app(s) reloaded, 0 app(s) skipped, 0 app(s) approved, 0 app(s) promoted.
0 app(s) pruned, 0 binding(s) pruned.

Sync job created with Id: cl_syn_3nubjzlpmicwarqvsc629tku3b1
```

Every five minutes the entry applies `apps.star` from the `main` branch: it creates the apps which are new and reloads the ones whose source changed. Its scheduled runs use the permissions of the admin who created it, not those of the developer who published. The two options decide how much the admin delegates:

| Option | With it | Without it |
| --- | --- | --- |
| `--approve` | Plugin permissions an app asks for are approved when it is deployed | An app which needs permissions is created but answers with an error until an admin approves it: `openrun app approve --promote /team/<app>` |
| `--promote` | A change is live when the sync has run | A change lands on the app's staging instance; `openrun app promote /team/<app>` makes it live |

A new app is live when it is created, with either setting.

## The developer's side

{{% steps %}}

### Install the CLI and log in

Install the `openrun` CLI on the developer's machine (see [installation]({{< ref "installation" >}}); the server is not started there) and point it at the server:

```toml {filename="client openrun.toml"}
server_uri = "https://openrun.example.com"
```

```sh
openrun login
```

`openrun login` opens the browser for the server's login. For a machine without a browser, an admin can create an [API key]({{< ref "remoteaccess/#api-key" >}}) for the user, set as `OPENRUN_API_KEY`.

### Add the agent skill

The `openrun-dev` skill teaches a coding agent the loop below: creating the dev app with a profile, pushing, reading reload errors and publishing. It is in the [openrundev/skills](https://github.com/openrundev/skills) repository. In Claude Code, install it as a plugin:

```text
/plugin marketplace add openrundev/skills
/plugin install openrun-dev@openrun
```

The install asks for the server URL. For Codex, Cursor, Gemini CLI, opencode and other harnesses, copy the `skills/openrun-dev` folder of that repository into the skills folder the harness reads, for example `.agents/skills/` in the project. The repository's README has the steps for each harness.

The skill needs nothing but the `openrun` CLI, logged in as above. The developer then asks for an app in plain words; the agent loads the skill when the request is about building or changing an app on the OpenRun server.

### Ask the agent for an app

The developer asks the agent for an app and names the dev app path. The agent writes the source in a local directory and runs these commands; a developer can run them by hand just the same.

Create the dev app and push the source:

```sh
openrun app push --create ./expenses /dev/alice/expenses
```

```text
Created dev app /dev/alice/expenses
Profile team
--- Profile instructions ---
Apps are internal tools. Keep pages simple and server rendered.
Do not store credentials in the source.
---
Pushed to /dev/alice/expenses: 1 file(s) changed, 0 deleted
Downloaded 2 generated file(s): config_gen.lock, static/gen/css/style.css
Reload ok in 1ms
URL: https://openrun.example.com/dev/alice/expenses
```

The app is running at the printed URL. The agent reads the profile instructions, edits the source and pushes again after each batch of changes; every push reloads the app and prints the result, including the error when the app does not load. See [Developing from a Local Checkout]({{< ref "devpush" >}}) for the details of the loop.

### Approve plugin permissions

An app which loads plugins is not active until its permissions are approved. The push says so and exits with status 2:

```text
Needs approval: plugins [exec.in], permissions:
  exec.in.run [date]
Approve with: openrun app push --approve <sourceDir> /dev/alice/expenses (or openrun app approve /dev/alice/expenses)
```

The agent shows the list to the developer and, when they agree, pushes with `--approve`. This approval is for the dev app only.

### Publish

```sh
openrun app publish -m "Add the expenses app" /dev/alice/expenses /team/expenses
```

```text
Created app /team/expenses from /dev/alice/expenses: commit 3b8d6eb6652d03c2cc7ea0cd04133df440546f58 on github.com/myorg/openrun-apps (main), 3 file(s)
Sync entry cl_syn_3nubjzlpmicwarqvsc629tku3b1 deploys it every 5 minute(s); run it now with: openrun sync run cl_syn_3nubjzlpmicwarqvsc629tku3b1 (or publish with --sync)
```

The app is at `https://openrun.example.com/team/expenses` after the next sync run. The publish path is needed the first time only. To release a change: push it to the dev app, check it there, then publish again:

```sh
openrun app push ./expenses /dev/alice/expenses
openrun app publish -m "Show totals by month" /dev/alice/expenses
```

A publish outside the profile's target is refused, and nothing is committed:

```text
error: the team profile publishes apps under /team (e.g. /team/my-app)
```

{{% /steps %}}

## Changing a published app

The developer who published an app changes it from the same dev app: push, check, publish again. Anyone else in the group, or the same developer after the dev app was deleted, starts a new dev app from the published one:

```sh
mkdir expenses
openrun app push --create --from /team/expenses ./expenses /dev/bob/expenses
```

```text
Created dev app /dev/bob/expenses
Started from /team/expenses (read from the profile's git repo): wrote 3 source file(s) into /home/bob/expenses
Profile team
...
Reload ok in 1ms
URL: https://openrun.example.com/dev/bob/expenses
Published as /team/expenses; publish this source with: openrun app publish /dev/bob/expenses
```

The server reads the app from the apps repository: its source folder, and its declaration for the settings (auth, params, container options, services). The source is written into the empty local directory, the dev app runs it, and `openrun app publish /dev/bob/expenses` commits the change to the same folder and declaration. The agent is asked the same way as for a new app, with the published app named: "change /team/expenses so that ...".

It needs `app:read` and `app:update` on the published path, which the `openrun-builder` grant on `/team/**` gives. Two dev apps can publish to the same app, and the later publish overwrites the earlier one; the repository history has both.

## What is in the repository

After the first publish the repository has the app's source, with the files OpenRun generated for it, and its declaration:

```text
apps.star
apps/team_expenses/app.star
apps/team_expenses/config_gen.lock
apps/team_expenses/static/gen/css/style.css
```

```python {filename="apps.star"}
# Apps published from OpenRun

# openrun-builder: begin /team/expenses
app(path="/team/expenses",
    source="github.com/myorg/openrun-apps/apps/team_expenses",
    git_auth="appsrepo",
    git_branch="main")
# openrun-builder: end /team/expenses
```

The declaration carries the settings of the dev app: its auth setting, params, container options and the services it is bound to. Each publish is one commit, authored by the OpenRun user who published:

```text
3b8d6eb builtin:alice <builtin:alice@openrun-builder> Add the expenses app
```

The source directory on the developer's machine is theirs to keep in a repository of their own. The apps repository is written by publishes; a change made there by hand is deployed by the sync like any other, and overwritten by the next publish of that app.

## Deploying without waiting for the schedule

`openrun app publish --sync` runs the sync entry right after the commit and reports the deployed app. A sync run a user starts uses that user's permissions. With a sync entry created with `--approve`, the run needs `app:approve` on the published app, which the grants above do not give developers:

```text
error: committed c7164a769eec0e518480060d705ab6b6d573d66a, but the sync run failed: unauthorized: user builtin:alice does not have permission app:approve on /team/expenses (sync cl_syn_3nubjzlpmicwarqvsc629tku3b1)
```

The commit is in the repository and the next scheduled run deploys it. To let developers deploy at once, add `/team/**` to the targets of the `dev-approver` grant. Developers then decide which plugin permissions the published apps get:

```sh
openrun app publish --sync -m "Show totals by month" /dev/alice/expenses
```

```text
Published app /team/expenses from /dev/alice/expenses: commit 7d9e2fc3395312a11347cdb4efdb8bd4618807d8 on github.com/myorg/openrun-apps (main), 3 file(s)
Sync run done, at commit 7d9e2fc3395312a11347cdb4efdb8bd4618807d8
URL: https://openrun.example.com/team/expenses
Staging URL: https://stage.openrun.example.com/team/expenses
Prod and staging are at version 3
```

With a sync entry created without `--promote` the last line reads `Staging is at version 4, prod at version 3`, and `openrun app promote /team/expenses` makes the change live.

## Separate development and production servers

The dev apps and the published apps do not have to be on the same server. The git repository is the only link between the two sides, so they can be split:

- A **development server**, a single node install, has the builder profile, the git target and the developers' grants. Developers push and publish against it. No sync entry is created there.
- A **production server**, a single node or a [Kubernetes]({{< ref "docs/container/kubernetes" >}}) install, has the sync entry. It deploys what the repository declares and needs no builder profile and no developer grants beyond opening the apps.

What changes compared to the single server setup:

- The declaration in `apps.star` names the git auth entry (`git_auth="appsrepo"`). The production server needs a `[git_auth.*]` entry with the same name; read access to the repository is enough there.
- Services an app is bound to are referenced by name, so the production server needs services with the same names.
- `openrun app push --create --from /team/<app>` works on the development server although the app is not deployed there: the app is read from the repository.
- `openrun app publish` reports the commit and says that no sync entry on this server applies the repository. `--sync` is refused, since it runs a sync entry of the server published against; the production server deploys on its schedule.
- Developers still need `app:create` on the publish path on the development server, since the publish is checked there. No app is created at that path on the development server.

## Frequently Asked Questions

### Do developers need access to the git repository?

No. The server commits with the `git_auth` credentials of the profile's git target. Developers need the `builder:publish` permission, which the `openrun-builder` role includes, and `app:create` on the publish path.

### Can developers approve what runs in production?

Not with the grants on this page. They approve plugin permissions for apps under `/dev/` only. For published apps the sync entry approves, with the authority of the admin who created it. When the entry was created without `--approve`, an admin approves each app by hand with `openrun app approve --promote /team/<app>`.

### Does the agent need an MCP connection to the server?

No. The agent runs the `openrun` CLI, which carries the files. The [management MCP endpoint]({{< ref "remoteaccess" >}}) is optional: it offers creating the dev app, reading its status and publishing as tools, while pushing source always goes through the CLI.

### Can an app use a database?

A profile can offer [services]({{< ref "docs/applications/servicebindings/" >}}) with its `services` setting. The developer picks from the offer when the dev app is created (`--service postgres`), and the app receives the connection details as environment variables. The published app gets a binding of its own to the same service.

### What happens to the dev app after publishing?

It stays, and is where the next change is built and checked. Delete it with `openrun app delete /dev/alice/expenses` when it is no longer needed; the published app is not affected.
