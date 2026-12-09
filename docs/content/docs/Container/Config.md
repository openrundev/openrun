---
title: "Container Config: Health Checks, Idle Shutdown and Deploy Strategy"
linkTitle: "Container Config"
weight: 200
description: "Container settings for OpenRun apps: health, status and idle checks, scale to zero for idle apps, the deploy strategy on Docker and Podman, image cleanup and selecting the container manager."
summary: "Overview of containerized app config and state management"
---

This page lists the container related server settings and explains the health, status and idle checks they control, how a new version replaces the running one on Docker/Podman ([deploy strategy](#deploy-strategy)), what is kept and removed after a deploy ([cleanup](#image-and-container-cleanup)), how to [change config](#changing-config) per app, and how the [container manager](#configuring-the-container-manager) is selected.

The default configuration for the OpenRun server is defined in [openrun.default.toml](https://github.com/openrundev/openrun/blob/main/internal/system/openrun.default.toml). The container related config settings are

```toml {filename="openrun.toml"}
[app_config]

# Health check Config
container.health_url = "/"
container.health_attempts_after_startup = 30
container.health_timeout_secs = 5
container.deploy_probe_period_secs = 1
container.deploy_health_attempts = 75
container.deploy_progress_deadline_secs = 0 # Kubernetes rollout deadline, 0 lets OpenRun choose

# Idle Shutdown Config
container.idle_shutdown_secs = 180
container.idle_shutdown_dev_apps = false
container.idle_bytes_high_watermark = 1500 # bytes high watermark for idle shutdown
                                           # (1500 bytes sent and recv over 180 seconds)

# Number of older versions whose images are kept after a deploy (Docker/Podman)
container.retain_previous_images = 1

# Deploy strategy (Docker/Podman): "auto", "true" (start the new version
# beside the running one) or "false" (stop the previous version first)
container.blue_green_deploy = "auto"

# Status check Config
container.status_check_interval_secs = 20
container.status_health_attempts = 10

# Show logs for container startup failures in prod mode (dev is always true)
container.log_lines_to_show = 1000
container.show_logs_for_failure = true

# Kubernetes related settings
kubernetes.default_volume_size = "10Gi"
kubernetes.scaling_threshold_cpu = 80
```

## Health checks

A health check is done on the container after the container is started.

| Setting | Meaning |
| :--- | :--- |
| `container.health_attempts_after_startup` | If the health check fails this many times, the container is assumed to be down |
| `container.health_timeout_secs` | The health check request timeout |

## Deployment checks (Kubernetes)

| Setting | Meaning |
| :--- | :--- |
| `container.deploy_probe_period_secs` | The native startup and readiness probe interval |
| `container.deploy_health_attempts` | How long OpenRun waits for a deployment to become ready |
| `container.deploy_progress_deadline_secs` | Overrides the Deployment's `progressDeadlineSeconds` when set above `0`. The default `0` lets OpenRun choose a deadline that fits the wait budget |

- OpenRun watches Kubernetes Deployment status for faster readiness and rollout failure detection, but the watch uses the same configured wait budget.
- After blue-green promotion, OpenRun also performs a best-effort EndpointSlice convergence check; if the Kubernetes API or RBAC policy does not allow listing EndpointSlices, that check is skipped.
- These deployment checks are separate from the background status checks that run after the app is serving traffic.

## Status checks

In the running state, a status check is done on the app every `container.status_check_interval_secs` seconds. If `container.status_health_attempts` of those checks fail, then the container is assumed to be down.

## Idle shutdown

If an app does not receive any REST API request for 180 seconds and the total data transfer from/to the app is below 1500 bytes over 180 seconds, the app is assumed to be idle and the container is stopped.

- **Data transfer check:** for frameworks like Streamlit where WebSockets is used for communication between the UI and app, there will not be any REST API calls. The data transfer is used to determine whether the app is idle.
- **Restart:** the next request to the app starts the container again. Only a request which passes authentication and authorization does this. A request which is rejected (for example with a 401 or 403 status) leaves the container stopped, so scanner traffic does not keep an app with auth enabled running. For dev apps, any request starts the container.
- **Start from the CLI:** `openrun app start /myapp` starts the container without a request to the app. See [starting an app](#starting-an-app).
- **Disable:** set `container.idle_shutdown_secs = 0`.
- **Dev apps:** idle shutdown does not apply for dev apps by default, only for prod mode apps. Set `container.idle_shutdown_dev_apps = true` to enable it for them.
- **Kubernetes:** replica minimums do not override idle shutdown; see [resources and autoscaling]({{< ref "docs/container/kubernetes/#resources-and-autoscaling" >}}).

## Starting an app

`openrun app start` starts an app which is not running, for example one stopped by the idle shutdown. It is meant for scripts which need the app running but do not send a request through its URL, such as admin automation for an app behind a login.

```shell
openrun app start /myapp
openrun app start --stage /myapp
openrun app start --timeout 60 --format json example.com:/myapp
```

- **Ready on return:** the command returns once the container is running and has passed its health check. If the start fails, the command fails with the reason. An app which is already running is left as it is.
- **Container check:** the command checks with the container runtime that the container is running. A container which exited or was stopped outside OpenRun is started again.
- **One app:** the argument is the path of one app. Glob patterns are not supported. `--stage` starts the staging instance.
- **Timeout:** `--timeout` is the number of seconds to wait. The default and the maximum is 170 seconds. If the app is not ready in time, the command fails and the app keeps starting on the server. Run the command again to wait for it.
- **Deploys:** a stop-first deploy of the app which is in progress is waited for, as for a request to the app.
- **Permission:** the caller needs `app:access` on the app and has to match the login of the app, as for [running an action]({{< ref "actions/#who-the-action-runs-as" >}}). The admin user on the unix socket can start any app.
- **Idle shutdown:** the start counts as activity. Requests which do not go through OpenRun, such as a call to the container port from the host, do not. The container is stopped again after `container.idle_shutdown_secs` without a request through OpenRun.
- **Output:** `--format json` prints the app and its container. Apps without a container have no `container` entry.

```json
{
  "app_path": "/myapp",
  "id": "app_prd_2zxxk3dyuk5c1zbx2m2qy1i5zjm",
  "version": 3,
  "container": {
    "name": "clc-app_prd_2zxxk3dyuk5c1zbx2m2qy1i5zjm-0e3b7c",
    "state": "running",
    "address": "127.0.0.1:55012"
  }
}
```

`address` is the host and port OpenRun proxies app requests to. A Go template works too: `--format '{{.container.address}}'` prints only the address.

The API is `POST /_openrun/app/start` with the query parameters `appPath`, `stage` and `timeout`.

## Deploy strategy

On Docker/Podman, `container.blue_green_deploy` selects how a new version of a prod or stage app replaces the running one.

| Value | Strategy |
| :--- | :--- |
| `"true"` | Blue-green: the new version starts beside the running one |
| `"false"` | Stop-first: the previous version is stopped before the new one starts |
| `"auto"` (default) | Stop-first for apps with a persistent volume, blue-green otherwise |

**Blue-green** (`"true"`):

- The new version's sidecars and container start beside the running ones. The previous version keeps serving until the new container passes its health check and the operation commits, and only then is the previous version's container stopped and removed.
- A failed deploy stops the new container and leaves the previous version running.
- There is no downtime, but the two versions briefly run at the same time, including on any named volume they share (the volume of an app or sidecar is reused across versions).

**Stop-first** (`"false"`):

- The previous version's app container and sidecars are stopped before the new version's sidecars and container start, so a volume never has two running versions on it.
- Requests to the app are held while the new version starts and are served by it once the deploy commits, so clients see a delay rather than errors.
- If the new version fails to start, or the operation fails for another app, the new version's containers are stopped and the held requests are released. The first of them starts the previous version's containers again, with that version's own health check, and the requests are served by them.
- Requests are held for at most the deploy health budget (`container.deploy_health_attempts` with the health timeout, per container). Past that, requests are refused with a 503 until the deploy ends, since starting the previous version again would undo it.
- A second deploy of the same app which overlaps a stop-first deploy waits for it to end (at most that same budget) before replacing the containers, so two deploys never leave two versions running on a volume.

**Auto** (`"auto"`, the default) applies the rule Kubernetes uses:

- Apps with a persistent volume (a named or unnamed volume of the app or of a sidecar, which includes the volume of a [SQLite binding]({{< ref "docs/use-cases/sqliteapps/" >}})) deploy stop-first, so the database never has two app containers on it. Apps without one deploy blue-green.
- Bind mounts and mounted secrets or config files do not count as persistent volumes.
- The per-app litestream replication container is not restarted by either strategy.

Set the value explicitly to override the rule, for example to keep a blue-green deploy for an app whose volume only holds a cache:

```sh
openrun app update conf --promote container.blue_green_deploy=true /myapp
```

A bare `true` or `false` is accepted in place of the quoted string. The setting is ignored on Kubernetes: apps with persistent volumes use the `Recreate` strategy and stateless apps a rolling update, see [Kubernetes]({{< ref "docs/container/kubernetes/#architecture" >}}).

## Image and container cleanup

In Docker/Podman mode, each deploy of a prod or stage app builds an image for the new version (when the source, build args or Containerfile changed) and starts a container for it. The previous version's containers are removed when the deploy commits. The previous version's image is kept so that `version switch` and `version revert` to that version start quickly; switching to a version whose image was removed rebuilds it from the stored source.

`container.retain_previous_images` controls how many older versions keep their image. The images kept after a deploy are those of the current version of each app copy (prod, stage, preview), of versions newer than the current one (after a revert) and of that many older versions; any other image of the app is removed.

| Value | Images kept |
| :--- | :--- |
| `1` (default) | The previous version's image |
| `0` | Only the images in use |
| `-1` | All of the app's images are kept, none are removed |

- Versions pruned by `fs.retain_versions` cannot be switched to, so their images are never kept.
- Stage and prod share images by default, and the images kept for either copy are kept for both.
- Images of versions deployed before this setting existed are not tracked and are removed on the first deploy, unless a container still uses them.
- On Kubernetes, images are in the registry and are not removed by OpenRun.

`openrun app delete` removes the app's runtime assets:

- On Docker/Podman: its containers and sidecars, generated images, named volumes and per app network.
- On Kubernetes: its workloads, Service and volume claims.
- Foreign sidecar images and images in a remote registry are not removed.

## Changing Config

The `openrun.toml` can be updated to have a different value for any of the properties. After the server restart, the config change will apply for all apps.

To apply the config at the app level, update the app metadata. For example the command

```sh
openrun app update conf --promote container.idle_shutdown_secs=600 /myapp
```

changes the idle timeout for the `/myapp` app to 600 seconds.

- Without the `--promote` option, the change will be staged and can be verified on the staging app.
- App metadata level settings take precedence over the defaults in the `openrun.toml`.
- Using `all` as the app name will apply the change for all current apps (but not for any new apps created later).

## Configuring the container manager

The default for the container command to use is

```toml
[system]
container_command = "auto"
stale_container_cleanup_interval_mins = 5
```

| `container_command` | Behavior |
| :--- | :--- |
| `auto` | OpenRun looks for the `podman` executable in the path. If found, it uses that. Else it uses `docker` as the container manager command. |
| `kubernetes` | Enables Kubernetes mode. The Kubernetes APIs are used to manage the container lifecycle. No CLI commands are used in Kubernetes mode. |
| Any other value | Used as the command to use. OrbStack implements the Docker CLI interface, so OrbStack also works fine with OpenRun. |

For Docker/Podman mode, `stale_container_cleanup_interval_mins` controls how often OpenRun stops running containers that were started by OpenRun but are no longer referenced by an active app. Set it to `0` or a negative value to disable stale container cleanup.
