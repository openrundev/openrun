---
title: "Containerized Apps Overview"
linkTitle: "Overview"
weight: 100
description: "How OpenRun runs containerized applications: it fetches the source, builds the image from a Dockerfile or Containerfile, starts the container, health checks it and stops it when the app is idle."
summary: "Overview of OpenRun containerized apps"
---

A containerized application is packaged with its runtime and dependencies into a container image, so it runs the same way on a laptop, a server or a Kubernetes cluster. OpenRun builds the image and manages the container lifecycle for containerized apps. Appspecs allow existing source code to be used with OpenRun with no code changes required. OpenRun supports both `Dockerfile` and `Containerfile` as the file name for the container specification file.

The container lifecycle managed by OpenRun:

- Fetch the source code
- Create the image
- Start the container
- Proxy the API calls
- Health check the container
- Stop the container when idle

| Installation | Container runtime |
| :--- | :--- |
| Single node | A local container manager (Docker/Podman/OrbStack etc) |
| Multi-node on Kubernetes | A Kubernetes deployment per app |

<picture  class="responsive-picture" style="display: block; margin-left: auto; margin-right: auto;">
  <img alt="OpenRun Components" src="/d2/container_overview.svg">
</picture>

Containers are initialized lazily, when the app API is accessed. The request flow is:
<picture  class="responsive-picture" style="display: block; margin-left: auto; margin-right: auto;">
<img alt="OpenRun Request Flow" src="/d2/container_sequence.svg">
</picture>

This page covers:

- [App environment params](#app-environment-params): params passed to the container as env vars, and secrets
- [Container build args](#container-build-args): `--carg` values for Containerfile `ARG`s
- [Container options](#container-options): CPU/memory limits and raw runtime flags
- [Volumes](#volumes): named volumes, bind mounts and mounted secrets
- [Sidecar containers](#sidecar-containers): companion containers declared with the app

## App Environment Params

For containerized apps, all params specified for the app (including ones not declared in the spec's `params.star`) are passed to the container at runtime as environment parameters. These env params are always set:

| Env param | Value |
| :--- | :--- |
| `CL_APP_PATH` | The app installation path (without the domain name) |
| `CL_APP_URL` | The full app URL, including scheme, host and path |
| `PORT` | The port number the app is expected to bind to within the container |

For example, the command

```sh
openrun app create --approve --spec python-fasthtml \
  --param APP_MODULE=basic_ws:app \
  https://github.com/AnswerDotAI/fasthtml/examples fasthtmlapp.localhost:/
```

creates a FastHTML based app. The `APP_MODULE` env param is passed to the Container and passed to the startup command line in the [Containerfile](https://github.com/openrundev/appspecs/blob/a06a59a91d99520e271c6f3df68b6fb8292dbf50/python-fasthtml/Containerfile#L41).

To update params, run

```sh
openrun param update APP_MODULE basic_app:app fasthtmlapp.localhost:/
```

- **Staged:** param updates are staged, they can be promoted after verification.
- **Delete:** pass `-` as the value to the update.
- **Value from a file or stdin:** `--value-file <file>` reads the value from a file, `--value-file -` from stdin, and the value argument is left out: `openrun param update --value-file - API_KEY /myapp`. Use this for a secret value, it keeps the value out of the command line. The value is sent to the server in the request body, it is not written to the server logs.
- **List:** `openrun param list` views the app params.

**Secrets as params.** Set the value as `{{secret "vault_prod" "MY_KEY_NAME"}}`. The secret is resolved when the container is started and the value is passed to the container in its env. The app has to declare the secrets it accesses and be approved for them: with the built-in specs, the `secrets` param holds the allowlist (empty by default), for example `--param secrets='[["MY_KEY_NAME"]]'`, and `openrun app approve <path>` (or `--approve`) records the access. See [plugin access to secrets]({{< ref "docs/configuration/secrets/#plugin-access-to-secrets" >}}).

{{<callout type="info" >}}
**Note:** Staged param updates are a powerful mechanism to ensure that config changes do not break your apps. For example, if BUCKET_NAME is a param pointing to a S3 bucket, the param change can be staged. The staging app can be tested to ensure that the new bucket is functional and there are no IAM/key related errors. Once the staging app is working, the app can be promoted. Code changes are easy to test, but config changes can cause env specific errors. Configuration related issues are a common cause of outages during deployment. OpenRun enables you to avoid such errors.
{{</callout>}}

## Container Build Args

If the Containerfile has an argument, the arg can be passed during the app create. Most python specs have the python version as an argument, For example, https://github.com/openrundev/appspecs/blob/a06a59a91d99520e271c6f3df68b6fb8292dbf50/python-fasthtml/Containerfile#L2 sets

```
ARG PYTHON_VERSION=3.12.5-slim
```

To change this during app creation, pass `--carg PYTHON_VERSION=3.11.1`. For example,

```sh
openrun app create --approve --spec python-fasthtml \
  --param APP_MODULE=basic_ws:app \
  --carg PYTHON_VERSION=3.11.1 \
  https://github.com/AnswerDotAI/fasthtml/examples fasthtmlapp.localhost:/
```

To update args, run

```sh
openrun app update carg PYTHON_VERSION=3.11.2 fasthtmlapp.localhost:/
```

Like all metadata updates, arg updates are staged. Pass `--promote` to promote immediately or run `app promote` to promote from stage to prod.

{{<callout type="info" >}}
**Note:** The slim images are smaller, but they lack some debugging tools. The regular image can be used during development.
{{</callout>}}

## Container Options

To set CPU and memory limits for the container, pass `--copt cpus=<value>` and `--copt memory=<value>` to the app create command.

```sh
openrun app create --approve --spec python-fasthtml \
  --param APP_MODULE=basic_ws:app \
  --copt cpus=2 \
  --copt memory=512m \
  https://github.com/AnswerDotAI/fasthtml/examples fasthtmlapp.localhost:/
```

sets the CPU limit for the container to 2 cores and the memory limit to 512 MiB.

To update container options, run

```sh
openrun app update copt cpus=3 fasthtmlapp.localhost:/
```

Like all metadata updates, option updates are staged. Pass `--promote` to promote immediately or run `app promote` to promote from stage to prod.

OpenRun parses `cpus` and `memory` before passing them to the container runtime:

| Option | Accepted values |
| :--- | :--- |
| `cpus` | Cores (`2`, `0.5`) or millicores (`500m`) |
| `memory` | Docker-style units (`512m`, `1g`) or Kubernetes quantities (`512Mi`, `1Gi`) |

{{<callout type="info" >}}
**Note:** By default there are no limits set for the containers. That allows for full utilization of system resources. To avoid individual apps from utilizing too much of the system resources, CPU/memory limits can be set.
{{</callout>}}

### Raw runtime flags

Additional Docker/Podman runtime flags are disabled by default, except `add-host`, which is allowed so local host mappings can be configured when needed. To allow an app to set any other raw runtime flag with `--copt`, the server admin must add the flag to `security.allowed_container_args` in `openrun.toml`.

```toml {filename="openrun.toml"}
[security]
[security.allowed_container_args]
init = ""
label = "regex:^team=.+$"
security-opt = "label=disable"
```

- **Key:** the container runtime flag name without the leading `--`.
- **Empty value:** allows only a valueless flag, such as `--init`.
- **Non-empty value:** must match exactly, unless it starts with `regex:`.
- **`regex:` value:** the user-provided value must match the regular expression in full. It is evaluated as if wrapped in `\A(?:...)\z`, so `regex:team=.+` does not accept `x,team=y`.

## Volumes

OpenRun automatically manages volumes for containers. Volumes definitions are picked from:

- The `Dockerfile`/`Containerfile` in the source or spec
- The container config in the app definition `app.star`
- The app metadata, `container-volume`/`cvol`

For named and unnamed volumes, OpenRun creates a unique named volume for each app. This volume is mounted across app updates.

### Bind mounts

Bind mounts are supported for source files and administrator-approved host paths.

- **Relative sources** such as `./config.yaml:/app/config.yaml` are resolved inside the app source directory and cannot use parent directory traversal.
- **Absolute sources** must be inside the app source directory, the app runtime directory, or one of the directories listed in `security.allowed_mounts`.

```toml {filename="openrun.toml"}
[security]
allowed_mounts = ["$OPENRUN_HOME/mounts", "/srv/openrun/shared"]
```

Entries in `security.allowed_mounts` use environment variable expansion, so `$OPENRUN_HOME` can be used in the path.

### Mounting generated secrets

Bind mounts are also supported for mounting generated secrets into the container. If the source has a template file `secret.tmpl` which needs to be loaded into the container at `/app/secret.ini`, a volume can be defined like `cl_secret:secret.tmpl:/app/secret.ini`. The template file is passed the environment params and the generated file is bound into the container. For example, if the template file contains

```{filename="secret.tmpl"}
[DEFAULT]
{{range $k, $v := .params}}
{{- $k -}} = {{- $v }}
{{end}}
```

the params are generated in the ini file format. See [streamlit spec](https://github.com/openrundev/appspecs/blob/main/python-streamlit/app.star#L10) for an example of using this.

To define the volume in the app config, add

```python {filename="app.star"}
container=container.config(container.AUTO, port=param.port, volumes=[
    "cl_secret:secret.tmpl:/app/secret.ini",
]),
```

To set the volume info in the app metadata, run

```sh
openrun app update cvol --promote "cl_secret:secret.tmpl:/app/secret.ini" /APPPATH
```

multiple values are supported for `cvol`.

## Sidecar Containers

A container app can declare sidecar containers: a background worker that runs the app's own image with a different command, or a companion service like memcached from another image.

- **Startup order:** sidecars start, in the declared order, before the app container and are ready before it starts.
- **Where they run:** on Kubernetes, as native sidecar containers in the app pod; on Docker/Podman, as containers on a private per app network.
- **Versioning:** a sidecar is part of the app version. Changing a sidecar definition creates a new version, and promoting it rolls the app and its sidecars together.

In the app definition, sidecars are declared with `container.sidecar` and passed to `container.config`. Each sidecar call needs a `container.in sidecar` permission, with the sidecar name and image as the (positional) arguments, so the images a sidecar pulls in are visible during app approval:

```python {filename="app.star"}
app = ace.app("orders",
    routes=[ace.proxy("/", proxy.config(container.URL))],
    container=container.config(container.AUTO, port=8000,
        sidecars=[
            container.sidecar("cache", "image:memcached:1.6-alpine", port=11211, args=["-m", "64"]),
            container.sidecar("worker", command=["python", "-m", "orders.worker"], env={"ORDERS_ROLE": "worker"}),
        ]),
    permissions=[
        ace.permission("proxy.in", "config", [container.URL]),
        ace.permission("container.in", "config", [container.AUTO]),
        ace.permission("container.in", "sidecar", ["cache", "image:memcached:1.6-alpine"]),
        ace.permission("container.in", "sidecar", ["worker"]),
    ])
```

`container.sidecar(name, image="", command=[], args=[], env={}, inherit_env=None, port=0, health="", volumes=[], always_on=None, options={})`:

- `name`: up to 20 lower case letters, digits and dashes; used in the container name and in the `CL_SIDECAR_<NAME>_ADDR` env var (`-` becomes `_`).
- `image`: `image:<ref>` for a foreign image. Omit it to run the app's own image, in which case `command` is required (the image default command is the app's web server).
- `env`: the sidecar's own env. `inherit_env` copies the app env (params, binding env vars, `CL_APP_PATH`, `CL_APP_URL`) into the sidecar first; it defaults to true for app image sidecars and false for foreign images, which should not see the app's secrets unless asked to. The app `PORT` is never inherited; a sidecar with a `port` gets `PORT` set to it.
- `port`: the port the sidecar listens on. Port'd sidecars are readiness checked before the app container starts (a TCP connect, or an HTTP GET when `health="http:/path"` is set), and the app gets `CL_SIDECAR_<NAME>_ADDR` (`localhost:<port>` on Kubernetes, the sidecar container name on Docker/Podman) to reach it. The port must differ from the app port and from other sidecars.
- `volumes`: same syntax as the app `volumes`; a named volume also used by the app is the same volume. A sidecar's named volume is also reused by the sidecar of the next version. A named or unnamed sidecar volume makes the app deploy stop-first by default on Docker/Podman, like on Kubernetes, so a database server sidecar is never running twice on its data directory; see [deploy strategy]({{< ref "docs/container/config/#deploy-strategy" >}}).
- `always_on` (Docker/Podman): keep the sidecar running when the app container is stopped for idleness. Defaults to true for sidecars without a port (workers keep processing) and false for port'd sidecars, which are restarted before the app on the next request.
- `options`: container options for the sidecar, same keys as `--copt` (`kubernetes.cpus`, `kubernetes.memory`, ...).

### Sidecars in app metadata

Sidecars can also be set by the operator on any container app, without changes to the app definition, as JSON documents with the same fields.

- **Merge rule:** metadata sidecars are merged by name over the definition's sidecars. A metadata sidecar replaces a same-name definition sidecar entirely.
- **Allowed images:** bounded by the `security.allowed_sidecar_images` server config (exact references or `regex:` entries; empty allows any image).

```sh
openrun app create --spec python-flask \
  --sidecar '{"name":"cache","image":"image:memcached:1.6-alpine","port":11211}' \
  --sidecar '{"name":"worker","command":["python","worker.py"],"env":{"WORKER_ROLE":"worker"}}' ./myapp /myapp

# Replace the metadata sidecars (staged, promote to apply to prod); "-" clears them
openrun app update sidecars --promote @sidecars.json /myapp
```

- `--sidecar` and `app update sidecars` accept a JSON object, or `@file` holding a JSON object or a list of objects.
- In `apps.ace` declarations, use `sidecars=[sidecar("cache", image="image:memcached:1.6-alpine", port=11211), ...]` with the same fields (dict literals and JSON strings are accepted too). `openrun export` renders sidecars in this form.

{{<callout type="info" >}}
**What is not a sidecar:** Finite work that runs from the app image on a schedule or before a deploy is a [job](/docs/applications/jobs/), not a sidecar. Sidecars are not service bindings: a sidecar cache is per app and per version (per replica on Kubernetes) and its data does not survive a deploy; use a `redis` service binding for a shared or durable cache.
{{</callout>}}
