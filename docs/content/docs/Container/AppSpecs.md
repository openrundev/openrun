---
title: "App Specs"
weight: 500
description: "App specs let OpenRun deploy Python, Node.js, Java, .NET, PHP, Ruby, R and Go apps from source with no Dockerfile and no code changes. Each spec predefines the container and routing config for a framework such as Streamlit, FastAPI, Django, Next.js, Spring Boot, Laravel or Rails."
summary: "App specifications which predefine container and routing config for common frameworks"
---

## App Specs

OpenRun app specs are defined at https://github.com/openrundev/appspecs. A spec predefines the container and routing config for a framework, so existing source code runs with no code changes. This page shows the main kinds of spec, what the specs do for [path routing](#path-routing), [health checks](#health-checks) and [dev mode](#dev-mode), notes for each [framework](#framework-specs), the [listing](#app-specs-listing) of bundled specs with their params, and how specs opt out of [staging and production image sharing](#staging-and-production-images).

### The image spec

The `image` spec specifies the image to use. For example

```shell
openrun app create --spec image --approve --param image=nginx \
  --param port=80 - nginxapp.localhost:/
```

downloads the nginx image, starts it and proxies any request to `https://nginxapp.localhost:25223` to the nginx container's port 80. The container is started on the first API call, and it is stopped automatically when there are no API calls for 180 seconds.

### Containerfile specs

For most other specs, the `Containerfile` is defined in the spec. For example, for the `python-streamlit` spec, the Containerfile is [here](https://github.com/openrundev/appspecs/blob/main/python-streamlit/Containerfile). Running

```shell
openrun app create --spec python-streamlit --branch master \
  --approve github.com/streamlit/streamlit-example /streamlit_app
```

will create an app at `https://localhost:25223/streamlit_app`. On the first API call to the app, the image is built from the defined spec and the container is started. The `python-gradio` spec does the same for gradio apps.

The `container` spec is a generic spec which can be used when there is a `Dockerfile` defined in the app source code.

{{<callout type="info" >}}
A spec's `Containerfile` is used when the app source has no `Containerfile` or `Dockerfile` of its own. If the source has one, that file is used instead, and the port and start command of the spec might not match it; use the `container` spec for such apps. The `ruby-rails` spec is the exception: it always uses the Containerfile of the spec, since Rails apps usually have a generated Dockerfile.
{{</callout>}}

### Path routing

An app can be installed on a domain (`app.example.com:/`) or on a path (`example.com:/myapp`). Domain level installs work with every spec. For a path level install, the urls which the app generates have to include the app path. OpenRun passes the app path to the container in the `CL_APP_PATH` env (empty for a domain level app). The [listing](#app-specs-listing) shows what each spec supports:

| Path routing | Meaning |
| :--- | :--- |
| Yes | The spec configures the framework with the app path. No change is needed in the app |
| Depends on app | OpenRun strips the app path before proxying. The app works on a path when it uses relative links, or reads `CL_APP_PATH` to build its urls |
| No, or only with a condition | Use a domain level install, unless the stated condition is met |

### Health checks

After the container starts, OpenRun waits for the health check path to return a 200 status. The default path is `/`. An app with no page at `/`, an API for example, fails the check and is reported as not started. Most specs have a `health` param for this:

```shell
openrun app create --spec js-node --approve --param health=/api/health \
  github.com/myorg/orders-api /orders
```

### Dev mode

All container specs support [fast dev reload]({{< ref "docs/container/devreload" >}}). With `openrun app create --dev`, the image is built once, up to the stage which has the toolchain, the source directory is mounted into the container and dependency caches are kept in volumes. A source change does not build an image:

| On a source change | Specs, for example |
| :--- | :--- |
| The framework reloads on its own | `js-vite`, `js-nextjs`, `python-fastapi`, `python-django`, `python-flask`, `python-streamlit`, `python-jupyter-voila`, `python-quarto`, `r-quarto`, `r-shiny`, `php`, `php-laravel`, `ruby-rails`, `java-quarkus`, `dotnet-aspnet` |
| OpenRun restarts the container | `js-node`, `js-hono`, `js-mcp`, `python-mcp`, `r-plumber`, `go`, `java-spring-boot`, `java-gradle`, `java-jar` |

The `dev_reload` param of a spec shows its default, and `dev_command` and `dev_reload` change the command and the reload behavior.

## Framework specs

### Node.js specs

The Node.js specs pick npm, yarn or pnpm from the lockfile in the source. The Node.js version is the `NODE_VERSION` build arg (`--carg NODE_VERSION=22`).

| Spec | Use for | How it runs |
| :--- | :--- | :--- |
| `js-node` | Any Node.js server: Express, Fastify, Koa, NestJS | Runs the `build` script if there is one, then the `start` script, else the `main` file. The app has to listen on the `PORT` env |
| `js-vite` | Single page apps built with Vite: React, Vue, Svelte, Solid | Runs the build and serves the output directory as static files. Unknown paths fall back to `index.html`, for client side routing |
| `js-nextjs` | Next.js apps | Builds the standalone server output and runs it. `output: "standalone"` is not needed in `next.config` |

```shell
openrun app create --spec js-vite --approve \
  github.com/vitejs/vite/packages/create-vite/template-react /viteapp
```

- **Vite base path:** `js-vite` builds the app with the app path as the Vite `base`, so a path level app works without a `base` setting. A router has to use `import.meta.env.BASE_URL` as its base name.
- **Next.js on a path:** Next.js reads its path prefix only from `basePath` in `next.config`. For a path level app, set `basePath` to the app path. Without it, use a domain level app.

### Python web specs

`python-fastapi` and `python-django` install the dependencies with [uv](https://docs.astral.sh/uv/), from `uv.lock` or `requirements.txt`. The Python version is the `PYTHON_VERSION` build arg.

- **FastAPI:** the app is run with uvicorn, with the app path as the ASGI root path. The generated API docs work on a path and on a domain. The app object is the `APP_MODULE` param; when it is not set, `main:app`, `app:app` and `app.main:app` are tried. The health check uses `/docs`.
- **Django:** the project is run with gunicorn. No change is needed in `settings.py`: the spec adds the app host to `ALLOWED_HOSTS` and the app origin to `CSRF_TRUSTED_ORIGINS`, sets `FORCE_SCRIPT_NAME` to the app path, adds the app path to `STATIC_URL` and `MEDIA_URL`, and serves the static files with [WhiteNoise](https://whitenoise.readthedocs.io/). `collectstatic` runs during the build and `migrate` runs when the container starts (`--param migrate=false` turns that off).

```shell
openrun app create --spec python-django --approve \
  github.com/heroku/python-getting-started /djangoapp
```

Django templates have to use the `{% url %}` and `{% static %}` tags for a path level app, a hardcoded `/` link goes to the root of the domain. The Django CSRF check compares the browser origin with the app url, so use the `https` url of the app for forms.

### PHP specs

The `php` and `php-laravel` specs run the app on [FrankenPHP](https://frankenphp.dev/). `composer install` runs during the build. The PHP version is the `PHP_VERSION` build arg and extra extensions are added with `--carg PHP_EXTENSIONS="pdo_pgsql gd"`.

- **php:** serves the `document_root` param, which defaults to `public` (or `web`) if the source has that directory, else the source root. Dot files, `vendor/` and `composer.json` are never served.
- **php-laravel:** builds the frontend assets when the source has a `package.json`, runs `php artisan migrate --force` and `php artisan optimize` at start, and makes Laravel see the original scheme, host and app path, so generated urls are right without a trusted proxies setting.
- **Dev mode assets:** in dev mode the frontend assets are built when the container starts, and built again when their source changes. The Vite dev server with hot module replacement is not used.
- **App key:** set `APP_KEY` as a param, preferably from a [secret]({{< ref "docs/container/overview/#app-environment-params" >}}). Without it a key is generated when the container starts, and sessions do not survive a restart.

```shell
openrun app create --spec php-laravel --approve --branch 13.x \
  github.com/laravel/laravel /laravelapp
```

### The ruby-rails spec

The `ruby-rails` spec installs the gems, precompiles the assets and runs the Rails server with the app mounted under the app path. It runs `rails db:prepare` at start (`--param migrate=false` turns that off).

- **Ruby version:** the `ruby_version` param (default `3.4`) has to satisfy the version in the `Gemfile`.
- **Health check:** the default is `/up`, the health route which Rails 7.1 and later generate. Set the `health` param for an app without it.
- **Secret key:** set `SECRET_KEY_BASE` or `RAILS_MASTER_KEY` as a param. Without one a key is generated when the container starts, and sessions do not survive a restart.
- **Database:** the image has the client libraries for PostgreSQL, MySQL and SQLite. Pass the connection as `DATABASE_URL`.

### Java specs

| Spec | Build | Runs |
| :--- | :--- | :--- |
| `java-spring-boot` | Maven, `pom.xml` | The Spring Boot jar |
| `java-gradle` | Gradle, with the wrapper of the source if present | The runnable jar under `build/libs` |
| `java-quarkus` | Maven or Gradle | The Quarkus fast-jar |
| `java-jar` | None | A prebuilt jar, in the source or downloaded with `--carg JAR_URL=<url>` |

- **Java version:** the `java_version` param (default `21`). A Gradle build which sets a Java toolchain version needs the same version, for example `--param java_version=17`.
- **Spring Boot on a path:** `java-gradle` and `java-jar` start the app with the app path as `server.servlet.context-path` and do not strip the app path. Links and redirects then include the app path. For an app which is not Spring Boot and expects requests at the root, set `--param strip_app=true`.
- **Quarkus on a path:** the Quarkus http root path is a build time setting, the spec builds the app with the app path as the root path.
- **Options:** `JAVA_OPTS` sets the JVM options and `APP_ARGS` the arguments of the app.

```shell
openrun app create --spec java-gradle --approve --param java_version=17 \
  github.com/spring-projects/spring-petclinic /petclinic
```

### The dotnet-aspnet spec

The `dotnet-aspnet` spec publishes an ASP.NET Core project with the .NET SDK and runs it on the ASP.NET runtime image. The version is the `dotnet_version` param (default `10.0`). When the source has more than one web project, set the `PROJECT` param to the path of the project file.

ASP.NET Core takes its path prefix only from code. Use a domain level app, or for a path level app call `app.UsePathBase(Environment.GetEnvironmentVariable("CL_APP_PATH"))` in the app and set `--param strip_app=false`.

```shell
openrun app create --spec dotnet-aspnet --approve \
  github.com/Azure-Samples/dotnetcore-docs-hello-world dotnetapp.example.com:/
```

### Notebook and report specs

| Spec | What it serves |
| :--- | :--- |
| `python-jupyter-voila` | Jupyter notebooks as web apps, with [Voila](https://voila.readthedocs.io/). `app_file` is a notebook, or a directory of notebooks |
| `python-jupyterlab` | A JupyterLab server for the source directory |
| `python-quarto` | A [Quarto](https://quarto.org/) project or document with Python code, rendered during the build and served as static files |
| `r-quarto` | A Quarto project or document with R code, rendered during the build and served as static files |

- **JupyterLab access:** the Jupyter login token is off, access is controlled by the [auth]({{< ref "docs/configuration/authentication" >}}) of the app in OpenRun. Anyone who can open the app can run code in its container, so do not use this spec with auth `none`. Files under `work/` are kept in a volume; other files come from the source and are reset by a deploy.
- **Quarto renders at build time:** a report is rendered again when a new version of the app is deployed. Documents which need a running server (`server: shiny`) are not supported.
- **R packages:** `r-quarto` uses the same package setup as [`r-shiny`](#the-r-shiny-spec).

### The r-shiny spec

The `r-shiny` spec runs [Shiny for R](https://shiny.posit.co/) apps. The source needs only the app code, an `app.R` file or `ui.R` and `server.R`:

```shell
openrun app create --spec r-shiny --approve \
  github.com/rstudio/shiny-examples/001-hello /hello
```

The app works on a path, as above, or on a domain such as `hello.example.com:/`. The image is based on [r2u](https://eddelbuettel.github.io/r2u/), which provides CRAN packages as Ubuntu binaries for amd64 and arm64, so packages install in seconds with their system libraries and are not compiled.

- **Detected packages:** without a lockfile, the build scans the source for `library()`, `require()` and `pkg::fn` references (and a `DESCRIPTION` file) and installs the current CRAN version of each package.
- **Pinned packages:** if the source has an `renv.lock`, the build restores it instead. Pinned versions are installed from the repositories named in the lockfile, which can mean compiling from source. Use a lockfile for packages which are not on CRAN.
- **App location:** set the `app_file` param when the app is not at the source root, for example `--param app_file=dashboard` or `--param app_file=dashboard/main.R`.
- **Users share the process:** the app runs as one R process, in a container shared by all the users of the app. R is single-threaded, so a long synchronous computation in one session delays the others. Use [`ExtendedTask`](https://shiny.posit.co/r/articles/improve/nonblocking/) or promises for slow operations.

### The r-plumber spec

The `r-plumber` spec runs a [Plumber](https://www.rplumber.io/) API. The `app_file` param is the Plumber file (default `plumber.R`), or a directory with a `plumber.R` or `entrypoint.R` file. The R packages are set up as for `r-shiny`: restored from `renv.lock`, else detected from the source.

```shell
openrun app create --spec r-plumber --approve \
  github.com/rstudio/plumber/inst/plumber/01-append /plumber
```

The API docs page is at `/__docs__/` under the app url and works for a path level app. The health check uses `/openapi.json`.

### MCP server specs

The `python-mcp` and `js-mcp` specs deploy an [MCP](https://modelcontextprotocol.io) server from its source and serve it over Streamable HTTP at `/mcp`. Create the app with `--mcp=/mcp`, so that OpenRun handles the [MCP authorization flow]({{< ref "docs/applications/mcp" >}}) and the MCP endpoint is the app url:

```shell
openrun app create --spec python-mcp --approve --mcp=/mcp \
  --param app_file=weather.py \
  github.com/modelcontextprotocol/quickstart-resources/weather-server-python /weather
```

| `transport` param | Server |
| :--- | :--- |
| `stdio` (default) | A stdio server, which most MCP servers are. The spec bridges it to Streamable HTTP. One server process is shared by all the clients, and it does not see the user headers which OpenRun adds |
| `http` | A server which speaks Streamable HTTP itself. It has to listen on `0.0.0.0` and the `PORT` env, and serve MCP at `/mcp` |

The server is started with `python <app_file>` for `python-mcp` and with the `start` script (else the `bin` or `main` file) for `js-mcp`. The `command` param sets another command.

### Static specs

The `static` specs serve files from the app source.

| Spec | Source files |
| :--- | :--- |
| `static`, `static_single` | Loaded into the metadata database like other non-dev disk apps |
| `static_disk` | Local-disk sources only. OpenRun stores the spec metadata, but static files are served directly from the source directory on disk and are not copied into the metadata database |

```shell
openrun app create --spec static_disk --approve \
  --param index=index.html /srv/sites/my-static-site /site
```

- **Updates:** updating a served file on disk takes effect on the next request. App reload is still required when app metadata or app definition behavior changes, such as changing the selected spec, `app.star`, `params.star`, `index`, or `single_file`.
- **Kubernetes:** a network mounted disk path should be used for the `static_disk` source path so that files are visible from all pods.

Serving from disk is driven by the `static_from_disk` [app config]({{< ref "/docs/configuration/overview/#app-config" >}}) property; the `static_disk` spec name implies it. Any app with a local disk source can enable the same behavior, including apps with a custom `app.star`, by setting the property at create time:

```shell
openrun app create --approve --conf static_from_disk=true \
  /srv/sites/my-custom-site /site
```

It can also be enabled for all apps with `static_from_disk = true` under `[app_config]` in `openrun.toml`.

### Staging and production images

By default, staging and production apps generated from the same source share the same generated container image when the build inputs match. App specs should keep app path and domain values out of image builds when possible, and read runtime values such as `CL_APP_PATH` and `CL_APP_URL` from the container environment instead. If a spec must embed staging or production URL information into the image during build, set `container.separate_stage_prod_images` in the spec's `app.star` (the `js-vite`, `java-quarkus` and `python-reflex` specs do, they build the app path into the image):

```python {filename="app.star"}
app = ace.app("My App",
    settings={
        "container": {"separate_stage_prod_images": True},
    },
    # routes and container config omitted
)
```

## App Specs Listing

The specs defined currently are:

| Spec Name | Required Params | Optional Params | Supports Path Routing | Notes | Example |
| :--- | :--- | :--- | :--- | :--- | :--- |
| container |  | <ul><li><b>port</b> : The port number within container, optional if EXPOSE directive is present</li></ul> | Depends on app | Requires app code to have a Containerfile/Dockerfile |  |
| image | <ul><li><b>image</b>: The image to use for the container</li><li><b>port</b> : The port number within container</li></ul> |  | Depends on app | No source url required when creating app, use - as url | `openrun app create --spec image --approve --param image=nginx --param port=80 - nginxapp.localhost:/` |
| image-cmd | <ul><li><b>image</b>: The image to run the command in</li></ul> | <ul><li><b>command</b> : The default command to run</li><li><b>json</b> : Parse the command output as JSON</li></ul> | Yes | An action app: a form which runs a command in a container of the image and shows the output. No source url required, use - as url |  |
| proxy | <ul><li><b>url</b>: The url to which requests should be proxied</li></ul> |  | No | No source url required when creating app, use - as url | `openrun app create --spec proxy --approve --param url=https://openrun.dev - proxyapp.localhost:/` |
| static |  | <ul><li><b>index</b>: The index file to serve</li></ul> | Yes | All files under source folder are served | `openrun app create --spec static --approve --param app_name="Event Planner" --param index=event-planner.html github.com/simonw/tools /event_planner` |
| static_disk |  | <ul><li><b>index</b>: The index file to serve</li><li><b>single_file</b>: Whether to serve only one file. Defaults to false</li></ul> | Yes | Serves static files directly from disk | `openrun app create --spec static_disk --approve --param app_name="Files" --param index=index.html /data/myfiles /files` |
| static_single |  | <ul><li><b>index</b>: The index file to serve</li></ul> | Yes | Only the index file is served | `openrun app create --spec static_single --approve --param app_name="Event Planner" --param index=event-planner.html github.com/simonw/tools /event_planner` |
| js-node |  | <ul><li><b>port</b> : The port the app listens on, passed as the PORT env. Defaults to 3000</li><li><b>health</b> : The health check path. Defaults to /</li><li><b>strip_app</b> : Strip the app path before proxying. Defaults to true</li></ul> | Depends on app | Any Node.js server (Express, Fastify, Koa, NestJS). Runs the `build` script if present, then the `start` script, else the main file. npm, yarn and pnpm are supported | `openrun app create --spec js-node --approve github.com/heroku/node-js-getting-started /nodeapp` |
| js-vite |  | <ul><li><b>output_dir</b> : The directory the build writes to. Defaults to dist</li></ul> | Yes | Vite single page apps (React, Vue, Svelte, Solid). The build output is served as static files, with fallback to index.html for client side routes. The app path is the Vite `base` | `openrun app create --spec js-vite --approve github.com/vitejs/vite/packages/create-vite/template-react /viteapp` |
| js-nextjs |  | <ul><li><b>port</b> : Defaults to 3000</li><li><b>health</b> : The health check path. Defaults to /</li></ul> | Only with `basePath` | Next.js standalone server build. For a path level app, `basePath` in next.config has to be the app path; without it use a domain level app | `openrun app create --spec js-nextjs --approve --branch canary github.com/vercel/next.js/examples/hello-world nextapp.localhost:/` |
| js-hono |  | <ul><li><b>port</b> : The port number within container. Defaults to 3000</li></ul> | No | Only domain based app paths are supported | `openrun app create --spec js-hono --approve github.com/honojs/examples/basic hono1.:` |
| js-mcp |  | <ul><li><b>command</b> : The command which starts the MCP server. Default is the `start` script, else the bin or main file</li><li><b>transport</b> : stdio (default) or http</li></ul> | Yes | Hosts an MCP server over Streamable HTTP at /mcp; a stdio server is bridged. Create the app with `--mcp=/mcp` | `openrun app create --spec js-mcp --approve --mcp=/mcp github.com/modelcontextprotocol/quickstart-resources/weather-server-typescript /weather` |
| python-wsgi |  | <ul><li><b>APP_MODULE</b>: The module:app for the WSGI app. Defaults to app:app, meaning app in app.py</li></ul> | Yes | Runs Web Server Gateway Interface (WSGI) apps using gunicorn. The app path is passed to the app as `SCRIPT_NAME` |  |
| python-asgi |  | <ul><li><b>APP_MODULE</b>: The module:app for the ASGI app. Defaults to app:app, meaning app in app.py</li></ul> | Depends on app | Runs Asynchronous Server Gateway Interface (ASGI) apps using uvicorn |  |
| python-flask |  | <ul><li><b>port</b> : The port number within container. Defaults to 5000</li><li><b>FLASK_APP</b> : The app to run, as for the flask command. Defaults to app.py or wsgi.py</li><li><b>WORKERS</b> : The number of gunicorn workers. Defaults to 1</li></ul> | Yes | Runs the app using gunicorn. The app path is passed to the app as `SCRIPT_NAME`, so the urls from `url_for` include it |  |
| python-fastapi |  | <ul><li><b>APP_MODULE</b>: The module:app for the FastAPI app. Default is detected: main:app, app:app or app.main:app</li><li><b>health</b> : The health check path. Defaults to /docs</li><li><b>WORKERS</b> : The number of uvicorn workers. Defaults to 2</li></ul> | Yes | Runs FastAPI apps using uvicorn, with the app path as the ASGI root path | `openrun app create --spec python-fastapi --approve --branch master --param APP_MODULE=tutorial001:app github.com/fastapi/fastapi/docs_src/first_steps /fastapiapp` |
| python-django |  | <ul><li><b>migrate</b> : Run `manage.py migrate` at start. Defaults to true</li><li><b>health</b> : The health check path. Defaults to /</li><li><b>DJANGO_SETTINGS_MODULE</b> : Default is read from manage.py</li><li><b>WORKERS</b> : The number of gunicorn workers. Defaults to 2</li></ul> | Yes | Runs Django projects using gunicorn. Static files are served with WhiteNoise, the host, CSRF origin and app path settings are applied without changes to the project | `openrun app create --spec python-django --approve github.com/heroku/python-getting-started /djangoapp` |
| python-streamlit |  | <ul><li><b>app_file</b> : The file name of the streamlit app to run. Default streamlit_app.py</li></ul> | Yes |  | `openrun app create --spec python-streamlit --branch master --approve github.com/streamlit/streamlit-example /streamlit_app` |
| python-streamlit-poetry |  | <ul><li><b>app_file</b> : The file name of the streamlit app to run. Default streamlit_app.py</li></ul> | Yes | Installs packages using poetry |  |
| python-fasthtml |  | <ul><li><b>APP_MODULE</b>: The module:app for the ASGI app. Defaults to app:app, meaning app in app.py</li></ul> | Depends on app | Runs app using uvicorn | `openrun app create --approve --spec python-fasthtml --param APP_MODULE=basic_ws:app  https://github.com/AnswerDotAI/fasthtml/examples fasthtmlapp.localhost:/` |
| python-gradio |  | <ul><li><b>app_file</b> : The file name of the gradio app to run. Default run.py</li></ul> | Yes |  | `openrun app create --spec python-gradio --approve github.com/gradio-app/gradio/demo/blocks_flag /gradio_app` |
| python-nicegui |  | <ul><li><b>app_file</b> : The file name of the NiceGUI app to run. Default main.py</li></ul> | Yes |  | `openrun app create --spec python-nicegui --approve github.com/zauberzeug/nicegui/examples/fullcalendar /nicegui` |
| python-reflex |  |  | Yes | The frontend is built with the app path, the image is specific to the app url | `openrun app create --spec python-reflex --approve github.com/reflex-dev/reflex-examples/counter counter.:` |
| python-shiny |  | <ul><li><b>app_file</b> : The file name of the Shiny app to run. Default app.py</li></ul> | Yes |  | `openrun app create --spec python-shiny --approve github.com/posit-dev/py-shiny/examples/cpuinfo /cpuinfo` |
| python-jupyter-voila |  | <ul><li><b>app_file</b> : The notebook to serve, or a directory of notebooks. Default is the source root</li><li><b>VOILA_ARGS</b> : Extra options for voila</li></ul> | Yes | Serves Jupyter notebooks as web apps using Voila | `openrun app create --spec python-jupyter-voila --approve --param app_file=basics.ipynb github.com/voila-dashboards/voila/notebooks /voilaapp` |
| python-jupyterlab |  | <ul><li><b>JUPYTER_TOKEN</b> : A Jupyter login token. Default is no token</li><li><b>JUPYTER_ARGS</b> : Extra options for jupyter lab</li></ul> | Yes | Runs JupyterLab. Access is controlled by the app auth in OpenRun, do not use with auth `none`. Files under `work/` are kept in a volume | `openrun app create --spec python-jupyterlab --approve --branch master github.com/jupyterlab/jupyterlab-demo /lab` |
| python-quarto |  | <ul><li><b>app_file</b> : The document or directory to render. Default is the whole project</li></ul> | Yes | Renders a Quarto project or document (Python/Jupyter engine) during the build and serves the output as static files | `openrun app create --spec python-quarto --approve github.com/quarto-dev/quarto-examples/websites/include-relative-paths /site` |
| python-mcp |  | <ul><li><b>app_file</b> : The Python file which runs the MCP server. Default server.py</li><li><b>command</b> : The command which starts the server. Default is python <app_file></li><li><b>transport</b> : stdio (default) or http</li></ul> | Yes | Hosts an MCP server over Streamable HTTP at /mcp; a stdio server is bridged. Create the app with `--mcp=/mcp` | `openrun app create --spec python-mcp --approve --mcp=/mcp --param app_file=weather.py github.com/modelcontextprotocol/quickstart-resources/weather-server-python /weather` |
| r-shiny |  | <ul><li><b>app_file</b> : The Shiny app to run, a directory with app.R (or ui.R and server.R) or an .R file. Default is the source root</li></ul> | Yes | Shiny for R. Packages come from renv.lock if present, else they are detected from the source | `openrun app create --spec r-shiny --approve github.com/rstudio/shiny-examples/001-hello /hello` |
| r-plumber |  | <ul><li><b>app_file</b> : The Plumber file, or a directory with plumber.R or entrypoint.R. Default plumber.R</li><li><b>health</b> : The health check path. Defaults to /openapi.json</li></ul> | Yes | Plumber APIs for R. Packages come from renv.lock if present, else they are detected from the source | `openrun app create --spec r-plumber --approve github.com/rstudio/plumber/inst/plumber/01-append /plumber` |
| r-quarto |  | <ul><li><b>app_file</b> : The document or directory to render. Default is the whole project</li></ul> | Yes | Renders a Quarto project or document (R/knitr engine) during the build and serves the output as static files | `openrun app create --spec r-quarto --approve github.com/quarto-dev/quarto-examples/websites/quarto-meta-includes /report` |
| php |  | <ul><li><b>document_root</b> : The directory which is served. Default is public (or web) if present, else the source root</li><li><b>health</b> : The health check path. Defaults to /</li><li><b>PHP_EXTENSIONS</b> : Extra PHP extensions to install. Pass as a `--carg`</li></ul> | Depends on app | PHP apps on FrankenPHP. Runs composer install when there is a composer.json | `openrun app create --spec php --approve --param document_root=web github.com/heroku/php-getting-started /phpapp` |
| php-laravel |  | <ul><li><b>migrate</b> : Run `artisan migrate --force` at start. Defaults to true</li><li><b>health</b> : The health check path. Defaults to /</li><li><b>APP_KEY</b> : The Laravel app key. A key is generated for the container when not set</li></ul> | Yes | Laravel apps on FrankenPHP. Builds the frontend assets when there is a package.json | `openrun app create --spec php-laravel --approve --branch 13.x github.com/laravel/laravel /laravelapp` |
| ruby-rails |  | <ul><li><b>ruby_version</b> : Defaults to 3.4</li><li><b>migrate</b> : Run `rails db:prepare` at start. Defaults to true</li><li><b>health</b> : The health check path. Defaults to /up</li><li><b>SECRET_KEY_BASE</b> or **RAILS_MASTER_KEY** : A key is generated for the container when not set</li></ul> | Yes | Rails apps. The Containerfile of the spec is used even if the app has a generated Dockerfile | `openrun app create --spec ruby-rails --approve --param migrate=false --param health=/ github.com/heroku/ruby-getting-started /railsapp` |
| go | <ul><li><b>port</b> : The port number within container</li></ul> | <ul><li><b>MAIN_PACKAGE</b> : The go module to build, default ".". Pass as a `--carg` instead of `--param`.</li><li><b>APP_ARGS</b> : Args to pass to the app</li></ul> | Depends on app | CGO is disabled; go.mod has to be present; app should bind to 0.0.0.0 | `openrun app create --approve --spec go --param port=8080 --param APP_ARGS="-addr 0.0.0.0:8080" --branch master github.com/golang/example/helloserver /goapp` |
| java-spring-boot |  | <ul><li><b>port</b> : Defaults to 8080</li><li><b>java_version</b> : Defaults to 21</li><li><b>strip_app</b> : Defaults to false</li></ul> | Yes | Spring Boot apps built with Maven (pom.xml, the Maven wrapper is used when present). The app path is set as the context path |  |
| java-gradle |  | <ul><li><b>port</b> : Defaults to 8080</li><li><b>java_version</b> : Defaults to 21. Has to match a Java toolchain version set in the build</li><li><b>health</b> : The health check path. Defaults to /</li><li><b>GRADLE_TASK</b>, **JAR_FILE** : The task to run and the jar it creates. Pass as `--carg`</li><li><b>JAVA_OPTS</b>, **APP_ARGS** : JVM options and app args</li></ul> | Yes for Spring Boot | Builds a runnable jar with Gradle (the wrapper is used if present). A Spring Boot app is served under the app path as its context path; for other apps set `strip_app=true` | `openrun app create --spec java-gradle --approve --param java_version=17 github.com/spring-projects/spring-petclinic /petclinic` |
| java-quarkus |  | <ul><li><b>port</b> : Defaults to 8080</li><li><b>java_version</b> : Defaults to 21</li><li><b>health</b> : The health check path. Defaults to /</li></ul> | Yes | Quarkus apps built with Maven or Gradle. The app path is built in as the Quarkus http root path | `openrun app create --spec java-quarkus --approve --param health=/hello github.com/quarkusio/quarkus-quickstarts/getting-started /quarkusapp` |
| java-jar |  | <ul><li><b>jar</b> : The jar to run. Default is app.jar, else the only jar in the source</li><li><b>JAR_URL</b> : Download the jar during the build. Pass as a `--carg`</li><li><b>java_version</b> : Defaults to 21</li><li><b>JAVA_OPTS</b>, **APP_ARGS** : JVM options and app args</li></ul> | Yes for Spring Boot | Runs a prebuilt runnable jar, from the source or from a url. A Spring Boot app is served under the app path as its context path; for other apps set `strip_app=true` | `openrun app create --spec java-jar --approve --carg JAR_URL=https://repo1.maven.org/maven2/org/wiremock/wiremock-standalone/3.9.1/wiremock-standalone-3.9.1.jar --param APP_ARGS="--port 8080" --param health=/__admin/health --param strip_app=true - /wiremock` |
| dotnet-aspnet |  | <ul><li><b>dotnet_version</b> : Defaults to 10.0</li><li><b>PROJECT</b> : The project file to run, when the source has more than one web project</li><li><b>health</b> : The health check path. Defaults to /</li></ul> | Depends on app | ASP.NET Core apps, including Blazor. For a path level app, the app has to call `UsePathBase` with the app path and `strip_app` has to be false; otherwise use a domain level app | `openrun app create --spec dotnet-aspnet --approve github.com/Azure-Samples/dotnetcore-docs-hello-world dotnetapp.localhost:/` |

A spec app can add [actions]({{< ref "docs/actions/#actions-for-spec-apps" >}}) with an `actions.star` file (and `action_params.star` for the params the actions present) next to its code, without copying the spec's `app.star`.

Each spec's `params.star` in the [appspecs repository](https://github.com/openrundev/appspecs) lists all its parameters and defaults. Params are set with `--param name=value`, and build args of the spec's Containerfile, such as `PYTHON_VERSION` or `NODE_VERSION`, with `--carg name=value`.
