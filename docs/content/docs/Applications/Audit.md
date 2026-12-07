---
title: "Audit Events"
weight: 400
description: "OpenRun records an audit event for every app operation and API call. Configure the audit database and retention, add custom events and view events in the audit viewer app."
summary: "Auditing and viewing events"
---

OpenRun automatically creates audit events for all operations. See [demo](https://audit.demo.clace.io/) for a demo of events viewing.

## Introduction

All operations against the OpenRun server are automatically logged in a database. The default location for this database is `$OPENRUN_HOME/metadata/clace_audit.db`. This can be configured by setting the property

```toml {filename="openrun.toml"}
[metadata]
audit_db_connection = "sqlite:$OPENRUN_HOME/metadata/clace_audit.db"
```

The events which are logged are

- All HTTP requests except GET, HEAD and OPTIONS
- System events, like app updates and any metadata changes (webhook calls included)
- Action invocations (`execute`, `validate` and `suggest`, prefixed with `api_`, `cli_` or `mcp_` when not run from the form UI) and async action run completions (`run_finish`); the [ops tools use case]({{< ref "docs/use-cases/jenkins-rundeck-alternative/#what-is-recorded" >}}) shows the rows a confirmed, declined and refused destructive run leave
- Job runs: every finished [job]({{< ref "jobs" >}}) run writes a `job` event with the run id and status
- MCP calls: every JSON-RPC request to the management, an app's or the aggregate MCP endpoint is an `mcp` event, see [MCP apps]({{< ref "mcp/#transport-notes" >}})
- Custom events, as defined in app code

## Configuration

The configurable options related to audit events are:

- `app_config.audit.redact_url`: Set to true to redact the API path for HTTP events. By default, the API path, except for query string, is logged
- `app_config.audit.skip_http_events`: Set to true to skip HTTP event logging

These options can also be set in the app definition (`app_config` in the `settings` of `ace.app`). OpenRun stores the values set there with each app version, so they also apply to a request which is rejected before the app is started, for example a `POST` denied by forward auth while the app is stopped by idle shutdown. The stored values are worked out again when the params, spec or bindings of the app are updated, since the app definition can read them. For an app version deployed before this was stored, or when the app definition fails to load after such an update, the path of such a request is logged as redacted while the app is stopped. This lasts until the next reload of the app.

The app config options can be set globally in the openrun.toml. It can also be set individually for an app by setting the app metadata. For example,

```sh
openrun app update conf --promote 'audit.redact_url=true' /myapp
```

The retention for audit events is configurable globally. The config settings in `openrun.toml` are:

- `system.http_event_retention_days` : Number of days to retain http events, default 90
- `system.non_http_event_retention_days` : Number of days to retain non-http events, default 180

## Custom Events

HTTP, System and Action events are generated automatically. Apps can also define custom events. To add a custom event, in a handler function, add a call to `ace.audit`. The parameters for `ace.audit` are:

| Property  | Optional |  Type  | Default |                   Notes                   |
| :-------: | :------: | :----: | :-----: | :---------------------------------------: |
| operation |  false   | string |         |         The operation type to log         |
|  target   |  false   | string |         | The target the operation is being done on |
|  detail   |   true   | string |         |       Detailed info about the event       |

For example, the dictionary app [does](https://github.com/openrundev/apps/blob/4e7722235b62c1d22308dc55ce8b65c812354177/misc/dictionary/app.star#L18):

```python
ace.audit("word_lookup", args.word)
```

This will enable [searching](https://audit.demo.clace.io/?operation=word_lookup) the audit events (using the Viewer app) for all operations of type "word_lookup".

Only the last call to `ace.audit` from a handler function is logged.

## Event Viewer

Events can be viewed by admin using the Event Viewer app [code](https://github.com/openrundev/apps/tree/main/openrun/audit_viewer): [demo](https://audit.demo.clace.io/). To install the app on your instance, run

```sh
openrun app create --approve --auth system github.com/openrundev/apps/openrun/audit_viewer /events
```

The event viewer shows events for all apps. This app can be installed with access by admins only.

## Access Log

Separately from the audit database, every HTTP request (GET included) is written to the access log `$OPENRUN_HOME/logs/access.log` when `logging.access_logging` is `true` (the default). Each entry is a JSON line with `method`, `host`, `url`, `proto`, `remote`, `status`, `bytes`, `duration`, `request_id`, `user_id` and `app_id`. The `request_id` is the same id recorded on the audit events of that request, so the two can be correlated; `user_id` and `app_id` are empty for unauthenticated and non-app requests. Rotation follows `logging.max_size_mb` and `logging.max_backups`.
