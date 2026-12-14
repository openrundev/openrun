---
title: "Telemetry"
weight: 700
summary: "Export OpenTelemetry traces and metrics from OpenRun using OTLP HTTP."
---

OpenRun can export OpenTelemetry traces and metrics to an OTLP HTTP collector. Telemetry is disabled by default and is configured in `openrun.toml` under `[telemetry]`.

```toml {filename="openrun.toml"}
[telemetry]
enabled = true
service_name = "openrun-prod"
environment = "prod"
endpoint = "http://otel-collector:4318"
headers = {}
traces = true
metrics = true
plugin_spans = false
```

Use the collector base URL for `endpoint`, such as `http://localhost:4318` or `https://otel.example.com:4318`. OpenRun uses the OTLP HTTP exporters, so traces and metrics are sent to the standard OTLP HTTP paths. If `endpoint` is not set, the OpenTelemetry exporters use the standard `OTEL_EXPORTER_OTLP_*` environment variables.

## Options

| Option | Default | Description |
| --- | --- | --- |
| `enabled` | `false` | Enables OpenTelemetry setup. |
| `service_name` | `openrun` | Sets the exported `service.name`. If empty, `OTEL_SERVICE_NAME` is used before falling back to `openrun`. |
| `environment` | `""` | Adds `deployment.environment.name` to the exported resource. |
| `endpoint` | `""` | OTLP HTTP endpoint. Use the collector base URL unless you intentionally need a custom signal URL. |
| `headers` | `{}` | Headers sent to the OTLP exporter. Header values can use secret references. |
| `traces` | `true` | Enables trace export when telemetry is enabled. |
| `metrics` | `true` | Enables metric export when telemetry is enabled. |
| `plugin_spans` | `false` | Adds spans around Starlark plugin calls. This can be expensive for apps with many plugin calls. |

## Exported Data

When traces are enabled, OpenRun records spans for OpenRun-owned HTTP routes, app requests, outbound HTTP calls, Starlark handlers, template rendering and container delegate requests. App request spans avoid recording client-supplied paths and query strings directly. If an app has `audit.skip_http_events = true`, OpenRun skips app request spans for that app. If `audit.redact_url = true`, app request spans use a redacted span name.

When metrics are enabled, OpenRun records:

- `openrun.app.request`: app request counters by app and request kind.
- `openrun.app.response`: app response counters by app and status bucket.
- `openrun.app.proxy.bytes`: app reverse proxy bytes by direction.
- `openrun.container.call.duration`: container manager operation latency.
- `openrun.db.call.duration`: database driver operation latency.

Telemetry resources include `service.name`, `service.version`, `service.instance.id`, `openrun.commit` and `openrun.server_id`. If `environment` is set, resources also include `deployment.environment.name`.

## Collector Headers and Secrets

Use `headers` when your collector requires authentication:

```toml {filename="openrun.toml"}
[telemetry]
enabled = true
endpoint = "https://otel.example.com:4318"
headers = { Authorization = 'Bearer {{ secret "OTEL_TOKEN" }}' }
```

Telemetry header values are resolved through the same secret mechanism used by other server config values. See [Secrets Management]({{< ref "secrets" >}}) for supported providers and the `secret_from` syntax.

## Logging

Server logs are configured in the `[logging]` section of `openrun.toml`. These settings are static (not part of the dynamic config) and are read at startup.

```toml {filename="openrun.toml"}
[logging]
level = "INFO"            # DEBUG, INFO, WARN, ERROR or TRACE
max_backups = 10          # rotated files kept per log
max_size_mb = 50          # size at which a log file is rotated
console = false           # also write the server log to stderr
file = true               # write the server log to $OPENRUN_HOME/logs/openrun.json
access_logging = true     # write one entry per HTTP request to $OPENRUN_HOME/logs/access.log
litestream_log_level = "WARN" # level for litestream replication logs, independent of level
```

The server log (`logs/openrun.json`) and the access log (`logs/access.log`) are JSON lines. Each access log entry has the `method`, `host`, `url`, `proto`, `remote` (client address), `status`, `bytes`, `duration`, `request_id`, `user_id` and `app_id` fields. The `request_id` matches the request id of the [audit events]({{< ref "docs/applications/audit" >}}) for that request; `user_id` and `app_id` are empty for unauthenticated and non-app requests. The `url` has the query string of the request, with the value of the query parameters which commonly carry a credential replaced by `REDACTED`: `code`, `token`, `access_token`, `id_token`, `refresh_token`, `client_secret`, `password`, `passwd`, `secret`, `api_key`, `apikey`, `key`, `signature`, `sig`, `SAMLRequest`, `SAMLResponse` and `paramValue` (names are matched without regard to case). The same applies to the url in the server log.

## Grafana Dashboards

OpenRun includes starter Grafana dashboards for local testing and operations:

- `deploy/grafana/dashboards/openrun-metrics.json`
- `deploy/grafana/dashboards/openrun-traces.json`

The dashboard README in the repository shows a local `docker-otel-lgtm` setup and import commands.
