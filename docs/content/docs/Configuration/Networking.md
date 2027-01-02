---
title: "Ports, HTTPS and Domains"
linkTitle: "Ports and Domains"
weight: 200
description: "Configure the OpenRun HTTP and HTTPS listeners, the HTTP to HTTPS redirect, the default and staging domains and privileged ports."
summary: "OpenRun uses unix domain sockets for client CLI requests. HTTP and HTTPS are used for application requests, with the default and staging domains deciding where apps are served."
---

The OpenRun server serves app requests on an HTTP and an HTTPS listener (the CLI uses a unix domain socket). This page covers the two listeners, the default and staging domains, and binding to privileged ports. How the HTTPS listener gets its certificates is covered in [TLS Certificates]({{< ref "tls" >}}).

| Listener | Default host | Default port | Reachable from |
| :--- | :--- | :--- | :--- |
| HTTP | `127.0.0.1` (localhost) | 25222 | the same machine only |
| HTTPS | `0.0.0.0` (any) | 25223 | the same machine and remotely |

For either listener, port `0` binds to any available port, port `-1` disables the listener, and host `0.0.0.0` binds to all available interfaces.

## HTTP

By default the OpenRun service listens for HTTP on port 25222, on the localhost (127.0.0.1) interface, so the HTTP port can be accessed from the same machine but not remotely. To configure this, update the config file to the desired values:

```toml {filename="openrun.toml"}
[http]
host = "127.0.0.1" # bind to localhost by default for HTTP
port = 25222 # default port for HTTP
```

## HTTPS

By default the OpenRun service listens for HTTPS on port 25223, on the any (0.0.0.0) interface, so the HTTPS port can be accessed from the same machine and also remotely. To configure this, update the config file to the desired values:

```toml {filename="openrun.toml"}
[https]
host = "0.0.0.0" # bind to all interfaces (if port is >= 0)
port = 25223 # port for HTTPS
```

{{<callout type="info" >}}
Using the HTTPS port is recommended even for the local environment. HTTP/2 works with HTTPS only. Server Sent Events (SSE) are used by OpenRun for live reload of dev apps, [SSE works best with HTTP/2](https://developer.mozilla.org/en-US/docs/Web/API/Server-sent_events/Using_server-sent_events#listening_for_custom_events). Without HTTP/2, there can be connection limit issues with HTTP causing connections from browser to OpenRun server to hang.
{{</callout>}}

### TLS certificates

With no further configuration, the HTTPS listener uses:

1. Certificate files for the domain, if they are present in `$OPENRUN_HOME/config/certificates` (`example.com.crt` and `example.com.key` for `example.com`).
2. A certificate created using [mkcert](https://github.com/FiloSottile/mkcert) for local domains like `localhost` and `*.localhost`, if mkcert is installed. Browsers on the machine trust these.
3. A self-signed default certificate otherwise, which gives a browser warning.

For a server on port 443 which is reachable from the internet, setting an email address is enough to get Let's Encrypt certificates, created and renewed by OpenRun:

```toml {filename="openrun.toml"}
[https]
host = "0.0.0.0"
port = 443
service_email = "MY_EMAIL@example.com" # CHANGE to your email address
use_staging = true # CHANGE to false for production
```

The [TLS Certificates]({{< ref "tls" >}}) page has the details and all the settings:

| Topic | Section |
| :--- | :--- |
| Which setup fits which server | [Choosing a setup]({{< ref "tls/#choosing-a-setup" >}}) |
| Using your own certificate files | [Certificate lookup]({{< ref "tls/#certificate-lookup" >}}) |
| Trusted certificates for local development | [Dev env certificates]({{< ref "tls/#dev-env-certificates" >}}) |
| Let's Encrypt or another ACME CA | [Automatic certificates]({{< ref "tls/#automatic-certificates" >}}) |
| Private networks and wildcard certificates | [DNS based TLS certificates]({{< ref "tls/#dns-based-tls-certificates" >}}) |
| Post-quantum key exchange and strict mode | [Key exchange and certificate keys]({{< ref "tls/#key-exchange-and-certificate-keys" >}}) |
| Client certificates (mTLS) for apps | [Client cert authentication]({{< ref "authentication/#client-cert-authentication-mtls" >}}) |

## Redirect from HTTP to HTTPS

To enable automatic redirect from HTTP to HTTPS, add `redirect_to_https = true` in the `http` section of the config. Also, change the `host` to `0.0.0.0`. For example,

```toml {filename="openrun.toml"}
[http]
host = "0.0.0.0"
port = 80
redirect_to_https = true
```

App requests to the HTTP port receive a 308 redirect to HTTPS. Management and webhook endpoints reject plaintext requests instead of redirecting; enabled [ACME HTTP-01 challenge]({{< ref "tls/#acme-challenges" >}}) requests are handled before the redirect.

## Default Domain

The default domain is `localhost`. It is used for any app which is installed without an explicit domain being specified, and can be changed when configuring the server.

```toml {filename="openrun.toml"}
[system]
default_domain = "localhost" # default domain for apps
```

Requests are only routed to the default domain when the request `Host` matches that domain. By default, requests for unknown hostnames are not treated as requests for the default domain. To preserve the older catch-all behavior, enable `system.fallback_unknown_domains`.

```toml {filename="openrun.toml"}
[system]
fallback_unknown_domains = false # set true to route unknown hostnames to the default domain
```

## Staging Domain

New production apps get a linked staging app. By default, OpenRun creates the staging app on a staging subdomain and keeps the production path unchanged. An app created at `example.com:/reports` gets a staging app at `stage.example.com:/reports`, and an app on its own subdomain, `app.example.com:/`, gets a staging app at `app.stage.example.com:/`.

The default staging location is controlled by `system.stage_at`:

```toml {filename="openrun.toml"}
[system]
stage_at = "domain_suffix"     # "domain_suffix", "domain", "path", or a staging domain
default_stage_domain = "stage" # stage label used when stage_at is "domain_suffix" or "domain"
```

| `stage_at` value | Staging app for `app.example.com:/` | Staging app for `example.com:/reports` |
| :--- | :--- | :--- |
| `domain_suffix` (default) | `app.stage.example.com:/` | `stage.example.com:/reports` |
| `domain` | `stage.app.example.com:/` | `stage.example.com:/reports` |
| `path` | `app.example.com:/_cl_stage` | `example.com:/reports_cl_stage` |
| any domain, for example `staging.example.net` | `staging.example.net:/` | `staging.example.net:/reports` |

With `domain_suffix`, the stage label (`default_stage_domain`) goes after the first label of the app's domain: an app at `<name>.example.com` stages at `<name>.stage.example.com`. One wildcard DNS record and one wildcard certificate for `*.stage.example.com` then cover staging for all the apps that `*.example.com` covers. With `domain`, the label goes in front of the whole domain, which puts each staging app under its own app's hostname.

Some domains have no parent to put the label in. For these, `domain_suffix` prepends the label, the same as `domain`:

- the default domain itself (`default_domain`), which includes every app created without a domain
- a registrable domain such as `example.org` or `example.co.uk`, or a hosted name such as `name.github.io`. These are identified using the [Public Suffix List](https://publicsuffix.org/), so that `example.org` does not stage at `example.stage.org`
- a single label hostname or an IP address

Subdomains of `default_domain` get the label inserted whatever the list says, so `default_domain` should be a domain you control and not a public suffix. This is what makes `app.localhost` and internal names like `app.corp.internal` (with `default_domain = "corp.internal"`) stage at `app.stage.localhost` and `app.stage.corp.internal`.

{{< callout type="warning" >}}
For a domain outside `default_domain`, OpenRun cannot know which DNS zone you control. It assumes you control the parent of the app's hostname. That is wrong when the hostname is the only name you were given: if a customer points `tools.customer.com` at your server, or you control just the delegated zone `team.corp.com` and create an app on that exact name, the staging app is derived as `tools.stage.customer.com` or `team.stage.corp.com`. The same applies to a provider domain which hands out subdomains and is not on the Public Suffix List. OpenRun does not verify the derived name: it may not resolve, or may resolve to a host you do not run. For such apps, set the staging location explicitly with `--stage-at stage.tools.customer.com` or `--stage-at domain`, or set `stage_at = "domain"` for the whole server.
{{< /callout >}}

- If an app is created without an explicit domain, the domain modes use `default_domain` as the production domain when deriving the staging domain. A staging domain value ending in `.` is expanded relative to `default_domain`.
- The server setting only controls the default for new production apps. The staging location is fixed when the app is created: changing `stage_at` later, or re-applying an app with a different `stage_at`, does not move an existing staging app. `openrun app list --internal` shows where each staging app is.
- Override the default per app with `openrun app create --stage-at domain ...`, `--stage-at path ...` or `--stage-at staging.example.net ...`. In declarative apply files, use `stage_at="domain"`, `stage_at="path"` or `stage_at="staging.example.net"` in the `app(...)` definition for apps being created.
- Domains and the stage label must be lower case ASCII, with internationalized domain names entered in their punycode (`xn--`) form. Requests are matched against app domains exactly as they were entered, and deriving the staging domain does not normalize the name. A name which is not a well formed hostname (an empty label, characters that cannot be mapped) gets the label prepended.
- The stage label can have more than one label (`stage.eu`). A trailing `.` on it is ignored, and it cannot contain `:`.
- `domain_suffix` is a reserved word in `stage_at`. It cannot be used as the name of a staging domain.

### DNS and certificates for staging

For production deployments, make sure DNS and certificates cover the staging hostnames. For local development, `*.localhost` names work at any depth with the default `localhost` domain.

When apps are subdomains of `example.com`, the full set of records is:

| Record | Serves |
| :--- | :--- |
| `example.com` | apps on the default domain |
| `*.example.com` | production apps on subdomains |
| `stage.example.com` | staging for apps on the default domain |
| `*.stage.example.com` | staging for apps on subdomains |

A DNS wildcard `*.example.com` on its own also answers for `stage.example.com` and `app.stage.example.com`, but only while no other record exists at or below `stage.example.com`. Once any record is created there, including `*.stage.example.com` itself, both `stage.example.com` and `*.stage.example.com` need their own records. Creating all four records avoids the surprise.

A wildcard certificate matches exactly one label, so `*.example.com` does not cover `app.stage.example.com`. Add `*.stage.example.com` and `stage.example.com` to the certificate. Automatic certificates (Let's Encrypt and mkcert) are issued per hostname and need no extra setup. The exception is the [DNS challenge script]({{< ref "tls/#dns-challenge-script" >}}), where the staging names have to be in `dns_challenge_domains`.

In general, the staging name of a production hostname `app.<parent>` is `app.stage.<parent>`. An app at `x.team.example.com` stages at `x.stage.team.example.com`, which needs `*.stage.team.example.com` (or an exact record) in DNS and in the certificate.

If the stage label is changed with `default_stage_domain`, replace `stage` in the names above with that value.

### List apps page

The built-in `list_apps` app is served at the default domain root level if no app is installed there.

```toml {filename="openrun.toml"}
[system]
root_serve_list_apps = "auto"  # "auto" means serve list_apps app for default domain, "disable" means don't server for any domain,
```

To disable this, set `root_serve_list_apps` to `disable`. If another domain needs to be used, set the value to that. The list apps app uses the default authentication as set for the system.

The title and footer branding of the page can also be configured:

```toml {filename="openrun.toml"}
[system]
list_apps_title = "OpenRun Apps"
show_hosted_with = true
```

`list_apps_title` sets the page title shown on the app listing. `show_hosted_with` controls whether the page shows the `Hosted with OpenRun` text.

The list_apps app can be installed explicitly from `github.com/openrundev/apps/openrun/list_apps` source path. This allows the app to be installed with required auth settings. The listing shows apps which are available unauthenticated and apps which are using the same auth as the one set for the list_apps app.

## Privileged Ports

On Linux, binding to low ports is disabled for non-root users. To enable binding to port 80 for HTTP and 443 for HTTPS, run the command

```shell
sudo setcap cap_net_bind_service=+ep /path/to/openrun_binary
```

This would be required after any new build or update of the OpenRun binary.

## Notes

- If port 0 is used, the service will bind to any available port. Look at the stdout or logs to find the port used. Clients would have to be updated after every server restarted to point to the new port.
- If OpenRun is running behind a load balancer, ensure that the load balancer is doing TLS pass-through. If TLS termination is done in the load balancer, then the [automatic certificate management]({{< ref "tls/#automatic-certificates" >}}) done by OpenRun through certmagic will not work.
- If OpenRun is running behind a reverse proxy or load balancer that sets `X-Forwarded-For` or `X-Real-IP`, add that proxy IP or CIDR range to `security.trusted_proxies`. Otherwise OpenRun will ignore those headers and use the direct peer address for `req.RemoteIP`.
