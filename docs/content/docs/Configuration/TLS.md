---
title: "TLS Certificates: ACME, DNS Challenge, mkcert and Certificate Files"
linkTitle: "TLS Certificates"
weight: 210
description: "Configure TLS certificates for the OpenRun HTTPS listener: certificate files on disk, mkcert for local development, automatic certificates through ACME with Let's Encrypt or a custom CA, the DNS-01 challenge for private networks and wildcard certificates, and the key exchange settings."
summary: "TLS certificate setup for the HTTPS listener: certificate files, mkcert for local development, automatic certificates through ACME and the DNS challenge."
---

This page covers how the HTTPS listener gets its TLS certificates. See [Ports and Domains]({{< ref "networking" >}}) for the listener host and port, the HTTP to HTTPS redirect and the domain settings.

## Choosing a Setup

| Server | Setup | Certificates come from |
| :--- | :--- | :--- |
| Local development | [mkcert](#dev-env-certificates), used automatically if it is installed | a CA trusted on your machine only |
| Reachable from the internet | [Automatic certificates](#automatic-certificates) with `service_email` set | Let's Encrypt, created and renewed by OpenRun |
| Private network, with an internal CA | [Custom ACME server](#custom-acme-server) | the internal CA, created and renewed by OpenRun |
| Private network, with a public domain | [DNS based certificates](#dns-based-tls-certificates) | Let's Encrypt through the DNS-01 challenge |
| Wildcard certificate needed | [DNS based certificates](#dns-based-tls-certificates) | Let's Encrypt through the DNS-01 challenge |
| Certificates managed outside OpenRun | [Certificate files](#certificate-lookup) in `cert_location` | any CA, renewal is done outside OpenRun |

With no configuration, a server uses certificate files if they are present, mkcert certificates for local domains and a self-signed default certificate for everything else.

## Settings

All settings are in the `[https]` section of `openrun.toml` and are read when the server starts.

**Certificate files and mkcert**

| Setting | Default | Description |
| :--- | :--- | :--- |
| `enable_cert_lookup` | `true` | Look for domain specific certificate files in `cert_location`. See [Certificate Lookup](#certificate-lookup) |
| `cert_location` | `$OPENRUN_HOME/config/certificates` | Folder with the certificate files |
| `mkcert_path` | `""` | mkcert binary path, looked up on `PATH` if empty. `"disable"` turns mkcert off |
| `mkcert_domains` | local domains and `127.0.0.1` | Domains mkcert certificates are created for. See [Dev Env Certificates](#dev-env-certificates) |
| `disable_client_certs` | `true` | Set to `false` to enable [client certificate (mTLS) authentication]({{< ref "authentication/#client-cert-authentication-mtls" >}}) for apps |

**Automatic certificates (ACME)**

| Setting | Default | Description |
| :--- | :--- | :--- |
| `service_email` | `""` | Email address for registering with the ACME CA. Setting it enables [automatic certificates](#automatic-certificates) |
| `use_staging` | `true` | Use the Let's Encrypt staging server. Ignored when `acme_ca_url` is set |
| `acme_ca_url` | `""` | ACME directory URL of a [custom CA](#custom-acme-server). Setting it enables automatic certificates |
| `acme_ca_cert` | `""` | Root CA certificate (PEM file) to trust for the custom CA endpoint |
| `acme_eab_key_id`, `acme_eab_mac_key` | `""` | External Account Binding values, required by some CAs |
| `enable_http_challenge` | `false` | Answer [HTTP-01 challenges](#acme-challenges) on the HTTP port, in addition to TLS-ALPN |
| `no_sni_default_cert` | `true` | With ACME enabled, serve the default certificate for [handshakes without SNI](#handshakes-without-sni) |
| `acme_key_type` | `p384` | Key type for ACME certificates: `p384`, `p256`, `rsa4096` or `rsa2048`. See [certificate keys](#key-exchange-and-certificate-keys) |

**DNS challenge**

| Setting | Default | Description |
| :--- | :--- | :--- |
| `dns_challenge_script` | `""` | Absolute path of the program which sets the TXT record. When set, DNS-01 is the only challenge used. See [DNS challenge script](#dns-challenge-script) |
| `dns_challenge_domains` | `[]` | Names to get certificates for at server start, wildcards allowed |
| `dns_challenge_env` | none | Table with the env variables for the script, the values can be secret templates |
| `dns_challenge_on_demand` | `true` | Get a certificate in the background for a served domain which is not covered by `dns_challenge_domains`, when the domain is first used |
| `dns_challenge_log_output` | `false` | Log the output of the script, for debugging. The output can contain credentials |
| `dns_challenge_override_domain` | `""` | Record to write the TXT value to, when `_acme-challenge.<domain>` is a CNAME to it |
| `dns_challenge_script_timeout` | `60s` | Max run time for the script |
| `dns_propagation_timeout`, `dns_propagation_delay`, `dns_resolvers` | `2m`, `0s`, system resolvers | See [DNS settings](#dns-settings) |

**Key exchange**

| Setting | Default | Description |
| :--- | :--- | :--- |
| `strict_key_exchange` | `false` | Set to `true` to refuse the X25519 and P-256 TLS key exchanges. See [Strict Mode](#strict-mode) |

## Certificate Lookup

In the default configuration, where `service_email` and `acme_ca_url` are empty, certmagic integration is disabled and certificates are looked up in this order:

1. `$OPENRUN_HOME/config/certificates` is looked up for a crt and key file in the PEM format matching the domain name as passed to the server. If a matching certificate is found, that is used. For example, if files example.com.crt and example.com.key are found in the certificates folder, those are used for example.com domain.
2. If there are no files for the domain, a wildcard certificate for its parent domain is looked up, in files named with `_` in place of the `*`. For `app.example.com`, that is `_.example.com.crt` and `_.example.com.key`. The files are used only if the certificate is valid for the domain.
3. For a [local dev domain](#dev-env-certificates), a certificate is created using mkcert if it is installed.
4. If no domain specific certificate is found, then the default certificate `default.crt` and `default.key` are looked up. If found, that is used.
5. If the default certificate is not found, then a self-signed default certificate is auto created in the certificates folder. It is created only if both `default.crt` and `default.key` are missing: if only one of the two files is present, the handshake fails and the existing file is left as it is.

The lookup is done only for domains the server is configured to serve: the default domain, the domains used by apps, the auth callback domain and the hosts in `security.callback_url`, `api.external_url` and `system.root_serve_list_apps`. Other domain names sent by clients get the default certificate.

- **Connecting by IP address:** a client which connects by IP address sends no server name. The IP address it connected to is used as the name instead (IPv4 only), so `192.168.1.10.crt` and `192.168.1.10.key` are used for `https://192.168.1.10`. As with domain names, this applies only to an IP address the server is configured to serve, for example one set as `system.default_domain`.
- **Certificates from other tools:** the files are read at the time of the TLS handshake, so a certificate renewed on disk is picked up without a restart. This allows certificates managed outside OpenRun, for example by a script which runs an ACME client with the DNS-01 challenge. Write the new files under a temporary name and rename them into place, so that a handshake does not see half a pair. The crt file has the certificate followed by its intermediate certificates.
- **Expiry:** certificate files which were not created by OpenRun are never modified. The self-signed default certificate (valid for a year) and the certificates created using mkcert are recreated 30 days before they expire.
- **Which folder:** `cert_location` can use environment variables, and the server logs the resolved folder when it starts (`TLS certificates are loaded from ...`). Check that line when the server is started as a different user, for example using `sudo`: `$HOME` and `$USER` then have the values of that user.

## Dev Env Certificates

For a local dev environment, the auto generated certs result in browser warnings when connecting to the HTTPS port. To avoid this, if [mkcert](https://github.com/FiloSottile/mkcert) is installed and configured, OpenRun automatically creates a mkcert cert for any new local domain served by the server. Ensure that the mkcert installation has been done once:

```sh
mkcert -install
```

```toml {filename="openrun.toml"}
[https]
mkcert_path = "" # mkcert binary path, looked up in PATH if empty. Set to "disable" to disable mkcert
mkcert_domains = ["localhost", "*.localhost", "127.0.0.1", "*.test", "*.local", "*.internal", "*.home.arpa"]
```

- **Which domains:** the domains mkcert is used for are set by `https.mkcert_domains`; other domains need the cert files to be placed in the certificates folder. An entry matches the domain exactly, `*.<domain>` matches all subdomains of the domain and `*` matches all domains.
- **Why only local domains by default:** mkcert certs are trusted only on machines where the mkcert CA is installed.
- **Served domains only:** in all cases, certs are created only for domains served by the server: the default domain, app domains, and the hosts in `security.callback_url`, `api.external_url` and `system.root_serve_list_apps`.
- **IP addresses:** `127.0.0.1` is in the default list, so `https://127.0.0.1:25223` gets a mkcert cert. An entry can be another IPv4 address of the server, for example `mkcert_domains = ["localhost", "*.localhost", "192.168.1.10"]` with `system.default_domain = "192.168.1.10"`. A mkcert cert is then created for `https://192.168.1.10`.
- **Same user:** the mkcert CA is per user. `mkcert -install` has to be run as the user which runs the OpenRun server (or the `CAROOT` env variable set for the server), otherwise mkcert creates a new CA which no browser trusts. The server logs the mkcert CA location when it starts, and a warning if there is no CA there.
- **Other machines:** a browser on another machine trusts the certs only after the mkcert root CA (`rootCA.pem` in the folder printed by `mkcert -CAROOT`) is installed on that machine.

## Automatic Certificates

OpenRun uses the [certmagic](https://github.com/caddyserver/certmagic) library for fully-managed TLS certificate issuance and renewal for production deployment. Certmagic is disabled by default. To enable, the pre-requisites are:

- The https config is using 443 as the port number. Running on privileged ports requires additional [setup]({{< ref "networking/#privileged-ports" >}})
- There is a DNS entry created pointing your host name or domain wildcard to the IP address of the host running the OpenRun server. This has to be done in your DNS provider config.
- Port 443 is reachable from the public internet. This has to be done in your infrastructure provider network settings. Alternatively, the HTTP-01 challenge on port 80 can be enabled, see [ACME Challenges](#acme-challenges).

Once the pre-requisites are met, set the `service_email` config parameter to your email address. This enables certmagic based certificate creation. The config will look like:

```toml {filename="openrun.toml"}
# HTTPS port binding related Config
[https]
host = "0.0.0.0"
port = 443
enable_cert_lookup = true # enable looking for domain specific certificate files on disk
service_email = "MY_EMAIL@example.com" # CHANGE to your email address
use_staging = true # CHANGE to false for production
cert_location = "$OPENRUN_HOME/config/certificates"
```

Test out the certificate creation by sending HTTPS requests to port 443. If the certificate is getting created, change `use_staging` to false. Let's Encrypt has strict rate limits, use the staging config to ensure that the pre-requisites are met before using the production config.

With this config, certmagic is used to create certificates for all HTTPS requests. The `enable_cert_lookup` property and the certificate files for domains in `cert_location` are not used when certmagic is enabled. The default certificate (`default.crt` and `default.key`, self-signed if the files are missing) is used only for TLS handshakes without SNI, unless `no_sni_default_cert` is set to `false`: see [Handshakes without SNI](#handshakes-without-sni).

- **Where certificates are stored:** the ACME account and the certificates are stored in the metadata database, not in files. With multiple servers using one database, the certificates are shared.
- **Email address:** provide a valid email address in `service_email`. The CA uses it to contact you about the certificates if required.
- **Staging first:** start with `use_staging = true`, change to `use_staging = false` after checking that DNS and networking work.
- **Load balancers:** if OpenRun runs behind a load balancer, the load balancer has to do TLS pass-through. If TLS is terminated at the load balancer, the automatic certificate management done by OpenRun does not work.

### Custom ACME Server

Instead of Let's Encrypt, certificates can be obtained from any ACME compatible CA, such as an internal [step-ca](https://smallstep.com/docs/step-ca/) server or a commercial CA like ZeroSSL. Set `acme_ca_url` to the CA's ACME directory URL. Setting `acme_ca_url` enables certmagic based certificate creation even if `service_email` is empty (many private CAs do not require an email address), and `use_staging` is ignored.

```toml {filename="openrun.toml"}
[https]
host = "0.0.0.0"
port = 443
acme_ca_url = "https://ca.internal:8443/acme/acme/directory" # your CA's ACME directory URL
acme_ca_cert = "/etc/ssl/internal_root_ca.crt" # root CA cert, if the CA endpoint uses a private root
```

| Setting | Meaning |
| :--- | :--- |
| `acme_ca_cert` | A PEM file containing the root certificate(s) to trust when connecting to the ACME CA endpoint. Required when a private CA's directory URL is itself served with a certificate that is not trusted by the system trust store |
| `acme_eab_key_id`, `acme_eab_mac_key` | The values provided by a CA which requires [External Account Binding](https://datatracker.ietf.org/doc/html/rfc8555#section-7.3.4) (such as ZeroSSL or Google Trust Services). Both have to be set together |

### ACME Challenges

| Challenge | Enabled | The CA must reach |
| :--- | :--- | :--- |
| [TLS-ALPN](https://github.com/caddyserver/certmagic#tls-alpn-challenge) | always, when certmagic is enabled | the HTTPS port (port 443 for public CAs) |
| HTTP-01 | `enable_http_challenge = true`; works with Let's Encrypt as well as with a custom ACME CA | the HTTP port, which must be enabled (port 80 for public CAs, see [privileged ports]({{< ref "networking/#privileged-ports" >}})) |
| DNS-01 | `dns_challenge_script` is set; the other two challenges are then turned off | nothing on the server: the CA checks a DNS TXT record. See [DNS challenge script](#dns-challenge-script) |

HTTP-01 challenge requests are answered on the HTTP port, before the [HTTP to HTTPS redirect]({{< ref "networking/#redirect-from-http-to-https" >}}) and any authentication is applied. For example, with Let's Encrypt:

```toml {filename="openrun.toml"}
[http]
host = "0.0.0.0"
port = 80
redirect_to_https = true

[https]
host = "0.0.0.0"
port = 443
service_email = "MY_EMAIL@example.com" # CHANGE to your email address
use_staging = true # CHANGE to false for production
enable_http_challenge = true
```

With this config, certificates are created using either the TLS-ALPN challenge on port 443 or the HTTP-01 challenge on port 80, whichever the CA validates first.

### Handshakes without SNI

When `service_email` or `acme_ca_url` is set, certificates are obtained through ACME for the domains the server is configured to serve. A TLS handshake which carries no server name (SNI) cannot be matched to a domain. Such handshakes come from clients which connect by IP address and from load balancers which do not send SNI to their targets, for example an AWS Application Load Balancer with an HTTPS target group. They are served the default certificate: `default.crt` and `default.key` from `cert_location`, a self-signed one is created if the files are missing. To refuse handshakes without SNI instead, set:

```toml {filename="openrun.toml"}
[https]
no_sni_default_cert = false
```

## DNS Based TLS Certificates

With the DNS-01 challenge, the CA checks a TXT record in the DNS of the domain and does not connect to the server. That makes it the way to get certificates from a public CA like Let's Encrypt for a server which the CA cannot reach, for example one on a private network or behind a VPN. It is also the only challenge which can issue wildcard certificates.

There are two ways to set this up:

| | Who runs ACME | Renewal | Multiple servers |
| :--- | :--- | :--- | :--- |
| [DNS challenge script](#dns-challenge-script) | OpenRun. A script only sets the TXT record | done by OpenRun | certificates are shared through the metadata database |
| [Certificate files](#certificate-files-from-an-acme-client) from an ACME client such as [lego](#using-lego) | the ACME client, outside OpenRun | a cron job for the client | the files have to be copied to every server |

In both cases you need a DNS provider with an API, and an API token which can edit the TXT records of the domain.

### DNS challenge script

OpenRun runs the ACME flow, stores the certificates and keeps them renewed. An external script is used for one thing only: creating and deleting the `_acme-challenge` TXT record at your DNS provider.

```toml {filename="openrun.toml"}
[https]
host = "0.0.0.0"
port = 443
service_email = "MY_EMAIL@example.com" # CHANGE to your email address
use_staging = true # CHANGE to false for production

dns_challenge_script = "/etc/openrun/dns-hook.sh"
dns_challenge_domains = ["example.com", "*.example.com"]

[https.dns_challenge_env]
DNS_API_TOKEN = '{{secret_from "env" "DNS_API_TOKEN"}}' # from the env of the server

[secret.env]
```

- **`dns_challenge_script`:** when set, DNS-01 is the only challenge used. The TLS-ALPN and HTTP-01 challenges are turned off.
- **`dns_challenge_domains`:** the names certificates are obtained for when the server starts, one certificate for each entry. With `*.example.com` listed, all apps on subdomains and the `auth.example.com` login domain use the wildcard certificate. Staging apps of subdomain apps are at `app.stage.example.com` by default, which `*.example.com` does not cover: add `stage.example.com` and `*.stage.example.com` to the list if staging apps are used, see [DNS and certificates for staging]({{< ref "networking/#dns-and-certificates-for-staging" >}}).
- **Domains which are not listed:** a domain served by the server which is not covered by the list gets its own certificate in the background when it is first used. The [default certificate](#certificate-lookup) is served until it is ready (usually a minute or two). A new app domain therefore needs no config change, but a wildcard entry in the list avoids the wait and the extra certificate. Set `dns_challenge_on_demand = false` to obtain certificates for the listed names only: other domains then get the default certificate, and a warning in the server log says which domain to add.
- **Static config only:** these settings are read from `openrun.toml` when the server starts. They cannot be set through the dynamic config.

Check the server log after the first start: each run of the script is logged as `DNS challenge script run` with the action, the record name and the result, followed by `cert_obtained` or `cert_failed` for the certificate. Use `use_staging = true` until it works, to stay within the rate limits of the production CA.

#### The script

The script is run with three arguments:

```sh
/etc/openrun/dns-hook.sh present _acme-challenge.example.com. <value>
/etc/openrun/dns-hook.sh cleanup _acme-challenge.example.com. <value>
```

- `present` adds a TXT record with the value to the record name. It has to add to the record set and not replace it: `example.com` and `*.example.com` use the same record name with different values. It should succeed if the value is already there.
- `cleanup` removes the TXT record with that value, and only that one. It should succeed if the value is not there.
- Exit code 0 is success. The script does not have to wait for the record to be visible, the server checks that.
- The same values are in the env variables `OPENRUN_DNS_ACTION`, `OPENRUN_DNS_FQDN`, `OPENRUN_DNS_VALUE` and `OPENRUN_DNS_ZONE`.
- The working directory is the directory of the script. On Linux `$0` is not the path of the script, use a relative or absolute path for files next to it.

The outline of a script, with the two API calls to fill in for your DNS provider:

```sh {filename="/etc/openrun/dns-hook.sh"}
#!/bin/sh
# usage: dns-hook.sh present|cleanup <fqdn> <value>
set -e
action="$1"
name="${2%.}" # the record name, without the trailing dot
value="$3"

case "$action" in
  present)
    # create a TXT record "$name" with the content "$value" (TTL 60),
    # using the API of the DNS provider and the token in $DNS_API_TOKEN
    ;;
  cleanup)
    # delete the TXT record "$name" which has the content "$value"
    ;;
  *)
    echo "unknown action $action" >&2
    exit 1
    ;;
esac
```

The script can be any executable, not only a shell script. The OpenRun container image is based on Alpine and does not include `curl`: for a script which uses it, build an image which adds it (`apk add curl`) or use a statically linked program as the script.

#### Script security

The script runs as the user of the OpenRun server, with these rules:

- **Who can change it:** the script has to be an absolute path to an executable file owned by root or by the user running the server. The script and all the directories above it must not be writable by group or others (a directory with the sticky bit or on a read-only mount is accepted). If the path is a symlink, the same applies to the directories of the link. The server does not start otherwise.
- **Pinned at start:** the server records a hash of the script when it starts and does not run a script which has changed since. Restart the server after changing the script.
- **Environment:** the script does not get the environment of the server. It gets `PATH`, `HOME`, the `OPENRUN_DNS_*` variables and the entries of `[https.dns_challenge_env]`. The values can be [secret templates]({{< ref "secrets" >}}), for all secret providers other than `db`.
- **Output:** the output of the script is not logged, since a failing script can print its API token. Set `dns_challenge_log_output = true` while debugging a script, and turn it off again.
- **Timeout:** the script and its child processes are stopped after `dns_challenge_script_timeout` (default `60s`).
- **Limit what the API token can do:** a token which can edit the whole DNS zone is a bigger secret than the certificate. Use a token limited to the zone, or to TXT records, where the provider allows it. Another option is to make `_acme-challenge.example.com` a CNAME to a record in a zone used only for challenges (for example one served by [acme-dns](https://github.com/joohoi/acme-dns)), and set `dns_challenge_override_domain` to that record: the script is then called with that name. This supports one base domain.
- **Windows:** the ownership and permission checks are not done on Windows, protect the script with file permissions. The hash check applies. The script can be an `.exe`, `.cmd` or `.bat` file.

#### DNS settings

| Setting | Default | Description |
| :--- | :--- | :--- |
| `dns_propagation_timeout` | `2m` | How long to wait for the TXT record to be visible before asking the CA to check. `"-1"` skips the check |
| `dns_propagation_delay` | `0s` | Wait before the check starts. With the check skipped, this is the whole wait |
| `dns_resolvers` | system resolvers | DNS servers (`host` or `host:port`) used to find the zone of the domain and for the visibility check |

The server has to be able to look up the SOA record of the domain and to query the TXT record. On a network where the authoritative DNS servers of the zone cannot be reached, set `dns_resolvers` to a resolver which can see the public record, or skip the check and use a delay.

#### Multiple servers and Kubernetes

Certificates are stored in the metadata database, which the servers of an install share. One server obtains or renews a certificate, the others load it from the database. Two challenges for one record name are never run at the same time, also across servers.

- Every server needs the same `openrun.toml` settings and the script at the same path, for example mounted from a ConfigMap with `defaultMode: 0555`.
- The script has to work from any of the servers and must not keep state between `present` and `cleanup`.
- A changed script needs the servers to be restarted, see [Script security](#script-security).

#### Switching an existing server to the DNS challenge

A server which used the TLS-ALPN or HTTP-01 challenge has one certificate for each domain. After `dns_challenge_script` is set, those certificates are still served and are renewed through the DNS challenge. With `dns_challenge_on_demand = false`, only the domains covered by `dns_challenge_domains` are renewed: the others are served until they expire, and the server log lists each of them with the expiry date of its certificate.

### Certificate files from an ACME client

An ACME client which runs outside OpenRun can get the certificates through the DNS challenge and write them as files. OpenRun [looks up certificate files](#certificate-lookup) in `cert_location`:

```toml {filename="openrun.toml"}
[https]
host = "0.0.0.0"
port = 443
cert_location = "/var/lib/openrun-certs/certificates"
# service_email and acme_ca_url are left empty: OpenRun does not run ACME
```

- **File names:** `example.com.crt` and `example.com.key` for `example.com`, `_.example.com.crt` and `_.example.com.key` for a wildcard certificate (used for `app.example.com` and the other subdomains). `default.crt` and `default.key` are used for all other names.
- **Renewal:** the files are read at the time of the TLS handshake, a renewed certificate is used without a restart of the server.
- **Permissions:** the user which runs the OpenRun server has to be able to read the key files.
- **Multiple servers:** every server needs the files. Use a shared volume, or the [DNS challenge script](#dns-challenge-script).

### Using lego

[lego](https://go-acme.github.io/lego/) is an ACME client with support for the APIs of a large number of DNS providers. It can be used in two ways.

#### A lego exec script as the DNS challenge script

The arguments of `dns_challenge_script` are those of the [`exec` DNS provider](https://go-acme.github.io/lego/dns/exec/) of lego in its default mode. A script written for `EXEC_PATH` can be set as `dns_challenge_script` as it is, with its credentials in `[https.dns_challenge_env]`. One difference: on Linux `$0` is not the path of the script, a script which finds other files through `dirname "$0"` has to use the working directory instead.

#### lego as the ACME client

lego gets the certificates using its built-in DNS providers and writes them as files, which OpenRun loads. This needs no script, lego has the API calls for the provider. The commands below are for lego v4. The command line can differ in other major versions, check `lego --help` for the version you have.

Get the certificates once. This example uses Cloudflare, see the [lego DNS providers](https://go-acme.github.io/lego/dns/) page for the name and the env variables of yours:

```sh
export CF_DNS_API_TOKEN=...   # CHANGE: the credentials for your DNS provider

# certificate for the domain
lego --accept-tos --email MY_EMAIL@example.com --dns cloudflare --key-type ec384 \
  --path /var/lib/openrun-certs --domains example.com run

# wildcard certificate for the subdomains
lego --accept-tos --email MY_EMAIL@example.com --dns cloudflare --key-type ec384 \
  --path /var/lib/openrun-certs --domains '*.example.com' run
```

- **Where the files go:** lego writes to the `certificates` folder under `--path`, named after the first `--domains` value with `*` replaced by `_`. The two commands give `example.com.crt`, `example.com.key`, `_.example.com.crt` and `_.example.com.key`, which are the names OpenRun looks for. Set `cert_location` to that folder, `/var/lib/openrun-certs/certificates` here.
- **One certificate for each name:** a certificate with several `--domains` values is stored under the first one only, so OpenRun would find it for that name alone. Use one command for the domain and one for the wildcard, as above.
- **Key type:** `--key-type ec384` gives a P-384 key, see [certificate keys](#key-exchange-and-certificate-keys).
- **Testing:** add `--server https://acme-staging-v02.api.letsencrypt.org/directory` to use the Let's Encrypt staging server first. Certificates from it are not trusted by browsers.

Renew with a cron job, which runs the same commands with `renew` in place of `run`. lego does nothing until the certificate is close to its expiry:

```sh {filename="/etc/cron.d/openrun-certs"}
# weekly, at a time of your choice. CHANGE the user to the one which ran lego
18 14 * * 1 openrun /var/lib/openrun-certs/renew.sh
```

```sh {filename="/var/lib/openrun-certs/renew.sh"}
#!/bin/sh
export CF_DNS_API_TOKEN=...   # CHANGE: the credentials for your DNS provider
for domain in example.com '*.example.com'; do
  lego --email MY_EMAIL@example.com --dns cloudflare --key-type ec384 \
    --path /var/lib/openrun-certs --domains "$domain" renew --days 30
done
```

The renewed files are picked up by OpenRun at the next TLS handshake. Keep `renew.sh` readable by its owner only, it has the DNS credentials.

#### lego using Docker

lego does not have to be installed, it can be run from its container image. The arguments are the same as above, after the image name:

```sh
export CF_DNS_API_TOKEN=...   # CHANGE: the credentials for your DNS provider

docker run --rm \
  --user "$(id -u):$(id -g)" \
  -e CF_DNS_API_TOKEN \
  -v /var/lib/openrun-certs:/certs \
  goacme/lego:v4.35.2 \
  --accept-tos --email MY_EMAIL@example.com --dns cloudflare --key-type ec384 \
  --path /certs --domains example.com run
```

- **`--user`:** the container runs as root by default, and the certificate and key files would then be owned by root. Run it as the user which runs the OpenRun server, so that the server can read the key files.
- **`-e CF_DNS_API_TOKEN`:** passes the variable from the shell to the container, without its value on the command line.
- **`-v` and `--path`:** lego writes to `/certs/certificates` in the container, which is `/var/lib/openrun-certs/certificates` on the machine. Set `cert_location` to that folder.
- **Image tag:** use a fixed version tag and not `latest`, so that a new major version of lego does not change the command line under the cron job.

Run it once for each name, and use `renew --days 30` in place of `run` in the cron job, as in the section above.

### cert-manager on Kubernetes

On a cluster which runs [cert-manager](https://cert-manager.io/docs/configuration/acme/dns01/), its DNS-01 solvers can create the certificate as a TLS secret. Mount the secret into `cert_location`, with the `tls.crt` and `tls.key` keys mapped to the file names OpenRun looks for:

```yaml
volumes:
  - name: https-cert
    secret:
      secretName: example-com-wildcard-tls # the secret of the cert-manager Certificate
      items:
        - key: tls.crt
          path: _.example.com.crt
        - key: tls.key
          path: _.example.com.key
```

Mount the volume at the `cert_location` of the OpenRun server and leave `service_email` and `acme_ca_url` empty. Use `default.crt` and `default.key` as the file names to serve one certificate for all domains. A renewed secret is updated in the pod by Kubernetes and is used by OpenRun without a restart.

## Key Exchange and Certificate Keys

By default the HTTPS listener prefers the post-quantum ML-KEM hybrid key exchanges (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) and `MLKEM1024`. Current browsers, curl with a recent OpenSSL and Go clients negotiate a hybrid. Clients without post-quantum support fall back to a classical curve: X25519, P-256, P-384 or P-521.

Certificates obtained through ACME use a P-384 key. `acme_key_type` changes that to `rsa4096` or `rsa2048`, for a CA or clients which need RSA, or to `p256`, the key type earlier OpenRun versions used, for a CA or clients which cannot handle P-384. The setting applies when a certificate is issued or renewed, a certificate which is already stored keeps its key until its renewal.

### Strict Mode

The 256 bit elliptic curves (X25519, P-256 and Ed25519) are no longer recommended on their own. To stop using them on the HTTPS listener:

```toml {filename="openrun.toml"}
[https]
strict_key_exchange = true # accept only the ML-KEM hybrids, MLKEM1024, P-384 and P-521
acme_key_type = "p384"     # the default; do not use a P-256 key for ACME certificates
```

- `strict_key_exchange = true` removes X25519 and P-256 from the accepted key exchanges, for TLS 1.3 and TLS 1.2. A client which supports only those two fails the TLS handshake. That can include older non-browser clients such as old Java runtimes, embedded devices and some health checkers, so check the clients of the server before enabling it.
- `acme_key_type` is already `p384` by default, leave it at that (or at an RSA type) and do not set `p256`. Certificates issued by an earlier OpenRun version have a P-256 key until they are renewed.
- Certificate files placed in `cert_location` are used as they are. Use a P-384 or RSA (3072 bits or more) key for those. The self-signed default certificate uses a P-384 key.
- For [client certificate authentication]({{< ref "authentication/#client-cert-authentication-mtls" >}}), use a CA and client certificates with P-384 or RSA keys.

Both settings are read when the server starts.
