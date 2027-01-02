---
# The text below the front matter is generated from CHANGELOG-pro-1.1.md on the pro-1.1
# branch by gmake release-pro, changes to it are overwritten. The front matter
# is kept
title: "OpenRun Pro 1.1 changelog"
linkTitle: "Pro 1.1"
description: "Changes in each release of the OpenRun Pro 1.1 line."
summary: "Releases of the Pro 1.1 line."
weight: 998999
editURL: "https://github.com/openrundev/openrun/edit/pro-1.1/CHANGELOG-pro-1.1.md"
---

Changes in each release of the OpenRun Pro 1.1 line.

## v1.1.8 - 2026-12-23

### Security

- The `build_dir` value of `container.config` has to be a directory within the app source. Before this, a value like `../..` made a host directory outside the app source the image build context, so its files could be copied into the app image. `..` path elements are now rejected, and a `build_dir` or container file which resolves through a symlink to a location outside the app source fails the build.
- `openrun param update` no longer writes the param value to the access log. The CLI sent the value as a query parameter of `POST /_openrun/update_param`, and the access log (on by default) records the request url, so a secret set as a param was written to `logs/access.log` in clear. The name and value are now sent in the request body as `{"param_name": ..., "param_value": ...}`. The server still accepts the `paramName` and `paramValue` query parameters of older clients. A CLI with this change needs a server with this change: an older server does not read the body. Values set with `param update` before this release are in the existing access log files and in any system the log was shipped to, secrets set this way should be rotated ([#129](https://github.com/openrundev/openrun/issues/129)).
- `openrun param update --value-file <file>` reads the value from a file, `--value-file -` from stdin, with the `<paramValue>` argument left out. This keeps a secret value out of the command line and the shell history. One trailing newline is dropped ([#129](https://github.com/openrundev/openrun/issues/129)).
- The request url in the access log and the server log has the value of the query parameters which commonly carry a credential replaced by `REDACTED`: `code` (the OAuth/OIDC callback code, which was logged before this), `token`, `access_token`, `id_token`, `refresh_token`, `client_secret`, `password`, `passwd`, `secret`, `api_key`, `apikey`, `key`, `signature`, `sig`, `SAMLRequest`, `SAMLResponse` and `paramValue`. This applies to requests to apps too. The other query parameters are logged as before.
- A source starting with `git@` which is not a `git@host:path` url, such as `git@x/../../srv/git/private.git//`, was accepted as a git url over the remote management surfaces and then opened as a git repo on the server's disk, bypassing the disk path rule added in v1.2611.120. A remote user who could create apps (or run apply or sync) could read the committed files of a repo the server account can read. Such values are now treated as disk paths and refused for remote callers, and the repo is checked again before it is cloned. Valid `git@host:path`, `https://` and `github.com/org/repo` sources are not affected.
- A `[builder_git]` `repo` set through a dynamic config update by a remote caller can no longer be a `file://` repo on the server's disk or a `{{secret ...}}` template, and a malformed `repo` url is refused when the entry is written. `file://` repos in the static `openrun.toml` or set over the unix socket work as before.
- GHSA-xw8g-3qhj-j38w: a `[git_auth]` password or personal access token was sent to the host of whatever git url an app source named, so a user who could create apps (or run apply or sync) could point a source at a host they control and receive the server's git credential. The new `security.git_auth_allowed_domains` setting lists the git hosts the `git_auth` credentials can be sent to. **The list is empty by default, which keeps the previous behavior, so set it to close the issue**, for example `git_auth_allowed_domains = ["github.com"]`. With a list, a named `git_auth` for another host is refused before any request is made, and `default_git_auth` is not used for other hosts (those sources are fetched without credentials). The setting is static config only. The server logs a warning when a password or token `git_auth` entry is used while the list is empty. SSH key entries never sent the key and were not affected, the list applies to them as well.
- A git host which redirected the first request of a fetch to one of its subdomains, or to another port on the same host, passed the `git_auth` password or access token on to the redirect target. The credential is now dropped on a redirect unless the host and port stay the same.

## v1.1.7 - 2026-12-08

### Added

- The first OAuth/OIDC login after a sign-out now asks the identity provider to show a screen. Before this, the provider's own session was still open, so opening the app again signed the user back in silently and the sign-out appeared to do nothing. A sign-out is remembered in a cookie on the app host, and the next login with that provider sends a `prompt` parameter: `select_account` for `google`, `github` and an `oidc` entry with Google's discovery URL, `login` for the other `oidc` entries, `okta`, `auth0`, `azuread` and `microsoftonline`. The other provider types send nothing. This applies to one login, later logins are silent again. The new `logout_prompt` option on an auth entry selects `login` or `select_account`, and `none` keeps the previous behavior. An `oidc` entry for a provider which does not accept `prompt=login` has to set the option, otherwise the provider shows an error page on the first login after a sign-out. This does not end the session at the provider ([#125](https://github.com/openrundev/openrun/issues/125)).

### Fixed

- A login step which cannot complete its login now answers with a page which links back to the application, where the application is known. Opening the link starts a new login. The link is not followed automatically, so a browser which blocks cookies cannot loop. Unless the browser is known to be the one which started the login, the link does not include the query string of the original request; this now also applies to the existing page shown when the login cookie is missing ([#123](https://github.com/openrundev/openrun/issues/123)).
- OAuth/OIDC: a callback url which is reopened after its login completed or expired, a callback opened in a browser which did not start the login, an error returned by the identity provider (for example when the user denies access) and a failed token exchange. The first three are answered with a 400, a failed token exchange is still a 500.
- SAML: an assertion which is posted again after its login completed or expired is answered with a 400 instead of a 500. An assertion which is refused keeps its status code and gets the same page.
- Builtin and system login: a login state which cannot be completed shows the "sign-in request has expired" page in the cases which still returned a plain text error. The link back on that page no longer includes the query string of the original request, and is left out for a host the server does not serve.
- The `failed to complete user auth`, `SAML assertion invalid` and `SAML response invalid` warnings now include the provider and the request id, so they can be matched to their access log entry.


## v1.1.6 - 2026-12-07

### Fixed

- Several OAuth/OIDC or SAML logins for the same provider can now be in progress in one browser, for example in two tabs or after a browser restores its tabs. Before this, the second login replaced the pending state of the first and both failed with a 500 at the callback. Each login now has its own state and cookies. A login which is in progress while the server is upgraded has to be started again ([#122](https://github.com/openrundev/openrun/issues/122)).

## v1.1.5 - 2026-12-06

### Fixed

- A request which fails authentication or authorization no longer starts the container of an app stopped by the idle shutdown. The app is now initialized only after the request passes the checks: the login (401), the `app:access` RBAC check (403), the forward auth service of a `+forward_` auth modifier, and the bearer token and scope checks of an app's MCP endpoint. Before this, the request was rejected but the container was already starting, so scanner traffic kept apps with auth enabled running. Dev apps are still initialized before the checks, as before. Whether an app with actions and no `--mcp` setting serves them at `/mcp` is now stored with the app version, so a request to that path without a valid token does not start the app either ([#121](https://github.com/openrundev/openrun/issues/121)).

## v1.1.4 - 2026-12-04

### Added
- `callback_url` on an `[auth.<name>]` or `[saml.<name>]` entry sets the callback origin for that provider only, in place of `security.callback_url`. The redirect URI of an OAuth/OIDC provider, and the ACS URL, SLO URL and SP entity ID of a SAML provider, are built from it. This allows moving the callback host one identity provider at a time: see "Per-provider callback URL" in the Authentication docs. The value is a scheme, host and optional port, without a path. Its host is accepted for TLS certificates like the host of `security.callback_url`. The key can be set in a dynamic config update, so a `config:update` holder can add such a host. Entries without the key are not affected ([#120](https://github.com/openrundev/openrun/issues/120)).

### Security
- New `strict_key_exchange` setting in the `[https]` section. When set to `true`, the HTTPS listener no longer accepts the 256 bit elliptic curve key exchanges X25519 and P-256 on their own: it accepts the post-quantum ML-KEM hybrids (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`), `MLKEM1024`, and the P-384 and P-521 curves for clients without post-quantum support. A client which supports only X25519 or P-256 then fails the TLS handshake. The default is `false`, which keeps the previous behavior: the hybrids are preferred and all clients are accepted. See "Strict Mode" in the TLS Certificates docs.
- Certificates obtained through ACME now use a P-384 key instead of P-256. The new `https.acme_key_type` setting selects `p384` (default), `rsa4096` or `rsa2048`; `acme_key_type = "p256"` goes back to the previous key type. A certificate which is already stored keeps its P-256 key until it is renewed.

## v1.1.3 - 2026-12-02

### Added
- New appspecs added in appspecs repo

## v1.1.2 - 2026-11-30

### Added

- `ignore_email_verified_false = true` on an `[auth.oidc_<name>]` entry treats an `email_verified: false` from the identity provider as if the claim was not sent, and makes the signed ID token's email the user identity. It is for a single-tenant IdP that sends `false` for every user, such as Okta for an app from the Okta Integration Network, and it includes the behavior of `trust_unverified_email`. A claim that is neither `true` nor `false` and an `xms_edov: false` still drop the email, an address that only appears in or differs in the UserInfo response is not trusted, and the server logs a warning at every start while the option is on. The option is refused on the named provider types. Users of such a provider switch from subject to email identities at their next login: see "Switching from subject to email identities" in the Authentication docs ([#119](https://github.com/openrundev/openrun/issues/119)).

## v1.1.1 - 2026-11-23

### Changed

- Updated the OpenTelemetry dependencies.

## v1.1.0 - 2026-11-23

- First release of the Pro 1.1 line, based on the Tip release v1.2611.230.

## Earlier changes

The Pro 1.1 line was branched from the Tip release v1.2611.230. Changes up to that release are in the [Tip changelog](../tip/).
