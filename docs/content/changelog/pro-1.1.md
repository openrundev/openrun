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
- New `strict_key_exchange` setting in the `[https]` section. When set to `true`, the HTTPS listener no longer accepts the 256 bit elliptic curve key exchanges X25519 and P-256 on their own: it accepts the post-quantum ML-KEM hybrids (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`), `MLKEM1024`, and the P-384 and P-521 curves for clients without post-quantum support. A client which supports only X25519 or P-256 then fails the TLS handshake. The default is `false`, which keeps the previous behavior: the hybrids are preferred and all clients are accepted. See "Strict mode" in the Networking docs.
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
