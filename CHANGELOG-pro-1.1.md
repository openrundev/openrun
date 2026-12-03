# OpenRun Pro 1.1 changelog

Changes in the OpenRun Pro 1.1 releases are documented in this file. The
1.1 line was branched from the Tip release v1.2611.230, the changes up to that
release are in CHANGELOG.md.

## [Unreleased]

## [v1.1.3] - 2026-12-02

### Added
- New appspecs added in appspecs repo

## [v1.1.2] - 2026-11-30

### Added

- `ignore_email_verified_false = true` on an `[auth.oidc_<name>]` entry treats an `email_verified: false` from the identity provider as if the claim was not sent, and makes the signed ID token's email the user identity. It is for a single-tenant IdP that sends `false` for every user, such as Okta for an app from the Okta Integration Network, and it includes the behavior of `trust_unverified_email`. A claim that is neither `true` nor `false` and an `xms_edov: false` still drop the email, an address that only appears in or differs in the UserInfo response is not trusted, and the server logs a warning at every start while the option is on. The option is refused on the named provider types. Users of such a provider switch from subject to email identities at their next login: see "Switching from subject to email identities" in the Authentication docs ([#119](https://github.com/openrundev/openrun/issues/119)).

## [v1.1.1] - 2026-11-23

### Changed

- Updated the OpenTelemetry dependencies.

## [v1.1.0] - 2026-11-23

- First release of the Pro 1.1 line, based on the Tip release v1.2611.230.
