---
title: "OIDC Advanced Settings: Email Identity, Client Assertions and Shared Sign-in Relay"
linkTitle: "OIDC Advanced Settings"
weight: 410
description: "Advanced OpenID Connect settings in OpenRun: identity providers that send no email_verified or email claim (Microsoft Entra ID, Okta, ADFS, Keycloak), trust_unverified_email, ignore_email_verified_false, email_claim, authenticating to the IdP with a client assertion instead of a client secret (private_key_jwt, workload identity federation), and a shared sign-in relay for several servers."
summary: "OIDC settings for identity providers with non-standard email claims, for a client assertion in place of a client secret, and for a shared sign-in relay"
---

The common OAuth and OIDC configuration is on the [App Authentication]({{< ref "docs/configuration/authentication/#openid-connect-oidc" >}}) page, and most setups need nothing more. This page covers the settings which are needed only for some identity providers and deployments:

- The IdP sends no `email_verified` claim, or sends `false` for every user: [Identity providers that do not send `email_verified`]({{< ref "#identity-providers-that-do-not-send-email_verified" >}}).
- The IdP sends no `email` claim for some users: [Identity providers that send no `email` claim]({{< ref "#identity-providers-that-send-no-email-claim" >}}).
- OpenRun should hold no client secret for the IdP: [Authenticating without a client secret]({{< ref "#authenticating-without-a-client-secret" >}}).
- Several OpenRun servers share one identity provider app: [Shared sign-in relay]({{< ref "#shared-sign-in-relay" >}}).

## Identity providers that do not send `email_verified`

Some IdPs never send the claim. Their users are identified by subject since v0.20.6, so grants, the `X-Openrun-User` header and apps keyed on the email stop matching after an upgrade. Two cases, with different remedies:

**The claim is absent.** The IdP has no opinion either way.

| IdP                | Why                                | Remedy                                                                                                                      |
| :----------------- | :--------------------------------- | :-------------------------------------------------------------------------------------------------------------------------- |
| Microsoft Entra ID | There is no `email_verified` claim | Add the `xms_edov` optional claim to the app registration (below). Or set `trust_unverified_email = true` on the auth entry |
| ADFS               | The default issuance rules omit it | Add a custom issuance rule emitting `email_verified` with the value `true`, or set `trust_unverified_email = true`          |
| OneLogin           | Off by default                     | Enable the `email_verified` claim on the app                                                                                |

**The claim is explicitly `false`.** The IdP says the address is not verified, usually because of its own federation defaults. OpenRun honors that, `trust_unverified_email` does not override it, and the fix is at the IdP where one exists:

| IdP                                                | Why                                                                                                                                         | Remedy                                                                   |
| :------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------ | :----------------------------------------------------------------------- |
| Keycloak, LDAP or brokered users                   | "Trust Email" defaults to off on the federation provider, and already-imported users keep `email_verified: false`                           | Enable Trust Email and re-sync the users, or set Email verified per user |
| Amazon Cognito, federated users                    | Without an `email_verified` attribute mapping the attribute defaults to false                                                               | Map the IdP's verification attribute in the user pool                    |
| Okta, apps from the Okta Integration Network (OIN) | Okta sends `false` for every user of an OIN app, whatever the user's state in Okta, and its OIN documentation says not to rely on the claim | Set `ignore_email_verified_false = true` on the auth entry (below)       |

A private Okta app integration (one created in the customer's own org, not installed from the OIN) sends the user's real verification status and needs no option.

**Microsoft Entra ID: the `xms_edov` claim.** Entra sets `xms_edov` ("email domain owner verified") to `true` when the address belongs to the user's own tenant on a domain that tenant has proven to own. OpenRun accepts it as verification. This is a policy decision: OIDC's `email_verified` asserts that the user controlled the address, `xms_edov` asserts that the tenant owns the domain and assigned the address, which is the assurance that matters for an organisation's own IdP. The claim is emitted only when the `email` claim is also requested, and the portal's Token configuration page does not list it, so edit the app registration's Manifest (Microsoft Graph format):

```json
"optionalClaims": {
    "idToken": [
        { "name": "email", "source": null, "essential": false, "additionalProperties": [] },
        { "name": "xms_edov", "source": null, "essential": false, "additionalProperties": [] }
    ]
}
```

The portal may warn that `xms_edov` is not recognised; the claim is documented in Microsoft's optional claims reference and the warning can be ignored. Sign in once and check the server log: a login that still reports "sent no email verification claim" means the claim did not arrive. Guest (B2B) accounts and accounts on domains the tenant has not verified get `xms_edov: false` or no claim and stay identified by subject. This route needs no OpenRun setting, and it holds even if the app registration is later made multi-tenant.

**`trust_unverified_email`.** When the IdP cannot be made to send a verification claim, this option on the `[auth.oidc_<name>]` entry makes the signed ID token's email the identity when neither the ID token nor the UserInfo response carries `email_verified` or `xms_edov`. An explicit `false` from either still drops the email, and an address that only appears in, or differs in, the UserInfo response is never trusted. The server logs a warning at every start while the option is on. Enable it only for a single-tenant IdP whose directory admins own the email attribute: on a multi-tenant or self-service IdP it lets a user log in as any address their IdP admin assigns. The option is refused on the named provider types.

**`ignore_email_verified_false`.** Some IdPs send `email_verified: false` for every user, so the claim says nothing about the address. Okta does this for apps from the Okta Integration Network, and its OIN documentation tells integrators not to rely on the claim. This option on the `[auth.oidc_<name>]` entry treats an `email_verified: false` in the ID token or in the UserInfo response as if the claim was not sent, and then makes the signed ID token's email the identity. It includes the behavior of `trust_unverified_email`, so setting both is not needed.

```toml
[auth.oidc_oktaoin]
key = "abcdefgh"
secret = "mysecret"
discovery_url = "https://CUSTOMERDOMAIN.okta.com/.well-known/openid-configuration"
scopes = ["openid", "profile", "email"]
ignore_email_verified_false = true
```

The other checks stay in place:

- Only the signed ID token's email is trusted. An address that only appears in, or differs in, the UserInfo response is dropped unless UserInfo marks it `email_verified: true` itself.
- A verification claim that is neither `true` nor `false` still drops the email.
- An `xms_edov: false` from Microsoft Entra ID still drops the email.

The server logs a warning at every start while the option is on. Enable it only for a single-tenant IdP whose directory admins own the email attribute. With the option on, the IdP's "not verified" statement is no longer honored, so on an IdP where users can set their own email address, a user can log in as any address. Do not use it to work around the Keycloak or Cognito cases above, where the IdP can be fixed. The option is refused on the named provider types.

## Identity providers that send no `email` claim

Some IdPs send no `email` claim at all for part of their users. Microsoft Entra ID leaves it out for a user whose mail attribute is empty, which is common for cloud-only accounts without an Exchange licence. Such a user is identified by subject, `X-Openrun-User-Email` is empty, and `trust_unverified_email` and `xms_edov` do not apply, since there is no address to decide on.

**`email_claim`.** This option on the `[auth.oidc_<name>]` entry names another claim of the signed ID token to take the email identity from. For Entra, use `upn`, the user principal name, which is the sign-in name on a domain the tenant has verified:

```toml
[auth.oidc_entra]
key = "abcdefgh"
secret = "mysecret"
discovery_url = "https://login.microsoftonline.com/TENANT_ID/v2.0/.well-known/openid-configuration"
scopes = ["openid", "profile", "email"]
email_claim = "upn"
```

Entra does not send `upn` in a v2.0 ID token by default: add it under Token configuration, Add optional claim, token type ID, on the app registration.

- When the option is set, the identity always comes from that claim. The `email` claim and `email_verified` are not consulted, and `email` is not a fallback when the claim is missing, so every user of the entry is identified the same way and filling in a mail attribute later does not change an identity.
- Only the signed ID token's claim is read, never the UserInfo response.
- A guest (B2B) principal name (`user_domain#EXT#@tenant`), a value that is not one bare address (no `@`, more than one, nothing before or after it, white space or a control character, or a wrapped form like `<alice@corp.example>`) and a value that is not a string give no email. The user is identified by subject and the login is logged with the reason.
- An `xms_edov: false` in the ID token or the UserInfo response still drops the email. Entra sends it for a guest account, and also for a member whose mail attribute is on a domain the tenant has not verified. `xms_edov` is sent only when the app registration requests it, and is not needed with `email_claim`.
- Any claim name is accepted except `email`. The claim has no verification claim of its own, so the server logs a warning at every start while the option is on. Enable it only for a single-tenant IdP whose directory admins own the attribute: a claim users can edit themselves, as `preferred_username` is on some IdPs, lets a user log in as any address.
- The claim must be unique to each user. Two users with the same value get the same OpenRun identity and each other's grants, which an attribute like a shared mailbox address allows. Do not reassign a value to another user while grants or app data still reference it. Entra enforces both for `upn` within a tenant, but a principal name freed by deleting or renaming a user can be given to a new one.
- The option cannot be combined with `trust_unverified_email` or `ignore_email_verified_false`, and is refused on the named provider types.

**Enabling it on an entry that is already in use.** Users who log in with a verified `email` today are identified as `<provider>:<email>`. With `email_claim` they become `<provider>:<claim value>` at their next login, and nothing is logged for it, since no email is dropped. Where the two values differ, for example a mail alias and a different principal name, email-keyed grants stop matching and app data keyed on the email no longer belongs to the user. Before enabling the option, compare the two attributes for the existing users, and check that no user's claim value equals an address that already belongs to someone else. Check both places an address is stored: the RBAC grants, and the records of apps that key data on `X-Openrun-User` or `X-Openrun-User-Email`, since an address can own app records without appearing in any grant. Then list both forms in grants during the switch, as described below for subject identities, and re-key the affected app records to each owner's new identity. The subject (`X-Openrun-User-Id`, the Starlark `UserSubject` value) is the same before and after, so it is the key to map a record to its owner.

For Entra guests, do not add the `include_externally_authenticated_upn_without_hash` property to the `upn` optional claim: it replaces the `#EXT#` marker that identifies a guest name.

{{<callout type="warning" >}}
**Switching from subject to email identities.** Adding `xms_edov` or enabling `trust_unverified_email`, `ignore_email_verified_false` or `email_claim` changes a user's identity at their next login from `<provider>:<sub>` to `<provider>:<email>`. That string is the RBAC user id, the `X-Openrun-User` header (and `X-Openrun-User-Stripped` without the prefix) and the audit log user. `X-Openrun-User-Id` carries the `sub` claim and `X-Openrun-User-Email` the bare address; the subject header does not change, and the email header is empty while the email is dropped. List both forms in grants during the switch, `"users": ["oidc_entra:abc123", "oidc_entra:alice@corp.example"]`, and remove the subject form once the login log stops reporting dropped emails. App data keyed on the subject identity can be re-keyed using the Starlark `UserSubject` value, which is the same before and after. A bare address in a grant never matches: the provider prefix is part of the identity.
{{</callout>}}

## Authenticating without a client secret

By default an `oidc` provider authenticates to the IdP's token endpoint with the client `secret`. The `client_auth` option replaces the secret with a client assertion, a short-lived signed JWT ([RFC 7523](https://datatracker.ietf.org/doc/html/rfc7523)), so that OpenRun holds no client secret which can leak or expire. This matters most where the secret is good for more than the sign-in, such as a Microsoft Entra ID app registration whose credentials carry all the permissions of the app.

**`private_key_jwt`.** OpenRun signs the assertion itself, with a private key whose public key or certificate is registered with the IdP:

```toml {filename="openrun.toml"}
[auth.oidc_entra]
key = "CLIENT_ID"
discovery_url = "https://login.microsoftonline.com/TENANT_ID/v2.0/.well-known/openid-configuration"
client_auth = "private_key_jwt"
private_key_file = "/etc/openrun/oidc_entra.key"
certificate_file = "/etc/openrun/oidc_entra.crt" # Entra: sends the x5t#S256 thumbprint
signing_alg = "PS256"                            # Entra documents PS256
# key_id = "KEY_ID"                              # Okta and others: the kid of the registered key
```

- `private_key_file` is a PEM private key, RSA (2048 bits or more) or EC, not encrypted. It is read when the provider is loaded.
- `certificate_file` is the PEM certificate of that key. Its SHA-256 thumbprint is sent as the `x5t#S256` header, which is how Entra finds the certificate uploaded to the app registration.
- `key_id` is sent as the `kid` header, for an IdP which registers a public key (a JWKS) instead of a certificate.
- `signing_alg` is `RS256` (default) or `PS256` for an RSA key. An EC key signs with the algorithm of its curve (`ES256`, `ES384`, `ES512`).
- A new assertion is signed for every token request: `iss` and `sub` are the client id, `aud` is the token endpoint, it has a unique `jti` and expires after five minutes.

**`client_assertion`.** The assertion is a token issued by another party, which the IdP is configured to trust for the app: workload identity federation. OpenRun then holds no long-lived credential at all. The token is read from a file for every token request, since its issuer rotates it:

```toml {filename="openrun.toml"}
[auth.oidc_entra]
key = "CLIENT_ID"
discovery_url = "https://login.microsoftonline.com/TENANT_ID/v2.0/.well-known/openid-configuration"
client_auth = "client_assertion"
client_assertion_file = "/var/run/secrets/azure/tokens/azure-identity-token"
```

For Entra, add a federated identity credential to the app registration which names the issuer and subject of the token. On Kubernetes this is a projected service account token, with the audience Entra expects (`api://AzureADTokenExchange` by default). OpenRun sends the file contents as they are, so the issuer, audience and lifetime are those of the token. A file which does not hold a JWT (three base64url segments, with a JSON header and payload) is not sent.

Notes for both:

- `secret` must not be set, and the options are for `oidc` providers only.
- The file paths must be absolute. `private_key_file`, `certificate_file` and `client_assertion_file` can be set in the static `openrun.toml` only, not through a dynamic config update: an entry which sets one is refused. The provider can otherwise be managed dynamically as before when it uses a client secret.
- The token request carries `client_id`, `client_assertion` and `client_assertion_type`, and no `client_secret` or `Authorization` header.

## Shared sign-in relay

Several OpenRun servers can share one identity provider app which lists a single redirect URI, by putting a relay in front of them. The relay is a small service, not part of OpenRun, which receives the redirect from the identity provider and forwards the browser to the server which started the login. Two optional keys on an `[auth.<name>]` entry support this. They apply to all the OAuth provider types, not only `oidc`, and are not available for `[saml.<name>]` entries.

```toml {filename="openrun.toml"}
[auth.oidc_acme]
key = "0oavknabcd"
secret = "nBTsFRY9BUZabcd"
discovery_url = "https://acme.okta.com/.well-known/openid-configuration"
idp_redirect_url = "https://login.example.com/callback"
state_prefix = "prod.oidc_acme."
```

- `idp_redirect_url` is sent to the identity provider as the redirect URI, in place of the provider's callback URL, and it is the URL to register in the identity provider app. It is an `https` URL (`http` is accepted for a loopback host), without a query, fragment or credentials, and is sent exactly as written. OpenRun does not serve its host and does not request a certificate for it.
- `state_prefix` is put in front of the `state` parameter of the provider's logins, so that the relay can tell which server and provider a callback is for. It can contain letters, digits, `.`, `_` and `-`, must end with `.` and can be up to 64 characters long. The rest of the state never contains a `.`, so the prefix is everything up to and including the last `.`.

The login step and the callback are still served by OpenRun, on the entry's `callback_url` or `security.callback_url` (see [Callback Url]({{< ref "docs/configuration/authentication/#callback-url" >}})). The relay has to redirect the browser to `<CALLBACK_URL>/_openrun/auth/<PROVIDER_ENTRY_NAME>/callback` with the query string it received unchanged, including the `state` with its prefix and an `error` response of the identity provider.

The prefix is a routing key, it is not a secret and adds no protection. A callback whose state does not start with the entry's prefix is refused like an unknown state, and all the other checks of the login are unchanged. Notes for running a relay:

- The relay must forward to a fixed list of servers only, selected by the prefix. A relay which redirects to a host taken from the request can send authorization codes to another site.
- Servers which share an identity provider app share its client secret. A less trusted server, such as a non-production one, then holds the same secret as the production server.
- A login that is in progress when either key changes fails and has to be started again.

Entries without the keys are not affected.
