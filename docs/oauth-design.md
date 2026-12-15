# OAuth design (design only; no OAuth runtime code)

Status: the self-hosted subset is implemented in milestone 4 (see README, "OAuth profiles"): `auth create --auth oauth`, pre-registered client, exact loopback redirect, PKCE S256 + state, issuer == resource origin, opt-in refresh (`--offline-access`, see README "Refresh"), no revocation/DCR, loopback-mock tested only. Everything else below remains a proposal; live OAuth is unverified. Deviations from the proposal: the mode is chosen at `auth create` (no global `--auth`), the keyring account for tokens is `v2|oauth|origin|profile` as proposed plus `v2|oauth-client|origin|profile` for a client secret, and the refresh token is stored only with the explicit `--offline-access` opt-in, under `v2|oauth-refresh|origin|profile`, with issuer and client id recorded in the blob. Refresh is attempted before a request (never as a replay after a 401).

## Evidence base

Research date 2026-12-13. Only public sources and unauthenticated public metadata GETs were used. No credentials, no Alex or test documents, no client registration, no token request, and no write to any server.

| Pin | Value |
| --- | --- |
| grist-core | `a6ebc49809b5348219b832089080ac167a2b521c` (main, 2026-12-11), release v1.7.23 was latest |
| OpenAPI spec | `37cec9a3d1b0e0cc6af78e068663234eb4f6a1e7` (vendored in `spec/`) |
| Docs pages | https://support.getgrist.com/oauth-apps/ and https://support.getgrist.com/mcp/ (unversioned, fetched 2026-12-13) |
| Live metadata | `GET https://login.getgrist.com/.well-known/oauth-authorization-server`, `GET https://docs.getgrist.com/.well-known/oauth-protected-resource`, `GET https://login.getgrist.com/.well-known/openid-configuration` (unversioned, fetched 2026-12-13) |

Evidence links (grist-core paths are at the pinned SHA):
- [E1] https://github.com/gristlabs/grist-core/blob/a6ebc49809b5348219b832089080ac167a2b521c/app/server/lib/Authorizer.ts#L308-L320 (OAuth bearer branch in `resolveIdentity`)
- [E2] https://github.com/gristlabs/grist-core/blob/a6ebc49809b5348219b832089080ac167a2b521c/app/server/lib/ICreate.ts#L305-L307 (`createOAuthValidator` returns `undefined` in core)
- [E3] https://github.com/gristlabs/grist-core/blob/a6ebc49809b5348219b832089080ac167a2b521c/app/server/lib/IOAuthValidator.ts and `AuthCredential.ts` (validator and restricted-credential interfaces)
- [E4] https://github.com/gristlabs/grist-core/blob/a6ebc49809b5348219b832089080ac167a2b521c/stubs/app/client/ui/OAuthApps.ts (OAuth apps UI is a stub that re-exports no-op `*Core` classes)
- [E5] https://github.com/gristlabs/grist-core/blob/a6ebc49809b5348219b832089080ac167a2b521c/README.md (feature list: "OAuth apps" is in the full edition, not `grist-core`; env vars `GRIST_ENABLE_OIDC_SERVER`, `GRIST_ENABLE_OIDC_DCR`, `GRIST_OIDC_DCR_RATE_LIMIT`, `GRIST_OIDC_CIMD_ALLOWED_HOSTS`, `GRIST_ACTIVATION*`)
- [E6] https://github.com/gristlabs/grist-core/blob/a6ebc49809b5348219b832089080ac167a2b521c/documentation/database.md (`oauth_clients`, `oauth_grants` tables; provider is `oidc-provider`, DCR clients have no owner org)
- [E7] https://github.com/gristlabs/grist-core/blob/a6ebc49809b5348219b832089080ac167a2b521c/app/gen-server/entity/OAuthGrant.ts (refresh token TTL 60 days)
- [E8] https://github.com/gristlabs/grist-help/blob/37cec9a3d1b0e0cc6af78e068663234eb4f6a1e7/api/grist.yml (`components.securitySchemes.OAuth2`, line 3140; mirrored in `spec/grist.yml`)
- [E9] https://support.getgrist.com/oauth-apps/ (availability, scopes, endpoints, tokens, constraints, flow example)
- [E10] https://support.getgrist.com/mcp/ (self-hosted setup, CIMD)
- [E11] the three live metadata URLs above

## Confirmed facts

Editions and setup
- **grist-core alone cannot accept OAuth tokens.** The Bearer validator hook exists [E1] but core's factory returns `undefined` [E2] and the apps UI is a stub [E4]. Core README lists OAuth apps as not in core [E5]. Result: with a plain core install, `--auth oauth` has no server side.
- **Self-hosted full edition** has OAuth apps [E9 "Availability"] [E5]. Needs the full edition activation (`GRIST_ACTIVATION`, `GRIST_ACTIVATION_FILE` or Admin Panel) and `GRIST_ENABLE_OIDC_SERVER=true` (default false) [E5] [E10]. Server is the instance itself; discovery is `https://<host>/.well-known/oauth-authorization-server` [E9].
- **Hosted getgrist.com** exposes OAuth now: issuer `https://login.getgrist.com/` [E9] [E11].
- DCR (`POST /oidc/reg`, RFC 7591) is opt-in with `GRIST_ENABLE_OIDC_DCR=true` [E5]; CIMD client IDs need `GRIST_OIDC_CIMD_ALLOWED_HOSTS` non-empty [E5] [E10].

Audience, scopes, endpoints
- **Audience / resource:** tokens are opaque, prefix `grist_at_` (access) and `grist_rt_` (refresh) [E9] [E8]. Resource indicators (RFC 8707) are not used; clients request scopes only; per-document selection happens on the consent screen and is enforced server-side (403 outside the grant) [E9]. Protected-resource metadata on hosted: `resource: https://docs.getgrist.com`, `authorization_servers: ["https://login.getgrist.com/"]` [E11].
- **Scopes** (docs [E9]): `doc:read`, `doc:write`, `doc.schema:write`, `doc:download`, `doc:webhooks`, `user.profile:read`, `offline_access` (needs `prompt=consent`). Live metadata also lists `doc.users:read` [E11], which the docs page does not describe.
- **Read-only endpoint map** [E9]: `GET /api/docs/{docId}/tables`, `.../tables/{tableId}/columns*`, `.../records*`, `.../attachments*`, `.../download/*` need `doc:read`; `GET /api/docs/{docId}/download` needs `doc:download`; `GET /api/orgs`, `/api/orgs/{orgId}/workspaces` accept any `doc*` scope; `GET /api/profile/user` needs `user.profile:read`. Endpoints not listed are not available to OAuth tokens [E9]. Access rules still apply on top of scopes [E9].
- **Metadata endpoints (hosted)** [E11]: `authorization_endpoint` `https://login.getgrist.com/oidc/auth`, `token_endpoint` `.../oidc/token`, `revocation_endpoint` `.../oidc/token/revocation`, `registration_endpoint` `.../oidc/reg`, `jwks_uri`, `code_challenge_methods_supported: ["S256"]`, `grant_types_supported` includes `authorization_code` and `refresh_token`, `authorization_response_iss_parameter_supported: true`. The same authorization-server document is served at `https://docs.getgrist.com/.well-known/oauth-authorization-server` and points at `login.getgrist.com`. **The authorization server origin differs from the REST origin on hosted.**
- **PKCE:** required for every client; S256 [E9] [E11].
- **Redirect URIs:** registered exactly; `https://` required, `http://` allowed for the `localhost` domain [E9]. Whether `127.0.0.1`/`[::1]` or RFC 8252 any-port matching is accepted is not documented (see Unknowns).
- **Refresh:** access TTL 1 h, refresh TTL 60 days, refresh token rotated when used past a fraction of its lifetime, replace the stored token when a response carries a new `refresh_token`; grant persists until revoked [E9] [E7].
- **Revocation:** RFC 7009, accepts access or refresh token [E9]; users can also revoke on their Authorized apps page, which invalidates all tokens of the grant [E9].
- **Spec:** the pinned OpenAPI declares an `OAuth2` security scheme next to `ApiKey`, same `Authorization: Bearer` header [E8].

## Unknowns (do not assume)

1. **Public client registration.** Docs say only confidential clients are supported, every app has a client secret, and `token_endpoint_auth_method=none` is unsupported [E9]. Live metadata nonetheless lists `none` among `token_endpoint_auth_methods_supported` and advertises `registration_endpoint` [E11]. The two conflict. Whether a DCR registration with `token_endpoint_auth_method=none` and loopback redirect succeeds on hosted or on a given self-hosted server is **unverified** (testing it would create a server-side client, so it was not attempted). Confidential-client use also means a CLI would have to store a client secret, which a distributed binary cannot keep secret.
2. **Loopback redirect details:** `localhost` allowed [E9]; IP literals and ephemeral ports unknown.
3. **Revocation path mismatch:** docs say `POST /oidc/revocation` [E9]; metadata says `/oidc/token/revocation` [E11]. Metadata is the source of truth for the CLI; the discrepancy is unexplained.
4. **Team sites on hosted** (`<org>.getgrist.com`): protected-resource metadata was only checked for `docs.getgrist.com`. Whether tokens work and metadata is served for team-site origins is unconfirmed. The MCP page says one URL covers every site for MCP [E10], which does not settle REST.
5. **Which self-hosted versions/activations ship the server**, the exact edition gate for a given activation key, and whether `/.well-known/oauth-protected-resource` exists on self-hosted: unconfirmed (server code is not in core [E2] [E4]).
6. **`doc.users:read`** semantics and endpoints: scope listed in metadata only [E11].
7. **Refresh-token rotation exact threshold**, reuse detection, and error codes on a revoked grant: not documented.
8. **Whether the OpenAPI `OAuth2` scheme's per-operation scope lists match the server's curated endpoint table** [E8] vs [E9]: not compared.

## Proposed CLI design (for the next milestone)

### Selection
- New explicit flag `--auth oauth|api-key` (env `GRIST_AUTH`; flag wins). Stored per profile as `auth: "api-key" | "oauth"` in `profiles.json` (no secrets).
- **Default stays `api-key`** for every existing and newly created profile. A profile with no `auth` field is `api-key`. OAuth is never inferred from server metadata or silently attempted, and there is no automatic fallback between methods in either direction (a failed OAuth call does not try the API key, and vice versa).
- `auth create NAME --base-url ORIGIN [--auth oauth|api-key]`, `auth login`, `status`, `logout`, `list` act on the selected method. A profile has one method at a time; switching method is an explicit `auth login --auth ...`, which does not delete the other method's secret unless `logout` is run for it.
- The API-key code path and its tests are untouched; OAuth is added behind the new variant.

### Flow
1. Discover: `GET <origin>/.well-known/oauth-authorization-server` (fail fast if non-200, non-JSON, or `S256` missing). Record `issuer`, `authorization_endpoint`, `token_endpoint`, `revocation_endpoint` from metadata; never hardcode paths.
2. Client: first release uses a pre-registered client the user supplies (`--client-id`, optional client secret via hidden prompt or stdin, never argv/env), because public registration is unproven (Unknown 1). Add DCR (`registration_endpoint`, `token_endpoint_auth_method=none`) only after a separately authorized test on a disposable server confirms it.
3. Authorize: PKCE S256, random `state`, `prompt=consent` plus `offline_access` when refresh is requested, bind a loopback listener on `127.0.0.1` with an ephemeral port (fallback to a fixed registered `http://localhost:PORT/...` if Unknown 2 requires it), single-use callback, short timeout, verify `state` and the `iss` response parameter equals the discovered issuer, then exchange the code. Request the minimum scopes (default `doc:read`; write scopes only by explicit `--scope`).
4. Refresh: before a request when the access token is within ~60 s of expiry, or once after a 401; persist the rotated refresh token atomically (write new, then drop old); if refresh fails with `invalid_grant`, mark the profile `missing` and tell the user to `auth login`.
5. Revoke: `auth logout` calls the discovered `revocation_endpoint` for the refresh token, then deletes local secrets even if the network call fails (report it).

### Isolation (extends milestone 3 binding)
- Keyring account for OAuth secrets: `v2|oauth|<resource-origin>|<profile>` (resource origin = normalized profile origin, the same value used for the API-key `v2|origin|profile` binding). API-key and OAuth entries are different accounts and can never be read as one another.
- The stored blob also records `issuer` and token endpoint; on use, re-discover or compare and refuse if the issuer changed from the one at login (edited origin metadata cannot redirect a stored refresh token to another issuer).
- Bearer tokens (access or refresh) are sent only to: the resource origin for REST requests, and the recorded issuer's token/revocation endpoints for refresh/revoke. Never to any other origin. On hosted, the issuer origin (`login.getgrist.com`) differs from the REST origin (`docs.getgrist.com`); each secret goes only to its own role's endpoint.
- No cross-origin bearer forwarding: the existing same-origin redirect rule applies to REST calls; redirects on discovery/token calls are refused entirely. Discovered endpoints must be https (loopback http only for loopback origins) and are validated before any secret is attached.
- Profiles with the same name under different config dirs or origins never share secrets (same rule and regression tests as milestone 3, repeated for the OAuth account naming).
- Redaction: access, refresh, client secret, authorization code, PKCE verifier and `state` are scrubbed from errors and logs, extending the `grist_at_`/`grist_rt_` prefixes to the redactor.
- No plaintext fallback, as for API keys.

### Proving a read-only REST call later
After the next milestone is implemented, with a user-created disposable doc (not Alex, not test fixtures, authorization by the user):
1. Register or supply a client limited to `doc:read` scope with a loopback redirect URI.
2. `grist --profile P --auth oauth auth login --scope doc:read`.
3. `grist --profile P --auth oauth api call listTables --doc DOC` (`GET /api/docs/{docId}/tables`, needs `doc:read` [E9]) and `... api call listRecords --doc DOC -p tableId=T`; expect 200 and the same JSON shape as the API-key run the coordinator already verified.
4. Negative checks: a write (`addRecords`) must return 403 or 401 with only `doc:read`; a doc outside the grant selection must return 403; after `auth logout` the token must be rejected (401) by the server.
5. Record server version, edition and the observed metadata in the PR.
Also add loopback mock tests (discovery, PKCE, state/iss mismatch, refresh rotation, revocation, cross-origin endpoint refusal, issuer-change refusal) before any live run.

## Non-goals for this PR
No OAuth code, no new dependency, no change to `--profile`, API-key storage, or request execution. This document is the only change.
