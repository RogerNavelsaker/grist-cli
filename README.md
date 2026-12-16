# grist-cli
Rust CLI for Grist REST APIs with OAuth and API-key profiles

## Status: milestone 4 (API-key profiles plus opt-in OAuth profiles)

OAuth is implemented for a narrow case (below); evidence, unknowns and the wider design are in [docs/oauth-design.md](docs/oauth-design.md).

- `grist api list` / `grist api describe <id>`: embedded registry of the 120 operations in the pinned official Grist OpenAPI spec (`spec/`, revision and CC BY-SA 4.0 attribution in `spec/README.md`). IDs are the spec's `operationId`s.
- `grist --profile NAME [--doc ID] api call <id> [-p NAME=VALUE]... [-q NAME=VALUE]... [-H 'Name: v']... [--json JSON|@file|-] [-F NAME=VALUE|NAME=@file[;type=MIME][;filename=NAME]]... [-o FILE]` executes any registry operation.
- `grist --profile NAME request METHOD /api/... [same options]` sends an arbitrary same-origin request (methods GET, POST, PUT, PATCH, DELETE, HEAD). Path must start with `/api`; an embedded `?query` passes through verbatim, `-q` pairs are appended encoded. `--doc` is rejected here (put the id in the path).
- `Authorization`/`Cookie` cannot be set with `-H`.

### Profiles and credentials (API key only)
A profile is a name, a bare origin (https, or http on loopback only) and an optional default doc, stored in `$GRIST_CONFIG_DIR` or `$XDG_CONFIG_HOME/grist-cli` or `~/.config/grist-cli` as `profiles.json` (mode 0600, **no secrets**). The API key lives only in the OS credential store (Secret Service / Keychain / Credential Manager, service `grist-cli`, user `profile:NAME`). There is **no plaintext fallback**: if the store is unavailable, commands fail (exit 5) and nothing is written.

- `grist auth create NAME --base-url ORIGIN [--default-doc ID]`: new profile; key read with echo off on a terminal, or the first stdin line when piped. Keys are never accepted as arguments or environment variables (`GRIST_API_KEY`/`GRIST_BASE_URL` are no longer read).
- `grist --profile NAME auth login`: replace the key. `auth logout`: delete the key, keep the profile. `auth list [--json]`, `auth status`: show origin, default doc and key state (`stored`/`missing`/`unavailable`); no network, never print keys. `status` exits 1 when the key is missing.
- Profile selection is explicit: `--profile NAME` or `GRIST_PROFILE`. Multiple profiles (several accounts, several origins, even the same origin) coexist; each request uses only its own profile's key and origin. There is no `--base-url` override, so a key cannot be pointed elsewhere.
- Doc routing: `api call` fills the `docId` path parameter from `--doc`, else the profile default doc, else errors; `--path docId=...` also works but not together with `--doc`. Other path params are never defaulted.
- Confinement: the key is attached only to requests on the profile origin (https or loopback http); redirects to another origin are refused before any request is sent there. Server error bodies and transport errors are scrubbed of the key (`[REDACTED]`); successful response bodies are passed through unmodified.
- Exit codes: 2 usage, 3 transport/redirect, 4 HTTP error status, 5 profile/credential-store/config problem.
- Not covered by automated tests: the real OS credential store backend (`OsStore`) and the hidden-prompt path; tests use an in-memory mock store and piped stdin. Live Grist behaviour is unverified.

### OAuth profiles (explicit, opt-in; loopback-mock tested only)
API-key mode is the default and unchanged. OAuth is a per-profile mode chosen at creation with `--auth oauth`; it is never inferred, never falls back to an API key, and an API-key profile never reads OAuth credentials.

- `grist auth create NAME --base-url ORIGIN --auth oauth --client-id ID --redirect-uri http://127.0.0.1:PORT/PATH [--scope S]... [--client-secret-stdin] [--offline-access] [--default-doc ID]`: records a **manually preconfigured** client. The redirect must be an exact loopback URL (`127.0.0.1`, `[::1]` or `localhost`, explicit port); register the same URI at the server. Default scope `doc:read`; `offline_access` is refused in `--scope` and is requested only by the explicit `--offline-access` opt-in (see "Refresh"). A client secret (confidential client) is read from the first stdin line or a hidden prompt and kept in the OS credential store, never in `profiles.json`.
- `grist --profile NAME auth login [--timeout-secs N]`: discovers `<origin>/.well-known/oauth-authorization-server`, prints the authorization URL (stderr; no browser is launched), listens on the exact redirect address for one callback (default wait 120 s, max 600 s), checks `state` and `iss`, exchanges the code with PKCE S256 and stores the access token. On success the browser gets a static local confirmation page (no script, no external resources, no secrets) saying the tab can be closed; it does not try to close itself, since browsers refuse that for tabs the user opened by hand. The page is sent only after the tokens are stored. On any failure (denied, `state`/`iss` mismatch, exchange or storage error) the browser gets a fixed failure page with no success text, no script and none of the callback parameters. Callback requests for other paths or Host headers are ignored; a `state` mismatch or an `error` aborts.
- Trust: issuer must equal the profile origin (a trailing `/` is tolerated); metadata must advertise `S256`; `authorization_endpoint` and `token_endpoint` must be on that origin; discovery and token requests never follow redirects. The token is sent only to the profile origin (same redirect rule as API keys), and a stored token whose recorded issuer differs is refused.
- Storage: token under keyring account `v2|oauth|ORIGIN|PROFILE`, client secret under `v2|oauth-client|ORIGIN|PROFILE`, API keys unchanged under `v2|ORIGIN|PROFILE`. Tokens, codes, verifiers and client secrets are never printed or written to files; server error text is reduced to a short sanitized error code.
- `auth status`/`list` show `key:stored|expired|missing|unavailable` for OAuth profiles (an expired access token with a stored refresh token counts as `stored`). `auth logout` deletes the access and refresh tokens locally (`--purge` also the client secret).
- **Not implemented (follow-up):** dynamic client registration, public-client registration (a login without a secret sends `token_endpoint_auth_method=none`; whether a given server accepts that is unverified), server-side revocation (logout is local only; the token expires on its own), hosted `getgrist.com` (issuer `login.getgrist.com` differs from the REST origin, so it is refused), automatic browser launch, `--auth` as a global override or switching a profile's mode. Live OAuth refresh against a real Grist server is **not verified**; tests use loopback mocks.

#### Refresh (`--offline-access`, opt-in)
- Opt-in is per profile at creation: `auth create ... --offline-access`. Login then requests `scope=<configured scopes> offline_access` with `prompt=consent` (the provider requires explicit consent for a refresh token); no other scope is added and a refresh request sends no `scope`, so it can never widen the grant. Without the flag nothing extra is requested and a refresh token the server sends anyway is dropped.
- The refresh token lives only in the OS credential store, account `v2|oauth-refresh|ORIGIN|PROFILE` (bound to origin and profile), as a JSON blob that also records issuer and client id. It is sent only if both still equal the profile's origin and client id, and only to the token endpoint found by discovery on that origin. A login that returns no refresh token deletes any old one.
- Before each REST call and each MCP frame the access token is renewed when it has < 60 s left. Renewals are serialized per origin+profile with an exclusive lock file (`oauth-<hash>.lock` in the config dir, no secrets); a process that waited re-reads the keyring and uses the winner's token. If the lock is not obtained within 30 s the call fails with a retry message. A rotated refresh token is saved before the new access token; if saving it fails the call fails and asks for `auth login`.
- Failures: `invalid_grant` deletes the local access and refresh tokens and fails with exit 5 (`auth login` required). A transient failure (network, 5xx) keeps all tokens; a still-valid access token is used, an expired one fails. No refresh token stored and token expired: fails with `auth login`.
- A request is never replayed: refresh happens only before a request is sent, and a 401 afterwards is reported, not retried (so a mutating request is sent at most once). The long-running `mcp` bridge asks for the token per frame, so it keeps working across expiry; `mcp` startup fails fast if the refresh is rejected.
- Not implemented: server-side revocation of the refresh token on logout (local deletion only); refresh against an issuer different from the resource origin.

#### Account selection during consent (observation, not changed here)
Grist's OAuth consent/account step is Grist's own, separate from the identity provider (e.g. Authelia) login. Public grist-core shows "Add account" belongs to Grist's multi-account session model (`AccountWidget.ts`, `errorPages.ts` link to `getLoginUrl()`): being signed in at Authelia does not by itself put a user into the Grist session, so a user may have to press Add account once (which then redirects through the already-signed-in IdP) before Authorize. The consent screen itself is not in public grist-core and the deployed version was not inspected, so this is a hypothesis, not confirmed. Nothing in the CLI can fix it: the client only sends standard authorization parameters, and adding `prompt` values such as `select_account` would add interaction, not remove it. No change to auth routing or deployment was made.

### MCP bridge (`grist mcp`, OAuth profiles only; loopback-mock tested only)
`grist --profile NAME [--doc ID | --site] mcp` bridges stdio to a Streamable HTTP MCP endpoint, so an MCP client can spawn it as a stdio server.
- Scope: `--doc ID` (or the profile default doc) targets `ORIGIN/api/docs/ID/mcp`; `--site` targets `ORIGIN/api/mcp`. `--site` and `--doc` are mutually exclusive, and a profile with no default doc must pass one of them. There is no silent fallback between the two. **Unverified:** the public Grist MCP page documents only `/api/mcp` (document selection happens on the consent screen); the per-document URL is an assumption isolated in `mcp_endpoint` in `src/cli.rs`.
- Auth: reuses the profile's OAuth token from the OS credential store, renewed per frame when the profile opted in to refresh (see Refresh). API-key profiles are refused (the key is never sent), there is no API-key fallback, redirects are never followed (the bearer cannot leave the profile origin), plain http only for loopback, and an expired token without a usable refresh token is refused locally.
- Protocol: one JSON-RPC message per stdin line, POSTed with `Accept: application/json, text/event-stream`. Handles `202` (notifications/responses), JSON and SSE (multi-line `data`, comments, keep-alive) replies, `Mcp-Session-Id` from `initialize`, `MCP-Protocol-Version` afterwards, and `DELETE` of the session at stdin EOF. Batches are forwarded as-is.
- Streams: stdout carries only JSON-RPC frames, one per line; diagnostics go to stderr; tokens are never printed. Transport/HTTP failures become JSON-RPC error frames for requests that had an id. HTTP 401 emits an error frame, then exits 5 (run `auth login`); a failed token renewal mid-session emits a `login required` error frame for that request.
- The bridge only forwards what the client sends; it never invokes tools itself.
- **Limits:** requests are forwarded sequentially; no standalone GET stream for server-initiated messages; no SSE resumption (`Last-Event-ID`); live MCP refresh not verified.

### Serialization
- Path params: each value percent-encoded (all but `A-Za-z0-9-._~`, so `/` becomes `%2F`); empty, `.` and `..` rejected. Unknown or missing path params are errors.
- Query: names and values percent-encoded (space is `%20`); unknown names and missing required ones are errors for `api call`.
- Body: `--json` is validated as JSON and sent verbatim as `application/json`; `-F` builds RFC 7578 `multipart/form-data` (binary-safe, deterministic collision-free boundary). Body kind must be one the operation declares; required bodies must be present.
- Responses: body bytes are written unmodified to stdout or `-o FILE`; non-text responses are refused on a terminal stdout.
- Exit codes: 0 success, 2 usage/validation, 3 transport/redirect/output failure, 4 HTTP status outside 2xx (status and body on stderr).
- Redirects: followed only to the same origin, max 5 (307/308 replay method and body; 303, and 301/302 for non-GET/HEAD, become GET without body). Cross-origin redirects are refused before any request is made.

### Coverage vs live availability
- **Executed in tests:** all 120 registry operations are driven end-to-end against a loopback mock (`tests/execute.rs`), asserting method, encoded path, query, headers, body content type and body bytes. Redirect, error and exit-code behavior is tested via the library and the real binary (`tests/cli.rs`).
- **Not verified against any real Grist server.** The mock proves request shape matches the pinned spec, not that a given deployment accepts it. Availability differs by deployment and plan (e.g. SaaS vs self-hosted version, enterprise-only endpoints, scopes), and the spec itself can lag the server. No live credentials were used.

### Unsupported OpenAPI semantics (by design for now)
- Schema validation of request bodies, parameter types/enums/formats, and responses: the server is the validator; only JSON well-formedness is checked locally.
- Multipart field names/shape are not checked against the operation's schema (e.g. `upload`, `documentName`); per-part encodings are not modelled.
- `array`/`object` parameter styles (`style`, `explode`): the pinned spec only uses scalar parameters, so none are implemented.
- Header parameters (`X-Sort`, `X-Limit`) are passed as given; `-H` is limited to declared headers, `Accept` and `X-*`.
- Security: scheme alternatives (`ApiKey` / `OAuth2` scopes) are not evaluated or enforced; see profile notes above; OAuth scopes are not evaluated client-side.
- Servers: spec URL `https://{gristhost}/api` has a variable (`subdomain`) that does not match the template; it is ignored in favour of the profile origin.
- One operation (`POST /docs/{docId}/states/remove`) declares no responses; it is executed like any other and the result is returned unvalidated.
- Responses are not content-negotiated or decoded beyond HTTP transfer/content encoding; no streaming (bodies are buffered in memory).
- `application/json` and `multipart/form-data` are the only request media types in the spec; others would be rejected.

### Development
- Enter the toolchain shell (Rust, fmt, clippy, git, jq, ripgrep from pinned nixpkgs-multiverse): `devenv shell` (or `direnv allow`).
- Registry is generated: `python3 -I tools/gen_registry.py` (needs PyYAML); CI checks it is current and that `cargo test --locked` finds exactly one registry entry per spec method/path.
- Gates: `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked`, `cargo llvm-cov --locked --fail-under-lines 90`.
