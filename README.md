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

### MCP relay (`grist mcp serve`, OAuth profiles only; loopback-mock tested only)
One grist-cli process holds the single Grist credential and serves **several agents over the network**. It does not re-implement Grist operations: it forwards JSON-RPC to Grist's own MCP endpoint (`ORIGIN/api/mcp`, or `--doc`) and filters/authorizes. The stdio bridge (`grist mcp`) is unchanged.

```
agent --Bearer <client token>--> grist mcp serve --Bearer <Grist OAuth token>--> Grist /api/mcp
```

```sh
grist mcp token create claude-code --tools read --expires 30d   # prints the token ONCE
grist mcp token list | revoke NAME
grist --profile work mcp --site serve --listen 127.0.0.1:8788 [--allow-write] \
      [--tls-cert F --tls-key F | --insecure-allow-plaintext] [--max-clients 32] \
      [--allow-origin https://app.example ...] [--allow-host relay.example ...] \
      [--budget-hour 600 --budget-day 5000 --budget-month 0] [--audit-log FILE]
grist --robot-mode --profile ci mcp --site serve ...             # env + state-file credentials; stdout = one startup JSON line
```

**Spec and upstream facts** (checked 2026-12-16): the latest MCP revision (2026-07-28) removed protocol sessions, the GET stream and `initialize`; Streamable HTTP is POST-only with `MCP-Protocol-Version`/`Mcp-Method` headers. Grist's MCP behavior is not documented per revision, so the relay supports both styles: legacy clients (`initialize`, `Mcp-Session-Id`, optional GET stream) get full session mapping; requests with `MCP-Protocol-Version >= 2026-07-28` and no session id are forwarded statelessly (such a client should call `tools/list` first, because an unknown tool is treated as a write tool). **API-key profiles are refused**: Grist's MCP page says clients may authenticate with an API key "in an Authorization header" but gives no scheme and the key was not verified live, so only OAuth bearers are used (unverified; revisit once an API-key profile is tested against `/api/mcp`).

**Sessions.** One upstream session per client session (not pooled): the relay mints its own random `Mcp-Session-Id`, bound to the token that created it (another client's id behaves like an unknown one, 404). The upstream session id, `Set-Cookie`, `Location`, `WWW-Authenticate` and all other upstream headers are never forwarded; only `Content-Type` is. Idle sessions are closed after `--session-idle-secs` (upstream `DELETE` is sent); at most 16 sessions per client. The client `Authorization` header is never sent upstream; the Grist bearer is also scrubbed from every relayed frame (`[REDACTED]`).

**Filtering.** Per client token: `--tools read` (only `readOnlyHint: true`), `all`, or an explicit tool-name list. `tools/list` replies are filtered, and `tools/call` for a filtered tool is answered locally with JSON-RPC error `-32004` and never reaches Grist. Unannotated or unknown tools count as write tools. **Write tools need both** `--allow-write` on the server and a token grant that covers them (`all` or a name list); default is read-only. Only these client methods are accepted: `initialize ping tools/list tools/call resources/list resources/templates/list resources/read prompts/list prompts/get completion/complete` plus notifications and responses; JSON-RPC batches are refused. Grist's own permissions still apply: the relay acts as the credential's account, so a token can never do more than that account may.

**Quota.** Grist has a monthly API limit ("Exceeded monthly API limit for this site"). Every upstream HTTP request (initialize, catalog fetch, calls) is charged to a shared budget with hour/day/30-day windows (`--budget-*`, `0` = unlimited; defaults 600/5000/unlimited: set `--budget-month` to your plan). Each known client (active tokens) is guaranteed `limit/clients` per window; the rest is first come. A 429, or Grist's quota text (in an HTTP error or in a tool result), blocks all upstream traffic locally (`Retry-After` or 1 h for the monthly text, 60 s for a bare 429). Clients see HTTP 429 plus JSON-RPC error `-32029` with `data.scope` (`hour|day|month|upstream-quota|upstream-429`) and `retryAfterSeconds`. Other errors: `-32001` credential unavailable/rejected (operator must `auth login`), `-32002` upstream error, `-32003` upstream timeout. `GET /healthz` is `{"status":"ok"}` without a token; with a client token it adds counters, session count and budget usage (no secrets).

**Network security.** Binds loopback by default; a non-loopback bind refuses to start without TLS (`--tls-cert/--tls-key`, key must be 0600) unless `--insecure-allow-plaintext` (loud warning). Every request needs `Authorization: Bearer <token>` (query-string tokens are rejected with 400). Tokens are 256-bit random, only the SHA-256 is stored in `mcp-tokens.json` (0600, next to `profiles.json`, or `--token-file`), compared in constant time, can expire (`--expires`) or be revoked live, and carry `last_used`. `Host` must match the listen address, loopback names or `--allow-host`; a present `Origin` must be in `--allow-origin` (403 otherwise; requests without `Origin` are accepted) which blocks DNS rebinding. Limits: body `--max-body` (4 MiB), 15 s request read, 16 KiB headers, `--max-clients` connections (503 above), one request per connection, SIGINT/SIGTERM drain in-flight requests (10 s), close upstream sessions and flush `last_used`. Audit: JSON lines on stderr (and `--audit-log`, 0600) with `event`, `client`, `tool`, status, duration; never bodies or tokens.

#### Deployment recipes
- **Loopback + SSH** (single machine pair, no TLS needed): `grist --profile work mcp --site serve` on the server, then on the agent host `ssh -N -L 8788:127.0.0.1:8788 server`; agents use `http://127.0.0.1:8788/mcp`.
- **Tailscale**: `tailscale cert host.tailnet.ts.net` then `grist ... serve --listen 100.x.y.z:8788 --tls-cert host.crt --tls-key host.key --allow-host host.tailnet.ts.net` (restrict with Tailscale ACLs; the token is still required). Or keep loopback and `tailscale serve --https=8788 127.0.0.1:8788` plus `--allow-host host.tailnet.ts.net`.
- **Reverse proxy** (nginx/Caddy terminates TLS): relay on `127.0.0.1:8788`, `--allow-host mcp.example.com`; proxy to it with `proxy_buffering off` (SSE; the relay sends `X-Accel-Buffering: no`), `proxy_read_timeout` above `--upstream-timeout-secs`, and pass `Authorization`, `Mcp-Session-Id`, `MCP-Protocol-Version` unchanged. Add `--allow-origin` only for browser-based clients.

#### Agent configuration
```sh
claude mcp add --transport http grist http://127.0.0.1:8788/mcp --header "Authorization: Bearer $GRIST_RELAY_TOKEN"
```
```json
{"mcpServers": {"grist": {"type": "http", "url": "https://mcp.example.com/mcp",
  "headers": {"Authorization": "Bearer ${GRIST_RELAY_TOKEN}"}}}}
```
Clients that only speak stdio can use `npx mcp-remote http://127.0.0.1:8788/mcp --header "Authorization: Bearer $GRIST_RELAY_TOKEN"`.

**Relay limits:** one request per connection (no keep-alive); no batches; no SSE resumption beyond forwarding `Last-Event-ID` on GET; the `--doc` endpoint path is unverified (see above); live behavior against real Grist was not exercised beyond what is recorded in the PR.

### Robot mode (`--robot-mode`)
Explicit opt-in, global flag; no environment variable turns it on. Without it nothing changes and the namespaced variables below are **never read**. With it the two credential worlds never mix: robot mode never reads or writes the OS keyring, and normal mode never reads env credentials. Intended for cron, CI and sync jobs.

- **Output:** every invocation prints one JSON document on stdout (the one exception is listen-mode `auth login`, below). Success: `{"ok":true,"data":...,"meta":{"operation","http_status","content_type","rate_limit","pagination"}}`. Failure: `{"ok":false,"error":{"kind","message","http_status","exit_code","retryable","hint"}}` with `kind` one of `usage|auth|scope|not_found|rate_limit|server|transport|config`. Exit codes are unchanged (2 usage, 3 transport, 4 HTTP status, 5 config/credentials). HTTP 401 -> `auth`, 403 -> `scope`, 404 -> `not_found`, 429 -> `rate_limit` (retryable), 5xx -> `server` (retryable), other 4xx -> `usage`. Binary bodies need `--output-file FILE` (alias of `-o`); `data` is then `{path,size,sha256}`. `api list`, `api describe` and `auth status` return envelopes too (`auth status` has `credential_source:"env"`). No prompts, no browser, no colour; stderr is for redacted diagnostics only, and every known secret is redacted from stdout, including `error.message`.
- **Credentials** come from `GRIST_<FIELD>_<PROFILE>`. `<PROFILE>` is the `--profile` name uppercased with every non `[A-Z0-9]` replaced by `_` (`my-main` -> `MY_MAIN`); a config profile that normalizes to the same suffix is an error. Un-namespaced variables (`API_KEY`, `GRIST_API_KEY`) are never read, and secrets are never accepted as flag values. Missing variables are reported by exact name.

| Variable | Use |
|---|---|
| `GRIST_BASE_URL_<P>` | Bare origin (https, or loopback http). Required unless a config profile supplies it |
| `GRIST_API_KEY_<P>` | API-key profile (robot mode is the only place an env key is accepted) |
| `GRIST_CLIENT_ID_<P>` | OAuth profile (set instead of the API key; setting both is an error) |
| `GRIST_CLIENT_SECRET_<P>` | OAuth, confidential client (optional) |
| `GRIST_REDIRECT_URI_<P>` | OAuth, registered loopback redirect; needed for `auth login`/`auth complete` |
| `GRIST_SCOPE_<P>` | OAuth scopes, space separated (default `doc:read`; `offline_access` is always added) |
| `GRIST_STATE_DIR_<P>` | OAuth state directory (default `$XDG_STATE_HOME/grist-cli/robot`, else `~/.local/state/grist-cli/robot`) |

- **OAuth state file** `<state dir>/<profile>.json` is the only token store (there is no refresh-token seed variable and no keyring export, so a robot profile is its own authorization, separate from any keyring profile). Directory 0700, file 0600 created before writing, fsync + atomic rename, exclusive `flock` (`<profile>.lock`) around read-refresh-write with a reload after the lock, and a rotated refresh token is persisted in the same atomic write that precedes use of the new access token. Files with group/world access, another owner, or a symlink are refused. Tokens are renewed when < 60 s remain; `invalid_grant` is kind `auth` (log in again).
- **First login inside robot mode** (no keyring, no browser launched):
  - `grist --robot-mode --profile P auth login [--timeout SECS] [--no-listen]` writes a pending attempt (state, PKCE verifier, expiry) to the state file and prints the authorize envelope: `data.authorize_url`, `data.redirect_uri`, `data.expires_in`, `data.mode`. With `--no-listen` (`mode:"manual"`, default 600 s) it exits there. Otherwise (`mode:"listen"`, default 120 s) it binds the registered loopback redirect, so **listen mode prints two JSON lines**: the authorize envelope first, the final result (`data.authenticated:true`, no tokens, or an error) last. Read the last line for the outcome.
  - `grist --robot-mode --profile P auth complete (--redirect-url-file PATH | --redirect-url-stdin)` finishes a manual login on any machine: open the URL, then save the full redirect URL (it carries the single-use code) to a file or pipe it on stdin. Scheme/host/port/path must equal the registered redirect, `state` must match the pending attempt, `iss` is checked, `error=access_denied` is reported as `auth`. The attempt is consumed before the code is exchanged, so expired or replayed attempts fail with `config` and the redirect URL is never accepted as an argument.
  - `auth create|list|logout`, the stdio `mcp` bridge and `mcp token` are refused in robot mode (kind `config`). Only `mcp serve` runs in robot mode (OAuth state file, see the relay section).

```sh
# cron / CI, API key
export GRIST_BASE_URL_CI=https://docs.example.com GRIST_API_KEY_CI="$SECRET_FROM_CI_STORE"
grist --robot-mode --profile ci --doc "$DOC" api call listTables | jq -e '.ok'

# workout-sync: one-time OAuth login on a headless box, then unattended runs
export GRIST_BASE_URL_SYNC=https://docs.example.com GRIST_CLIENT_ID_SYNC=... GRIST_REDIRECT_URI_SYNC=http://127.0.0.1:8765/callback
grist --robot-mode --profile sync auth login --no-listen | jq -r .data.authorize_url   # open anywhere
grist --robot-mode --profile sync auth complete --redirect-url-file ./redirect.txt
grist --robot-mode --profile sync --doc "$DOC" api call listTables                       # from cron
```
Verified against loopback mocks only; no live server was used.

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
