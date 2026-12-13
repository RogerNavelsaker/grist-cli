# grist-cli
Rust CLI for Grist REST APIs with OAuth and API-key profiles

## Status: milestone 2 (generic REST execution; no profiles/OAuth yet)

- `grist api list` / `grist api describe <id>`: embedded registry of the 120 operations in the pinned official Grist OpenAPI spec (`spec/`, revision and CC BY-SA 4.0 attribution in `spec/README.md`). IDs are the spec's `operationId`s.
- `grist api call <id> --base-url ORIGIN [-p NAME=VALUE]... [-q NAME=VALUE]... [-H 'Name: v']... [--json JSON|@file|-] [-F NAME=VALUE|NAME=@file[;type=MIME][;filename=NAME]]... [-o FILE]` executes any registry operation.
- `grist request METHOD /api/... --base-url ORIGIN [same options]` sends an arbitrary same-origin request (methods GET, POST, PUT, PATCH, DELETE, HEAD). Path must start with `/api`; an embedded `?query` passes through verbatim, `-q` pairs are appended encoded.
- `--base-url` (or `GRIST_BASE_URL`) is a bare origin such as `https://docs.getgrist.com` or `http://127.0.0.1:8484`; there is no default.
- Interim credential: if `GRIST_API_KEY` is set it is sent as `Authorization: Bearer`. It is sent only to the base origin, only over https or loopback http. **Profiles and OAuth are not implemented.** `Authorization`/`Cookie` cannot be set with `-H`.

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
- Security: scheme alternatives (`ApiKey` / `OAuth2` scopes) are not evaluated or enforced; see credential note above.
- Servers: spec URL `https://{gristhost}/api` has a variable (`subdomain`) that does not match the template; it is ignored in favour of `--base-url`.
- One operation (`POST /docs/{docId}/states/remove`) declares no responses; it is executed like any other and the result is returned unvalidated.
- Responses are not content-negotiated or decoded beyond HTTP transfer/content encoding; no streaming (bodies are buffered in memory).
- `application/json` and `multipart/form-data` are the only request media types in the spec; others would be rejected.

### Development
- Registry is generated: `python3 -I tools/gen_registry.py` (needs PyYAML); CI checks it is current and that `cargo test --locked` finds exactly one registry entry per spec method/path.
- Gates: `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked`, `cargo llvm-cov --locked --fail-under-lines 90`.
