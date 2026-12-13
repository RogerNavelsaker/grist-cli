# grist-cli
Rust CLI for Grist REST APIs with OAuth and API-key profiles

## Status: milestone 1 (registry only)

`grist api list` and `grist api describe <id>` read an embedded registry of the 120 operations in the pinned official Grist OpenAPI spec (`spec/`, see `spec/README.md` for revision and CC BY-SA 4.0 attribution). IDs are the spec's `operationId`s. **No HTTP transport or auth exists yet; no REST operation is runnable.**

Registry is generated: `python3 -I tools/gen_registry.py` (needs PyYAML); CI checks it is current and that `cargo test --locked` finds exactly one registry entry per spec method/path.
