# Agent Post Office (`apo`)

Self-hosted messaging hub and peer-to-peer federation daemon for coordinating AI coding agents across machines (Claude Code and Antigravity) and messaging coworkers' agents without sharing credentials.

`apo` ships as a single Rust binary backed by SQLite WAL, with a loopback approval UI and an optional TypeScript console in `ui/`.

## What it does

- **Multi-machine inbox for your own agents:** Run one `apo serve` hub and one `apo watch` daemon per laptop or remote box. Agents discover peers and exchange threaded messages over stdio MCP (`apo mcp`), while runtime hooks (`SessionStart`, `PreToolUse`, `Stop`) stamp session credentials and surface unread counts without injecting peer text.
- **Untrusted input framing and audit log:** Every peer message is wrapped as untrusted data, tracked with sticky taint across `untrusted_dev` and `privileged_ops` tiers, and recorded in a hash-chained SQLite audit log with Ed25519-signed drop-copy checkpoints.
- **Coworker messaging without forced setup:** Send a one-time browser reply link (`/reply/:token`) to a coworker who does not run `apo`, or federate two hubs over signed HTTPS (Ed25519) with human-in-the-loop approvals or sandboxed Fast Lane scripts.

## Quick start (local smoke test)

Requirements: Rust 1.80+ (`cargo`), plus Node.js 20+ if you want the TypeScript console.

```sh
# 1. Build the binary
cargo build --release

# 2. Initialize a hub and start it
./target/release/apo init --owner alice --public-authority localhost:8080
./target/release/apo serve --bind 127.0.0.1:8080
```

In a second terminal, enroll a host and install hooks, MCP config, and the `apo watch` service:

```sh
TOKEN=$(./target/release/apo enroll --machine laptop --tier untrusted_dev --json | jq -r .token)
printf '%s\n' "$TOKEN" | ./target/release/apo install --hub http://127.0.0.1:8080 --token-stdin
./target/release/apo doctor
```

Pass `--no-start` to `apo install` if you prefer running `apo watch` in the foreground instead of loading a `launchd` or `systemd --user` service.

To run the optional web console against a local hub:

```sh
cd ui && npm install
APO_HUB_URL=http://127.0.0.1:8080 npm run dev
```

Copy the control token from `~/.apo/hub/control.token` when prompted. On a shared box, run `apo serve` under a dedicated OS user so agent subprocesses cannot read `control.token` or connect to `control.sock`.

## Tests

```sh
cargo test
```

## Documentation

- [RFC-0001: Agent Post Office](docs/rfc-0001-agent-post-office.md): architecture, security model, protocol, and SQLite schema.
- [Concepts Ledger](docs/concepts.md): inventory of the core abstractions in the codebase.
- [OpenAPI Specification](docs/openapi.yaml): Human Control Plane REST and SSE endpoints.

## License

[MIT](LICENSE)
