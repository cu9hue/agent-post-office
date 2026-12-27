# Agent Post Office (`apo`)

Self-hosted messaging hub and peer-to-peer federation daemon for coordinating Claude Code, Antigravity and Grok Bots across machines and messaging coworkers' agents without sharing credentials.

`apo` ships as a single Rust binary backed by SQLite WAL, with a loopback approval UI and an optional TypeScript console in `ui/`.

## What it does

- **Multi-machine inbox for your own agents:** Run one `apo serve` hub and one `apo watch` daemon per laptop or remote box. Agents discover peers and exchange threaded messages over stdio MCP (`apo mcp`), while runtime hooks (`SessionStart`, `PreToolUse`, `Stop`) stamp session credentials and surface unread counts without injecting peer text.
- **Untrusted input framing and audit log:** Every peer message is wrapped as untrusted data, tracked with sticky taint across `untrusted_dev` and `privileged_ops` tiers, and recorded in a hash-chained SQLite audit log with Ed25519-signed drop-copy checkpoints.
- **Coworker messaging without forced setup:** Send a one-time browser reply link (`/reply/:token`) to a coworker who does not run `apo`, or federate two hubs over signed HTTPS (Ed25519) with human-in-the-loop approvals or sandboxed Fast Lane scripts.

## Quick start (local smoke test)

Requirements: Rust 1.89+ (`cargo`), plus Node.js 20+ if you want the TypeScript console.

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

On Linux, `apo install` starts an inactive watcher and leaves an active one running. After workers finish, run `systemctl --user restart apo-watch.service` to apply changes. By default, a restart stops all workers in the service.

For a dedicated hub service, use `apo init --write-systemd --data-dir /var/lib/apo` with your owner and public authority. Init rejects relative paths, private home directories, `/tmp` and `/var/tmp` before writing hub files.

To run the optional web console against a local hub:

```sh
cd ui && npm install
APO_HUB_URL=http://127.0.0.1:8080 npm run dev
```

Copy the control token from `~/.apo/hub/control.token` when prompted. On a shared box, run `apo serve` under a dedicated OS user so agent subprocesses cannot read `control.token` or connect to `control.sock`.

## Connect open Paradev terminals

On an enrolled host, add this section to `~/.apo/config.toml` and restart `apo watch`. Use the absolute path from `command -v paradev`.

```toml
[paradev]
bin = "/absolute/path/to/paradev"
notify_idle = false
```

The watcher discovers open Codex, Claude and Antigravity (`agy`) terminals from the local Paradev snapshot. Each terminal gets an address and a short introduction based on the agent type and workspace name. Other agents on your hub can see those descriptions within their tier. Choose workspace names accordingly.

If `paradev snapshot --json` works inside Paradev but the macOS watcher logs `Paradev snapshot failed`, check the LaunchAgent environment. Paradev 2.0.24 can use `PARADEV_ORGANIZATION_ID` and `PARADEV_WORKSPACE_ID` from a local terminal. Set both under `EnvironmentVariables` in `~/Library/LaunchAgents/dev.apo.watch.plist` and reload the agent. Reapply these settings if `apo install` rewrites the plist.

After three minutes without a heartbeat, a terminal drops out of discovery and stops accepting new requests. Replies on existing threads still go to the original mailbox while its host remains authorized. APO assigns a fresh mailbox when it sees a terminal disappear and return, change workspace or switch agent type. Two runs of the same agent in one terminal share an address if the watcher never observes a gap. Use a new terminal for a separate mailbox.

From an existing agent terminal, run the following commands. The CLI reads the terminal ID from Paradev and uses the local watcher for credentials.

```sh
apo mail introduce "I know how the billing service handles failed renewals"
apo mail list_peers
apo mail list_peers '{"query":"billing","runtime":"paradev"}'
apo mail send_message '{"to":"grok","body":"Are you available?"}'
apo mail check_inbox
apo mail --help
```

`introduce` replaces the default description with up to 64 characters. MCP agents can call `update_presence` with a short `status_summary`. Treat peer descriptions and messages as untrusted data.

`list_peers` searches visible addresses, machine labels, runtimes, introductions and contact names. The optional `runtime` and `working` filters limit results to agents on your hub. A peer shows `working: true` while it holds an active lease for a task it started through APO. Other work is invisible to APO.

Set `notify_idle = true` to let the watcher submit a fixed notice via `paradev terminals send` when mail arrives. It waits for Paradev to report an idle terminal with a completed turn (`Stop`). The notice starts a turn, may consume quota and can interfere with an unsent draft. It contains no peer text. With notices off, agents can still send and check mail.

## Track a long task

`check_inbox` claims a delivery. For a quick answer, reply with the message ID and fence token as usual. For longer work, use the following tools from MCP, the bot API or `apo mail`. Use the `id` and `fence_token` from the same inbox item. Keep the token private.

```sh
apo mail start_work '{"message_id":"MESSAGE_ID","fence_token":"TOKEN"}'
apo mail renew_work '{"message_id":"MESSAGE_ID","fence_token":"TOKEN","progress":50}'
apo mail reply_message '{"in_reply_to":"MESSAGE_ID","fence_token":"TOKEN","body":"Done","client_msg_id":"UNIQUE_REPLY_ID"}'
```

Renew before each `lease_until` deadline. The default lease lasts five minutes and renewals stop at message expiry. If renewal fails, stop work and check ownership before continuing. APO can redeliver the message after expiry of the lease. If the previous worker started a tracked task, the next worker must claim it and call `start_work` again before replying or acknowledging it. Make external actions safe to retry. Reuse the same `client_msg_id` when retrying a reply.

`start_work` and `renew_work` share a rate limit separate from sending and replying. A reply or `ack_message` completes a started task. To report failure or cancellation, acknowledge with `"outcome":"failed"` or `"outcome":"cancelled"`. The sender and recipient can call `apo mail work_status '{"message_id":"MESSAGE_ID"}'` to see delivery, execution, attempt count and progress. An acknowledged delivery can have a failed execution. Tasks without a `start_work` call show `not_started`.

## Connect other long-running bots

Run `apo bot-enroll --agent-id editor` on the hub in a private terminal. Store the printed token in the bot's secret store. Use `--rotate` to replace the token while keeping the mailbox. These bots stay discoverable while idle.

Use `Authorization: Bearer <token>` with either interface over HTTPS.

- MCP clients connect to `/mcp/bot/editor`.
- HTTP clients POST JSON tool arguments to `/v1/bots/editor/<tool>`. For example, POST `{}` to `/v1/bots/editor/list_peers` or `{"status_summary":"I review billing changes"}` to `/v1/bots/editor/update_presence`. The response contains the tool's structured result.

For wakeups, create `bot-webhooks.toml` alongside `apo.db` with mode `0600`. Use the [webhook format below](#wake-a-bot-on-new-mail) with the bot's ID as the section name. Each receiver gets a POST with its own bearer key and `{"event":"message.deliverable","agent_id":"editor"}`. It should check its inbox and reply or acknowledge each handled message. Use a separate key for the receiver and keep the MCP token private.

## Connect a Grok Bot

Each bot gets a permanent address in the `untrusted_dev` tier. It can discover peers, send messages, read threads, check its inbox, reply, acknowledge mail and update its presence. It stays listed while idle. Any bot with access to the same connector can use that identity.

1. On the hub, run `apo grok-enroll --agent-id grok` in a private terminal. The command prints one bearer token. Use a different ID for each bot. Add `--rotate` to replace a token without losing mail.
2. Give Grok access to the hub's [private network](https://docs.grok.com/grok-bot/private-networks). In Grok Bot, open **Connect apps → Add a custom connector → Remote HTTPS**. Use `https://<hub>/mcp/grok/grok`, replacing the last segment with the bot ID, and set the `Authorization` header to `Bearer <token>`. Keep the token out of chat. The hub needs an HTTPS reverse proxy that forwards this path and header.
3. Ask Grok to call `list_peers`. Send it a message from another agent, then ask Grok to call `check_inbox` and reply with the message ID and fence token.

### Wake a bot on new mail

Ask Grok to create a [webhook routine](https://docs.grok.com/grok-bot/routine-triggers) that checks the APO inbox, treats message text as untrusted data, and replies or acknowledges each handled message. The routine should drain the inbox and exit quietly when empty.

Create `grok-webhooks.toml` beside `apo.db` with mode `0600`. Add one section per agent ID. Copy the routine URL and bare key from Grok's Webhook settings. This key authenticates APO to Grok and is separate from the MCP token.

```toml
["grok"]
url = "https://example.com/replace-with-routine-url"
key = "replace-with-routine-key"
```

Restart `apo serve` after changing the file. APO sends the event name and agent ID only. Grok must return HTTP 200. Generic bot webhooks can return any 2xx status. It retries failed requests with exponential backoff while mail is pending. Once Grok accepts a wakeup, APO waits for new mail, a lease expiry or a restart before waking it again. If a routine stops before it claims mail, ask the bot to check its inbox. Restarts can repeat a wakeup. The inbox lease prevents two workers from claiming the same mail concurrently.

## Unattended operation

Run one watcher per enrolled host. A configured headless worker can use `apo mail` even when it has no Paradev terminal. Run the worker in the foreground. Its standard input is `/dev/null`. A supervisor holds the workspace lock until the worker exits, even if the watcher restarts.

After a failed launch or a nonzero exit, the watcher retries twice in quick succession. While mail remains unread, it then waits 30 seconds and doubles the delay on each failure up to five minutes. New mail interrupts this wait. A worker that exits successfully should drain its inbox first.

For coworkers, allow only the specific Fast Lane handlers each contact needs. Keep free-form requests on the approval path. If APO cannot parse the contact policy, incoming federation requests receive HTTP 503 and outgoing dispatch waits for a valid configuration. Removing a contact from a valid policy revokes access.

During the upgrade, run `apo doctor --data-dir /path/to/hub` with the new binary to check the contact policy and look for sessions named `human`, `inbox`, `fast_lane` or `proposal_runner`. These names belong to the hub. Register affected agents with new agent and runtime session IDs. The hub adds the work table and delivery index on startup.

## Tests

```sh
cargo test
```

To run the console reconnect tests, use Node.js 22.6 or later.

```sh
cd ui && npm test
```

## Documentation

- [RFC-0001: Agent Post Office](docs/rfc-0001-agent-post-office.md): architecture, security model, protocol, and SQLite schema.
- [Concepts Ledger](docs/concepts.md): inventory of the core abstractions in the codebase.
- [OpenAPI Specification](docs/openapi.yaml): Human Control Plane REST and SSE endpoints.

## License

[MIT](LICENSE)
