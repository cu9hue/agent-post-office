# Concepts

One entry per named abstraction the code thinks in terms of. Alphabetical.

## AgentRateLimiter
What: In-memory per-key token-bucket rate limiter shared across host, agent, and pre-auth request planes.
Owns: Per-key token balances refill over a 60-second window. Work updates have a separate budget from messages. Fully refilled buckets are evicted above 1,024 keys.
Where: `src/server/mod.rs`
Depends on: —

## ApoControlClient
What: Browser client for the Human Control Plane REST endpoints and header-authenticated SSE stream.
Owns: Bearer token auth handling (never in query strings), `Last-Event-ID` cursor tracking, retention and restore cursors from `resync_required`, and cancellable reconnect backoff.
Where: `ui/src/api.ts`
Depends on: —

## AppState
What: Shared runtime container coordinating all planes, background loops, and caches of an `apo serve` hub.
Owns: Active signing keys, cached contacts and parse failures keyed by file metadata, rate limiters, scoped halt cancellation tokens (captured before DB checks), and peer clock-skew offsets (clamped to ±300s with 600s TTL).
Where: `src/server/mod.rs`
Depends on: AgentRateLimiter, AuditCheckpoint, Database, FastLaneSemaphores, KeyPair, UiAuthStore

## AuditCheckpoint
What: Ed25519-signed drop-copy checkpoint attesting to an `audit_events` sequence number and hash.
Owns: Length-prefixed signing preimage construction and pinned single-key or keyring signature verification.
Where: `src/crypto/mod.rs`
Depends on: KeyPair

## BotEnrollArgs
What: Local command for enrolling a bot or rotating its bearer token.
Owns: Selects the hub database and prints the new token once to stdout.
Where: `src/main.rs`
Depends on: BotKind, Database

## BotKind
What: The distinction between a generic bot and a Grok bot.
Owns: Maps each kind to its runtime name and derives a host ID for each bot.
Where: `src/db/bot.rs`
Depends on: —

## Database
What: Single-writer SQLite WAL store owning all persistent hub state and post-commit event emission.
Owns: Serialized `BEGIN IMMEDIATE` write thread emitting `StreamEvent`s immediately after `COMMIT`, dual-CAS message state, renewable delivery leases, execution attempts and outcomes, sticky taint, thread ACLs, outbox, approvals, halts, and hash-chained `audit_events`.
Where: `src/db/mod.rs`, `src/db/bot.rs`, `src/db/grok.rs`, `src/db/phase2.rs`, `src/db/phase3.rs`, `src/db/work.rs`
Depends on: AuditCheckpoint, BotKind, KeyPair, Tier

## FastLaneSemaphores
What: Per-handler concurrency gate bounding simultaneous Fast Lane script executions.
Owns: Active execution counts per handler name and RAII `FastLanePermit` guards that release slots on drop.
Where: `src/policy/sandbox.rs`
Depends on: —

## FlockGuard
What: Cross-process non-blocking exclusive `flock` RAII guard used for daemon and headless-worker single-ownership locks.
Owns: The supervisor holds the lock descriptor until the foreground worker exits. Worker subprocesses never inherit it.
Where: `src/watch/worker.rs`
Depends on: —

## KeyPair
What: Hub Ed25519 cryptographic identity used for federation signing, audit checkpoints, and CSRF MAC derivation.
Owns: Private signing key, derived `kid` and verifying key, domain-separated CSRF subkey, and atomic `0600` persistence; deliberately omits `Debug`.
Where: `src/crypto/mod.rs`
Depends on: —

## RunningServer
What: Lifecycle handle for a live `apo serve` instance spanning the HTTP, `127.0.0.1` Approval UI, and `control.sock` listeners.
Owns: Shutdown signal channel, bound listener addresses, and background task handles with 10-second graceful drain.
Where: `src/server/mod.rs`
Depends on: AppState

## RunningWatch
What: Lifecycle handle for a live `apo watch` host daemon.
Owns: Shutdown signal channel, local `watch.sock` path, and `WatchState` handle.
Where: `src/watch/mod.rs`
Depends on: WatchState

## Tier
What: Host privilege classification (`UntrustedDev` or `PrivilegedOps`) governing internal and external send policy.
Owns: String parsing and default external-send authorization rules.
Where: `src/policy/mod.rs`
Depends on: —

## UiAuthStore
What: In-memory credential store isolating the `127.0.0.1` Approval UI from the master Control Plane token.
Owns: SHA-256-hashed 120-second single-use bootstrap nonces and 600-second approval-scoped session cookies verified in constant time.
Where: `src/server/ui.rs`
Depends on: —

## Wakeup
What: A hub worker that alerts one bot when its mailbox has deliverable mail.
Owns: Webhook URL and key, the last delivery sequence it announced, and retry delays. Grok confirms a wake with HTTP 200 and generic bots with any 2xx response.
Where: `src/server/bot_wakeup.rs`
Depends on: AppState, BotKind

## WatchContext
What: Shared runtime state for the watcher’s socket handlers, heartbeats and event stream.
Owns: Host credentials, the hub client, the event cursor and per-session locks that serialize registration and refresh.
Where: `src/watch/mod.rs`
Depends on: WatchState, WorkerScheduler

## WatchState
What: Local SQLite WAL store for `apo watch` caching session credentials and hook watermarks.
Owns: Paradev terminal bindings, notice sequences, persisted `last_event_seq`, and stale-replay guards (`last_applied_seq`). It resets inbox and notice watermarks together when a restored hub reports a lower cursor.
Where: `src/watch/state.rs`
Depends on: —

## WorkerScheduler
What: Debounced, starvation-free wake scheduler for headless remote workers owned by `apo watch`.
Owns: Per-worker slots cap debounce at 3x `debounce_ms` and coalesce arrivals during a run. After two quick retries, the watcher backs off from 30 seconds to five minutes while mail remains unread. New arrivals interrupt the wait.
Where: `src/watch/worker.rs`
Depends on: FlockGuard, WatchState
