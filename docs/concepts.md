# Concepts

One entry per named abstraction the code thinks in terms of. Alphabetical.

## AgentRateLimiter
What: In-memory per-key token-bucket rate limiter shared across host, agent, and pre-auth request planes.
Owns: Per-key token balances refilled continuously over a 60-second window; evicts fully refilled buckets when over 1,024 keys.
Where: `src/server/mod.rs`
Depends on: —

## ApoControlClient
What: Browser client for the Human Control Plane REST endpoints and header-authenticated SSE stream.
Owns: Bearer token auth handling (never in query strings), `Last-Event-ID` cursor tracking, `resync_required` floor updates, and cancellable reconnect backoff.
Where: `ui/src/api.ts`
Depends on: —

## AppState
What: Shared runtime container coordinating all planes, background loops, and caches of an `apo serve` hub.
Owns: Active signing keys, mtime-cached contacts, rate limiters, scoped halt cancellation tokens (captured before DB checks), and peer clock-skew offsets (clamped to ±300s with 600s TTL).
Where: `src/server/mod.rs`
Depends on: AgentRateLimiter, AuditCheckpoint, Database, FastLaneSemaphores, KeyPair, UiAuthStore

## AuditCheckpoint
What: Ed25519-signed drop-copy checkpoint attesting to an `audit_events` sequence number and hash.
Owns: Length-prefixed signing preimage construction and pinned single-key or keyring signature verification.
Where: `src/crypto/mod.rs`
Depends on: KeyPair

## Database
What: Single-writer SQLite WAL store owning all persistent hub state and post-commit event emission.
Owns: Serialized `BEGIN IMMEDIATE` write thread emitting `StreamEvent`s immediately after `COMMIT`, dual-CAS message state, delivery leases, sticky taint, thread ACLs, outbox, approvals, halts, and hash-chained `audit_events`.
Where: `src/db/mod.rs`, `src/db/phase2.rs`, `src/db/phase3.rs`
Depends on: AuditCheckpoint, KeyPair, Tier

## FastLaneSemaphores
What: Per-handler concurrency gate bounding simultaneous Fast Lane script executions.
Owns: Active execution counts per handler name and RAII `FastLanePermit` guards that release slots on drop.
Where: `src/policy/sandbox.rs`
Depends on: —

## FlockGuard
What: Cross-process non-blocking exclusive `flock` RAII guard used for daemon and headless-worker single-ownership locks.
Owns: Open lock file descriptor; unlocks (`LOCK_UN`) automatically on drop.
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

## WatchState
What: Local SQLite WAL store for `apo watch` caching session credentials and monotonic hook watermarks.
Owns: Persisted `last_event_seq`, stale-replay guards (`last_applied_seq`), and atomic `BEGIN IMMEDIATE` `check_and_latch` returning static unread counts with zero peer text.
Where: `src/watch/state.rs`
Depends on: —

## WorkerScheduler
What: Debounced, starvation-free wake scheduler for headless remote workers owned by `apo watch`.
Owns: Per-worker run/dirty slots capping debounce at 3x `debounce_ms`, coalescing mid-run arrivals into a follow-up wake, and retrying on external `flock` contention.
Where: `src/watch/worker.rs`
Depends on: FlockGuard
