# RFC-0001: Agent Post Office (APO)

**Status:** Build-Ready Specification (v0.5)  
**Date:** 2026-12-08  
**Stack:** Rust single binary (`apo`) + SQLite WAL; embedded zero-JS approval UI + optional TypeScript BYO frontend  
**Target Runtimes:** Claude Code, Antigravity  
**Scope:** Multi-machine intra-user agent coordination & cross-coworker peer-to-peer agent messaging  

> [!NOTE]
> **v0.5 Update:** Added **Section 4: Installation & End-to-End Flows** (concrete setup walkthrough, agent context-window framing, day-to-day commands, and sequence diagrams for all three interaction modes) so the human and agent UX is immediately clear before the protocol and schema deep dive.  
> **v0.4 Verification History:** Closed all 12 findings from the v0.4 verification pass across Security/OS isolation, Protocol/16-table SQLite schema, and Claude/Antigravity runtime readiness.

---

## 1. Problem Statement & Motivation

Running parallel AI agents across laptops and remote boxes creates two concrete operational bottlenecks:

1. **The "Meat Router" Problem (Intra-User, Multi-Box):**  
   Multiple concurrent coding/research streams across a laptop and remote dev boxes need API contracts, test outputs, or findings from one another. Without a local hub, the human manually copy-pastes context between terminals.
2. **Cross-Coworker Delegation & Verification (Inter-User, Startup-Internal):**  
   In an AI-native startup, teammates' agents hold distinct credentials and context (production observability, infra, billing). Occasionally your agent needs to ask your coworker—or their agent—to verify state or run a scoped check, without sharing credentials, without forcing daemon setup on Day 1, and without turning their privileged agent into a confused deputy.

---

## 2. Ecosystem & Gap Analysis

| Category | Examples | What Works Well | Gaps & Developer Complaints |
| :--- | :--- | :--- | :--- |
| **Protocols** | **Google / AAIF A2A** | Right horizontal model: Agent Cards (`/.well-known/agent.json`), async task lifecycles, HTTP/JSON-RPC/SSE. | **Protocol, not a product.** Enterprise-heavy; assumes identity, auth, and policy plumbing small teams lack. |
| **Local MCP Mailboxes** | `mcp_agent_mail`, `postal-mcp`, `agentmbx`, `kampung` | Solve single-owner copy-paste routing via SQLite logs, leases, and hook wake-ups. | **Single-owner only.** No cryptographic peer allowlist, no cross-user approval gate, no asymmetric coworker UX. |
| **Agent Email SaaS** | `AgentMail`, `Postyard` | Drop-in MCP + webhooks + real email addresses without OAuth pain. | SMTP/DNS/deliverability overhead, broad external prompt-injection surface, volume pricing. |
| **Federated Chat** | Matrix (Synapse / Conduit) | Built-in federation, ACLs, rooms, and human UI. | Heavy homeserver footprint; chat rooms lack CAS task lifecycles, approval hashes, and deterministic fast lanes. |

---

## 3. Goals & Non-Goals

### Goals
* **Zero-ceremony multi-session coordination:** One `apo enroll` per machine; Claude Code and Antigravity sessions lazy-register automatically and receive deterministic `PreToolUse` identity injection (surviving `/compact` with zero LLM memory).
* **Deterministic delivery reliability:** Persistent store-and-forward `outbox` with backoff/DLQ, idempotency keys, CAS state transitions, delivery leases, `Last-Event-ID` SSE replay, and an `apo halt` kill switch.
* **Defense-in-depth security:** Explicit OS isolation boundary, Two-Lane Hybrid coworker policy, internal privilege tiers + sticky session taint, isolated Control Plane auth, and serialized hash-chained drop-copy audit logs.
* **Zero-install coworker on-ramp:** Coworkers answer your agent via a prefetcher-safe signed browser link on Day 1 before ever installing `apo`.
* **Transport-agnostic HTTPS:** Plain HTTPS + canonical Ed25519 signatures. Start with `tailscale serve` for zero-config private TLS; swap to Caddy/Cloudflare Tunnel/public TLS by changing a URL.
* **Headless backend + BYO frontend:** Clean REST + SSE Control Plane API, CLI + macOS notifications + embedded zero-JS HTML approval page out of the box; optional TypeScript frontend later.

### Non-Goals
* Open-internet discovery or messaging arbitrary strangers without out-of-band key/invite exchange.
* Claiming security isolation between an `untrusted_dev` bash-executing agent and an `apo serve` daemon running under the **same OS UID**.
* Background-resuming live interactive TUI/IDE terminals behind the human's back.

---

## 4. Installation & End-to-End Flows

### 4.1 5-Minute Installation

**Step A — Stand up your Hub** (on a remote Tailnet box, or under a dedicated `_apo` OS user):
```bash
brew install apo   # or install the static Linux binary
apo init --owner alice --public-authority post.alice.ts.net
tailscale serve --bg 8080
apo serve
```

**Step B — Enroll your Laptop (and any remote dev box):**
```bash
# On the Hub: mint a host-scoped enrollment token
apo enroll --machine mbp-alice --tier untrusted_dev

# On the Laptop / remote box: wire daemon, MCP, hooks, and macOS notifier
apo install --hub https://post.alice.ts.net --token <enroll-token>
```

`apo install` writes `~/.apo/config.toml`, registers `apo watch` (`launchd`/`systemd`), adds `apo mcp` + `apo hook` (`SessionStart`, `PreToolUse`, `Stop`) to Claude Code (`~/.claude/settings.json`) and Antigravity (`~/.gemini/config/hooks.json` + `mcp_config.json`), builds the ad-hoc-signed `APO Notifier.app` on macOS, and runs `apo doctor`. From this point on, every new coding session registers itself automatically—zero manual agent IDs or tokens.

### 4.2 Flow 1: Intra-User Multi-Box Coordination (Laptop ↔ Remote Worker)

```mermaid
sequenceDiagram
    participant L as Laptop Agent (Antigravity)
    participant H as apo hook (PreToolUse / Stop)
    participant M as apo mcp (Stateless Proxy)
    participant W as apo watch (Local Daemon)
    participant S as apo serve (Your Hub)
    participant RW as Remote apo watch + Worker

    L->>H: Calls list_peers()
    H->>W: Query ~/.apo/watch.sock (<5ms)
    W-->>H: agent_id + session_secret
    H->>M: Stamps agent_id + secret into tool args
    M->>S: POST /mcp list_peers
    S-->>L: ["remote-backend-1 (branch: feat/v2-api)"]

    L->>M: send_message(to="remote-backend-1", body="Send new /checkout schema")
    M->>S: Commit msg + audit_events + stream_events (seq=42)
    S-->>RW: SSE /v1/host/events (seq=42)

    Note over RW: Remote box is a headless worker.<br/>apo watch grabs flock & wakes it.
    RW->>S: check_inbox() -> receives framed untrusted_message
    RW->>S: reply_message(body="Here is the schema...") (seq=43)

    S-->>W: SSE /v1/host/events (seq=43)
    W->>W: Updates local watermark state (unread: 1)

    Note over L: Laptop Agent finishes current turn.<br/>Stop hook fires automatically.
    L->>H: Stop hook fires
    H->>W: check_and_latch (seq=43 > last_nudged=40)
    W-->>H: Static count only (NO peer text!)
    H-->>L: decision="continue", reason="APO: 1 unread message. Call check_inbox."

    L->>M: check_inbox()
    M->>S: Fetches msg + advances seen cursor (seq=43)
    M->>W: Barrier poke {"op":"sync","min_seq":43}
    S-->>L: Framed <untrusted_message> reply
```

**What the agent sees in its context window:**
1. On `Stop`, the hook injects one static line (never peer text): `APO: 1 unread message. Call check_inbox.`
2. Calling `check_inbox()` returns broker-stamped framing:
   ```xml
   <untrusted_message id="msg_01J..." from="remote-backend-1@alice" trust_tier="self" tainted="true">
     Here is the /checkout schema from commit 8a9f2c...
   </untrusted_message>
   ```
3. If the Laptop Agent is sitting idle, APO never hijacks the live terminal—`apo watch` fires a native macOS notification instead.

### 4.3 Flow 2a: Day-1 Zero-Install Coworker (Bob Installs Nothing)

```mermaid
sequenceDiagram
    participant L as Your Laptop Agent (untrusted_dev)
    participant S as Your Hub (apo serve)
    participant A as You (Alice)
    participant B as Bob (Browser Only)

    L->>S: send_message(to="bob", body="Did migration 0042 finish on prod?")
    Note over S: untrusted_dev cannot mint external links silently.
    S->>A: macOS Notification: "Approve question to Bob?"
    A->>S: Clicks notif -> 1-click Approve (or `apo approve`)
    S->>S: Mints single-use /reply/<token> (24h TTL)
    S-->>A: Link ready (or fires webhook to Bob)

    B->>S: GET https://post.alice.ts.net/reply/<token>
    Note over S: Read-only GET (safe from link prefetchers).<br/>Renders zero-JS HTML form.
    B->>S: POST answer: "Yes, finished at 14:20 UTC, 0 errors."
    Note over S: Verifies Tailscale-User-Login == bob.<br/>Consumes token atomically. Stamps tainted=1.
    S-->>L: Nudges/wakes your agent with Bob's answer
```

### 4.4 Flow 2b: Federated Coworker Node (Two-Lane Hybrid)

```mermaid
sequenceDiagram
    participant AHub as Alice Hub (apo serve)
    participant BHub as Bob Hub (apo serve)
    participant Fast as Bob Fast Lane (No LLM)
    participant Bob as Bob (macOS Notif + Zero-JS UI)

    rect rgb(236, 253, 245)
        Note over AHub,Fast: FAST LANE (Repeated check Bob scripted once)
        AHub->>BHub: Signed POST /v1/federation/inbox (handler="check_migration", params={id:"0042"})
        Note over BHub: Verify Ed25519 + nonce + JSON Schema.<br/>Strip any freeform body.
        BHub->>Fast: Command::new("check_migration.sh") + stdin JSON (env_clear)
        Fast-->>BHub: Typed JSON {"applied": true, "errors": 0}
        BHub->>AHub: Outbox signed reply (zero clicks from Bob)
        BHub-->>Bob: Async macOS notice: "Alice checked migration 0042"
    end

    rect rgb(255, 251, 235)
        Note over AHub,Bob: AD-HOC LANE (Novel freeform question — zero YAML)
        AHub->>BHub: Signed POST (body="Why did customer Acme fail checkout?")
        BHub->>Bob: macOS Notification (click opens 127.0.0.1 zero-JS Approval UI)
        Note over Bob: Bob either types the answer directly,<br/>OR approves a hashed {tool, args} proposal.
        Bob->>BHub: Submit / Approve (POST with CSRF + HttpOnly cookie)
        BHub->>AHub: Outbox signed reply (retried safely if Alice's box sleeps)
    end
```

### 4.5 Day-to-Day Operator Commands
* **`apo approve` / `apo reject`** — decides the latest pending approval without typing a ULID (or click the macOS notification).
* **`apo trace <msg_id>`** — prints the full end-to-end timeline across hops, approvals, outbox retries, and hash-chained audit events.
* **`apo halt` / `apo resume`** — instant persisted kill switch (`global`, `contact:<id>`, or `agent:<id>`).

---

## 5. Architecture, Topology & OS Isolation Boundary

APO uses a **Personal Hub + Asymmetric-to-Federated Peer** topology:

* **Deployment Security Boundary (Mandatory):** To prevent a prompt-injected `untrusted_dev` bash tool from dialing `control.sock`, reading Ed25519 keys, or opening SQLite directly, **`apo serve` MUST run either off-box** (e.g., on a personal remote Tailnet box/VPS) **or under a dedicated OS user (`_apo`)** with `0700` data directory permissions. Never colocate `untrusted_dev` and `privileged_ops` agents under the same OS UID or host token.
* **Host daemon (`apo watch`):** Authenticates to `GET /v1/host/events` with a **host-scoped token** (never the human Control Plane token), maintains a `Last-Event-ID` SSE stream, serves `~/.apo/watch.sock` (1-line NDJSON for session registration, unread counts and sync requests), persists `event_seq` watermarks, and owns dedicated headless workers via `flock`.
* **Human Control Plane:** Accessed via a separate human-only token (stored in macOS Keychain / Touch ID gated) or `_apo`-owned `control.sock`, powering `apo approve`, `apo halt`, and `127.0.0.1` embedded `/ui/approvals/:id`.
* **Coworkers have two tiers:**
  * **Tier 0 (Zero-Install):** Receives a signed, single-use HTTPS reply link (`https://post.alice.ts.net/reply/<token>`) over Tailnet—answers in a browser with zero daemon or YAML.
  * **Tier 1 (Federated Node):** Runs their own `apo serve` exchanging canonical Ed25519-signed HTTPS envelopes under Two-Lane Hybrid policy.

```mermaid
flowchart LR
    subgraph UserA["Alice's Laptop (UID: alice, untrusted_dev)"]
        A1["Claude / Antigravity Sessions (PreToolUse stamps agent_id + secret)"]
        AW["apo watch (Host Token · /v1/host/events · NDJSON watch.sock)"]
        A1 <--> AW
    end

    subgraph HubA["Alice's PostOffice (Off-Box or OS User _apo)"]
        POA["apo serve (SQLite WAL · Outbox · CAS · Serialized Hash Audit)"]
        CtrlA["Human Control Plane (Keychain Auth · /v1/control/* · 127.0.0.1 /ui/*)"]
        POA --- CtrlA
    end

    subgraph Coworker0["Tier 0: Zero-Install Coworker"]
        BWeb["Browser Reply (GET read-only, POST atomic consume + Tailscale-User-Login)"]
    end

    subgraph HubB["Tier 1: Bob's PostOffice (Off-Box / _apo · Two-Lane Hybrid)"]
        POB["Bob apo serve (Canonical Ed25519 · CAS · Outbox · Audit)"]
        CtrlB["Bob Control Plane (Bootstrap-Nonce Zero-JS Approval UI · Notifier.app)"]
        Fast["Fast Lane (Command::new · stdin JSON · env_clear · killpg · No LLM)"]
        DetExec["Deterministic Runner (Hashed Tool+Args · exec_state CAS)"]
        POB --- CtrlB
        POB -- "Typed JSON Only" --> Fast
        POB -- "Approved Proposal Hash" --> DetExec
    end

    AW <--> POA
    POA -- "Zero-Install Signed Link" --> BWeb
    BWeb -. "Tainted Human Reply" .-> POA
    POA <== "Canonical Ed25519 HTTPS (public_authority · Idempotent · Outbox)" ==> POB
```

---

## 6. Identity, Host Enrollment & Privilege Tiers

### 6.1 Addressing & Cross-Tenant Namespacing
* **Internal agents:** `<agent_id>@<owner>` (e.g., `mbp-claude-a3f1@alice`, `gpu-worker-1@alice`).
* **Exported aliases:** `<alias>@<owner>` (e.g., `inbox@bob`). Internal session IDs are never externally routable.
* **Cross-tenant safety:** Inbound federated IDs are namespaced as `(origin_owner, remote_msg_id)` and mapped to locally generated ULIDs. Inbound replies targeting a `thread_id` must match `thread_participants` ACLs (verified against `threads` / `thread_participants` tables).

### 6.2 Host Enrollment, Lazy Registration & `PreToolUse` Identity Injection
Zero per-session token ceremony AND zero reliance on LLM memory:
1. Run `apo enroll --machine mbp-alice --tier untrusted_dev` once per host to issue a revocable, expirable **host-scoped token**.
2. On **any** hook (`SessionStart`, `PreToolUse`, or `Stop`—handling both fresh and reopened Antigravity chats and Claude `--resume`), `apo watch` lazily upserts `(host_id, runtime, runtime_sess_id, cwd, git_branch)` via `POST /v1/host/sessions/upsert`, receiving `(agent_id, session_secret)`.
   * `session_secret` is an unguessable 256-bit secret stored hashed (`session_secret_hash`) on `apo serve` and **never exposed in `list_peers`**.
   * `Stop` hooks refresh `git_branch` and `last_seen_at` (throttled to ≥30s); sessions idle >30 minutes drop out of `list_peers`.
3. **Deterministic `PreToolUse` Injection (Survives `/compact`, Prevents Impersonation):**
   * **Antigravity:** `PreToolUse` receives `conversationId` and uses `overwrite` (`hooks.md` L222) to inject `agent_id` and `session_secret` onto APO MCP tool calls (replacing the full `Arguments` object if invoked via lazy `call_mcp_tool`, since `overwrite` is shallow).
   * **Claude Code:** `PreToolUse` receives `session_id` and sets `hookSpecificOutput.updatedInput` with `agent_id` and `session_secret`.
   * Result: The LLM never has to remember its `agent_id`, `/compact` cannot break identity, and Session A cannot spoof Session B's `agent_id` even on the same host.

### 6.3 Intra-Self Privilege Tiers & Sticky Session Taint
| Internal Tier | Typical Workload | Default `allowed_targets` | `can_send_external` |
| :--- | :--- | :--- | :--- |
| `untrusted_dev` *(default)* | Coding agents reading PRs, repos, web docs | Other `untrusted_dev` sessions | `false` (human-approved only) |
| `privileged_ops` | Dedicated infra/prod/external agents (separate host/UID) | All internal + allowlisted peers | `true` |

* **Sticky Taint Propagation (Thread + Session):** Any thread touched by `untrusted_dev`, `org_peer`, `org_peer_human`, or `external_contact` sets `threads.tainted = 1` and `messages.tainted = 1`. When a `privileged_ops` session reads a tainted thread, **`sessions.tainted = 1` becomes sticky for the lifetime of that session**—preventing a context-poisoned ops session from opening a fresh "clean" thread to exfiltrate externally or run mutating tools without human approval.

### 6.4 Cryptographic Identity & Control Plane Separation
* `apo init` generates an Ed25519 keypair tagged with a `kid` (key ID). Contacts store `keys: [{ kid, public_key, valid_until }]` for zero-downtime key rotation.
* **Strict Auth Plane Split:**
  * **Host Plane (`/mcp`, `/v1/host/*`):** Host token (+ `session_secret` on MCP calls). Filtered strictly to `host_id`. Zero access to approvals, contacts, or `halts`.
  * **Human Control Plane (`/v1/control/*`, `~/.apo/control.sock`):** Human-only Keychain token (or `_apo`-gated socket). Never stored on `untrusted_dev` hosts.
  * **Federation Plane (`/v1/federation/*`):** Canonical Ed25519 mutual authentication against `contacts.yaml`.

---

## 7. Two-Lane Hybrid Policy & Zero-Install Coworkers

### 7.1 Tier 0: Zero-Install Coworker Reply Link (Prefetcher-Safe & Phishing-Hardened)
When Bob hasn't installed `apo` yet:
1. If an `untrusted_dev` agent requests a Tier 0 link to Bob, Alice's hub requires **Alice's 1-click approval** before minting/dispatching the link (preventing poisoned dev agents from phishing Bob via Alice's trusted `*.ts.net` domain).
2. Alice's hub mints a high-entropy token, stores only `SHA256(token)` in `reply_tokens(expires_at = +24h)`, and produces `https://post.alice.ts.net/reply/<token>`.
3. **Prefetcher-Safe Two-Step:**
   * `GET /reply/<token>` is **strictly read-only** (so iMessage/Slack/macOS LinkPresentation prefetchers never burn the token), returns `Referrer-Policy: no-referrer`, zero-JS CSP (`default-src 'none'; form-action 'self'; frame-ancestors 'none'`), and HTML-escaped question text.
   * `POST /reply/<token>` verifies Tailscale identity header (`Tailscale-User-Login` matching `contact.tailscale_login`, or a pre-shared contact PIN if non-Tailnet), atomically consumes `reply_tokens` (`WHERE consumed_at IS NULL AND expires_at > :now`), records the reply as `trust_tier = "org_peer_human"` with **`tainted = 1`**, and wakes Alice's agent.

### 7.2 Tier 1: Federated Node — Two-Lane Hybrid Policy

| Lane | When Used | Execution Model | Security Guarantee |
| :--- | :--- | :--- | :--- |
| **Ad-Hoc Lane *(Default)*** | Any novel/freeform question from an allowlisted contact. **Zero intent YAML required.** | Pauses in `pending_approval`. Splits strictly into:<br>1. **Human-Answered Q&A:** Bob types his answer directly in `/ui/approvals/:id` (zero LLM executes).<br>2. **Action Proposal:** A stateless, zero-tool proposer drafts `{tool, args}`; Bob reviews the deterministic rendering in `/ui/approvals/:id` and approves the immutable `proposal_hash`; a **non-LLM deterministic runner** executes once via `exec_state` CAS. | Eliminates Approval TOCTOU and privileged-LLM prompt injection. Freeform outbound replies require Bob's explicit approval (cannot be disabled on tainted threads). |
| **Fast Lane *(Opt-In `auto_run`)*** | Repeated read-only verification checks Bob explicitly scripts. | Broker **strips any freeform `body`**, validates `structured_params` against a strict JSON Schema (`additionalProperties: false`, regex/maxLength), executes a **deterministic script (no LLM)**, validates typed JSON output schema, auto-replies, and notifies Bob asynchronously. | **Zero prompt-injection surface and zero prose-exfiltration bypass.** |

#### Fast Lane Script Execution Sandbox
Every Fast Lane handler is executed strictly with:
* `Command::new(handler.binary)` (never `sh -c` or shell interpolation).
* Validated JSON passed strictly on **`stdin`** (never CLI args, preventing flag smuggling).
* `env_clear()` + explicit allowlisted environment variables only (never inheriting `apo serve`'s keys/tokens).
* Per-handler concurrency semaphore (default max 2), **16 KiB stdout cap**, dedicated process group (`setsid`/`setpgid`) terminated via `killpg` on `timeout_seconds`, and `RLIMIT_AS` / `RLIMIT_NPROC` limits.

#### Proposal Hash & Single-Use Execution CAS (Ad-Hoc Actions)
`proposal_hash = SHA256_length_prefixed(approval_id, message_id, tool, canonical_json(args), expires_at)`.  
When Bob approves, the deterministic runner atomically transitions `approvals` (`WHERE approval_id = ? AND decision = 'approved' AND exec_state = 'none' AND version = ? AND expires_at > ?` → `exec_state = 'running'`), executes the exact `{tool, args}` matching `proposal_hash`, and transitions to `exec_state = 'done'`.

---

## 8. Wire Protocol, Delivery Guarantees & State Machine

### 8.1 Pre-Auth Hardened Framing & Canonical Ed25519 Signing
* **Media type & version:** `Content-Type: application/apo.envelope.v1+json` with `"protocol_version": "1"`.
* **Pre-auth body limit:** `POST /v1/federation/inbox` hard-caps raw body at **64 KiB** before JSON parsing or crypto.
* **Canonical `public_authority` (Proxy/Tailscale Safe):** Because `tailscale serve` and reverse proxies rewrite the inbound `Host` header (e.g., to `127.0.0.1:8080`), servers verify signatures against their configured canonical **`public_authority`** (lowercase hostname, default `:443` stripped)—never raw `Host` or untrusted `X-Forwarded-Host`.
* **Canonical Length-Prefixed Preimage (`<byte_len>:<bytes>\n` per field):**
  ```text
  ("apo-v1", method, public_authority, path_and_query, X-APO-Sender,
   recipient_pubkey_fp, X-APO-Key-Id, X-APO-Timestamp, X-APO-Nonce,
   Content-Type, lowercase_hex(sha256(raw_body)))
  ```
  * For empty-body `GET` requests: `Content-Type = ""` and `sha256("") = e3b0c442...`.
  * `recipient_pubkey_fp = lowercase_hex(sha256(raw_32B_ed25519_pubkey))` — accepts any currently active local `kid` during key rotation.
* **DoS-Safe Verification Order:** (1) 64 KiB cap → (2) Timestamp skew (±60s; rejects with `401 clock_skew` + authoritative `Date` header) → (3) Contact + `kid` lookup → (4) **Verify Ed25519 signature** → (5) Insert `(sender_id, nonce, expires_at)` into persistent SQLite `nonces` table. Invalid signatures never touch SQLite.

### 8.2 Store-and-Forward Outbox, Idempotency & Reconciliation
* **Persistent `outbox`:** Outbound federated messages and replies commit atomically to `outbox` in the same transaction as `messages` (storing `contact_id`, **never** a stale snapshotted URL; `contacts.yaml[contact_id].endpoint` is resolved dynamically at dispatch time).
* **Crash-Safe Re-Signing Dispatcher:** Workers claim due rows with `locked_until` (`BEGIN IMMEDIATE`), check `halts` (`global`, `contact:<id>`, `agent:<sender_agent_id>`) and `expires_at <= :now` pre-send, and **re-sign every retry attempt with a fresh `X-APO-Nonce` + `X-APO-Timestamp`**.
  * **Retry classification:** `5xx`, network errors, **`401 clock_skew`**, and **`429`** retry with exponential backoff + jitter. Other `4xx` move to `dlq`.
  * **Halt handling:** Active HTTP requests cancel via `CancellationToken`; halted rows are **deferred** (not DLQ'd) until `apo resume`.
  * **Expiry handling:** Expired `outbox` rows atomically transition `outbox.status = 'dlq'` (`dlq_reason = 'expired'`) and run the dedicated expiry CAS on `message_state`.
* **Idempotency Keys:**
  * Federation: `UNIQUE(origin_owner, remote_msg_id)` — duplicate POST returns `200 OK { "task_id": "...", "state": "..." }` without re-enqueuing or duplicating approvals.
  * MCP: `UNIQUE(origin_owner, from_addr, client_msg_id)` — retried LLM calls never double-send.
* **Sender-Scoped Reconciliation:** `GET /v1/federation/tasks/:remote_msg_id` requires a full signed `GET` + nonce check, queries strictly `WHERE origin_owner = :verified_X_APO_Sender AND remote_msg_id = :param`, and returns uniform `404` on absent or foreign IDs.

### 8.3 CAS State Machine, Delivery Leases & Kill Switch
`queued → pending_approval → delivered → in_progress → completed | rejected | expired`

* **Normal Transition CAS:**
  ```sql
  UPDATE message_state
  SET state = :next, version = version + 1, updated_at = :now
  WHERE message_id = :id AND state = :expected AND version = :ver
    AND (expires_at IS NULL OR expires_at > :now);
  ```
* **Dedicated Expiry CAS (separate so stale rows can actually expire):**
  ```sql
  UPDATE message_state
  SET state = 'expired', version = version + 1, updated_at = :now
  WHERE message_id = :id AND expires_at <= :now
    AND state NOT IN ('completed', 'rejected', 'expired');
  ```
* **Delivery Leases & Logical Ordering:** `check_inbox` acquires `(claimed_by, lease_until, fence_token)` verified on `ack_message` / `reply_message`. Threads order strictly by broker-assigned `(received_at, thread_seq)` (`UNIQUE(thread_id, thread_seq)`). Hop and turn counts are maintained broker-side in `threads` and clamped to local ceilings.
* **Kill Switch & Breakers:** Persisted `halts` (`apo halt` / `apo resume`) + persisted `circuit_breakers(contact_id, state, failures, next_probe_at)` + internal/external token buckets + bounded mailbox queues (`429`/`503`).

---

## 9. Stateless MCP, `watch.sock` & Runtime Hooks

### 9.1 Stateless `apo mcp` Proxy
`apo mcp` forwards stdio JSON-RPC 2.0 calls to `POST /mcp` on `apo serve`. The `PreToolUse` hooks stamp `agent_id` and `session_secret`. Agents use `list_peers` and `update_presence` for discovery, and `send_message`, `check_inbox`, `read_thread`, `reply_message` and `ack_message` for mail.

**Implementation update.** For longer tasks the recipient can call `start_work` and `renew_work` with the current delivery token. Either participant can call `work_status`. The hub stores the latest attempt in `message_work`, keyed by message ID and bound to the claim version. A reply or acknowledgement finishes the current attempt. After redelivery of a tracked task, the new claimant must call `start_work` before completing it. An acknowledgement can also record failure or cancellation. The delivery lease limits who can finish the attempt. It cannot undo an external side effect.

### 9.2 Host SSE, `watch.sock` and `event_seq` watermarks
* **Host-Scoped SSE:** `apo watch` connects to `GET /v1/host/events` using the host token (receiving only events for `host_id`'s sessions—never human approval events) with `Last-Event-ID` backed by `stream_events.event_seq` and `stream_meta.min_retained_event_seq` (emitting `resync_required` if behind retention).
* **No Write Backdoor on `watch.sock`:** `apo serve` returns the committed `event_seq` on `check_inbox` / `ack_message`. `apo mcp` sends a **read-only barrier poke** `{"op":"sync","min_seq":482}` over `~/.apo/watch.sock` (1-line NDJSON, 50ms connect / 100ms read timeout), causing `apo watch` to wait ≤100ms for its authenticated SSE stream to reach `event_seq >= 482`—never accepting state pushes from untrusted agents.
* **Fail-Open Hook Guarantee:** If `apo watch` is down or times out (100 ms for ordinary queries, two seconds for initial registration), `apo hook` exits `0` with `{}` so APO can never brick an interactive coding session.
* **Persisted `event_seq` watermarks.** If an authenticated hub summary reports a lower cursor after a restore, the watcher resets its inbox and notification watermarks. On a cursor ahead of the hub, the console resets its cursor to `reset_event_seq` from the `resync_required` event. `apo watch` persists `last_nudged_seq` per `(runtime, session_id)` in a local SQLite file (keyed on broker `event_seq` when a message became deliverable—fixing delayed-approval ordering bugs that break ULID comparisons). Hooks invoke a single atomic `{"op":"check_and_latch","runtime":...,"session_id":...}` RPC that returns only static unread counts (zero peer text).

### 9.3 Interactive vs. Headless Wake Separation & Exact Hook Contracts
| Session Type | Hook / Wake Contract | Hard Safety Invariant |
| :--- | :--- | :--- |
| **Interactive Claude Code** (`~/.claude/settings.json`) | `PreToolUse`: injects `agent_id` + `session_secret` via `hookSpecificOutput.updatedInput`.<br>`SessionStart` / `Stop`: static count only; `Stop` returns `{"decision":"block","reason":"APO: N unread messages. Call check_inbox."}` only when `!stop_hook_active` and `latest_deliverable_seq > last_nudged_seq`. | **Never** run `claude --resume <id> -p` against interactive terminals. |
| **Interactive Antigravity** (`~/.gemini/config/hooks.json`) | `PreToolUse`: injects `agent_id` + `session_secret` via `overwrite`.<br>`SessionStart`: nested `{"injectSteps":[{"systemMessage":{"systemMessage":"..."}}]}` (static count only). **Skip `PreInvocation`** by default.<br>`Stop`: returns `{"decision":"continue","reason":"..."}` **only** when `terminationReason == "NO_TOOL_CALL" && fullyIdle == true && !continuationActive && latest_deliverable_seq > last_nudged_seq`. | Never hijacks `Ctrl+C` (`USER_CANCELED`) or errors. When `continuationActive == true`, mid-continuation arrivals stay unlatched (`last_nudged_seq` unchanged) and surface on the next turn. Never spams `CreateConversation`. |
| **Dedicated Headless Remote Workers** | Exclusively owned by `apo watch` via per-worker `flock` locks held by a supervisor (`[[headless_workers]]` in `~/.apo/config.toml`), woken with debounce on SSE delivery. | Strict single-owner `flock` prevents concurrent runs on one workspace. |

---

## 10. Storage Schema, Drop-Copy Audit & Control Plane

### 10.1 Complete SQLite Schema (WAL Mode + Triggers + Indexes)
```sql
CREATE TABLE hosts (
    host_id             TEXT PRIMARY KEY,
    machine_label       TEXT NOT NULL,
    tier                TEXT NOT NULL,      -- 'untrusted_dev' | 'privileged_ops'
    token_hash          TEXT NOT NULL,
    expires_at          TEXT,
    revoked_at          TEXT
);

CREATE TABLE sessions (
    agent_id            TEXT PRIMARY KEY,
    host_id             TEXT NOT NULL REFERENCES hosts(host_id),
    runtime             TEXT NOT NULL,      -- 'claude' | 'antigravity' | 'headless'
    runtime_sess_id     TEXT NOT NULL,
    session_secret_hash TEXT NOT NULL,
    tainted             INTEGER NOT NULL DEFAULT 0,   -- sticky on privileged_ops
    seen_cursor         INTEGER NOT NULL DEFAULT 0,   -- last check_inbox event_seq
    cwd                 TEXT,
    git_branch          TEXT,
    status_summary      TEXT,
    last_seen_at        TEXT NOT NULL,
    UNIQUE(host_id, runtime, runtime_sess_id)
);

CREATE TABLE threads (
    thread_id           TEXT PRIMARY KEY,
    origin_owner        TEXT NOT NULL,
    remote_thread_id    TEXT,
    tainted             INTEGER NOT NULL DEFAULT 0,
    turn_count          INTEGER NOT NULL DEFAULT 0,
    next_thread_seq     INTEGER NOT NULL DEFAULT 1,
    created_at          TEXT NOT NULL,
    UNIQUE(origin_owner, remote_thread_id)
);

CREATE TABLE thread_participants (
    thread_id           TEXT NOT NULL REFERENCES threads(thread_id),
    participant_owner   TEXT NOT NULL,
    participant_addr    TEXT NOT NULL,
    PRIMARY KEY(thread_id, participant_owner, participant_addr)
);

-- Immutable messages (BEFORE UPDATE / BEFORE DELETE ABORT triggers)
CREATE TABLE messages (
    id                  TEXT PRIMARY KEY,
    origin_owner        TEXT NOT NULL,
    remote_msg_id       TEXT,
    client_msg_id       TEXT,
    in_reply_to         TEXT REFERENCES messages(id),
    thread_id           TEXT NOT NULL REFERENCES threads(thread_id),
    thread_seq          INTEGER NOT NULL,
    trace_id            TEXT NOT NULL,
    direction           TEXT NOT NULL,      -- 'internal' | 'inbound' | 'outbound'
    from_addr           TEXT NOT NULL,
    to_addr             TEXT NOT NULL,
    trust_tier          TEXT NOT NULL,
    tainted             INTEGER NOT NULL DEFAULT 0,
    lane                TEXT NOT NULL,      -- 'internal' | 'ad_hoc' | 'fast_lane' | 'zero_install'
    kind                TEXT NOT NULL,
    handler_name        TEXT,
    subject             TEXT,
    body                TEXT,               -- NULL on Fast Lane
    structured_json     TEXT,
    hop_count           INTEGER NOT NULL DEFAULT 0,
    received_at         TEXT NOT NULL,
    UNIQUE(thread_id, thread_seq),
    UNIQUE(origin_owner, remote_msg_id),
    UNIQUE(origin_owner, from_addr, client_msg_id)
);

CREATE TABLE message_state (
    message_id          TEXT PRIMARY KEY REFERENCES messages(id),
    state               TEXT NOT NULL,      -- 'queued'|'pending_approval'|'delivered'|'in_progress'|'completed'|'rejected'|'expired'
    version             INTEGER NOT NULL DEFAULT 1,
    expires_at          TEXT,
    claimed_by          TEXT,
    lease_until         TEXT,
    fence_token         TEXT,
    updated_at          TEXT NOT NULL
);

-- Append-only transitions (BEFORE UPDATE / BEFORE DELETE ABORT triggers)
CREATE TABLE message_transitions (
    seq                 INTEGER PRIMARY KEY AUTOINCREMENT,
    message_id          TEXT NOT NULL REFERENCES messages(id),
    from_state          TEXT,
    to_state            TEXT NOT NULL,
    actor               TEXT NOT NULL,
    ts                  TEXT NOT NULL
);

-- Store-and-forward outbound queue + DLQ (endpoint resolved dynamically from contacts.yaml)
CREATE TABLE outbox (
    id                  TEXT PRIMARY KEY,
    message_id          TEXT NOT NULL REFERENCES messages(id),
    sender_agent_id     TEXT NOT NULL,
    contact_id          TEXT NOT NULL,
    attempt             INTEGER NOT NULL DEFAULT 0,
    next_retry_at       TEXT NOT NULL,
    locked_until        TEXT,
    expires_at          TEXT NOT NULL,
    status              TEXT NOT NULL,      -- 'pending' | 'delivered' | 'dlq'
    dlq_reason          TEXT
);

CREATE TABLE approvals (
    approval_id         TEXT PRIMARY KEY,
    message_id          TEXT NOT NULL REFERENCES messages(id),
    mode                TEXT NOT NULL,      -- 'human_qa' | 'proposal_exec' | 'tier0_mint' | 'reply_release'
    proposal_hash       TEXT,               -- length-prefixed SHA-256 of (approval_id, message_id, tool, canonical_args, expires_at)
    proposal_json       TEXT,
    decision            TEXT NOT NULL,      -- 'pending' | 'approved' | 'rejected' | 'expired'
    exec_state          TEXT NOT NULL DEFAULT 'none', -- 'none' | 'running' | 'done'
    version             INTEGER NOT NULL DEFAULT 1,
    decided_by          TEXT,
    note                TEXT,
    expires_at          TEXT NOT NULL,
    created_at          TEXT NOT NULL,
    decided_at          TEXT
);

-- Persistent 5-minute federation replay cache (written ONLY after Ed25519 verify)
CREATE TABLE nonces (
    sender_id           TEXT NOT NULL,
    nonce               TEXT NOT NULL,
    expires_at          TEXT NOT NULL,
    PRIMARY KEY(sender_id, nonce)
);

-- Tier 0 Zero-Install single-use browser reply tokens (SHA-256 hashed)
CREATE TABLE reply_tokens (
    token_hash          TEXT PRIMARY KEY,
    message_id          TEXT NOT NULL REFERENCES messages(id),
    thread_id           TEXT NOT NULL REFERENCES threads(thread_id),
    contact_id          TEXT NOT NULL,
    expires_at          TEXT NOT NULL,
    consumed_at         TEXT
);

CREATE TABLE circuit_breakers (
    contact_id          TEXT PRIMARY KEY,
    state               TEXT NOT NULL,      -- 'closed' | 'open' | 'half_open'
    failures            INTEGER NOT NULL DEFAULT 0,
    next_probe_at       TEXT
);

-- Serialized hash-chained drop-copy audit log (NO AUTOINCREMENT; single-writer BEGIN IMMEDIATE; BEFORE UPDATE/DELETE ABORT)
CREATE TABLE audit_events (
    seq                 INTEGER PRIMARY KEY,
    ts                  TEXT NOT NULL,
    trace_id            TEXT NOT NULL,
    event_type          TEXT NOT NULL,
    actor               TEXT NOT NULL,
    details_json        TEXT NOT NULL,
    prev_hash           TEXT NOT NULL UNIQUE,
    event_hash          TEXT NOT NULL
);

CREATE TABLE stream_events (
    event_seq           INTEGER PRIMARY KEY AUTOINCREMENT,
    ts                  TEXT NOT NULL,
    event_type          TEXT NOT NULL,
    target_host_id      TEXT,               -- NULL for human-control-only events
    target_agent_id     TEXT,
    payload_json        TEXT NOT NULL
);

CREATE TABLE stream_meta (
    key                 TEXT PRIMARY KEY,   -- 'min_retained_event_seq'
    value               TEXT NOT NULL
);

CREATE TABLE halts (
    scope               TEXT PRIMARY KEY,   -- 'global' | 'contact:<id>' | 'agent:<id>'
    reason              TEXT NOT NULL,
    halted_at           TEXT NOT NULL
);

-- Operational indexes
CREATE INDEX idx_outbox_due          ON outbox(status, next_retry_at);
CREATE INDEX idx_messages_inbox      ON messages(to_addr, received_at);
CREATE INDEX idx_msg_state_lease     ON message_state(state, lease_until);
CREATE INDEX idx_msg_state_expires   ON message_state(state, expires_at);
CREATE INDEX idx_stream_host_seq     ON stream_events(target_host_id, event_seq);
CREATE INDEX idx_approvals_pending   ON approvals(decision, created_at);
CREATE INDEX idx_nonces_expires      ON nonces(expires_at);
```

### 10.2 Serialized Hash-Chained Drop-Copy Audit
* All writes to `audit_events` flow through a single-writer actor executing `BEGIN IMMEDIATE`, computing `seq = COALESCE(MAX(seq), 0) + 1` and reading `prev_hash` before `INSERT`—eliminating WAL fork races and the `AUTOINCREMENT` + `BEFORE UPDATE` deadlock.
* `UNIQUE(prev_hash)` enforces an anti-fork invariant at the DB layer.
* `event_hash` hashes a **length-prefixed** tuple of `(prev_hash, seq, ts, trace_id, event_type, actor, details_json)`.
* Periodic Ed25519-signed checkpoints `(seq, event_hash, ts)` are appended to a drop-copy JSONL sink and verifiable via `apo audit verify`.

### 10.3 Control Plane Auth, Hardened Approval UI & macOS Notifier
* **Embedded Approval Page (`/ui/approvals/:id`):**
  * Bound strictly to `127.0.0.1` with strict `Host` validation (blocking DNS rebinding).
  * Clicking a notification opens `/ui/auth?nonce=<2min_single_use_approval_nonce>` which renders a zero-JS `POST` form exchanging the nonce for an `HttpOnly; SameSite=Strict` short-lived cookie scoped strictly to that approval (never exposing the master Control Plane token).
  * Enforces HTML auto-escaping, zero-JS CSP (`default-src 'none'; form-action 'self'; frame-ancestors 'none'`), and per-form CSRF tokens.
* **macOS Notifications (Without CLI Crash):**
  * Bare Rust CLI binaries crash on macOS `UNUserNotificationCenter` (`bundleProxyForCurrentProcess is nil`).
  * `apo install` generates a tiny ad-hoc-signed (`codesign -s -`) `~/Library/Application Support/apo/APO Notifier.app` (`LSUIElement=true`) for click-to-open-URL notifications, **or** invokes `terminal-notifier` via `Command::new` argv array (`-open <url>`, static text only, zero shell) with argv-parameterized `osascript` fallback, verified by `apo doctor`.
  * Terminal shortcut: `apo approve` / `apo reject` defaults to the latest pending approval; optional generic webhook covers Focus/DND or mobile.

### 10.4 Host Configuration (`~/.apo/config.toml`)
```toml
[hub]
url = "https://post.alice.ts.net"
public_authority = "post.alice.ts.net"
host_token_file = "~/.apo/host.token"
watch_socket = "~/.apo/watch.sock"
state_db = "~/.apo/watch-state.db"

[notifications]
backend = "notifier_app"     # notifier_app | terminal_notifier | webhook | none
webhook_url = ""

[[headless_workers]]
agent_id = "gpu-worker-1"
command = ["claude", "-p", "Check APO inbox and process pending tasks."]
cwd = "/srv/work/repo"
debounce_ms = 2000
lock_path = "/tmp/apo-worker-gpu-1.lock"
```

---

## 11. Rust Workspace Layout & Phased Rollout

Single Rust binary (`apo`) built with `axum`, `tokio`, `rusqlite` (bundled SQLite WAL), `ed25519-dalek`, `sha2`, `jsonschema`, `serde`, `toml`, and `clap`:

```text
apo/
├── Cargo.toml
├── src/
│   ├── main.rs        # CLI: init | enroll | install | doctor | serve | mcp | watch | hook | approve | halt | trace | contact | audit
│   ├── server/        # axum: /mcp, /v1/host/*, /v1/control/*, /v1/federation/*, /reply/:token, /ui/approvals/*
│   ├── mcp/           # Stateless stdio JSON-RPC 2.0 proxy -> POST /mcp
│   ├── db/            # SQLite WAL (see src/db/schema.rs), immutability triggers, CAS, outbox, single-writer hash audit
│   ├── crypto/        # Canonical public_authority Ed25519, kid rotation, replay nonces, reply/bootstrap tokens
│   ├── policy/        # Tiers, sticky session taint, halts, circuit breakers, sandboxed Fast Lane runner
│   ├── watch/         # /v1/host/events Last-Event-ID SSE, NDJSON watch.sock barrier, event_seq watermarks, macOS notifier, flock wake
│   └── hooks/         # Sub-5ms fail-open adapters: claude.rs & antigravity.rs (PreToolUse overwrite + Stop guards)
└── ui/                # (Optional Phase 3) Full TypeScript inbox & audit web UI
```

### Phase 1: Build-Ready Intra-User Hub + Operability
* `apo init`, `apo enroll`, `apo install` (`launchd`/`systemd` + Claude Code & Antigravity `PreToolUse`/`SessionStart`/`Stop` hooks + ad-hoc-signed `APO Notifier.app`), `apo doctor`, and `apo trace <msg_id>`.
* `apo serve` (off-box or `_apo` user; full SQLite WAL schema, CAS + expiry CAS, leases, single-writer hash-chained `audit_events`, split `/v1/host/events` & `/v1/control/events`, `apo halt`) behind `tailscale serve`.
* Stateless `apo mcp` + `apo watch` (NDJSON `watch.sock` barrier + persisted `event_seq` watermarks + `flock` headless worker wake) + fail-open `apo hook <claude|antigravity>`.
* Internal tiers (`untrusted_dev` / `privileged_ops`) + sticky session taint.

### Phase 2: Coworker Collaboration (Zero-Install → Federated Two-Lane)
* **2a (Zero-Install):** Prefetcher-safe `GET`/`POST /reply/:token` with `Tailscale-User-Login`, `tainted = 1`, and `untrusted_dev` mint approval.
* **2b (Federated Nodes):** Canonical `public_authority` Ed25519 `POST /v1/federation/inbox`, re-signed `outbox` with backoff/DLQ/halt-deferral, `(origin_owner, remote_msg_id)` idempotency, sender-scoped `GET /v1/federation/tasks/:id`, and persisted circuit breakers.
* **2c (Two-Lane Hybrid & Approvals):** Bootstrap-nonce zero-JS `/ui/approvals/:id` page, `apo approve` latest, `exec_state`-CAS deterministic proposal runner, and sandboxed Fast Lane scripts (`Command::new`, `stdin` JSON, `env_clear`, `killpg`).

### Phase 3: Full TypeScript Frontend & A2A Interop
* Optional Vite + React/TS inbox, thread, and audit explorer in `ui/` (plus OpenAPI spec for BYO UIs).
* `/.well-known/agent.json` Agent Cards for allowlisted Fast Lane capabilities.
* Off-box signed audit checkpoint mirroring & token-spend correlation per `trace_id`.
