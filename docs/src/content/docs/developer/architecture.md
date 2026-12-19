---
title: Architecture
description: Follow a GET through the seven crates and locate the code that owns a decision, its presentation and its audit record.
publishedAt: 2026-08-31
updatedAt: 2026-12-20
tags:
  - architecture
  - developer
sidebar:
  order: 1
---

In [your first GET](/guides/getting-started/), a loopback denial and an HTTP 200 share a transaction ID. Three independent choices explain that result. Policy identifies a protected address. Observe records the denial without applying it. The interactive hook waits for the operator to continue.

## Decision flow

```mermaid
sequenceDiagram
    accTitle: The first GET in Observe mode
    accDescr: Freja checks the requested target and each resolved address, records a loopback denial in Observe mode, and forwards the request after the operator continues it.
    participant C as curl
    participant F as freja-proxy
    participant P as freja-policy
    participant U as TUI
    participant S as Server
    C->>F: GET http://127.0.0.1:3001/get?...
    F->>P: RequestedTargetFacts
    P-->>F: Allow
    F->>P: ResolvedTargetFacts
    P-->>F: HttpReject (Observe)
    F->>P: HTTP request facts
    P-->>F: Allow
    F->>U: Bounded request copy
    U-->>F: c (Continue)
    F->>S: GET /get?...
    S-->>F: 200 OK
    F-->>C: 200 OK
```

The diagram follows the HTTP message. The upstream TCP socket can already be open during the pause. For a hostname Freja evaluates the requested target before DNS and checks every address returned. A detour or a new destination repeats those checks. Response checks, audit publication and UI observations are omitted for clarity.

## Crate boundaries

| Change | Owner |
| --- | --- |
| CLI startup, signals and replay | `freja` |
| TOML, defaults and validation | `freja-config` |
| Identifiers, facts and traces | `freja-domain` |
| Rules, detectors and hooks | `freja-policy` |
| Sockets, HTTP and relay | `freja-proxy` |
| Terminal and editor | `freja-ui` |
| Redaction, records and signatures | `freja-audit` |

### `freja`

The CLI owns concrete Tokio listeners, signals, audit writing, repeat execution and offline replay. It converts compiled values to subsystem-owned settings and adapts data-plane events to the UI. Only this application boundary erases errors into `AppError`. Library crates expose concrete errors and forbid unsafe code.

Before binding, bootstrap selects ordinary tracing or a bounded TUI router. It tracks the router with the terminal thread and groups the repeat executor with both channel endpoints. On shutdown, signal errors and writer failures enter the same drain path. Disconnect tracing before joining the terminal thread. A consumed audit task result must never be polled again.

### `freja-config`

`RawConfig → ValidatedConfig → CompiledConfig` separates TOML parsing, cross-field validation and construction of immutable policy and inspection programs. Without a path the CLI adds one loopback HTTP listener to `RawConfig::default()` and uses the same compiler. A file must declare its own listeners.

The `raw`, `validation` and `compiled` modules own their respective stages. Nonzero bounds, exposure and authentication, mode combinations, TLS inputs, capture, rules and detectors are checked before binding. Validated signing and interception options group their required inputs together.

### `freja-domain`

Every connection has a `SessionId` and every HTTP exchange a `TransactionId`. This crate defines endpoints, listener specifications, modes, facts, findings and decisions without runtime or parser types. Constructors enforce three-digit `HttpStatusCode` values and nonempty `ByteRange` values. `Decision` derives the trace category from its action and rejects a disagreement during deserialization.

### `freja-policy`

The first matching ACL rule wins at each stage. Destination guards operate independently. Fixed-pattern scanners retain bounded overlap across reads. A detector produces a `Finding` and policy turns it into a `Decision` with a `DecisionTrace`. [Typed hooks](../hooks/) use snapshots and mutation plans without access to live sessions.

### `freja-proxy`

Hyper 1.x owns HTTP state. Freja validates the target, regenerates `Host`, strips hop-by-hop fields, rejects ambiguous framing and streams bodies. `ForwardTarget` requires an origin-form URI. `TargetAuthority` validates host and port. Only an absent port gets a default. Empty, zero or out-of-range explicit ports fail before evaluation.

Within `freja-proxy`, each `HttpExchange` carries the client IP, session ID and transaction ID. Plain forwarding, intercepted HTTP and Repeat share request and response ACLs, automatic hooks, bounded body inspection and audit publication. A denied response produces a block page for a live client and a `PolicyDenied` result for Repeat.

- CONNECT requires upstream TCP before success. Hostname-allowlisted interception uses a protected CA, rcgen SAN certificates and a bounded host/ALPN cache. Freja authenticates upstream TLS with the selected `h2` or `http/1.1`. Hyper handles inner exchanges pinned to the CONNECT target through the ordinary policy and audit path.
- Static TCP and SOCKS5 share authorization, bounded relay, inspection, hooks, metrics and shutdown. Constructors take `ProxyLimits` and proxy-owned TLS and capture settings. The optional Pingora 0.8.1 `ServerApp` adapter is compile-tested separately from the CLI lifecycle. [Engine boundaries](../engine-boundary/).
- Only an attached TUI enables the private HTTP/1 ingress framer via `UiCaptureSettings`. It identifies lengths, chunked trailers, informational and close-delimited responses for Raw display. It cannot influence forwarding. Intercepted HTTP and local responses have semantic views only.
- The sequential Repeat executor consumes bounded drafts, assigns new IDs and keeps the original client IP for policy. It rechecks destinations, HTTP policy, inspection, hooks, TLS, audit and replay facts. It skips listener authentication and the interactive pause. Both channels and response retention are bounded.

### `freja-ui`

An isolated thread with an RAII guard owns the terminal. A saturated UI channel drops snapshots and logs and increments a counter. An interactive request travels separately through a bounded channel, semaphore, deadline and oneshot reply. Only a complete bounded request pauses once. Responses and TCP never wait for the operator.

The editor owns a copy. `vim-navigation` handles Normal/Insert text and cursor state. Freja maps keys, escapes controls, wraps lines and validates an atomic header/body plan. Routing and framing remain with the proxy. See [Traffic, Diagnostics and Repeat](/guides/tui-and-hooks/).

### `freja-audit`

The bounded audit channel has its own failure policy. Validated events are redacted before serialization and hashing. Each record links to the previous one. Ed25519 checkpoints require an independently trusted key for authenticity. New files use [schema 2](/reference/audit-schema/), and replay also accepts version 1.

## Reload state

SIGHUP compiles and checks the entire candidate before a single `ArcSwap` replaces the immutable ACL, guards, enforcement mode, inspection program, inspection mode and policy generation. Readers see one consistent snapshot. A running scanner keeps its original inspection mode, program and enforcement mode. Its audit records retain the generation it started with. Resource changes require restart.

## Rule inspection evidence

The evaluator returns a borrowed `RuleDefinition` and exact ACL outcome counts with each decision. For attached observers the proxy copies evidence from that snapshot into `DecisionMade` with the `EvaluationTarget`. The adapter passes a `TraceSnapshot` to the UI. This keeps addresses, definitions and decisions together across reloads. The UI never re-evaluates old inputs or looks up a newer definition by ID.

| Retained data | Maximum |
| --- | --- |
| Selected conditions and action | 16 KiB each |
| Ordered ACL definitions and results | First 64 rules, 16 KiB total. Counts cover the full list. |
| Reasons | 64, each criterion and value up to 1 KiB |
| Request context | 16 KiB |

Omissions are visible. Diagnostics pins one detail by process-local evaluation identity and transaction or session ID. Eviction leaves a missing selection. Definitions stay out of serialized UI events, audit and replay. `freja-ui` uses `freja-policy::evidence` even with ratatui disabled.

## Core invariants

- Keep Pingora and runtime types out of policy and domain models. Preserve the [dependency gate](../testing/) across the seven crates. The [test server](../../use-cases/browser-form-lab/) is an independent, unpublished development workspace.
- After CONNECT commits, close and audit tunnel failures. Apply typed mutations to decoded bodies and rebuild framing before sending.
- Keep UI, enforcement, hooks and TLS independent. Bound connections, bytes, queues, caches, pauses and timeouts. Require explicit opt-ins for remote access, payload capture and TLS interception.
