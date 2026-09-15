---
title: Architecture
description: Crate boundaries, data flow, runtime snapshots, and invariants for Freja contributors.
publishedAt: 2026-08-31
updatedAt: 2026-09-15
tags:
  - architecture
  - developer
sidebar:
  order: 1
---

Freja separates framework-independent security decisions from runtime and wire
mechanics. Pingora types exist only in its adapter; domain, configuration,
policy, inspection, audit, hooks, and UI do not depend on them.

```mermaid
flowchart TD
    accTitle: Freja component and data flow
    accDescr: Configuration compiles into a policy snapshot shared by the HTTP, TCP, and SOCKS5 paths, which publish bounded audit and UI events for storage and replay.
    R[RawConfig] --> V[ValidatedConfig]
    V --> C[CompiledConfig]
    C --> S[ArcSwap policy snapshot]
    L[Tokio listeners or Pingora ServerApp] --> H[Hyper HTTP/1 engine]
    L --> T[Static TCP relay]
    L --> K[SOCKS5 CONNECT]
    H --> X[CONNECT tunnel or opt-in TLS interception]
    H --> S
    T --> S
    K --> S
    X --> S
    S --> I[Streaming or preflight inspection]
    I --> A[Bounded critical audit]
    I --> E[Best-effort data-plane events]
    E --> U[UI adapter and immutable UI events]
    A --> J[Hash-chained JSONL and signed checkpoints]
    J --> P[Offline replay]
```

## Crate boundaries

The independent, non-published `examples/http-test-server` is a development
origin outside these seven crates. Its `/lab` serves fixed same-origin HTML,
CSS and JavaScript for short URL-encoded GET/POST input. Application form
decoding stays in the example and does not participate in Freja's HTTP parsing,
policy or TUI operations. Its integration tests depend on Freja; no production
crate depends on the example. See the [browser form lab](../../use-cases/browser-form-lab/).

### `freja-domain`

Owns validated identifiers, endpoints, runtime modes, narrowly shaped facts,
findings, decisions, traces, and listener specifications. Every connection has
a `SessionId`; every HTTP exchange has a `TransactionId`. It has no async
runtime, parser, or Pingora dependency.

Domain constructors preserve relationships that primitives cannot express:
HTTP status values are three-digit `HttpStatusCode` values, finding offsets are
non-empty `ByteRange` values, and a `Decision` derives its trace's final-action
category from the action. Deserialization rejects a decision whose action and
trace disagree.

### `freja-config`

Owns the only configuration compiler. The typestate path rejects invalid mode
combinations, zero bounds, unsafe remote exposure, unbounded capture, malformed
credential digests, empty CONNECT/interception allowlists, and invalid policy
or detector inputs before sockets open.

Internally, `raw` owns the Serde-facing TOML model, `validation` owns semantic
and cross-field invariants, and `compiled` builds the immutable policy and
inspection programs. Listener, resource-limit, audit, inspection, and TLS
rules are isolated within their owning stage; the crate root only exposes the
stable public API. Validated bounds use non-zero values, and enabled checkpoint
signing and TLS interception are grouped types rather than combinations of
independent optional fields. For commandless/config-free startup, the `freja` composition
root adds one loopback HTTP listener to `RawConfig::default()` and still runs
the complete compiler before opening sockets; `freja-config` itself does not
invent a listener.

### `freja-policy`

Evaluates declaration-ordered first-match ACLs. Requested destinations are
checked before DNS; destination guards and ACLs then evaluate every address.
Detectors emit `Finding`; inspection policy converts findings into traced
decisions. Fixed-pattern scanners retain bounded overlap across chunks. Typed
automatic and interactive hooks live here without wire access.

### `freja-audit`

Serializes typed version-2 events after central redaction while replay remains
compatible with version 1. Status codes, authentication results, hook stages
and results, manual actions, terminal outcomes, schema versions, hashes, keys,
and signatures retain validated representations until serialization. Its bounded channel
and explicit fail-open/fail-closed behavior are independent from UI delivery.
Each record links to its predecessor; optional periodic Ed25519 checkpoints
authenticate retained positions when their public key is pinned externally.

### `freja-proxy`

Owns transport behavior. Hyper handles HTTP/1 absolute-form and CONNECT. Freja
regenerates `Host`, removes hop-by-hop headers, rejects ambiguous framing, and
streams bodies. CONNECT policy and upstream connection finish before the 200
response commits. Static TCP and SOCKS5 share destination authorization,
bounded relay, inspection, hooks, audit, metrics, and shutdown.

Absolute-form forwarding uses a `ForwardTarget` with a mandatory origin-form
URI. `TargetAuthority` owns the validated host and port and pins intercepted
requests to the CONNECT destination. Only an absent port uses the HTTP/HTTPS
default; an empty, zero, or out-of-range explicit port is rejected before
destination evaluation.

Public listener constructors consume proxy-owned `ProxyLimits`, and TLS/capture
setup uses proxy-owned validated inputs. `freja-config` values are translated
at the `freja` composition root instead of leaking configuration or UI types
into the data-plane crate.

When and only when the TUI is attached, proxy-owned `UiCaptureSettings` install
non-blocking ingress observers around plain explicit HTTP/1 streams. Hyper
remains authoritative for protocol parsing and forwarding. A private bounded
capture-only framer finds message boundaries for exact Raw presentation,
including content-length, chunked trailers, informational responses, and
close-delimited responses. Its result can only produce a best-effort UI event;
failure cannot accept, reject, mutate, or delay traffic. No third-party HTTP
wire-capture dependency or general-purpose public parser API is introduced.

TLS interception is hostname-opted. It establishes upstream TCP before CONNECT
commitment, negotiates downstream TLS, and authenticates upstream TLS with the
selected `h2` or `http/1.1` ALPN. Rcgen creates SAN-bearing leaves from a
protected CA; a bounded host-plus-ALPN cache stores server configurations.
Hyper decodes intercepted HTTP/1.1 and HTTP/2 and reconnects their semantic
exchanges to the same bounded HTTP policy, inspection, typed-hook, audit, and
replay pipeline.
The TUI presents those intercepted exchanges semantically; exact Raw capture
for persistent intercepted HTTP/1 and HTTP/2 framing is intentionally
unavailable until transaction correlation has a dedicated design.

A tracked sequential HTTP repeat executor consumes typed bounded drafts from
the TUI without depending on UI types. It assigns fresh flow identifiers,
preserves only the original source IP as policy input, and re-enters the normal
destination, HTTP policy, inspection, hook, authenticated TLS, audit, and replay
fact boundaries. Only interactive pausing and listener authentication are
skipped. Request/result channels and response retention are independently
bounded.

### `freja-ui`

Consumes immutable snapshots and owns the terminal on an isolated thread behind
an RAII restoration guard. In TUI mode the CLI formats operational tracing as
bounded immutable UI events, so no concurrent writer touches the raw terminal.
UI saturation drops snapshots or log lines and increments a metric. Interactive
requests use a separate bounded channel, paused-flow semaphore, timeout, and
oneshot response.
Traffic rows and repeat workspaces are bounded by configuration. Screen 1 correlates HTTP by
`TransactionId` and TCP by `SessionId`; screen 2 separates evidence, logs, and
statistics; screen 3 retains multiple HTTP/1.1 repeat drafts and only each
draft's latest result. HTTP interactive mode sends one complete bounded request snapshot
to the operator. The HTTP/1.1 text editor owns only that copied snapshot and
uses `vim-navigation` for its bounded Normal/Insert text and cursor state. Freja
continues to own terminal key translation, escaped soft-wrap rendering, and
conversion of a validated draft to an atomic typed header/body plan; method,
target, version, routing, and framing remain data-plane responsibilities.
Responses and TCP data never wait for a TUI decision.

Domain-owned `EvaluationTarget` snapshots describe requested or resolved
connection facts without runtime types. The proxy attaches them to best-effort
`DecisionMade` events, and the composition-root adapter preserves the pair in
the UI's bounded `TraceSnapshot` entries. The renderer never joins an evaluation
to the latest resolved address. These observer fields do not change the audit
schema, replay facts, or policy evaluation.

### `freja`

Is the bootstrap and error-erasure boundary. It starts multiple listener kinds,
owns signals and the audit writer, performs compatible SIGHUP reloads, and
verifies/replays stored input. It translates compiled configuration into
subsystem-owned runtime inputs and adapts UI-independent data-plane events to
the current presentation. It selects the normal terminal tracing writer or
the bounded TUI router before listener startup and disconnects that router
before joining the terminal thread. The production multi-listener runtime uses
Tokio; the generic Pingora 0.8.1 `ServerApp` adapter remains compile-tested.

Prepared and running TUI resources group the tracing route with the terminal
channel or thread handles. Repeat preparation similarly groups its executor
and request/result endpoints. Shutdown distinguishes a requested stop, another
failure, and an already-consumed audit result. Signal errors enter the same
drain path; audit failure still permits joining the terminal thread, and an
audit task that already completed is never polled twice.

## Decision flow

```mermaid
sequenceDiagram
    accTitle: Destination authorization sequence
    accDescr: A client target is checked before DNS, every resolved address is checked afterward, and only an allowed address is connected and audited.
    participant Client
    participant Proxy
    participant Policy
    participant DNS
    participant Upstream
    participant Audit

    Client->>Proxy: target and request metadata
    Proxy->>Policy: RequestedTargetFacts
    Policy-->>Proxy: Decision + DecisionTrace
    Proxy->>DNS: resolve allowed hostname
    DNS-->>Proxy: all IP answers
    loop every resolved address
        Proxy->>Policy: ResolvedTargetFacts
        Policy-->>Proxy: guard + ACL decisions
    end
    Proxy->>Upstream: connect selected allowed address
    Proxy->>Audit: facts, decisions, lifecycle
```

HTTP request/response facts and inspection findings add further policy stages,
but they never bypass requested/resolved authorization.

## Reload state

One immutable snapshot contains ACL, destination guard, enforcement mode,
inspection program, inspection mode, and policy generation. A compatible SIGHUP
candidate is fully parsed, validated, and compiled before one `ArcSwap` replaces
that snapshot. Existing tasks see either the old or new snapshot, never a mix of
fields. Resource-owning configuration remains restart-only.

## Core invariants

- Every selected DNS address is authorized; each detour or newly selected
  destination re-enters the same checks.
- No HTTP response is emitted after CONNECT tunnel commitment.
- Body mutation operates on decoded-body types and rebuilds framing.
- Forwarding never waits for UI publication; critical audit failure is never
  silently ignored.
- The default runtime is Tui + Observe + Interactive; the standard headless
  profile is Headless + Enforce + Disabled. Observe leaves policy actions
  unexecuted, while interactive operator decisions remain effective. These
  choices remain independent.
- Payload capture, TLS interception, and remote exposure are opt-ins.
- Connections, headers, body prefixes, caches, header/body reads, upstream
  connects, relay inactivity, paused flows, and channels are bounded.
- Library crates forbid unsafe code and expose concrete error enums.

## Rule inspection evidence

Policy evaluators return the selected borrowed `RuleDefinition` together with
their existing `Decision`. The ACL evaluator also returns borrowed ordered
configuration, exact outcome counts and a fixed array of the first 64 rule
outcomes. These are recorded during evaluation; UI rendering never re-runs
policy or retains borrowed request facts. The proxy snapshots it only for an attached observer,
with the enforcement mode from the same `DecisionSnapshot`. This avoids joining
by rule ID or consulting a newer policy after reload; an active scanner keeps
its original inspection program and enforcement mode. No policy archive is held.

`freja-policy::evidence` owns the bounded local definition view. Conditions and
actions are independently capped at 16 KiB during serialization, with explicit
incomplete flags. ACL context adds its default action and up to 64 declarations,
serialized under one shared 16 KiB limit, paired with actual nonmatch,
unavailable, matched or first-match-skipped results. Empty ACLs are explicit;
summary counts cover every declaration even when the list is truncated. The
selected declaration retains its own bounded definition. The composition root passes `RuleEvidence` through the
best-effort event adapter, and `freja-ui` retains it with the trace. The policy
dependency is consequently present even without the UI's `tui` feature;
ratatui remains optional. `UiEvent` serialization skips this sensitive field.
Audit events and replay never acquire a definition field.

The TUI assigns each retained evaluation a process-local identity, pins the
Diagnostics access by TransactionId/SessionId, and owns at most one additional
frozen detail. Arrival and reload cannot retarget it. Eviction leaves a missing
selection until explicit navigation. Rendering/input has no policy or network
side effects.
