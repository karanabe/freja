# Changelog

All notable changes to Freja are documented here. The seven published crates
share one version and are released together.

## 0.3.1

### Changed

- Shared HTTP policy checks, automatic hooks, body inspection and audit
  publication across plain forwarding, intercepted HTTP and Repeat.
- Unified header size accounting in the proxy and request editor, and grouped
  inspection and capture limits by traffic direction.

### Fixed

- Rejected empty, zero and out-of-range explicit ports before destination
  checks. HTTP and HTTPS defaults apply only when the port is absent.
- Kept edits tied to the original paused request when new traffic arrives
  and released expired pause snapshots.
- Drained owned tasks and restored the terminal on shutdown even when the
  audit writer or signal handler fails.
- Kept inspection records and executed actions tied to the policy generation
  that produced them across a reload.
- Closed Repeat connections on cancellation or timeout and made shutdown
  interrupt stalled response body reads in both inspection modes.

## 0.3.0

### Added

- Added a bounded HTTP/1.1 browser form lab at the standalone test origin's
  `/lab`, with synthetic GET/POST input, preserved re-entry, actual request
  receipts, and local browser/proxy tests for interception and Repeat.
- Added bounded per-decision connection context and read-only rule inspection
  to Diagnostics. Operators can correlate a decision with its request or
  destination and inspect the ordered inputs, outcomes, provenance, and policy
  generation that produced it without changing audit serialization.
- Added Vim-style modal request editing through `vim-navigation`, plus
  Ctrl+h/j/k/l aliases for moving between TUI panes.

### Changed

- Strengthened domain and configuration invariants with non-zero generations,
  sequence numbers, limits, and cache sizes; typed HTTP status codes and byte
  ranges; internally consistent decisions; and grouped TLS/checkpoint settings.
- Replaced free-form audit authentication, hook, manual-action, and flow-outcome
  strings with closed enums while preserving their existing JSON spellings.
- Made credential-equivalent proxy hashes redact themselves in `Debug` output,
  and made zero-sized TUI retention fail construction instead of being silently
  raised to one.
- Refreshed the documentation site navigation, accessible Mermaid rendering,
  typography, branding, and localized use-case structure.

### Fixed

- Kept request-editor carets and viewports stable across soft wrapping,
  scrolling, Unicode input, and repeated renders.
- Made the Repeat workspace list, editable request, and latest response
  independent focus stops so long results can be scrolled reliably.

### Upgrade notes

- Pin all Freja crates to `0.3.0`; mixed `0.2.x`/`0.3.x` workspace dependency
  sets are unsupported.
- Rust API consumers must use the validated constructors and accessors for
  `Decision`, `Finding`, audit records and contexts, and validated configuration
  values. `TuiModel::new` now returns `Result` for invalid zero limits;
  `DecisionMade` requires a target; and `TrafficRow::traces` contains
  `TraceSnapshot` values whose `trace` field holds the `DecisionTrace`.
- The audit JSON representation of existing records is unchanged, but unknown
  values in closed audit categories and zero sequence or policy-generation
  values are now rejected during deserialization.

## 0.2.0

### Added

- Added bounded TUI traffic and diagnostics views with correlated HTTP and TCP
  flows, Pretty/Raw/Hex presentation, and non-blocking event-loss counters.
- Added bounded interactive HTTP/1.1 request editing. Freja accepts typed
  header/body changes and keeps routing, protected headers, and wire framing in
  the data plane.
- Added bounded HTTP/1.1 Repeat workspaces for plain and intercepted requests.
  Each attempt receives fresh flow identifiers and re-enters destination,
  policy, inspection, hook, TLS, audit, and replay-fact processing.
- Added a loopback Axum test origin and focused headless/TUI configuration
  profiles for local verification.
- Added audit schema version 2 and the `http-repeat-started` provenance event.
  Replay remains compatible with schema versions 1 and 2.

### Changed

- Running `freja` or `freja run` without `--config` now starts a built-in
  loopback HTTP proxy. The application default is TUI + Observe + Interactive;
  the standard unattended profile is Headless + Enforce + Disabled.
- Raised the minimum supported Rust version from 1.88 to 1.98 while retaining
  Rust edition 2024, Pingora 0.8.1, and ratatui 0.30.2 as compatibility
  baselines.
- Split configuration, policy, proxy, audit, UI, and CLI internals into focused
  ownership modules without changing the seven-crate dependency direction.
- Clarified that the shipped multi-listener CLI owns concrete Tokio listeners;
  `freja-proxy/pingora-adapter` remains an isolated compatibility boundary.

### Upgrade notes

- Pin all Freja crates to `0.2.0`; mixed `0.1.x`/`0.2.x` workspace dependency
  sets are unsupported.
- A configuration that omits `[runtime]` now selects the interactive default.
  Unattended deployments should explicitly set `ui = "headless"`,
  `enforcement = "enforce"`, and `hooks = "disabled"`.
- Audit consumers must accept newly written schema version 2 records. Freja's
  replay command continues to verify version 1 segments.
- The new `limits.ui_content_bytes` and `limits.ui_retained_rows` settings have
  bounded defaults. Interactive configurations must retain a complete bounded
  request and enough rows for every paused flow.

## 0.1.0

- Initial coordinated release of the seven Freja crates with HTTP/1.1 explicit
  forwarding, CONNECT and opt-in TLS interception, static TCP, SOCKS5 CONNECT,
  ordered ACLs, bounded inspection, typed hooks, audit/checkpoints, reload, and
  offline replay.
