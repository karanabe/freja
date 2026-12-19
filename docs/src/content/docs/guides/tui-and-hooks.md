---
title: Read the traffic and decision screens
description: Follow one request from Traffic to Diagnostics and find the rule, address and enforcement mode behind a decision.
publishedAt: 2026-08-31
updatedAt: 2026-12-20
tags:
  - tui
  - hooks
  - interception
sidebar:
  order: 2
---

<a id="enable-the-tui"></a>

Keep Freja open in terminal B after [your first GET](/guides/getting-started/). If you closed it, restart with `cargo run -p freja` and send the GET again. The example TOML files explicitly allow local destinations, so their decisions differ.

**Keep the screen private.** Live traffic and rule details can expose cookies, credentials, query values and conditions even when the audit file omits them.

<a id="navigation-and-interactive-controls"></a>

## 1 · Find the exchange in Traffic

Press `1` to focus **Flows**. Select the completed GET that returned 200 with `j`/`k` or the arrow keys. HTTP has one row per exchange (`TransactionId`). TCP has one per connection (`SessionId`). If the same URL appears twice, compare IDs.

| Task | Keys |
| --- | --- |
| Inspect a long request or response | `h` for request, `l` for response. `v` cycles split, request only, response only. |
| Move focus | Tab or Ctrl+`j` / Ctrl+`l` moves forward. Ctrl+`h` / Ctrl+`k` moves back. |
| Scroll a focused detail | `j` / `k` or arrows for one row, PageDown / PageUp for ten. |
| Enlarge a pane and return | Enter, then `q`. Close expanded panes before changing pages. |
| Change representation | `m` cycles Pretty, Raw and Hex. |
| Exit Freja | `Q` or Ctrl+C, including inside the editor. |

For **HTTP paused**, press `c` to continue, `r` to reject, `e` or `i` to edit. `x` cancels modification and lets the original through. **Uppercase `R` continues the original immediately** and saves a copy for [Repeat](/guides/edit-and-repeat/).

<a id="inspect-the-rule-used-by-an-evaluation"></a>

## 2 · Explain the status in Diagnostics

Press `2`. Here is the same transaction with some lines shortened. Use `j` / `k` in the top pane to move `>` to the rejection. The arrow keys scroll the evidence instead. Use `z` for more room, including up to six lines of request summary.

```text
+ Findings / DecisionTrace ---------+
| Transaction: <ID>                 |
| Request: GET .../get?commit=...   |
|   decision Allow rule=<default>   |
| > decision HttpReject             |
|  rule=protect-loopback-destination|
+ Operational logs -----------------+
| ... audit segment created ...     |
+ Statistics -----------------------+
| UI dropped=0 capture failures=0   |
+-----------------------------------+
```

Press Enter on the selected decision. Look for these lines in **Rule detail**.

```text wrap
Evaluation #2 | generation=1 | stage=ResolvedDestination
Source: DestinationGuard | Enforcement at decision: Observe
Rule ID: protect-loopback-destination
...
destination-address-class: 127.0.0.1 (loopback)
```

Read the lines together. In policy generation 1, the address check classified `127.0.0.1` as loopback. The built-in guard chose rejection. **Observe** recorded it and allowed forwarding. Use the server’s log and Traffic response to confirm delivery. Press `q` or Enter to return to the same position.

### Why one request has several rows

- Before DNS, `evaluated=unresolved` refers to the requested host and port. Later rows show the individual addresses checked. An address can be evaluated without a connection succeeding.
- A **Finding** describes what a detector saw. Select a **Decision** to see what policy chose. For an access control list (ACL), distinguish a failed condition, unavailable inputs and rules skipped after an earlier match. A path rule needs HTTP data that a DNS check cannot supply.
- Rule detail shows conditions and configured actions at the time of evaluation. It reports the result of the whole expression. An empty ACL still leaves destination checks and inspection in place. [Try a matching ACL](/guides/policy-and-inspection/).

New traffic and configuration reloads leave the open detail on its original evaluation. Home scrolls to the top. If history fills and that evaluation disappears, choose another with `j` / `k` or return to Traffic. Truncation and missing definitions are marked. [How Freja retains rule evidence](/developer/architecture/).

<a id="repeat-workspaces"></a>

## 3 · Compare a second send in Repeat

Press `3` to return to saved drafts. The workspace lists the **source** transaction. Each send creates a new Traffic row. Follow [Edit and resend a POST](/guides/edit-and-repeat/) to compare the two responses.

## When Raw is unavailable

**Pretty** wraps parsed headers and body text, indenting valid JSON. **Raw** shows retained incoming bytes with terminal controls escaped. **Hex** shows those same bytes with offsets and ASCII.

| Traffic | Raw and Hex |
| --- | --- |
| Plain HTTP/1 through the explicit proxy | Incoming bytes up to the capture limit |
| Local response, intercepted HTTP/1 or HTTP/2, Repeat result | Unavailable. Use Pretty for the parsed message. |
| TCP | A bounded sample of the stream in each direction |

**Statistics** counts dropped UI events, failed captures and truncation. Display updates and operational logs can be lost under load while forwarding continues. The audit writer has its own [delivery policy](/guides/audit-and-replay/).

## Hook modes

These are the built-in choices. `ui` selects the display, `enforcement` controls policy actions, and `hooks` controls the operator prompt.

```toml wrap
[runtime]
ui = "tui"
enforcement = "observe"
hooks = "interactive"
```

- `interactive` requires the TUI. Each eligible request pauses once before forwarding. CONNECT can pause only with an empty body before the tunnel opens. Responses and TCP streams never wait for a key.
- `disabled` removes the prompt. Use `examples/config/tui/freja.rules.toml` to watch traffic without pausing it.
- `automatic` calls in-process hooks registered by an embedding application. The shipped CLI registers none. See [the six hook stages](/developer/hooks/).
