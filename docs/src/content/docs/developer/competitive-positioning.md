---
title: When to use Freja
description: Decide whether Freja fits a local investigation and find related projects by task.
publishedAt: 2026-08-31
updatedAt: 2026-12-20
tags:
  - project
  - positioning
sidebar:
  order: 6
---

Suppose a GET returned 200 even though a rule matched and chose to reject it. With Freja you can trace the decision, check whether it was enforced, then try a revised rule against the saved facts. You can do all three on one machine.

## What you can verify

| Question | Where to look |
| --- | --- |
| Which rule matched, and why did the request reach the server? | [Diagnostics](/guides/tui-and-hooks/) shows the policy generation, evaluation and enforcement mode for the selected transaction. |
| Can I test a change to the request? | [Edit and resend](/guides/edit-and-repeat/) with a local server. [Typed hooks](/developer/hooks/) describe permitted changes. The proxy owns HTTP framing. |
| Can I apply the same rules without a terminal? | Use a [headless profile](/reference/configuration/#example-configurations). The TUI and headless modes share policy evaluation. |
| What would today's rules do with yesterday's traffic? | [Offline replay](/guides/audit-and-replay/) applies the same evaluator to recorded inputs. Redaction and capture limits determine what can be checked. |

Audit records are redacted and linked by hashes so later changes can be detected. Check the [threat model](/developer/threat-model/) before deciding what to capture or who can read the records.

## Related projects

The right comparison depends on the job. **VEY** covers forwarding, stream proxying, ACLs and inspection. **Rama** provides programmable networking tools in Rust. **mitmproxy** supports interactive and scripted HTTP/TLS inspection. **Hudsucker** provides HTTP/S interception as a Rust library. **Squid** is a forward proxy with ordered ACLs and adaptation features.

Rust, forward proxying, ACLs, TLS interception and combined L4/L7 support are shared capabilities across this ecosystem. For performance comparisons, measure the same workload with comparable inspection and logging settings.
