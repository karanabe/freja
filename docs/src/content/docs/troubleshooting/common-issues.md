---
title: Troubleshoot a request
description: Start with what you see in curl, Traffic or the service logs and isolate the failing step.
publishedAt: 2026-08-31
updatedAt: 2026-12-20
tags:
  - troubleshooting
  - errors
sidebar:
  order: 1
---

<a id="no-traffic"></a>

## Curl waits, or Traffic stays empty

For the [first GET](/guides/getting-started/), **3001 is the server** and **8080 is Freja**. Check in this order.

1. Test the server directly from the same environment as curl.

```sh wrap
curl --noproxy '*' -i http://127.0.0.1:3001/healthz
```

2. Expect `200` and `{"status":"ok"}`. If this fails, check terminal A, port 3001 and whether a container or VM has a different loopback interface.
3. Send a new request through Freja.

```sh wrap
curl --noproxy "" --proxy http://127.0.0.1:8080 -i \
  'http://127.0.0.1:3001/get?commit=a02a8279fa'
```

| Symptom | Next check |
| --- | --- |
| Connection refused on 8080 | In B look for the bound listener in Diagnostics. Stop any other example using that port. |
| `HTTP paused` and curl is waiting | Press `1`, select the row and press `c` within the deadline. If expired, retry the GET. |
| Response with no pause | Check `--noproxy ""`, the selected configuration and `runtime.hooks`. The rules example and headless examples never prompt. |
| No row despite forwarding | Check **2 → Statistics** for UI drops and row limits. Compare the audit file and server log. |
| Browser form stays disabled | Continue `/lab/app.js` as well as `/lab`. See [browser recovery](/use-cases/browser-form-lab/cleanup-and-recovery/#failure-and-re-entry). |

<a id="http-returns-403-407-502-or-504"></a>

## Curl reports an HTTP error

A server can return the same status as Freja. Match the transaction ID with its audit events and compare the server log.

| Status | What to check first |
| --- | --- |
| 403 | `rejected by operator` indicates `r`. For policy denials check enforcement, CONNECT ports, `acl-evaluated`, `inspection-evaluated` and `action-executed`. |
| 407 | Proxy credentials. The configured digest covers the exact `username:password` bytes without a newline. |
| 413 | Compare the body with `limits.body_prefix_bytes` in interactive mode and the server’s own limit. |
| 502 | DNS, upstream reachability, protocol and TLS trust. |
| 504 | Identify which operation timed out before increasing its timeout. |

## A local upstream is denied

Listening on loopback and permitting connections to loopback are independent. In Enforce, the default guard blocks local destinations. Look for `protect-loopback-destination`. For the isolated exercise use `examples/config/tui/freja.interactive.toml`. Its `safety.loopback_destinations = "allow"` permits the whole class. Avoid carrying that exception into deployment.

## Configuration is rejected

Run the first command on the actual file. Only start the second once validation succeeds and the ports are free.

```sh wrap
freja check-config --config freja.toml
RUST_LOG=freja=debug,freja_proxy=debug freja run --config freja.toml
```

| Symptom | Fix |
| --- | --- |
| Missing listener or unknown key | Include at least one `[[listeners]]`. Check spelling and which table owns each key. |
| Remote bind rejected | Keep loopback or explicitly enable non-loopback and authenticate HTTP/SOCKS5. Static TCP must stay on loopback. |
| Headless with interactive hooks | Choose TUI or set `hooks = "disabled"`. |
| Invalid limit | Check [positive values and related limits](/reference/configuration/#limits). |
| Invalid detector | Use a nonempty, even-length hex string within the inspection budget. |

## TLS interception fails

Check the [interception setup](/guides/tls-interception/). An IP literal or unmatched hostname stays tunneled. Check CA paths, Unix key permissions, client trust, upstream hostname and public root trust, then ALPN (`h2` or `http/1.1`). A client that pins the original certificate can reject interception. Keep it tunneled.

## Audit file already exists

Choose a fresh filename or an existing directory for `audit.path`. Preserve previous segments. Check write permissions as the service user.

## Replay rejects a segment

Use one unmodified segment beginning at sequence 1. Check schema, sequence, hash links, checkpoints, the trusted key and [replay limits](/guides/audit-and-replay/). If a key is pinned, the segment needs a matching checkpoint. Discard partial output even if the first lines look valid.

## The terminal looks corrupted after TUI exit

Normal exit and unwinding restore the terminal. After a forced kill, run `reset` in the affected shell or open a new terminal. Use `Q` or Ctrl+C for the next exit.

## Reload does not apply

SIGHUP requires a file-backed configuration on Unix. Look for a warning in the operational logs. A failed reload keeps the old snapshot. Validate the exact file and compare [reloadable fields](/reference/configuration/#hot-reload-compatibility) before restarting.
