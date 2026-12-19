---
title: Configuration reference
description: Pick a working TOML example or look up listener settings, defaults, limits and reload requirements.
publishedAt: 2026-08-31
updatedAt: 2026-12-20
tags:
  - configuration
  - reference
  - policy
sidebar:
  order: 2
---

With no path, `freja` supplies a loopback HTTP listener. With `-c` it uses one complete TOML file. Include at least one `[[listeners]]` table. Omitted sections take their defaults. Unknown keys at the top level or in strict sections fail validation.

## Example configurations

Choose one file under `examples/config/`. All five bind HTTP on 8080 and permit loopback destinations for the test server. Run one at a time. Remove the loopback exception before deployment unless needed.

| File | When to use it | Policy | Pause |
| --- | --- | --- | --- |
| `tui/freja.interactive.toml` | [Browser form lab](/use-cases/browser-form-lab/), HTTP only | Enforce | Yes |
| `tui/freja.rules.toml` | [Inspect ACLs](/guides/policy-and-inspection/), eight rows | Observe | No |
| `tui/freja.toml` | HTTP + SOCKS5 + TCP | Enforce | HTTP only |
| `headless/freja.enforce.toml` | Block `freja-deny` in POST bodies | Enforce | No |
| `headless/freja.toml` | HTTP + SOCKS5 + TCP | Enforce | No |

```sh wrap
cargo run -p freja -- check-config -c examples/config/tui/freja.toml
cargo run -p freja -- run -c examples/config/tui/freja.toml
```

The examples below show individual sections. Choose one variant for each table. Only arrays of tables such as `[[listeners]]` can repeat.

## Runtime

```toml wrap
[runtime]
ui = "tui"
enforcement = "observe"
hooks = "interactive"
```

| Key | Default | Choices |
| --- | --- | --- |
| `ui` | `tui` | Terminal display or `headless` |
| `enforcement` | `observe` | Record denials and detours. `enforce` applies them. |
| `hooks` | `interactive` | Ask in the TUI, run registered hooks with `automatic`, or use `disabled`. |

`interactive` requires `ui = "tui"`. Manual rejection applies even in Observe. For unattended enforcement, set all three values to `headless`, `enforce` and `disabled` respectively.

## Listeners

Use a numeric bind address such as `127.0.0.1:8080` or `[::1]:8080`. Authentication tables belong to the listener immediately above them. Replace credential placeholders with the [digest of the exact username and password](/guides/http-and-connect/#expose-a-listener-only-with-authentication).

### HTTP forward proxy

```toml wrap
[[listeners]]
kind = "http-forward"
bind = "127.0.0.1:8080"
connect_ports = [443]
```

`connect_ports` defaults to `[443]` and cannot be empty. Authentication is required off loopback and optional on loopback. `realm` defaults to `Freja` and requires nonempty visible ASCII without quotes or backslashes.

```toml wrap
[listeners.authentication]
realm = "Freja"
credential_sha256 = "<64 hex characters>"
```

### Static TCP

```toml wrap
[[listeners]]
kind = "tcp-static"
bind = "127.0.0.1:9000"
upstream = "db.example.internal:5432"
```

Loopback only. Use an ASCII DNS name or IP with a nonzero upstream port.

### SOCKS5

```toml wrap
[[listeners]]
kind = "socks5"
bind = "127.0.0.1:1080"
```

Authentication is required off loopback and optional on loopback.

```toml wrap
[listeners.authentication]
credential_sha256 = "<SHA-256 of exact username:password>"
```

## Safety

```toml wrap
[safety]
allow_non_loopback = false
private_destinations = "protect"
link_local_destinations = "protect"
loopback_destinations = "protect"
metadata_destinations = "protect"
```

`allow_non_loopback` permits an authenticated HTTP or SOCKS5 listener to bind beyond loopback. Static TCP always stays local.

Each destination class accepts `protect` or `allow`. Guards check every resolved address. Known metadata addresses include `169.254.169.254`, `100.100.100.200` and `fd00:ec2::254`. Unspecified and multicast addresses always produce denials. Blocking requires Enforce.

## Limits

All `[limits]` values must be positive. Times are milliseconds. Sizes are bytes.

| Key | Default | Bound |
| --- | ---: | --- |
| `connections` | 1024 | Concurrent flows per listener |
| `header_bytes` | 65536 | HTTP header size |
| `body_prefix_bytes` | 65536 | Inspected prefix or entire interactive request body |
| `connect_timeout_ms` | 10000 | DNS, upstream connection and applicable handshakes |
| `read_timeout_ms` | 30000 | HTTP request header or body frame reads |
| `idle_timeout_ms` | 60000 | Inactivity during relay |
| `paused_flows` | 16 | Requests awaiting an operator |
| `interception_timeout_ms` | 30000 | Hook and operator wait time |
| `ui_event_capacity` | 1024 | Queued UI events |
| `ui_content_bytes` | 65536 | Content per side or latest Repeat response |
| `ui_retained_rows` | 128 | Traffic rows and Repeat workspaces |

- `ui_retained_rows ≥ paused_flows`
- `ui_content_bytes ≥ body_prefix_bytes` in interactive mode
- `header_bytes + ui_content_bytes` must fit in `usize`.

`ui_retained_rows` also bounds both Repeat queues. Delete an idle workspace to make room. UI retention is independent of audit capture.

## Policy

```toml wrap
[policy]
generation = 1
default_action = "allow"
```

Use a positive generation. Choose `allow` or `deny` as the default. A [TCP detour](/guides/tcp-and-socks5/#tcp-detours) is available only to a rule requiring `tcp` and using pre-DNS inputs.

### ACL rules

```toml wrap
[[policy.rules]]
id = "deny-admin"
matcher = { kind = "all", value = [
  { kind = "destination-host", value = { kind = "suffix", value = "example.com" } },
  { kind = "http-method", value = ["POST", "DELETE"] },
  { kind = "http-path-prefix", value = "/admin" },
] }
action = "deny"
```

Use unique IDs. The first matching rule wins. Write each expression as `{ kind = "...", value = ... }`.

| `kind` | `value` |
| --- | --- |
| `all` | Nonempty array, every child must match |
| `any` | Nonempty array, first matching child supplies reasons |
| `not` | One nested condition |
| `source-ip` | IPv4 / IPv6 CIDR |
| `destination-ip` | IPv4 / IPv6 CIDR after DNS |
| `destination-host` | `{ kind = "exact", value = "example.com" }` or use `suffix` |
| `destination-port` | `{ start = 1, end = 65535 }` inclusive |
| `protocol` | `http` or `tcp` |
| `http-method` | Array of method names, case insensitive |
| `http-path-prefix` | Path prefix |
| `http-header` | `{ name = "x-name", value_contains = "abc" }` |

HTTP conditions need HTTP inputs. Header names are case insensitive. Optional `value_contains` matches a byte substring.

## Inspection

```toml wrap
[inspection]
mode = "streaming"

[[inspection.patterns]]
detector_id = "marker"
rule_id = "deny-marker"
pattern_hex = "deadbeef"
severity = "high"
confidence = "confirmed"
directions = ["client-to-upstream", "upstream-to-client"]
action = "deny"
tags = ["signature"]
```

Use `streaming` (default) or `preflight`. See [when each mode can block](/guides/policy-and-inspection/#streaming-versus-preflight).

| Pattern field | Required value or default |
| --- | --- |
| `detector_id` | Required, unique and nonempty |
| `rule_id` | Required, nonempty trace identifier |
| `pattern_hex` | Required, nonempty hex bytes within `limits.body_prefix_bytes` |
| `severity` | `high` by default, also `informational`, `low`, `medium`, `critical` |
| `confidence` | `confirmed` by default, also `heuristic`, `probable` |
| `directions` | All four directions below |
| `action` | `deny` by default, also `allow` |
| `tags` | `[]` |

Directions — `client-to-upstream`, `upstream-to-client`, `http-request-body`, `http-response-body`.

## TLS

The default is `handling = "tunnel"`. [Interception](/guides/tls-interception/) requires a certificate, private key and nonempty hostname list.

```toml wrap
[tls]
handling = "intercept"
ca_certificate = "/etc/freja/ca.pem"
ca_private_key = "/etc/freja/ca-key.pem"
intercept_hosts = [
  { kind = "exact", value = "api.example.test" },
  { kind = "suffix", value = "example.internal" },
]
leaf_cache_entries = 256
```

`leaf_cache_entries` defaults to 256 and must be positive. IP literals never match.

## Audit

```toml wrap
[audit]
path = "."
channel_capacity = 1024
failure_policy = "fail-closed"
redact_query_parameters = ["access_token", "api_key", "password", "secret", "token"]
checkpoint_interval = 1000
# checkpoint_signing_key = "/etc/freja/audit-ed25519-seed.hex"
```

Choose `fail-closed` or `fail-open`. Use a positive channel capacity. Existing directories get a unique file per run (`0600` on Unix). A file path must be unused. Protect the directory too.

Signing requires a positive checkpoint interval and a 32-byte seed encoded as 64 hexadecimal characters. On Unix, deny group and other access to the key. See [audit and replay](/guides/audit-and-replay/).

## Capture

The default `mode = "metadata-only"` omits raw payloads. The following option stores readable bytes in hexadecimal. Set `max_bytes` between 1 and `limits.body_prefix_bytes`.

```toml wrap
[capture]
mode = "prefix"
max_bytes = 4096
```

## Hot-reload compatibility

On Unix, SIGHUP can change policy and generation, destination guards, enforcement and inspection rules or mode. Restart for other changes. Freja validates the whole file and retains the current settings on failure. [Apply a change with systemd](/guides/production-deployment/#reload-policy).
