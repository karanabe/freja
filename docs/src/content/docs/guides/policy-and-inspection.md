---
title: Test a rule before blocking traffic
description: Read an ACL decision while requests continue, then use a body detector to stop a local POST.
publishedAt: 2026-08-31
updatedAt: 2026-12-20
tags:
  - policy
  - inspection
  - security
sidebar:
  order: 4
---

Keep the [local server](/guides/getting-started/) running in A. Stop Freja in B with `Q` before switching configurations. Both examples listen on port 8080 and allow loopback destinations.

## Choose Observe or Enforce

| Setting | Question it answers |
| --- | --- |
| `enforcement = "observe"` | Which policy actions would apply? Denials and detours are recorded while traffic continues. |
| `enforcement = "enforce"` | Should Freja carry out those actions? |
| `hooks = "disabled"` | Should the operator be asked? Neither exercise below pauses for a key. |

These settings leave protocol validation and authentication in force. When interactive hooks are enabled, a manual rejection still takes effect in Observe.

## Ordered ACLs

Start the rule example in B, then send a GET from C.

```sh wrap
cargo run -p freja -- run -c examples/config/tui/freja.rules.toml
```

```sh wrap
curl --noproxy "" --proxy http://127.0.0.1:8080 -i \
  'http://127.0.0.1:3001/get?commit=a02a8279fa'
```

Curl receives **200**. In B, select the GET and press `2`. In **Findings / DecisionTrace**, select `decision HttpReject rule=lab-compound generation=101` with `j` and press Enter.

This access control rule requires all four conditions. The request uses GET, the port is in 3000–3010, the path begins with `/get` or `/anything/private`, and the `x-lab-bypass` header does not contain `yes`. Change just the last input. Close the detail with `q` and press `1` before the next request.

```sh wrap
curl --noproxy "" --proxy http://127.0.0.1:8080 -i \
  -H 'x-lab-bypass: yes' 'http://127.0.0.1:3001/get?commit=a02a8279fa'
```

Both responses are 200. Select the second transaction and inspect the HTTP request stage. The first rule no longer matches, the second requires POST, and the default is `allow`. **Within each evaluation, the first matching rule wins.** Other checks may still apply.

### Write a rule of your own

In a copy of a configuration, replace the policy section and its rules with this example. It matches the domain and subdomains together with a path prefix. That prefix also matches `/administrator`. A blind CONNECT tunnel hides the inner path.

```toml wrap
[policy]
generation = 42
default_action = "allow"

[[policy.rules]]
id = "deny-example-admin"
matcher = { kind = "all", value = [
  { kind = "destination-host", value = { kind = "suffix", value = "example.com" } },
  { kind = "http-path-prefix", value = "/admin" },
] }
action = "deny"
```

Give each rule a unique ID and increment `generation` whenever policy changes. Check the complete file with `freja check-config -c freja.toml`. The [matcher table](/reference/configuration/#acl-rules) covers `all`, `any`, `not`, hostnames, networks, ports, methods and headers.

## Destination protection

Freja checks the requested target before DNS and every returned address after resolution. Separate guards protect loopback, private, link-local and known metadata destinations by default. Unspecified and multicast addresses always produce denials. Choose Enforce to block them. Keep exceptions narrow. An `allow` for an address class affects the whole class.

## Fixed-byte inspection

Stop B with `Q` and start the headless example there. It uses Enforce and preflight inspection. Send both requests from C.

```sh wrap
cargo run -p freja -- run -c examples/config/headless/freja.enforce.toml
```

```sh wrap
curl --noproxy "" --proxy http://127.0.0.1:8080 -i \
  --data 'allowed' http://127.0.0.1:3001/post
curl --noproxy "" --proxy http://127.0.0.1:8080 -i \
  --data 'freja-deny' http://127.0.0.1:3001/post
```

Expect **200** for `allowed` and **403** with `Request blocked` for `freja-deny`. Check A. Only the first body arrives. Stop B with Ctrl+C.

The example searches HTTP request bodies for `6672656a612d64656e79`, the hex bytes for `freja-deny`. Detector `freja-deny-marker` reports a finding. Policy rule `deny-freja-marker` chooses denial. Patterns must fit within `limits.body_prefix_bytes`. The scanner retains enough overlap to find matches split across reads.

### Streaming versus preflight

Both modes inspect only the configured prefix per direction (16 KiB here). In **preflight**, Freja holds the prefix and can withhold it. A short TCP prefix released on timeout ends inspection for that direction. In **streaming**, a later match can stop further bytes but cannot recall earlier ones. Neither mode scans beyond the prefix.

See [inspection fields](/reference/configuration/#inspection) or [compare a candidate policy offline](/guides/audit-and-replay/).
