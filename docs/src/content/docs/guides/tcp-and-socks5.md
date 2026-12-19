---
title: Choose static TCP or SOCKS5
description: Reach a local server two ways and check who chooses the destination.
publishedAt: 2026-08-31
updatedAt: 2026-12-20
tags:
  - tcp
  - socks5
  - listeners
sidebar:
  order: 8
---

Choose **static TCP** for a fixed upstream and **SOCKS5 CONNECT** when the client supplies the destination. Use HTTP here only as a simple way to check the relay. Neither path waits for an interactive HTTP decision.

```text wrap
curl -> 127.0.0.1:9000 -> 127.0.0.1:9001   tcp-static
curl -> 127.0.0.1:1080 -> 127.0.0.1:9001   socks5
```

Stop earlier examples. From the repository root start the test server **on 9001** in A and Freja in B. The headless example also opens HTTP port 8080. It permits loopback destinations for local testing.

```sh title="Terminal A" wrap
cargo run --manifest-path examples/http-test-server/Cargo.toml -- \
  --bind 127.0.0.1:9001
```

```sh title="Terminal B" wrap
cargo run -p freja -- run -c examples/config/headless/freja.toml
```

## Static TCP relay

The example already contains this listener. In C, connect directly to its local port. `--noproxy '*'` keeps curl from consulting another HTTP proxy.

```toml wrap
[[listeners]]
kind = "tcp-static"
bind = "127.0.0.1:9000"
upstream = "127.0.0.1:9001"
```

```sh wrap
curl --noproxy '*' -i http://127.0.0.1:9000/healthz
```

Look for `200 OK` and `{"status":"ok"}`. Curl contacted 9000. The listener chose 9001. Static TCP has no authentication handshake and always requires a loopback bind.

## SOCKS5 CONNECT

```toml wrap
[[listeners]]
kind = "socks5"
bind = "127.0.0.1:1080"
```

```sh wrap
curl --noproxy "" --proxy socks5h://127.0.0.1:1080 -i \
  http://127.0.0.1:9001/healthz
```

Expect the same JSON and a second `[received] GET /healthz` in A. This time the URL selects 9001. With a hostname, `socks5h` asks Freja to resolve it. IPv4, IPv6 and domain names work with CONNECT. BIND and UDP ASSOCIATE are unsupported. Stop A and B with Ctrl+C.

## Authenticated SOCKS5 exposure

A non-loopback listener needs both `safety.allow_non_loopback = true` and [listener authentication](/reference/configuration/#socks5). Use the SHA-256 digest of the exact `username:password` bytes. RFC 1929 transmits credentials in clear text. Protect the route and rate-limit attempts externally. Authentication events record only acceptance or rejection.

## TCP detours

In Enforce, this optional policy example redirects TCP traffic for port 9001 before application bytes are sent. Replace the sample hostname with your own authorized destination.

```toml wrap
[[policy.rules]]
id = "detour-legacy-service"
matcher = { kind = "all", value = [
  { kind = "protocol", value = "tcp" },
  { kind = "destination-port", value = { start = 9001, end = 9001 } },
] }
action = { detour = { host = "sinkhole.example.internal", port = 9002 } }
```

The rule must require TCP and use only facts available before DNS. Freja rechecks the replacement target and all resolved addresses and rejects a second detour as a loop. Both relay types share connection and idle timeouts, byte counters, inspection, hooks and audit.
