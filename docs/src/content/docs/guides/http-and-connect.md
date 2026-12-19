---
title: HTTP forwarding and CONNECT
description: Compare the request seen by the proxy with the one sent upstream, then check what HTTPS hides.
publishedAt: 2026-08-31
updatedAt: 2026-12-20
tags:
  - http
  - connect
  - authentication
sidebar:
  order: 6
---

A client must select Freja as its proxy. Start with the [local server and built-in listener](/guides/getting-started/).

## Configure a loopback listener

The built-in listener is equivalent to this TOML. The client connects to `8080` for both HTTP and HTTPS. `connect_ports` lists permitted destination ports for CONNECT. Choose Enforce to block other ports.

```toml wrap
[[listeners]]
kind = "http-forward"
bind = "127.0.0.1:8080"
connect_ports = [443]
```

## Request processing

```sh wrap
curl --noproxy "" --proxy http://127.0.0.1:8080 -i \
  'http://127.0.0.1:3001/get?commit=a02a8279fa'
```

Press `c` in Freja. Compare the first line in **Request** with the test server’s log.

```text wrap
curl -> Freja
GET http://127.0.0.1:3001/get?commit=a02a8279fa HTTP/1.1

Freja -> server
GET /get?commit=a02a8279fa HTTP/1.1
Host: 127.0.0.1:3001
```

Hyper parses HTTP/1.1. Freja takes the destination from the absolute URL, builds the path and `Host` for the server, strips proxy credentials and hop-by-hop headers, and rejects ambiguous targets, invalid ports, oversized headers and conflicting `Transfer-Encoding` and `Content-Length`.

Policy checks the target before DNS, every resolved address and the HTTP method, path and headers. Bodies stream unless bounded inspection or a hook requires buffering.

### What HTTPS changes

For an HTTPS URL, a typical client first asks for a tunnel. This diagram uses a sample hostname.

```text wrap
client -> Freja   CONNECT api.example.test:443 HTTP/1.1
          Freja  -> upstream TCP connection
client <- Freja   200
client <========== encrypted TLS ==========> server
```

Freja checks the port and destination and establishes upstream TCP before sending 200. That status confirms the tunnel opened. A later failure closes the tunnel and is audited. Freja cannot insert a block page after the 200. The inner URL and response stay encrypted unless you configure [TLS interception](/guides/tls-interception/).

For other applications check support for `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY`. Curl’s explicit `--proxy` makes the route clear without changing your shell environment.

## Response meanings

Check 403 for policy or operator rejection, 407 for proxy authentication, 502 for an upstream failure and 504 for timeout. Use [diagnostics by status](/troubleshooting/common-issues/#http-returns-403-407-502-or-504) to distinguish a local response from the server’s own error.

## Expose a listener only with authentication

:::danger
HTTP Basic credentials cross the client-to-proxy connection in clear text, even with an HTTPS destination. Use a protected path, strong credentials and external rate limits. Freja has no built-in rate limit for login attempts.
:::

Test authentication on loopback first. Add this table immediately after the HTTP listener. Replace the placeholder with the 64 hex characters from the Bash example below.

```toml wrap
[listeners.authentication]
realm = "Freja"
credential_sha256 = "<64 hex characters>"
```

```bash wrap
read -rsp 'username:password: ' FREJA_CREDENTIAL
echo
printf '%s' "$FREJA_CREDENTIAL" | sha256sum
unset FREJA_CREDENTIAL
```

Hash the exact `username:password` bytes without a newline. After restarting, repeat the GET without credentials to confirm 407. Add `--proxy-user username` with your username and let curl prompt for the password. A non-loopback bind also requires `allow_non_loopback = true` under `[safety]`. Review [destination guards](/reference/configuration/#safety) before changing the bind address.
