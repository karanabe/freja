---
title: Engine and protocol boundaries
description: Find the owner of a connection, the HTTP parser and the point where CONNECT becomes a tunnel.
publishedAt: 2026-08-31
updatedAt: 2026-12-20
tags:
  - architecture
  - pingora
  - hyper
sidebar:
  order: 2
---

Start with the failure you need to handle. A malformed request belongs to the HTTP path. A connection failure after CONNECT success belongs to the tunnel. The distinction determines whether an HTTP error can still be sent.

## Runtime adapters

The shipped CLI directly owns Tokio listeners because it coordinates HTTP,
static TCP, and SOCKS5 listeners with Freja-specific metadata, limits,
shutdown, TUI, and audit resources. These accept loops live in `freja-proxy`
and consume only proxy-owned runtime settings.

The `pingora-adapter` feature compiles a concrete Pingora 0.8.1 `ServerApp`.
Its `process_new` callback hands one `Stream` to a narrow
`PingoraConnectionHandler`, awaits ownership completion, and returns `None` so
the consumed transport never enters Pingora's reuse loop. No policy or protocol
rule lives in this module.

The Tokio and Pingora entry points remain separate because their service and
process lifecycles differ. Add a common abstraction only when both runtimes
need a proven shared operation beyond protocol behavior and type isolation.

Do not introduce Pingora types into `freja-domain`, `freja-config`,
`freja-policy`, `freja-audit`, or `freja-ui`. Do not use
`pingora-proxy::ProxyHttp` for explicit forward-proxy parsing.

## HTTP ownership

Hyper 1.x owns the HTTP/1 connection state machine. A downstream connection is
served with upgrades enabled so CONNECT can transfer ownership to the tunnel
task. Freja code owns:

- absolute-form target validation and origin-form regeneration;
- `Host` regeneration from the request target;
- framing and hop-by-hop policy around Hyper's parsed headers;
- destination authorization and upstream client connection;
- synthetic errors before commitment;
- streaming body inspection and typed mutation.

This keeps malformed wire parsing in a maintained HTTP implementation while
making proxy-specific invariants explicit.

## CONNECT commitment

```mermaid
stateDiagram-v2
    accTitle: CONNECT commitment states
    accDescr: A CONNECT request may be rejected before commitment or proceed through an established upstream connection into blind relay or TLS interception, after which failures close the tunnel.
    [*] --> Uncommitted
    Uncommitted --> Rejected: policy / port / connect failure
    Uncommitted --> UpstreamConnected: TCP connect succeeds
    UpstreamConnected --> TunnelCommitted: send 200
    TunnelCommitted --> BlindRelay: tunnel mode
    TunnelCommitted --> InterceptHandshake: allowlisted interception
    InterceptHandshake --> DecryptedRelay: both TLS handshakes succeed
    InterceptHandshake --> Closed: TLS or pinning failure
    BlindRelay --> Closed
    DecryptedRelay --> Closed
    Rejected --> [*]
    Closed --> [*]
```

After `TunnelCommitted`, an HTTP block or redirect is illegal. Failures close
and audit the tunnel. Tunnel tasks are tracked so graceful shutdown can signal
and drain them.

## Relay ownership

Static TCP, SOCKS5 and blind CONNECT use bounded relay processing. Each direction
owns scanner and hook state, applies the idle timeout, counts bytes and observes
shutdown. Intercepted HTTP goes through Hyper's HTTP/1.1 or HTTP/2 handling.

TCP preflight holds at most the configured prefix and releases a benign short
prefix after the read timeout. Streaming cannot retract bytes already sent.

When adding a listener, reuse the destination authorization and relay
boundaries. Do not create a path that selects one DNS answer before all answers
have been policy checked.

See [ADR 0001](/developer/adr/0001-engine-boundary/),
[ADR 0002](/developer/adr/0002-pingora-server-app/), and
[ADR 0003](/developer/adr/0003-forward-proxy-http-engine/).
