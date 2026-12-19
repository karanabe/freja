---
title: Audit schema
description: Match a transaction with its recorded actions and look up JSONL fields, events and checkpoints.
publishedAt: 2026-08-31
updatedAt: 2026-12-20
tags:
  - audit
  - schema
  - reference
sidebar:
  order: 3
---

Freja writes one JSON object per line. Find the `transaction_id` from Traffic and read its rows in `sequence` order. After you press `c`, the top-level `event` includes this object.

```json wrap
{
  "event_type": "manual-modification",
  "event": { "action": "continue" }
}
```

`event.event_type` identifies the operation and `event.event.action` records your choice. Check `http-response-observed` separately for the server response. See [audit and replay](/guides/audit-and-replay/) to evaluate the file without modifying it.

## Common fields

| Field | Type | Meaning |
| --- | --- | --- |
| `schema_version` | integer | Currently written as `2`. Replay also accepts `1` |
| `sequence` | non-zero integer | Contiguous from 1 within one segment |
| `occurred_at` | integer | Unix time in milliseconds |
| `session_id` | UUID | Connection correlation ID |
| `transaction_id` | UUID, optional | HTTP exchange correlation ID |
| `policy_generation` | non-zero integer | Snapshot identity used for the event |
| `event` | tagged object | Typed event payload |
| `previous_hash` | 64-character hex, optional | Prior record hash, absent on sequence 1 |
| `record_hash` | 64-character hex | SHA-256 of all preceding record fields |

A reload can change `policy_generation` between stages of the same transaction.
An active scanner's captured prefixes, findings, replay facts and decisions
keep the scanner's generation. An `action-executed` record uses the generation
of the decision it applies.

The hash covers deterministic JSON serialization including the previous link.
A sink that encounters a partial write is poisoned and refuses to continue a
potentially misleading chain.

## Event types

The `event` object contains kebab-case `event_type` and an `event` payload.
Version 2 supports the following events.

- `connection-accepted`, `target-resolved`, `tunnel-closed`, and `flow-closed`.
- `acl-evaluated`, `inspection-evaluated`, and `action-executed` with complete
  decisions and traces.
- `http-request-observed` and `http-response-observed`.
- `proxy-authentication` with outcome only.
- `finding-detected` with hashed evidence.
- `hook-executed` and `manual-modification` without edit content.
- `http-repeat-started` with only the source session and transaction IDs.
- `tls-certificate-generated` and `tls-interception-established`.
- `replay-facts-observed` and explicitly enabled `payload-prefix-captured`.
- `signed-checkpoint`.

Version 2 adds `http-repeat-started`. All earlier event shapes remain unchanged.
Replay accepts versions 1 and 2, rejects a v2-only repeat event labeled as v1,
and rejects unknown versions rather than guessing field semantics.

Several scalar fields use a closed, kebab-case vocabulary. This preserves the
wire representation while rejecting values that no Freja producer can emit.

- `http-response-observed.status` is an integer from 100 through 999.
- `proxy-authentication.outcome` is `accepted` or `rejected`.
- `hook-executed.stage` is `http-request-head`, `http-request-body`,
  `http-response-head`, `http-response-body`, `tcp-client-chunk`, or
  `tcp-upstream-chunk`, and its outcome is `completed` or `failed`.
- `manual-modification.action` is `continue`, `reject`, `edit-headers`,
  `replace-body`, `modify-request`, `cancel-modification`, or `failed`.
- `flow-closed.outcome` and `tunnel-closed.outcome` use the producer-defined
  lifecycle categories. They include `completed`, `idle-timeout`, `shutdown`,
  `inspection-blocked`, `policy-denied`, `detour-loop`, `dns-failure`,
  `dns-timeout`, `connect-failure`, `connect-timeout`, `relay-failure`,
  `audit-failure`, `hook-failure`, `runtime-failure`,
  `authentication-failed`, `socks-protocol-error`, `connection-limit`,
  `http-error`, `tunnel-failure`, `tls-client-rejected`,
  `tls-client-timeout`, `tls-upstream-rejected`, `tls-alpn-rejected`,
  `tls-upstream-timeout`, and the `repeat-*` failure categories emitted by the
  repeat executor.

Deserialization rejects unknown values in these fields.

## Redaction and capture

Redaction runs before hashing and serialization. It covers Authorization,
Proxy-Authorization, Cookie, Set-Cookie, configured query parameter names, URL
userinfo, and secret header values in replay facts. Authentication events contain no
username, password, or digest.

Metadata-only is the default. Prefix capture adds direction, protocol, and
bounded bytes encoded as hexadecimal. Treat these events as sensitive plaintext.

## Signed checkpoints

A signed checkpoint payload contains the following fields.

| Field | Meaning |
| --- | --- |
| `covers_sequence` | Immediately preceding segment sequence |
| `record_hash` | Hash at that sequence |
| `public_key_hex` | Ed25519 verifying key |
| `signature_hex` | Signature over Freja's domain tag, sequence, and hash |

Replay verifies the signature and requires the signed position to be the
checkpoint record's actual predecessor. Pinning `public_key_hex` outside the
segment is required for authenticity against whole-segment replacement.

## Failure policy

Audit and UI publishers are separate bounded channels. `fail-closed` waits for
audit capacity and propagates a closed consumer as an enforcement failure.
`fail-open` rejects immediately, increments `audit_rejected_events`, and leaves
the caller to continue according to the explicit deployment choice. Critical
records are never silently dropped. The CLI flushes each event from its process
buffer and shuts down if the audit writer exits early or reports an error. New
segment files are created with `0600` permissions on Unix.
