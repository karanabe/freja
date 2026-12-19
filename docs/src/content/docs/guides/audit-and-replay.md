---
title: Re-evaluate a recorded request
description: Check how a different policy would judge your first GET without sending it again.
publishedAt: 2026-08-31
updatedAt: 2026-12-20
tags:
  - audit
  - replay
  - integrity
sidebar:
  order: 5
---

**Repeat** in the TUI makes another network request. **`freja replay`** reads a saved audit file and evaluates the available inputs offline. The test server can be stopped.

## Replay with a candidate policy

1. After [the first GET](/guides/getting-started/), open `2` in Freja. Look for `audit segment created path=...` in **Operational logs**. Note the filename, then exit with `Q` to finish the segment.
2. From the repository root, substitute that filename below. Select one complete file from this run. Keep the original intact. `RUST_LOG=off` suppresses operational output so the result lines are JSON.

```sh wrap
RUST_LOG=off cargo run -p freja -- replay \
  --audit ./freja-1797711967118-12-00.jsonl \
  --config examples/config/tui/freja.rules.toml
```

3. **Check that the command exited successfully.** Freja checks each record’s sequence, previous link, hash and any checkpoint before processing it. Later records or a missing required checkpoint can still cause failure. Discard all partial output on error.
4. Find the line for the original `transaction_id` with `decision.trace.evaluated_stage` equal to `http-request`. Here are selected fields from that trace.

```json wrap
{
  "evaluated_stage": "http-request",
  "matched_rule": "lab-compound",
  "final_action": "http-reject",
  "policy_generation": 101
}
```

Generation 101 matched the GET, port and path in [the example ACL](/guides/policy-and-inspection/). This is the candidate’s policy decision. The original server response is still 200. Other lines for the same ID evaluate earlier or later stages. `source_sequence` points back to the input record.

Replay accepts schema versions 1 and 2. It can use saved destination, HTTP and finding facts, plus any captured prefixes. Redacted values and omitted body bytes cannot be recovered. Lines over 16 MiB and prefixes beyond the candidate’s `limits.body_prefix_bytes` are rejected.

## Choose an audit path

The default `path = "."` creates a file per start in the working directory. For a service, create a protected directory writable by its account and adapt the existing section.

```toml wrap
[audit]
path = "/var/lib/freja"
channel_capacity = 1024
failure_policy = "fail-closed"
redact_query_parameters = ["access_token", "api_key", "password", "secret", "token"]
checkpoint_interval = 1000
```

An existing directory receives `freja-<unix-ms>-<pid>-<counter>.jsonl`. An exact filename must be unused. On Unix each file starts with mode `0600`.

- `fail-closed` waits for queue capacity and reports loss of the consumer as a failure.
- `fail-open` can continue without a record when publication fails. Check `audit_rejected_events` for gaps.
- The CLI flushes its process buffer after every event and stops on writer failure under either policy.

## Capture policy

Keep `mode = "metadata-only"` unless you need to run detectors on stored bytes. Freja redacts Authorization, Proxy-Authorization, Cookie, Set-Cookie, configured query parameters and sensitive replay headers before hashing. Live TUI content has separate rules.

:::caution[Prefix capture stores readable payloads]
Hex encoding preserves secrets in the original bytes. Limit access and retention. `max_bytes` must be positive and no larger than `limits.body_prefix_bytes`.
:::

```toml wrap
[capture]
mode = "prefix"
max_bytes = 4096
```

## Sign periodic checkpoints

For a signed deployment, provision a new 32-byte Ed25519 seed as 64 hex characters in a file readable only by the Freja account. On Unix use `0600` and protect its directory. Keep an independently trusted copy of the public key. Set these keys once under `[audit]`.

```toml wrap
checkpoint_signing_key = "/etc/freja/audit-ed25519-seed.hex"
checkpoint_interval = 1000
```

Each checkpoint signs the immediately preceding sequence and hash. Pass `--checkpoint-public-key` with the trusted 64-character public key to replay. At least one matching checkpoint must exist, so a short file may fail this check.

Without a trusted external key, an embedded signature establishes internal consistency only. An unseen missing tail cannot be detected from the remaining chain alone. Retain checkpoints or segments independently. See [record fields and events](/reference/audit-schema/).
