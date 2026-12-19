---
title: CLI reference
description: Choose a command, check its inputs and interpret logs, exit codes and Unix signals.
publishedAt: 2026-08-31
updatedAt: 2026-12-20
tags:
  - cli
  - reference
sidebar:
  order: 1
---

```text wrap
freja
freja check-config [-c PATH]
freja run [-c PATH]
freja replay -a JSONL -c PATH [--checkpoint-public-key HEX]
```

Use `freja --help` (`-h`), `freja help run` or `freja --version` (`-V`). From a checkout replace `freja` with `cargo run -p freja --`. Brackets mark optional arguments. Replace uppercase placeholders with your own values.

| Command | Opens listeners | Reads |
| --- | --- | --- |
| `freja` or `freja run` | Yes | Built-in settings |
| `check-config` | No | Built-in settings or `--config` |
| `run -c PATH` | Yes | The specified file |
| `replay` | No | One audit segment and a candidate configuration |

Every command returns zero on success. On failure the CLI prints the error and its causes and exits nonzero.

## `check-config`

```sh wrap
freja check-config -c examples/config/tui/freja.interactive.toml
```

```text wrap
configuration valid: 1 listener(s), policy generation 4
```

`-c` / `--config` selects a complete TOML file. Omitting it always chooses the built-in settings, even with `freja.toml` in the working directory.

Validation covers keys, endpoints, modes, limits, exposure, authentication fields, TLS settings, ACLs and detectors. Only `run` can confirm ports are free, the audit destination works and CA files can be read and used.

## `run`

```sh wrap
RUST_LOG=freja=debug,freja_proxy=trace freja run -c freja.toml
```

The built-in HTTP listener uses `127.0.0.1:8080` with TUI, Observe, Interactive, CONNECT port 443, TLS tunneling and metadata-only audit capture. Observe records denials and detours without executing them, including destination and port denials. Manual rejection still works.

`RUST_LOG` controls diagnostics. In the TUI look under **2 → Operational logs**. Security events go to the configured JSONL file independently. An early listener or audit-writer failure stops the process.

## `replay`

- `-a` / `--audit` requires one complete JSONL segment (schema 1 or 2).
- `-c` / `--config` requires the candidate TOML file.
- `--checkpoint-public-key` accepts a trusted 32-byte Ed25519 public key as 64 hex characters. All checkpoints must verify with that key and at least one must be present.

Decisions go to standard output as records are verified. Set `RUST_LOG=off` for JSON lines alone. **Use results only after a zero exit.** Later errors invalidate any partial output. Replay leaves the input untouched. [Read a sample result](/guides/audit-and-replay/).

## Signals

On Unix, SIGINT and SIGTERM request graceful shutdown. SIGHUP reloads [compatible settings](/reference/configuration/#hot-reload-compatibility) from the selected file. With built-in settings Freja logs a warning and ignores SIGHUP. A rejected candidate leaves the previous settings active.
