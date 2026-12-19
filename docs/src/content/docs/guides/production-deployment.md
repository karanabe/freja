---
title: Run Freja with systemd
description: Install a headless service, verify access as the service account and apply a policy change.
publishedAt: 2026-08-31
updatedAt: 2026-12-20
tags:
  - operations
  - systemd
  - deployment
sidebar:
  order: 9
---

Use these steps for a fresh Linux installation with systemd. The install commands replace files at the named paths. On an existing host review the differences and preserve the current files first.

## Build and install

```sh wrap
cargo build --release -p freja
sudo install -Dm0755 target/release/freja /usr/bin/freja
sudo install -Dm0644 packaging/freja.service /etc/systemd/system/freja.service
sudo install -Dm0644 packaging/freja.sysusers /usr/lib/sysusers.d/freja.conf
sudo install -Dm0644 packaging/freja.tmpfiles /usr/lib/tmpfiles.d/freja.conf
sudo systemd-sysusers /usr/lib/sysusers.d/freja.conf
sudo systemd-tmpfiles --create /usr/lib/tmpfiles.d/freja.conf
sudo install -o root -g freja -m 0640 examples/config/headless/freja.toml /etc/freja/freja.toml
```

Before starting, edit `/etc/freja/freja.toml`. The unit runs as `freja`, so the configuration must be readable by that group.

- Set `path = "/var/lib/freja"` in `[audit]`. The service only writes under `/var/lib/freja` and `/run/freja`.
- Remove unused listeners, especially the example SOCKS5 and TCP listeners, and remove `loopback_destinations = "allow"` unless local upstream access is intentional.
- Keep `headless`, `enforce` and `disabled` for unattended operation. Check file permissions as the service user and validate the unit on the target host. The unit drops capabilities and restricts files, processes, system calls and socket families.

```sh wrap
sudo -u freja /usr/bin/freja check-config --config /etc/freja/freja.toml
systemd-analyze verify /etc/systemd/system/freja.service
systemd-analyze security --offline=yes /etc/systemd/system/freja.service
```

After the checks succeed, start the service and enable it at boot.

```sh wrap
sudo systemctl daemon-reload
sudo systemctl enable --now freja.service
```

## Observe the process

```sh wrap
systemctl status freja.service
journalctl -u freja.service -f
```

Check that the unit is active, the intended listeners are bound and the audit file is under `/var/lib/freja`. Ctrl+C ends the log view. Audit segments use `0600` and the state directory uses `0750`. Set retention and export rules separately from journal retention.

The CLI has no HTTP metrics endpoint. Embedders can read process counters via `DataPlaneServices::metrics_snapshot` for flows, bytes, decisions, findings, TLS and cache activity, manual actions, audit rejects and UI drops.

## Reload policy

Prepare `/etc/freja/freja.toml.new` next to the active file. Keep a backup and increment `policy.generation`. Only ACLs, destination guards, enforcement, inspection and generation can change on SIGHUP. Restart for listeners, authentication, limits, TLS, UI, hooks, capture or audit changes.

```sh wrap
sudo chown root:freja /etc/freja/freja.toml.new &&
sudo chmod 0640 /etc/freja/freja.toml.new &&
sudo -u freja /usr/bin/freja check-config --config /etc/freja/freja.toml.new &&
sudo mv /etc/freja/freja.toml.new /etc/freja/freja.toml &&
sudo systemctl kill --signal=HUP freja.service
```

The unit has no `ExecReload`. Check the journal and the generation on a new decision after sending the signal. Freja swaps compatible settings together. If it rejects a reload, the previous snapshot remains in memory but the file on disk has changed. Restore or correct it before restarting.

## Graceful shutdown

Use `sudo systemctl stop freja.service`. On SIGTERM or SIGINT Freja stops accepting connections, signals relays, drains tasks and flushes audit records. The unit allows 90 seconds before escalation. Keep idle timeouts within that budget.
