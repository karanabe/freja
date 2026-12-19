---
title: Prepare the lab
description: Start two local processes and route a dedicated browser through Freja.
publishedAt: 2026-09-06
updatedAt: 2026-12-20
tags:
  - tui
  - interception
  - testing
sidebar:
  order: 2
  label: Prepare the lab
prev:
  link: /use-cases/browser-form-lab/
  label: Overview
next:
  link: /use-cases/browser-form-lab/first-get/
  label: First GET
---

From the [lab overview](../#page-map), follow the steps until **Send GET query** is enabled. Use only test values. All three screens can display unredacted traffic. Review [cleanup](../cleanup-and-recovery/#cleanup) before creating a temporary profile.

## Quickstart

<a id="step-1"></a>
<a id="1-prepare-the-tools-and-three-terminals"></a>
<a id="prerequisites"></a>

### Prepare the tools and three terminals

Use [a Freja checkout with Rust 1.98 or newer](../../../guides/getting-started/), curl and a JavaScript-enabled browser. No Node.js, pnpm or CA is required. Stop earlier examples using ports 3001 or 8080. Open three terminals at the repository root.

| Terminal | Keep visible |
| --- | --- |
| A | Local server and its `[received]` log |
| B | Freja in an interactive terminal at least 80 × 24 |
| C | Readiness check, browser launch and profile cleanup |

All three processes must share the same loopback network. Check this first when using a VM, WSL or a container.

<a id="step-2"></a>
<a id="2-start-the-origin-and-confirm-readiness"></a>
<a id="origin-readiness"></a>

### Start the origin and confirm readiness

Run in A and leave it running.

```sh wrap
cargo run --manifest-path examples/http-test-server/Cargo.toml
```

```text wrap
freja HTTP test server listening on http://127.0.0.1:3001
browser form lab: http://127.0.0.1:3001/lab (HTTP/1.1; verify the proxy path in Freja)
```

In C, check the server directly. Expect 200, `{"status":"ok"}` and `[received] GET /healthz` in A. This checks only the server.

```sh wrap
curl --noproxy '*' --http1.1 -i http://127.0.0.1:3001/healthz
```

<a id="step-3"></a>
<a id="3-validate-the-config-and-start-freja"></a>
<a id="freja-startup"></a>

### Validate the config and start Freja

```sh wrap
cargo run -p freja -- check-config --config examples/config/tui/freja.interactive.toml
```

After `configuration valid: 1 listener(s), policy generation 4`, start the proxy in B.

```sh wrap
cargo run -p freja -- run --config examples/config/tui/freja.interactive.toml
```

Look for **Flows [1 Traffic]**. This profile enforces policy, permits loopback, limits interactive bodies to 16 KiB and gives you **30 seconds per pause**. The audit file goes in the working directory. Keep the [TUI diagram](../first-get/#tui-map) handy.

<a id="step-4"></a>
<a id="4-open-the-dedicated-browser-and-continue-the-entry-requests"></a>
<a id="dedicated-browser"></a>

## Open the dedicated browser and continue the entry requests

Choose **one** browser. Use C for the Unix commands below. Replace the executable name if needed. Read the last section before launching so you can handle the first pause.

`mktemp -d` creates a fresh directory for cookies, cache and settings. The printed path is saved in a shell variable. No `export` is needed. Stop if creation fails. Keep C open for cleanup and use only the new profile. Do not sign in, import data or make it the default.

### A. Chromium

```sh wrap
if lab_proxy_profile="$(mktemp -d /tmp/freja-lab-proxy.XXXXXX)"; then
  printf '%s\n' "$lab_proxy_profile"
  chromium --user-data-dir="$lab_proxy_profile" \
    --proxy-server="http://127.0.0.1:8080" \
    --proxy-bypass-list="<-loopback>" \
    http://127.0.0.1:3001/lab &
fi
```

`--user-data-dir` selects the temporary profile. `<-loopback>` removes [Chromium’s implicit exception](https://chromium.googlesource.com/chromium/src/+/HEAD/net/docs/proxy.md#overriding-the-implicit-bypass-rules) for local addresses. Skip Firefox and [continue in B](#entry-requests--either-browser).

### B. Firefox

```sh wrap
if lab_firefox_profile="$(mktemp -d /tmp/freja-lab-firefox.XXXXXX)"; then
  printf '%s\n' "$lab_firefox_profile"
  firefox --no-remote --profile "$lab_firefox_profile" about:blank &
fi
```

These [Firefox switches](https://firefox-source-docs.mozilla.org/browser/CommandLineParameters.html) open a separate instance. Configure the proxy in that window. On macOS the executable may be `"/Applications/Firefox.app/Contents/MacOS/firefox"`. Firefox and macOS remain unverified on physical devices.

1. Check the directory at `about:support` against the path printed in C. The package must be able to access it. Never open the same profile twice.
2. In `about:preferences` search for **proxy**. Open [connection settings](https://support.mozilla.org/en-US/kb/connection-settings-firefox), choose **Manual proxy configuration** and set HTTP to `127.0.0.1` port `8080`. Clear **No Proxy For**. Leave HTTPS sharing off and HTTPS/SOCKS unset.
3. Only in this temporary profile, open `about:config` and set `network.proxy.allow_hijacking_localhost` to `true` for [local proxying](https://github.com/mozilla-firefox/firefox/blob/main/netwerk/base/nsProtocolProxyService.cpp). If a setting is locked, keep your normal profile unchanged.
4. Verify these values, then open `http://127.0.0.1:3001/lab`.

| Preference | Value |
| --- | --- |
| `network.proxy.type` | `1` |
| `network.proxy.http` | `127.0.0.1` |
| `network.proxy.http_port` | `8080` |
| `network.proxy.no_proxies_on` | empty string |
| `network.proxy.allow_hijacking_localhost` | `true` |

### Entry requests — either browser

1. Press `1` in B. Use `j` / `k` to select the `HTTP paused` row for `/lab` and press `c`.
2. Continue `/lab/app.js` and `/lab/style.css` too, in either order. Check the GETs in A. If a pause expires, reload `/lab`.
3. When **Send GET query** becomes active, proceed to [the first GET](../first-get/). **Waiting for the local script** points to `app.js`. For missing styles check `style.css`. If nothing paused, [check the proxy route](../cleanup-and-recovery/#failure-and-re-entry).
