---
title: Your first HTTP request
description: Pause a local GET, forward it with one key and check what the server received.
publishedAt: 2026-08-31
updatedAt: 2026-12-20
tags:
  - installation
  - quick-start
  - cli
sidebar:
  order: 1
---

```text
C  curl -> B  Freja -> A  server
              :8080       :3001
```

You’ll start the server first, then Freja, then curl. All three run on the same machine. Once the builds finish, this exercise needs no external service.

<a id="prerequisites"></a>

## Prepare three terminals

Use Rust 1.98 or newer with Cargo, curl and a terminal at least 80 columns by 24 rows for Freja. Leave ports 3001 and 8080 free. If you need the source, run this once in a directory without a `freja` folder.

```sh wrap
git clone https://github.com/karanabe/freja.git
cd freja
```

Open **A**, **B** and **C** at the root of that checkout. Keep A and B visible. Use test data only. The server log and Freja’s terminal interface (TUI) show headers and bodies in clear text.

## A · Start the test server

```sh wrap
cargo run --manifest-path examples/http-test-server/Cargo.toml
```

Wait for `freja HTTP test server listening on http://127.0.0.1:3001`. Leave it running. The server echoes incoming requests so you can check exactly what arrived.

<a id="build-the-cli"></a>
<a id="validate-before-binding"></a>

## B · Open Freja

```sh wrap
cargo run -p freja -- check-config
cargo run -p freja
```

The first command checks the built-in settings without opening a port. Look for `configuration valid: 1 listener(s), policy generation 1`. The second opens **Flows [1 Traffic]**. An empty list is normal until a client uses the proxy.

If you have the CLI installed, `freja check-config` and `freja` do the same thing. To keep a release binary from this checkout use `cargo build --release -p freja`, then `./target/release/freja --version`.

<a id="run-and-send-a-request"></a>

## C · Send a GET and switch back to B

Read the next step before sending. **You have 30 seconds to press `c` in B.** Curl waits while the request is paused. The empty `--noproxy` value makes curl use Freja even if your environment excludes loopback addresses.

```sh wrap
curl --noproxy "" --proxy http://127.0.0.1:8080 -i \
  'http://127.0.0.1:3001/get?commit=a02a8279fa'
```

The value `a02a8279fa` identifies a [ChronoGit commit](https://github.com/karanabe/chronogit/commit/a02a8279fad8697b9a0ba866afbb51ea4beb5d03). It serves as a label here. Only the local server receives the request.

## B · Forward the selected row

```text
+ Flows [1 Traffic] ----------------+
| > HTTP paused <ID> GET .../get?...|
+ Request --------+ Response -------+
| GET .../get?... | No content      |
| host: 127.0...  | observed        |
+-----------------+-----------------+
```

The sketch shortens the address and transaction ID. Press `1` to focus **Flows**, then use `j`/`k` or the arrow keys if needed. Check that `>` points to the paused GET with your label. **Press lowercase `c` once.**

| Where to look | What changes |
| --- | --- |
| B · Freja | The right pane shows `HTTP/1.1 200 OK` for the same ID. The flow can now say `closed`. |
| A · Server | The log shows `[received] GET /get?commit=a02a8279fa`. |
| C · curl | The JSON includes `"uri":"/get?commit=a02a8279fa"`. |

Got a response with no paused row? Check `--noproxy ""` and the port numbers. If the pause expired, run the GET again. [Diagnose a missing request](/troubleshooting/common-issues/#no-traffic).

<a id="review-the-built-in-defaults"></a>

## Why does Diagnostics say HttpReject?

Press `2`. The built-in policy marks loopback destinations for rejection. In **Observe** mode Freja records that decision and lets the request proceed. The interactive prompt is a separate choice. To see the difference, press `1`, run the same curl command again and press lowercase `r`. Curl gets `403 Forbidden` and `rejected by operator`. A receives no second GET.

<a id="customize-with-a-configuration-file"></a>

## Next steps

- Keep A and B running to [read the decision in Diagnostics](/guides/tui-and-hooks/) or [edit and resend a POST](/guides/edit-and-repeat/).
- To finish, press `Q` in B and Ctrl+C in A. Freja leaves a `freja-*.jsonl` audit file in B’s working directory. Keep it for [offline replay](/guides/audit-and-replay/). The default records metadata and leaves TLS encrypted.
- For a different setup, stop B before [choosing a configuration](/reference/configuration/#example-configurations). Run `cargo run -p freja -- run -c examples/config/headless/freja.toml` to enforce policy without prompts. The examples share ports and allow local destinations for testing.
