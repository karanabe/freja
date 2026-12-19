---
title: Edit and resend a POST
description: Compare the original body with an edited copy, then change a request before it reaches the server.
publishedAt: 2026-12-20
updatedAt: 2026-12-20
tags: [tui, http, hooks]
sidebar:
  order: 3
---

Use the three terminals from [your first request](/guides/getting-started/). In [ChronoGit commit a02a8279fa](https://github.com/karanabe/chronogit/commit/a02a8279fad8697b9a0ba866afbb51ea4beb5d03), the `toml` dependency changed from `0.9.8` to `1.2.1`. Send these two values to the local echo server. You need no ChronoGit checkout.

| Goal | Key on a paused row | What the server receives if allowed |
| --- | --- | --- |
| Compare both versions | `R`, then edit the copy and submit | Original immediately, edited copy on submit |
| Replace the original | `i`, edit and submit | Edited request only |
| Reject the request | `r` | Neither version |

:::caution[Repeat sends real traffic]
A repeated POST could place a second order or send another message. Use only the local test server for this exercise. For offline evaluation use [audit replay](/guides/audit-and-replay/).
:::

## Save a copy and release the original

Press `1` in B. Read the next step before running this command in C. You have **30 seconds** to release the original.

```sh wrap
curl --noproxy "" --proxy http://127.0.0.1:8080 -i \
  --data 'toml=0.9.8' http://127.0.0.1:3001/post
```

Select the `HTTP paused` POST in B and press **uppercase `R`**. Curl should finish with `"utf8":"toml=0.9.8"`.

Freja opens Repeat. The shortened view shows the original transaction ID. **Not sent yet** refers to the copy. You can take your time editing it.

```text
+ Workspaces [3 Repeat] ------------+
| > ready  <ID>  POST .../post      |
+ Editable request+ Latest result --+
| POST .../post   | Not sent yet    |
| ...             |                 |
| toml=0.9.8      |                 |
+-----------------+-----------------+
```

## Change the copy and send it

1. Press `i`. Check that the title says **Request Editor [Insert]**.
2. Find the body just below the blank line. The cursor starts there. Press End, then Backspace five times to leave `toml=`. Type `1.2.1`. Leave the blank line and `Content-Length` alone.
3. Press Esc to enter **Normal**, then `s` to validate and send. **Latest result** should show `HTTP/1.1 200 OK` and `"utf8": "toml=1.2.1"`. Tab to that pane and scroll with `j` if necessary.

Check A for two arrivals. Curl received only the original response. Repeat owns the second one.

```text wrap
[received] POST /post
  ...
  body: 10 bytes, utf-8 preview: toml=0.9.8
[received] POST /post
  ...
  body: 10 bytes, utf-8 preview: toml=1.2.1
```

Press `1` to find two distinct transaction IDs. Press `3` to return to the draft. Outside the editor, `s` sends the saved version again, `q` leaves it in memory and `d` deletes it when idle. Only the latest result is retained.

## Change the original instead

Run the same curl command again. This time press `i` directly on the paused row and make the same edit within 30 seconds. After Esc then `s`, curl itself should report `toml=1.2.1`. A should show **one** additional POST.

- `e` opens Normal mode. Move with arrows or `h`/`j`/`k`/`l`, then press `i` to type. In Insert, Enter adds a line, Esc or `jj` returns to Normal. Ctrl+S submits in either mode.
- `q` in Normal discards only the edit. On a live request, you still need to continue or reject before timeout. The editor stays bound to its original transaction even if another row appears. An expired edit sends no changes.
- Freja validates end-to-end headers and a UTF-8 body together. Repeated headers and multiline bodies are allowed. Method, target, version, `Host`, hop-by-hop headers and framing are protected. Freja recalculates `Content-Length`.

## Limits and identity

The editor requires textual HTTP/1.1. Repeat also needs a paused request with an absolute HTTP or HTTPS URL. CONNECT and HTTP/2 cannot enter Repeat. HTTPS requires an interception-allowlisted hostname. IP literals are excluded.

Each repeat gets new session and transaction IDs and keeps the original client IP for policy. Freja strips proxy credentials, rebuilds `Host` and framing, and applies current destination checks, HTTP policy, inspection, registered hooks, upstream TLS when needed, and audit. Locally generated attempts skip listener authentication and the interactive pause.

Each workspace permits one active send. Freja drains the response but displays at most `ui_content_bytes` of body. At `ui_retained_rows` workspaces, delete an idle draft before creating another. For live requests, `paused_flows` bounds concurrency and `body_prefix_bytes` limits the full body. An oversized body gets 413. Timeout fails closed.

Finish with `Q` in B and Ctrl+C in A, or try [the browser form](/use-cases/browser-form-lab/).
