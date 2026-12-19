---
title: First GET
description: Send a message with a space in it and follow it through the browser, Freja and the local server.
publishedAt: 2026-09-06
updatedAt: 2026-12-20
tags:
  - tui
  - interception
  - testing
sidebar:
  order: 3
  label: First GET
prev:
  link: /use-cases/browser-form-lab/setup/
  label: Prepare the lab
next:
  link: /use-cases/browser-form-lab/interventions/
  label: POST, edit, reject and repeat
---

After [setup](../setup/), keep the server in A, Freja in B and the dedicated browser on `/lab`. Use only test data. Read the steps through `c` before sending. [Lab overview](../#page-map).

<a id="step-5"></a>
<a id="5-send-one-get-continue-it-and-match-all-four-views"></a>
<a id="get-round-trip"></a>
<a id="send-one-get-continue-it-and-match-all-four-views"></a>
<a id="browser-map"></a>
<a id="browser-map-prepare-then-press-send"></a>

## Prepare the message in the browser

Choose **GET**, enter `get-01` for **Case label** and replace **Message** with `hello origin`. Check **Prepared encoding**. The space becomes `+` and the body is empty.

```text wrap
GET /lab/get?case=get-01&message=hello+origin
(empty body)
```

![The local form before submission. GET, get-01 and hello origin are filled in. Send GET query has keyboard focus. The response area is still empty.](/images/browser-form-lab/get-ready.png)

*Figure B shows the real form before sending. The labels below describe its controls from top to bottom. [Capture details](../../../developer/testing/#browser-lab-visuals).*

1. **B1 · Method and input location** — GET uses the query. POST uses the body.
2. **B2 · Case label** — Give each attempt a new label.
3. **B3 · Message** — Type the original text here. Check its encoding below.
4. **B4 · Send GET query** — Sends once. Clear message empties the input. With POST selected the label is Send POST body.
5. **B5 · Last submitted bytes** — Preserves the submission before Freja edits.
6. **B6 · Latest response** — Shows the server’s reply after forwarding.
7. **B7 · Return to input** — Enabled when the attempt ends. Returns without sending.

<a id="tui-map"></a>
<a id="tui-map-selected-entry-get"></a>

## Send once and continue in Freja

Click **Send GET query** once or focus it and press Enter. Switch to B. You have 30 seconds. This sketch shortens the ID, path and hints. During setup the same layout shows `/lab`, `/lab/app.js` or `/lab/style.css`.

```text
+[T1] Flows [1 Traffic] ------------+
|[T2] > HTTP paused <TransactionId> |
|       GET .../lab/get?...         |
+[T3] Request ----+[T4] Response ---+
| GET .../lab/... | No content      |
| host: 127.0...  | observed        |
+-----------------+-----------------+
```

1. **T1 · Flows** — Press `1`, then `j` / `k` or arrows to select the row.
2. **T2 · HTTP paused** — Check `>` and note the full transaction ID.
3. **T3 · Request** — Verify `/lab/get`, `get-01` and HTTP/1.1. Use `v` for a wider pane if needed.
4. **T4 · Response** — While paused, expect `No content observed` and no matching HTTP request in A. An open TCP connection alone does not show receipt. **Press `c`**.

## Compare four views

| Where | After forwarding |
| --- | --- |
| B · Traffic | Same transaction ID, HTTP/1.1 and 200. Press `l` to select the response. |
| A · Server | `[received] GET /lab/get?case=get-01&message=hello+origin` |
| Last submitted bytes | `message=hello+origin` |
| Latest response | Matching `received.uri`, `http_version: "HTTP/1.1"` and `interpretation` with `kind: "fields"`, `case: "get-01"` and `message: "hello origin"`. |

The server decoded `+` back into a space. The browser still says **unverified** because it cannot see Freja’s transaction ID. The matching row in B and arrival in A establish the route. Repeat can reuse the same case label under a new ID.

Click **Return to input (does not send)**. The previous result remains visible. Change the case label for [the POST exercises](../interventions/) or [finish and clean up](../cleanup-and-recovery/#cleanup).
