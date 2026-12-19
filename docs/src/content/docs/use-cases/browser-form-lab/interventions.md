---
title: POST, edit, reject and repeat
description: Compare the message submitted in the browser with each arrival at the server.
publishedAt: 2026-09-06
updatedAt: 2026-12-20
tags:
  - tui
  - interception
  - testing
sidebar:
  order: 4
  label: POST, edit, reject and repeat
prev:
  link: /use-cases/browser-form-lab/first-get/
  label: First GET
next:
  link: /use-cases/browser-form-lab/cleanup-and-recovery/
  label: Cleanup and recovery
---

Keep the [first GET](../first-get/) setup running. Use **Return to input**, select POST, fill in one test case at a time and click **Send POST body**. In B press `1` and match the new transaction ID and body. All four rows have the same `POST /lab/post` target. Each pause lasts up to 30 seconds. [Lab overview](../#page-map).

| Case label | Message | Key in B | Arrivals in A |
| --- | --- | --- | ---: |
| `post-02` | `hello origin` | `c` | 1 |
| `edit-03` | `before` | `i` → Esc → `s` | 1 |
| `reject-04` | `do-not-forward` | `r` | 0 |
| `repeat-05` | `repeat me` | `R` → `s` | 2 |

<a id="post-edit-reject-and-repeat"></a>

## POST, edit and reject

<a id="step-6"></a>
<a id="6-continue-a-post-without-changes"></a>
<a id="continue-post"></a>

### Continue a POST without changes

For `post-02` compare **Prepared encoding** to the following. Press `c` in B.

```text wrap
POST /lab/post
Content-Type: application/x-www-form-urlencoded

case=post-02&message=hello+origin
```

Check the body in A and `received.body.utf8` in the browser. They contain `hello+origin`. The decoded `interpretation.message` is `hello origin`.

Optional tests with new labels include an empty message (`message=`), one space (`message=+`) and `日本語 &=+`. Japanese text uses UTF-8 percent encoding. Literal `&`, `=` and `+` become `%26`, `%3D` and `%2B` in both GET and POST.

<a id="step-7"></a>
<a id="7-edit-a-different-post-before-it-reaches-the-origin"></a>
<a id="edit-post"></a>

### Edit a different POST before it reaches the origin

1. Send `edit-03` with `before`. Press `i` on the paused row. In Insert mode press End on the body line, then Backspace six times and type `after`. Check `case=edit-03&message=after`.
2. Optionally press Home, then Up to the empty separator line. Type `X-Lab-Edit: yes` and press Enter to leave a blank line before the body.
3. Press Esc or `jj`, then `s` to validate and send. Ctrl+S also submits. Fix validation errors before timeout. Normal-mode `q` discards just the edit. [Editor controls and protected fields](../../../guides/edit-and-repeat/).

```text wrap
Last submitted bytes   message=before
A  [received]          message=after
Latest response        message=after
```

Look for `interpretation.message` equal to `after` and, if added, `received.headers["x-lab-edit"]` equal to `["yes"]`. Freja rebuilds `Content-Length`. The GET query is part of the protected target.

For an optional error case replace a different POST’s entire body with `changed text`. Expect 400, `received.body.utf8` equal to that text and `interpretation.kind` equal to `unavailable` with a reason. The bytes arrived but no longer describe the two fields.

<a id="step-8"></a>
<a id="8-reject-a-new-request"></a>
<a id="reject-request"></a>

### Reject a new request

Select `reject-04` and press lowercase `r` outside the editor. Match the transaction with the browser’s **403** and `rejected by operator`. Check that A has no `reject-04` body. A missing log line or Observe denial alone cannot establish rejection. Return to input does not retry.

<a id="step-9"></a>
<a id="9-continue-the-original-and-send-a-repeat-draft"></a>
<a id="repeat-request"></a>

## Continue the original and send a Repeat draft

1. Note the ID for `repeat-05`. Press uppercase `R`. A receives one POST and the browser displays that response. Repeat shows `ready` with the original ID.
2. On `3` select the draft and press `s` once. Check `sending` then `complete` and read **Latest result** in Pretty. Tab moves between panes. The repeat skips the pause, A receives the same body again, and the browser still shows the first result.
3. Press `1` to check the additional `/lab/post` row and new transaction ID. Each send also gets a new session ID. The workspace keeps showing the original ID. `q` leaves the draft, `d` deletes an idle draft.

<a id="step-10"></a>
<a id="10-compare-a-direct-request-then-restore-the-proxied-path"></a>
<a id="direct-control"></a>

## Compare a direct request, then restore the proxied path

**Chromium** users can open another disposable profile from C. Keep this direct window separate from the proxy window.

```sh wrap
if lab_direct_profile="$(mktemp -d /tmp/freja-lab-direct.XXXXXX)"; then
  printf '%s\n' "$lab_direct_profile"
  chromium --user-data-dir="$lab_direct_profile" \
    --proxy-server="direct://" http://127.0.0.1:3001/lab &
fi
```

**Firefox** users can select **No proxy** (`network.proxy.type = 0`) only in the dedicated profile.

Send GET with `direct-control` and `hello`. A and the browser show success without a matching transaction in B. This explains why the echo alone is insufficient.

Return to the proxied Chromium window or restore [all five Firefox settings](../setup/#dedicated-browser). Try [GET](../first-get/#get-round-trip) with `proxy-again`. Check the new ID and continue it. If it never appears, [check the route](../cleanup-and-recovery/#failure-and-re-entry). Finish with [cleanup](../cleanup-and-recovery/#cleanup).
