---
title: Form endpoints and responses
description: Look up the local test server’s five lab paths, response fields, status codes and limits.
publishedAt: 2026-09-06
updatedAt: 2026-12-20
tags:
  - tui
  - interception
  - testing
sidebar:
  order: 6
  label: Form endpoints and responses
prev:
  link: /use-cases/browser-form-lab/cleanup-and-recovery/
  label: Cleanup and recovery
next:
  link: /use-cases/browser-form-lab/
  label: Return to lab overview
---

Use this reference to read results from [the form lab](../#page-map). These paths belong to the test server on 3001. Freja on 8080 forwards the traffic. All operator decisions stay in the terminal. Use synthetic input only. Headers and bodies are echoed unredacted.

<a id="web-surfaces"></a>
<a id="added-web-surfaces-and-http-contract"></a>
<a id="new-page-assets-and-form-endpoints"></a>

## Paths and input

| Request | Input | Success (200) |
| --- | --- | --- |
| `GET /lab` | — | `text/html` |
| `GET /lab/app.js` | — | `text/javascript` |
| `GET /lab/style.css` | — | `text/css` |
| `GET /lab/get` | Query only, empty body | `application/json` |
| `POST /lab/post` | Form body only, empty query | `application/json` |

Use the exact path `/lab` without a trailing slash. The three embedded assets use UTF-8. Form requests require exactly one `case` and one `message`, URL-encoded within 2 KiB. GET needs no Content-Type. POST requires `application/x-www-form-urlencoded` and forbids Content-Encoding. See [field limits](../cleanup-and-recovery/#bounds-and-observation-record).

Axum handles HEAD on GET routes with an empty response body. Other unsupported methods return 405, unknown paths return JSON 404. A 1 MiB body limit applies before all handlers, including assets.

The lab sets `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` and a same-origin CSP for scripts, styles and connections. It escapes controls and renders via `textContent`. The page offers no arbitrary target, uploads, credentials or custom methods and headers. See `examples/http-test-server/src/lab.rs`, `src/lab/` and `src/routes.rs`.

## Receipt fields and errors

Here is part of the response to the [unchanged POST](../interventions/#continue-post). Compare the encoded body with the decoded message.

```json wrap
{
  "lab": "http11-browser-form",
  "http_version": "HTTP/1.1",
  "received": {
    "method": "POST",
    "uri": "/lab/post",
    "body": { "utf8": "case=post-02&message=hello+origin" }
  },
  "interpretation": { "kind": "fields", "case": "post-02", "message": "hello origin" }
}
```

| Field | Meaning |
| --- | --- |
| `lab`, `arrival` | Identify the lab and describe receipt. Verify the route in Freja. |
| `http_version` | HTTP version seen by the HTTP/1 server |
| `received.method`, `received.uri` | Method and bounded URI including query |
| `received.headers` | Arrays of values by name. Binary values start with `base64:`. |
| `received.body` | `byte_length`, `utf8` (null for invalid UTF-8) and `base64`. A normal GET has zero bytes and empty strings. |
| `headers_omitted`, `uri_omitted` | True when that part was shortened |
| `interpretation` | `kind: "fields"` with decoded values or `kind: "unavailable"` with a reason |

| Status | Cause and result |
| --- | --- |
| 200 | Both fields decoded. |
| 400 | Missing, duplicate, unknown or invalid fields, invalid escaping or UTF-8, GET body or POST query. Interpretation unavailable. |
| 413 | Query over 2 KiB returns a shortened receipt. Oversized or unreadable body returns only an error. The global limit may reject earlier. |
| 415 | Missing or unsupported POST Content-Type or any Content-Encoding. Actual bytes are shown. A charset parameter cannot switch decoding away from UTF-8. |
| 500 | Receipt serialization or output failed. Error only. |

An error-only response (`{"error":"…"}`) lacks the lab marker. For a proxy 403, 502 or 504 or an earlier framing failure, [check both terminals](../cleanup-and-recovery/#failure-and-re-entry) to establish arrival.

## Existing JSON and curl surfaces

`GET /` lists the routes, and `GET /healthz` checks readiness. The echo routes including `/get`, `/post` and `/anything` accept ordinary requests. For example, `/post` can echo JSON while `/lab/post` expects form data. See `examples/http-test-server/README.md` for the full list including status, redirect, delay, stream and bytes.

If A and B are still running, try each command separately and press `c` in B. [Return to the overview](../).

```sh wrap
curl --noproxy '' --http1.1 --proxy http://127.0.0.1:8080 -i \
  'http://127.0.0.1:3001/lab/get?case=curl-get&message=hello+origin'
curl --noproxy '' --http1.1 --proxy http://127.0.0.1:8080 -i \
  http://127.0.0.1:3001/lab/post \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data 'case=curl-post&message=hello+origin'
```
