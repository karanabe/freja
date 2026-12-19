---
title: HTTP/1.1 browser form lab
description: Check the route and the received message with a form that runs entirely on your machine.
publishedAt: 2026-09-06
updatedAt: 2026-12-20
tags:
  - tui
  - interception
  - testing
sidebar:
  order: 1
  label: Overview
prev:
  link: /use-cases/
  label: Use cases
next:
  link: /use-cases/browser-form-lab/setup/
  label: Prepare the lab
---

## What this lab lets you check

Send `before` from the browser, change it to `after` in Freja, and see both values on one page. First, make a GET round trip without editing. [Start with setup](./setup/).

```text wrap
Browser              Freja :8080          Server :3001
   | POST before  ------> |                     |
   |                     | edit, send after --> |
   | <-------------------- response: after ---- |
```

The bundled `examples/http-test-server` serves `/lab` and accepts two fields on the same origin. All proxy decisions happen in Freja’s terminal. This exercise needs no TLS setup. **Use test values only.** Server logs, echoes and the TUI can reveal headers, cookies, queries and bodies even with audit redaction.

## Page map

1. [Set up the browser and both processes](./setup/). Continue the HTML, script and stylesheet requests.
2. [Send the first GET](./first-get/). Match the browser, proxy and server. You can finish here.
3. [Try POST, editing, rejection and Repeat](./interventions/). Compare with a direct connection.
4. [Clean up](./cleanup-and-recovery/#cleanup). For problems use [recovery](./cleanup-and-recovery/#failure-and-re-entry) or [look up the server response](./http-contract/#web-surfaces).

## Reading the evidence

- **Prepared encoding** — What would be sent now.
- **Last submitted bytes** — What the browser sent before any edit.
- **Latest response** — What came back, including the server’s interpretation when available.

Even a direct connection can return a valid response. Confirm the matching transaction in Freja and request in the server log. Waiting or a missing log line alone cannot prove rejection.

## Validation coverage

Automated checks, limited terminal observations and a browser capture cover parts of this exercise. Firefox on a device, macOS and a full maintainer walkthrough across the browser and TUI remain unobserved. [Record a manual check](./cleanup-and-recovery/#bounds-and-observation-record).
