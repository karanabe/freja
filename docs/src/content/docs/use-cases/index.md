---
title: Use cases
description: Choose what to check with a local HTTP client.
publishedAt: 2026-09-06
updatedAt: 2026-12-20
tags:
  - testing
sidebar:
  order: 1
prev:
  link: /
  label: Documentation home
next:
  link: /use-cases/browser-form-lab/
  label: HTTP/1.1 browser form lab
---

## Available use cases

In the [HTTP/1.1 browser form lab](./browser-form-lab/), submit a short message and compare what you typed with what reached the server. You need a dedicated browser profile, the bundled server and the Freja terminal.

| Goal | Start here |
| --- | --- |
| Confirm that the proxy saw the request | [Setup](./browser-form-lab/setup/) → [First GET](./browser-form-lab/first-get/) |
| Compare an edit, a rejection and a second send | [POST exercises](./browser-form-lab/interventions/) |
| Recover from a timeout or remove the temporary profile | [Cleanup and recovery](./browser-form-lab/cleanup-and-recovery/) |

## Prefer curl?

Use [your first request](../guides/getting-started/) for a terminal-only walkthrough. Then [compare POST bodies](../guides/edit-and-repeat/) or [try an ACL and a detector](../guides/policy-and-inspection/).
