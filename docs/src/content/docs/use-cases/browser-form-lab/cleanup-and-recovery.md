---
title: Cleanup and recovery
description: Restore your browser, identify files from this run and recover from a failed form submission.
publishedAt: 2026-09-06
updatedAt: 2026-12-20
tags:
  - tui
  - interception
  - testing
sidebar:
  order: 5
  label: Cleanup and recovery
prev:
  link: /use-cases/browser-form-lab/interventions/
  label: POST, edit, reject and repeat
next:
  link: /use-cases/browser-form-lab/http-contract/
  label: Form endpoints and responses
---

If a request is still waiting, [check its status](#failure-and-re-entry) before closing anything. Keep the shells you used for [setup](../setup/) open. [Lab overview](../#page-map).

<a id="cleanup"></a>
<a id="step-11"></a>
<a id="11-finish-and-clean-up-this-lab"></a>

## Finish and clean up this lab

1. Continue or reject outstanding requests, wait for Repeat to finish, then close the dedicated browser windows. Restore any proxy settings you changed outside the temporary profile.
2. In B, look for `audit segment created` under **2 → Operational logs**. Note the path, then press `Q` or Ctrl+C. In A press Ctrl+C. Stop only processes you started.
3. In C, check which disposable directories you created. Empty lines indicate unset or empty variables.

```sh wrap
printf '%s\n' "${lab_proxy_profile:-}" "${lab_direct_profile:-}" "${lab_firefox_profile:-}"
```

:::caution[Check each path before deletion]
Wait for the browser processes to exit. Match each path against the one printed at setup. `${variable:?}` guards against unset and empty values only. Skip any path you cannot identify. Never substitute a wildcard. Run only the commands for profiles you created.
:::

Chromium with Freja

```sh wrap
rm -r -- "${lab_proxy_profile:?}"
```

Only if you created a [direct Chromium profile](../interventions/#direct-control)

```sh wrap
rm -r -- "${lab_direct_profile:?}"
```

Firefox with its disposable profile

```sh wrap
rm -r -- "${lab_firefox_profile:?}"
```

The form stores no history. Build files and Freja’s `freja-*.jsonl` remain. Manage only the audit segment you identified above. Do not retain recordings containing sensitive traffic.

## Failure and re-entry

Compare **Last submitted bytes**, the matching transaction in B and the server log in A. The page disables Send and clears the old response while waiting. It never retries automatically. After the attempt ends, **Return to input** keeps the values. Use a fresh case label before sending again.

| Symptom | What to do |
| --- | --- |
| Invalid input | Shorten the value. 86 copies of `界` use 258 bytes. Validation prevents sending. |
| Incomplete page | Enable JavaScript and continue `/lab`, `/lab/app.js` and `/lab/style.css`. Reload `/lab` if expired. |
| Still waiting | Check B for a pause. The browser stops waiting at 45 seconds. Bytes may already have arrived. Resolve the old transaction first. |
| Unexpected keys | Esc or `jj` leaves Insert. `q` discards the edit in Normal or closes an expanded pane. Press `1` to focus Flows. |
| 400 / 415 | Check `received` and `interpretation.reason` for invalid form bytes or headers. |
| 413 | Reduce the input. Missing fields may be omitted due to size. |
| 502 | Check that A is running. [Restart and check readiness](../setup/#origin-readiness). |
| 504 | After a 30-second pause expect `interactive interception failed` and audit action `failed`. Other broker failures can look identical. Check timing. |
| Echo without a matching row | Check for a [direct connection](../interventions/#direct-control). Restore the proxy and use a fresh label. |

## Bounds and observation record

| Input or display | Limit |
| --- | --- |
| `case` | 1–32 ASCII letters, digits, `_` or `-` |
| `message` | 0–256 UTF-8 bytes, checked by both browser and server |
| Encoded query or body | 2 KiB, exactly one of each field, valid escaping and UTF-8 |
| Receipt | 32 header values, 1 KiB total names and values, 2 KiB URI prefix. Omissions are marked. |
| Response and browser display | 64 KiB each. Long formatted text is marked as shortened. |
| Server and interactive configuration | 1 MiB server body, 4 KiB log preview, 16 KiB interactive body, 30 seconds to decide |

For a manual check note the revision, browser, OS, proxy settings, case, HTTP version, original and repeat IDs, arrivals, recovery and confusing steps. Record skipped steps as unobserved. Keep test data synthetic. [Automated tests](../../../developer/testing/#browser-form-fixture) do not measure usability. Firefox on a device, macOS and a full maintainer walkthrough remain unobserved. [Look up response fields](../http-contract/).
