---
title: Inspect HTTPS for selected hosts
description: Choose the hosts, protect a test CA and check both TLS connections.
publishedAt: 2026-08-31
updatedAt: 2026-12-20
tags:
  - tls
  - certificates
  - security
sidebar:
  order: 7
---

If you only need the destination and port, keep `handling = "tunnel"`. To read HTTP headers or bodies inside HTTPS, Freja must terminate TLS for that hostname. This creates two separate connections.

```text wrap
tunnel      client <=========== TLS ===========> server
intercept   client <── TLS ──> Freja <── TLS ──> server
```

:::danger[Limit trust to managed clients]
Use only authorized test clients and destinations. A holder of the CA private key can impersonate sites to clients that trust it. Never distribute the key or install the CA on unmanaged devices. Decrypted content can appear on the live screen.
:::

## Prepare a local CA

Follow your organization’s CA process. For an isolated test with OpenSSL, work in a fresh private directory outside the checkout. Stop if `private` already exists. These commands create a PKCS#8 key and CA certificate.

```sh wrap
(
  umask 077 &&
  mkdir -m 0700 ./private &&
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
    -out ./private/freja-ca-key.pem &&
  openssl req -x509 -new -sha256 -days 365 \
    -key ./private/freja-ca-key.pem \
    -out ./private/freja-ca.pem \
    -subj '/CN=Freja local interception CA' \
    -addext 'basicConstraints=critical,CA:TRUE' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' &&
  chmod 0600 ./private/freja-ca-key.pem
)
```

Give the test client only `freja-ca.pem`. On Unix, Freja rejects a private key with any permissions for group or others. Run Freja from this directory for the relative paths below.

## Configure an allowlist

Replace the `[tls]` section in a complete HTTP configuration. These are placeholder names. Use a managed destination with a publicly trusted certificate. Start with one exact hostname. A suffix also covers subdomains at DNS label boundaries.

```toml wrap
[tls]
handling = "intercept"
ca_certificate = "./private/freja-ca.pem"
ca_private_key = "./private/freja-ca-key.pem"
intercept_hosts = [
  { kind = "exact", value = "api.example.test" },
  { kind = "suffix", value = "example.internal" },
]
leaf_cache_entries = 256
```

Validate with `freja check-config -c freja.toml`, then restart with `freja run -c freja.toml`. Startup reads the files. IP literals and names outside the list remain tunneled.

## Handshake and protocol behavior

1. Send an HTTPS request through the HTTP proxy. Continue the CONNECT if paused. Freja establishes upstream TCP before returning 200, then generates or reuses a leaf certificate with the hostname in its SAN.
2. Freja negotiates `h2` or `http/1.1` with the client and authenticates the upstream hostname and certificate using public WebPKI roots and the same ALPN. Clients that pin the original certificate may reject the generated leaf. A failed handshake closes the tunnel. To keep that traffic encrypted end to end, remove matching allowlist entries and restart before reconnecting.
3. Look for the inner request in **Traffic → Pretty**. If interactive, continue that request too. Raw and Hex are unavailable. Audit records identify the host, certificate cache result, ALPN and handshake outcome without storing CA private material.

Hyper handles the inner HTTP/1.1 or HTTP/2 exchanges. Freja fixes their destination to the CONNECT authority, regenerates `Host` or `:authority`, rejects nested CONNECT, and applies the usual HTTP policy, inspection, hooks, audit and replay inputs.

When finished, restore `handling = "tunnel"`, restart and remove test trust from the managed client. [Diagnose a failed handshake](/troubleshooting/common-issues/#tls-interception-fails).
