---
title: 固定 TCP と SOCKS5 を使い分ける
description: 同じサーバーに 2 通りの方法で接続し、どこで転送先が決まるかを確かめます。
publishedAt: 2026-08-31
updatedAt: 2026-12-20
tags:
  - TCP
  - SOCKS5
  - listener
sidebar:
  order: 8
---

設定で転送先を固定する場合は **固定 TCP**、クライアントが接続先を指定する場合は **SOCKS5 CONNECT** を使います。ここでは中継を確認するために HTTP を流します。どちらも HTTP の手動操作は待ちません。

```text wrap
curl -> 127.0.0.1:9000 -> 127.0.0.1:9001   tcp-static
curl -> 127.0.0.1:1080 -> 127.0.0.1:9001   socks5
```

前の実習を終了します。リポジトリのルートから、A でテストサーバーを **9001** に起動し、B で Freja を起動します。画面なしの設定例は HTTP 用に 8080 も開きます。手元でのテスト用にループバック宛ての通信を許可しています。

```sh title="端末 A" wrap
cargo run --manifest-path examples/http-test-server/Cargo.toml -- \
  --bind 127.0.0.1:9001
```

```sh title="端末 B" wrap
cargo run -p freja -- run -c examples/config/headless/freja.toml
```

<a id="static-tcp-relay"></a>

## 固定 TCP で中継する

サンプルには次の設定が入っています。C から待ち受けポートに直接接続します。`--noproxy '*'` で curl が別の HTTP プロキシを使うのを防ぎます。

```toml wrap
[[listeners]]
kind = "tcp-static"
bind = "127.0.0.1:9000"
upstream = "127.0.0.1:9001"
```

```sh wrap
curl --noproxy '*' -i http://127.0.0.1:9000/healthz
```

`200 OK` と `{"status":"ok"}` を確認します。curl が接続した先は 9000 で、転送先の 9001 は Freja が設定から選びました。固定 TCP には認証手順がなく、待ち受けはループバックに限られます。

## SOCKS5 CONNECT

```toml wrap
[[listeners]]
kind = "socks5"
bind = "127.0.0.1:1080"
```

```sh wrap
curl --noproxy "" --proxy socks5h://127.0.0.1:1080 -i \
  http://127.0.0.1:9001/healthz
```

同じ JSON が返り、A に 2 件目の `[received] GET /healthz` が出ます。今度は URL で 9001 を選びました。ホスト名を使う場合、`socks5h` なら Freja が名前解決します。CONNECT は IPv4、IPv6、ドメイン名に対応します。BIND と UDP ASSOCIATE は未対応です。A と B は Ctrl+C で終了します。

<a id="認証付きsocks5公開"></a>

## SOCKS5 の認証を設定する

外部から接続するには `safety.allow_non_loopback = true` と[待ち受けごとの認証](/ja/reference/configuration/#socks5)の両方が必要です。改行を含まない `username:password` の SHA-256 を使います。RFC 1929 の認証情報は平文で送られるため、経路を保護し、外部で試行回数を制限します。認証イベントに残るのは成功か拒否かだけです。

<a id="tcp-detour"></a>

## ルールで TCP の転送先を変える

Enforce では、アプリケーションのデータを送る前に、このルールで TCP の 9001 番宛ての転送先を変更できます。例のホスト名は許可された自分の接続先に置き換えます。

```toml wrap
[[policy.rules]]
id = "detour-legacy-service"
matcher = { kind = "all", value = [
  { kind = "protocol", value = "tcp" },
  { kind = "destination-port", value = { start = 9001, end = 9001 } },
] }
action = { detour = { host = "sinkhole.example.internal", port = 9002 } }
```

条件には TCP を明示し、名前解決前に分かる情報だけを使います。変更先と解決後の全アドレスを再評価し、2 度目の転送先変更はループとして拒否します。接続と無通信の制限時間、バイト数の集計、検査、フック、監査は両方式で共通です。
