---
title: 最初のリクエストを通す
description: 手元で GET を 1 件止め、キーを押して転送し、サーバーに届いた内容を確かめます。
publishedAt: 2026-08-31
updatedAt: 2026-12-20
tags:
  - インストール
  - クイックスタート
  - CLI
sidebar:
  order: 1
---

```text
C  curl -> B  Freja -> A  server
              :8080       :3001
```

サーバー、Freja、curl の順に起動します。すべて同じマシン上で動き、ビルドが終われば外部のサービスに接続せずに試せます。

<a id="前提条件"></a>

## 端末を 3 つ用意する

Rust 1.98 以降と Cargo、curl を使います。Freja を開く端末は 80 列 × 24 行以上に広げ、ポート 3001 と 8080 を空けておきます。ソースが手元にない場合は、`freja` というフォルダがまだない場所で一度だけ次を実行します。

```sh wrap
git clone https://github.com/karanabe/freja.git
cd freja
```

端末 **A**、**B**、**C** でそれぞれ Freja のリポジトリのルートに移動し、A と B が見えるように並べます。サーバーのログと Freja の端末画面（TUI）にはヘッダーや本文がそのまま表示されます。練習用の値だけを使ってください。

## A でテストサーバーを起動する

```sh wrap
cargo run --manifest-path examples/http-test-server/Cargo.toml
```

`freja HTTP test server listening on http://127.0.0.1:3001` が出たら、そのまま動かしておきます。このサーバーは受け取ったリクエストの内容を応答に含めて返します。

<a id="cliをbuildする"></a>
<a id="bind前に検証する"></a>

## B で Freja を開く

```sh wrap
cargo run -p freja -- check-config
cargo run -p freja
```

最初のコマンドはポートを開かずに組み込み設定を確認します。`configuration valid: 1 listener(s), policy generation 1` が成功の目印です。次のコマンドで **Flows [1 Traffic]** が開きます。まだ何も送っていないので一覧は空です。

インストール済みなら `freja check-config` と `freja` でも同じ操作ができます。手元のソースから実行ファイルを作るには `cargo build --release -p freja` を実行し、`./target/release/freja --version` で確認します。

<a id="起動してリクエストを送る"></a>

## C から GET を送り、B に戻る

先に次の操作まで読んでください。**送信後 30 秒以内に B で `c` を押します。** それまで curl は応答を待ちます。`--noproxy ""` は、環境変数でローカル宛ての通信がプロキシの対象外になっていても、今回の通信を Freja に通す指定です。

```sh wrap
curl --noproxy "" --proxy http://127.0.0.1:8080 -i \
  'http://127.0.0.1:3001/get?commit=a02a8279fa'
```

`a02a8279fa` は [ChronoGit のコミット](https://github.com/karanabe/chronogit/commit/a02a8279fad8697b9a0ba866afbb51ea4beb5d03)の ID です。ここでは同じ通信を探す目印として使います。送信先は手元のサーバーだけです。

## B で選んだ行を転送する

```text
+ Flows [1 Traffic] ----------------+
| > HTTP paused <ID> GET .../get?...|
+ Request --------+ Response -------+
| GET .../get?... | No content      |
| host: 127.0...  | observed        |
+-----------------+-----------------+
```

図ではアドレスと取引 ID を短くしています。`1` で **Flows** に戻り、必要なら `j` / `k` または上下の矢印キーで選びます。`>` が付いた行に `HTTP paused` と先ほどの GET が見えたら、**小文字の `c` を一度押します。**

| 見る場所 | 転送後の変化 |
| --- | --- |
| B の Freja | 同じ ID の右下に `HTTP/1.1 200 OK` が出ます。通信が終わると行は `closed` になります。 |
| A のサーバー | `[received] GET /get?commit=a02a8279fa` が記録されます。 |
| C の curl | JSON に `"uri":"/get?commit=a02a8279fa"` が含まれます。 |

一覧が空のまま応答が返ったら、`--noproxy ""` とポート番号を確認します。時間切れなら、もう一度 GET を送れます。[通信が表示されないときの確認手順](/ja/troubleshooting/common-issues/#no-traffic)も参照してください。

<a id="組み込みdefaultを確認する"></a>

## 200 が返ったのに HttpReject と出る理由

`2` を押すと、ポリシーがループバック宛ての通信を拒否と判断した記録が見えます。初期設定の **Observe** では、この判断を記録して通信を続けます。一方、手動の操作はその場で反映されます。`1` で戻り、同じ curl コマンドをもう一度実行して小文字の `r` を押してみてください。curl には `403 Forbidden` と `rejected by operator` が返り、A に 2 件目の GET は届きません。

<a id="設定fileでcustomizeする"></a>

## 次に読むページ

- A と B を起動したまま、[判断の根拠を読む](/ja/guides/tui-and-hooks/)か、[POST の本文を変えて再送する](/ja/guides/edit-and-repeat/)に進めます。
- 終えるときは B で `Q`、A で Ctrl+C を押します。B の作業ディレクトリに残る `freja-*.jsonl` は[オフラインでの再評価](/ja/guides/audit-and-replay/)に使えます。初期設定では監査に本文を保存せず、TLS の暗号化も維持します。
- [別の設定例を試す](/ja/reference/configuration/#サンプル設定)ときは先に B を終了します。たとえば `cargo run -p freja -- run -c examples/config/headless/freja.toml` は手動操作なしでポリシーを適用します。各例は同じポートを使い、テスト用にローカル宛ての接続を許可しています。
