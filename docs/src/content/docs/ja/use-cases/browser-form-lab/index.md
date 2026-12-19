---
title: ブラウザーのフォーム実習
description: 手元のフォームから HTTP/1.1 で送信し、通信の経路と届いたメッセージを確認します。
publishedAt: 2026-09-06
updatedAt: 2026-12-20
tags:
  - tui
  - interception
  - testing
sidebar:
  order: 1
  label: 概要
prev:
  link: /ja/use-cases/
  label: ユースケース
next:
  link: /ja/use-cases/browser-form-lab/setup/
  label: 実習の準備
---

<a id="このlabで確かめること"></a>

## 送った内容と届いた内容を比べる

ブラウザーから `before` と送り、Freja で `after` に書き換えると、両方の値を 1 つの画面で確認できます。まずは編集せずに GET を 1 件通します。[準備を始める](./setup/)。

```text wrap
Browser              Freja :8080          Server :3001
   | POST before  ------> |                     |
   |                     | edit, send after --> |
   | <-------------------- response: after ---- |
```

同梱の `examples/http-test-server` が `/lab` を表示し、同じサーバーで 2 項目を受け取ります。転送の操作はすべて Freja の端末で行います。TLS 設定は不要です。監査で伏せる情報も、サーバーのログ、応答、TUI ではヘッダー、Cookie、クエリ、本文にそのまま出るので、**練習用の値だけ**を使います。

<a id="page-map"></a>

## 実習の進め方

1. [ブラウザーと 2 つのプロセスを準備する](./setup/)。ページ本体、スクリプト、スタイルシートの通信を通します。
2. [最初の GET を送る](./first-get/)。ブラウザー、プロキシ、サーバーで同じ通信を確認します。ここで終了しても構いません。
3. [POST、編集、拒否、再送を試す](./interventions/)。直接接続との違いも確認します。
4. [後片付けをする](./cleanup-and-recovery/#cleanup)。困ったときは[復旧手順](./cleanup-and-recovery/#failure-and-re-entry)や[サーバーの応答仕様](./http-contract/#web-surfaces)を確認します。

<a id="証拠の読み方"></a>

## 画面の読み方

- **Prepared encoding** — 今送るとどのような値になるか。
- **Last submitted bytes** — ブラウザーが送信した時点の値。Freja で編集してもここは変わりません。
- **Latest response** — 返ってきた応答。サーバーが値を読み取れた場合はその内容も出ます。

直接接続でも応答は返ります。Freja の取引とサーバーのログを照合してください。待ち状態やログの欠落だけでは拒否されたかは分かりません。

## 確認範囲

自動テスト、端末での一部の確認、ブラウザーの画像があります。Firefox と macOS の実機確認、保守担当者によるブラウザーと TUI の一連の手動操作は未確認です。[確認結果の記録方法](./cleanup-and-recovery/#bounds-and-observation-record)を参照してください。
