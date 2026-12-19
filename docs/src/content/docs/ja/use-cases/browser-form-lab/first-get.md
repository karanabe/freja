---
title: 最初の GET
description: 空白を含むメッセージを送り、ブラウザー、Freja、サーバーで同じ通信を追います。
publishedAt: 2026-09-06
updatedAt: 2026-12-20
tags:
  - tui
  - interception
  - testing
sidebar:
  order: 3
  label: 最初の GET
prev:
  link: /ja/use-cases/browser-form-lab/setup/
  label: 実習の準備
next:
  link: /ja/use-cases/browser-form-lab/interventions/
  label: POST の編集・拒否・再送
---

[準備](../setup/)ができたら、A にサーバー、B に Freja、実習用ブラウザーに `/lab` を開いておきます。練習用の値だけを使います。送信前に `c` を押すところまで読んでください。[実習の全体像](../#page-map)に戻れます。

<a id="step-5"></a>
<a id="5-getを一件送りcontinue後に四つの表示を照合する"></a>
<a id="get-round-trip"></a>
<a id="getを一件送りcontinue後に四つの表示を照合する"></a>
<a id="browser-map"></a>
<a id="browser図入力を確認してsendを押す"></a>

## ブラウザーで送信内容を準備する

**GET** を選び、**Case label** に `get-01`、**Message** に `hello origin` を入力します。**Prepared encoding** で、空白が `+` に変わり本文は空になることを確認します。

```text wrap
GET /lab/get?case=get-01&message=hello+origin
(empty body)
```

![送信前のフォーム。GET、get-01、hello origin が入力済みで、Send GET query ボタンにフォーカスがあり、応答欄はまだ空です。](/images/browser-form-lab/get-ready.png)

*図 B は送信前の実際の画面です。上から順に各欄の役割を示します。[撮影条件](../../../developer/testing/#browser-lab-visuals)も参照できます。*

1. **B1 · Method and input location** — GET はクエリ、POST は本文を使います。
2. **B2 · Case label** — 試すたびに別の目印を付けます。
3. **B3 · Message** — ここに元の文字を入力し、下の欄で変換結果を見ます。
4. **B4 · Send GET query** — 1 回送信します。Clear message は入力を消します。POST の場合は Send POST body に変わります。
5. **B5 · Last submitted bytes** — Freja が編集する前の送信内容を残します。
6. **B6 · Latest response** — 転送後にサーバーの応答が出ます。
7. **B7 · Return to input** — 処理が終わると有効になります。送信せずに入力に戻ります。

<a id="tui-map"></a>
<a id="tui図入口getを選択した状態"></a>

## 一度だけ送信し、Freja で転送する

**Send GET query** を 1 回クリックするか、ボタンを選んで Enter を押し、B に移ります。制限時間は 30 秒です。図では ID、パス、キーの案内を省略しています。準備中は同じ場所に `/lab`、`/lab/app.js`、`/lab/style.css` が出ます。

```text
+[T1] Flows [1 Traffic] ------------+
|[T2] > HTTP paused <TransactionId> |
|       GET .../lab/get?...         |
+[T3] Request ----+[T4] Response ---+
| GET .../lab/... | No content      |
| host: 127.0...  | observed        |
+-----------------+-----------------+
```

1. **T1 · Flows** — `1` を押し、`j` / `k` か上下の矢印で行を選びます。
2. **T2 · HTTP paused** — `>` が付いた行の取引 ID を省略せずに控えます。
3. **T3 · Request** — `/lab/get`、`get-01`、HTTP/1.1 を確認します。狭ければ `v` で表示を広げます。
4. **T4 · Response** — 停止中は `No content observed` と出て、A にこの HTTP リクエストはまだ届いていません。TCP 接続だけでは到着を確認できません。**`c` を押します。**

## 4 か所を照合する

| 見る場所 | 転送後に確認するもの |
| --- | --- |
| B · Traffic | 同じ取引 ID、HTTP/1.1、200。`l` で応答を選べます。 |
| A · サーバー | `[received] GET /lab/get?case=get-01&message=hello+origin` |
| Last submitted bytes | `message=hello+origin` |
| Latest response | 一致する `received.uri` と `http_version: "HTTP/1.1"`。`interpretation` の `kind: "fields"`、`case: "get-01"`、`message: "hello origin"`。 |

サーバーは `+` を元の空白に戻しました。ブラウザーには Freja の取引 ID が分からないため **unverified** と表示されます。B の行と A の到着記録を照合して経路を確認します。再送では同じラベルに新しい取引 ID が付きます。

**Return to input (does not send)** で入力に戻ります。見えている結果は前回のものです。ラベルを変えて [POST の実習](../interventions/)に進むか、[後片付け](../cleanup-and-recovery/#cleanup)をします。
