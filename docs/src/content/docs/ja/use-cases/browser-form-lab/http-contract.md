---
title: フォームの送信先と応答
description: テストサーバーが提供する 5 つのパス、応答の項目、エラー番号、上限を確認します。
publishedAt: 2026-09-06
updatedAt: 2026-12-20
tags:
  - tui
  - interception
  - testing
sidebar:
  order: 6
  label: フォームの送信先と応答
prev:
  link: /ja/use-cases/browser-form-lab/cleanup-and-recovery/
  label: 終了と復旧
next:
  link: /ja/use-cases/browser-form-lab/
  label: 実習の概要へ戻る
---

[フォーム実習](../#page-map)の結果を読むときに使います。以下は 3001 番のテストサーバーが提供するパスです。8080 番の Freja が通信を中継し、転送の操作は端末で行います。ヘッダーと本文がそのまま返るため、練習用の値だけを使います。

<a id="web-surfaces"></a>
<a id="追加したweb-surfaceとhttp契約"></a>
<a id="新しいページassetform-endpoint"></a>

## パスと入力形式

| リクエスト | 入力 | 正常時（200） |
| --- | --- | --- |
| `GET /lab` | — | `text/html` |
| `GET /lab/app.js` | — | `text/javascript` |
| `GET /lab/style.css` | — | `text/css` |
| `GET /lab/get` | クエリのみ、本文は空 | `application/json` |
| `POST /lab/post` | フォーム本文のみ、クエリは空 | `application/json` |

入口は末尾にスラッシュのない `/lab` です。埋め込みの 3 ファイルは UTF-8 です。フォームには `case` と `message` が 1 つずつ必要で、URL エンコード後の上限は 2 KiB です。GET に Content-Type は不要です。POST の Content-Type は `application/x-www-form-urlencoded` が必須で、Content-Encoding は指定できません。[項目別の上限](../cleanup-and-recovery/#bounds-and-observation-record)も参照してください。

Axum は GET 用のパスに対する HEAD に本文なしで応答します。未対応のメソッドは 405、未知のパスは JSON の 404 です。静的ファイルを含む全処理の前に本文の 1 MiB 制限が適用されます。

応答には `Cache-Control: no-store`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer` と、スクリプト、スタイル、接続を同一オリジンに限る CSP が付きます。画面は制御文字をエスケープし `textContent` で表示します。任意の宛先、アップロード、認証情報、独自のメソッドやヘッダーを指定する欄はありません。実装は `examples/http-test-server/src/lab.rs`、`src/lab/`、`src/routes.rs` にあります。

<a id="receiptのfieldとエラー"></a>

## 受信結果とエラー

[そのまま転送した POST](../interventions/#continue-post) への応答の抜粋です。受信した本文と、読み取ったメッセージの違いを確認できます。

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

| 項目 | 意味 |
| --- | --- |
| `lab`, `arrival` | 実習用の識別子と受信の説明。経路は Freja で確認 |
| `http_version` | HTTP/1 サーバーが受信したバージョン |
| `received.method`, `received.uri` | メソッドとクエリを含む URI。長さに上限あり |
| `received.headers` | 名前ごとの値の配列。テキスト以外の値には `base64:` が付く |
| `received.body` | `byte_length`、`utf8`（UTF-8 として不正なら null）、`base64`。通常の GET は 0 バイトで空文字列 |
| `headers_omitted`, `uri_omitted` | 省略した部分があれば true |
| `interpretation` | 読み取れた場合は `kind: "fields"` と各値。失敗時は `kind: "unavailable"` と理由 |

| ステータス | 原因と結果 |
| --- | --- |
| 200 | 両方の値を読み取れた。 |
| 400 | 項目の不足、重複、未知の項目、長さ違反、不正なエスケープや UTF-8、GET の本文、POST のクエリ。値の解釈は不可。 |
| 413 | クエリが 2 KiB を超えると受信結果を一部省略。本文超過や読み取り失敗はエラーのみ。全体の上限で先に拒否される場合もある。 |
| 415 | POST の Content-Type が未指定または未対応、あるいは Content-Encoding がある。受信したバイト列は表示。文字コードの指定にかかわらず UTF-8 として扱う。 |
| 500 | 受信結果の JSON 化または出力に失敗。エラーのみ。 |

エラーだけの応答（`{"error":"…"}`）には実習用の識別子がありません。プロキシの 403、502、504 やメッセージの形式エラーでは[両方の端末を確認](../cleanup-and-recovery/#failure-and-re-entry)して到着を判断します。

<a id="既存のjsoncurl-surface"></a>

## ほかの JSON API と curl の例

`GET /` でパス一覧を取得し、`GET /healthz` で起動を確認できます。`/get`、`/post`、`/anything` などは通常のリクエストを受け取れます。たとえば `/post` には JSON を送れますが、`/lab/post` にはフォームが必要です。ステータス、リダイレクト、遅延、ストリーム、バイト列を含む一覧は `examples/http-test-server/README.md` にあります。

A と B が起動中なら、次のコマンドを 1 件ずつ実行して B で `c` を押します。[実習の概要へ戻る](../)。

```sh wrap
curl --noproxy '' --http1.1 --proxy http://127.0.0.1:8080 -i \
  'http://127.0.0.1:3001/lab/get?case=curl-get&message=hello+origin'
curl --noproxy '' --http1.1 --proxy http://127.0.0.1:8080 -i \
  http://127.0.0.1:3001/lab/post \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data 'case=curl-post&message=hello+origin'
```
