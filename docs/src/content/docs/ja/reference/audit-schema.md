---
title: 監査記録の形式
description: 取引 ID から操作をたどり、JSONL の項目、イベントの種類、署名の対象を調べます。
publishedAt: 2026-08-31
updatedAt: 2026-12-20
tags:
  - 監査
  - schema
  - リファレンス
sidebar:
  order: 3
---

1 行に JSON オブジェクトが 1 つ入ります。まず TUI で控えた `transaction_id` を探し、同じ ID の行を `sequence` 順に読みます。たとえば `c` で転送した場合、最上位の `event` の中に次の記録が残ります。

```json wrap
{
  "event_type": "manual-modification",
  "event": { "action": "continue" }
}
```

`event.event_type` は操作の種類、`event.event.action` は選んだ操作です。サーバーからの応答は `http-response-observed` で別に確認します。ファイル全体を変更せずに調べる手順は[監査と再評価](/ja/guides/audit-and-replay/)を参照してください。

## 各行に共通する項目

| 項目 | 型 | 意味 |
| --- | --- | --- |
| `schema_version` | 整数 | 書き出しは `2`。再評価は `1` も受け付ける |
| `sequence` | 正の整数 | ファイルごとに 1 から始まる連番 |
| `occurred_at` | 整数 | Unix 時刻（ミリ秒） |
| `session_id` | UUID | 接続の識別子 |
| `transaction_id` | UUID、省略可 | HTTP の 1 往復の識別子 |
| `policy_generation` | 正の整数 | 記録時に使ったポリシーの世代 |
| `event` | オブジェクト | 種類と内容 |
| `previous_hash` | 16 進 64 文字、省略可 | 直前の記録のハッシュ。先頭行にはない |
| `record_hash` | 16 進 64 文字 | この行の上記全項目を使って計算した SHA-256 |

設定を再読み込みすると、同じ取引でも処理の段階によって `policy_generation` が変わることがあります。実行中の検査が記録する本文の先頭部分、検出結果、再評価用の入力、判断には、その検査を始めたときの世代を使います。`action-executed` には実行した判断の世代を記録します。

ハッシュは決められた順序で JSON に変換したデータから計算し、前の行への参照も含めます。書き込みが途中で失敗したファイルには追記しません。

<a id="event-type"></a>

## イベントの種類

`event` の中の `event_type` で種類を判別し、内側の `event` を読みます。

- `connection-accepted`、`target-resolved`、`tunnel-closed`、`flow-closed`
- 判断とその根拠を含む `acl-evaluated`、`inspection-evaluated`、`action-executed`
- `http-request-observed`、`http-response-observed`
- 成否だけを記録する `proxy-authentication`
- 根拠のハッシュを持つ `finding-detected`
- 編集内容を含めない `hook-executed`、`manual-modification`
- コピー元の接続 ID と取引 ID だけを記録する `http-repeat-started`
- `tls-certificate-generated`、`tls-interception-established`
- `replay-facts-observed`、明示的に有効化した `payload-prefix-captured`
- `signed-checkpoint`

バージョン 2 で `http-repeat-started` が加わりました。ほかのイベントの構造は同じです。再評価では、バージョン 1 の行に含まれる再送イベント、未対応のバージョン、以下の範囲にない値を拒否します。

- `http-response-observed.status` は 100～999 の整数
- `proxy-authentication.outcome`は`accepted`または`rejected`
- `hook-executed.stage`は`http-request-head`、`http-request-body`、
  `http-response-head`、`http-response-body`、`tcp-client-chunk`、
  `tcp-upstream-chunk`のいずれかで、結果は `completed`または`failed`
- `manual-modification.action`は`continue`、`reject`、`edit-headers`、
  `replace-body`、`modify-request`、`cancel-modification`、`failed`のいずれか
- `flow-closed.outcome`と`tunnel-closed.outcome` は通信の終了理由を示す。`completed`、`idle-timeout`、`shutdown`、`inspection-blocked`、
  `policy-denied`、`detour-loop`、`dns-failure`、`dns-timeout`、
  `connect-failure`、`connect-timeout`、`relay-failure`、`audit-failure`、
  `hook-failure`、`runtime-failure`、`authentication-failed`、
  `socks-protocol-error`、`connection-limit`、`http-error`、`tunnel-failure`、
  `tls-client-rejected`、`tls-client-timeout`、`tls-upstream-rejected`、
  `tls-alpn-rejected`、`tls-upstream-timeout`、および再送処理の失敗を表す `repeat-*`

<a id="redactionとcapture"></a>

## 伏せる情報と本文の記録

ハッシュの計算と記録の前に、Authorization、Proxy-Authorization、Cookie、Set-Cookie、設定したクエリ項目、URL のユーザー情報、再評価用の機密ヘッダーを伏せます。認証イベントにはユーザー名、パスワード、ハッシュ値を含めません。

既定ではメタデータだけを保存します。先頭部分の保存を有効にすると、通信の方向、プロトコル、上限内のバイト列が追加されます。16 進数は元に戻せるため、平文と同様に扱います。

<a id="signed-checkpoint"></a>

## 署名付きチェックポイント

| 項目 | 意味 |
| --- | --- |
| `covers_sequence` | 直前の記録の連番 |
| `record_hash` | その記録のハッシュ |
| `public_key_hex` | Ed25519 の検証用公開鍵 |
| `signature_hex` | Freja のドメインタグ、連番、ハッシュに対する署名 |

再評価時は署名と、その対象が実際に直前の記録かを確認します。ファイル全体の置き換えを検知するには、別に保管した信頼できる公開鍵を指定します。

<a id="failure-policy"></a>

## 書き込みに失敗したとき

監査と画面更新は別々の有限のキューを使います。`fail-closed` は空きを待ち、受け手が終了すると失敗を通知します。`fail-open` は待たずに受付失敗を通知して `audit_rejected_events` を増やし、呼び出し元は通信を続けられます。

CLI はイベントごとにバッファーを書き出します。書き込み処理が途中で終了した場合やエラー時は停止します。Unix では新規ファイルの権限は `0600` です。
