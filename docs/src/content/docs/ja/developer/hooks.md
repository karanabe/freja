---
title: 型付きフックの設計
description: 処理の段階ごとにフックを選び、操作待ちのリクエストが検証、期限切れ、再送に進む流れを追います。
publishedAt: 2026-08-31
updatedAt: 2026-12-20
tags:
  - Hook
  - アーキテクチャ
  - 開発者
sidebar:
  order: 3
---

キー操作は [POST の編集と再送](/ja/guides/edit-and-repeat/)を参照してください。アプリケーションに組み込む場合は `freja-policy::hook` を使います。初期設定では手動の判断を待ち、画面なしの設定例ではフックを無効にします。

<a id="stage-contract"></a>

## 変更する対象からフックを選ぶ

自動フックは同じプロセス内で 6 か所に登録できます。各段階の入力にはコピーした識別子と上限内のデータだけを渡します。通信中のセッションへの参照は渡しません。

| 呼び出す段階 | 返せる変更 |
| --- | --- |
| HTTP リクエストのヘッダー、応答のヘッダー | `HeadMutationPlan` |
| デコード後のリクエスト本文、応答本文 | `BodyMutationPlan` |
| クライアントから上流、上流からクライアントの TCP データ | 上限内で変換したチャンク |

接続ごとのヘッダーや `Content-Length` の指定は拒否します。転送時のバイト列とデコード後の本文は別の型です。本文を変更すると HTTP エンジンが長さを再計算します。自動・手動の本文変更と TCP チャンクの置換は、いずれも転送側で `limits.body_prefix_bytes` 以下かを検証します。

転送前にデコード後の本文を差し替えた場合、古い符号化情報と内容の検証に使うヘッダーを外します。順次転送する場合はヘッダーが確定済みになるため、本文フックは符号化されたメッセージを拒否します。

<a id="実行とfailure"></a>

## 実行と失敗時の扱い

`HookRunner` がモードに応じて登録済みのフックを呼び、制限時間を適用します。ポリシーとプロキシの内部では `HookError` の具体的な型を保ちます。失敗時に通信を続けるか止めるかは明示的に選び、CLI は止める設定です。

同梱 CLI には自動フックの登録がありません。組み込み先でレジストリを作り、`DataPlaneServices` に実行処理を渡します。設定ファイルから実行コードを読み込む機能はありません。

<a id="interactive-http-request-state"></a>

## 手動の判断を待つ流れ

```mermaid
sequenceDiagram
    accTitle: HTTP リクエストの対話操作
    accDescr: 通信処理が上限内のリクエストを検査し、仲介処理を通じて画面からの判断を待ち、変更を検証します。
    participant Flow as Network task
    participant Broker as Bounded broker
    participant TUI
    Flow->>Flow: 本文の収集と検査、登録済みフックの実行
    Flow->>Broker: complete HttpRequestSnapshot + oneshot sender
    Broker->>Broker: acquire paused-flow permit
    Broker->>TUI: bounded request
    TUI-->>Flow: InteractiveDecision via oneshot
    Flow->>Flow: validate and apply or reject
```

待ち行列の容量と同時に止められる通信数は独立しています。満杯、チャネルの閉鎖、期限切れ、応答側の破棄は別のエラーです。

- HTTP は転送前に 1 回止めます。メソッド、URI、バージョン、ヘッダーと上限内の本文全体を専用経路で渡すため、通常の画面更新が抜けても操作できます。本文が上限を超えると停止せず 413 を返します。CONNECT は成功応答の前に空の本文で 1 回止めます。
- 選択肢は `Continue`、`Reject`、`EditHeaders`、`ReplaceBody`、`ModifyRequest`、`CancelModification` です。TUI は `ModifyRequest` でヘッダーと本文の変更を一括して渡します。個別の変更は組み込み先でも利用できます。

### 編集対象と期限切れ

編集中の下書きと元の `TransactionId` を持つ `EditorTarget` を一緒に保持します。新しい行が届いても編集の送信先は変わりません。期限切れなら送信せずに知らせます。画面は待ち行列の容量分まで処理するたびにキー入力を受け付け、待機中に期限が切れたものも含めて応答先を回収します。

HTTP 応答と TCP 通信は手動操作を待ちません。これらの自動フックは組み込み先で使えます。TUI は HTTP/1.1 の入力を型付きの変更に変換し、監査には操作の種類を記録します。拒否できるのは応答確定前までです。

### 再送の状態

コピーを作成した時点で元の通信には `Continue` を返します。以後は `RepeatRequest` と `RepeatResult` を使い、新しい ID で送信します。毎回下書きを再検証して経路とメッセージ境界を組み直し、登録済みフックを呼びます。再び停止しないよう `InteractiveBroker` を通しません。

| `RepeatState` | 状態と遷移 |
| --- | --- |
| `Ready` | 送信前。キューへの送信に成功すると `InFlight` へ |
| `InFlight` | 以前の結果を消し、再送と削除を禁止 |
| `Completed(RepeatResult)` | 直近の結果だけを保持。再送に成功すると `InFlight` へ |

キューへの送信に失敗した場合は元の状態を保ちます。

<a id="拡張policy"></a>

## 拡張の方針

Rust のプラグイン向け ABI は安定しておらず、ネイティブコードはプロセスのメモリーや権限にアクセスできます。動的ライブラリを読み込まず、プロセス内の仕様が固まるまで SDK は公開しません。外部プラグインを検討する場合は、権限、時間、メモリー、実行量を制限する WASM の境界を別途レビューします。
