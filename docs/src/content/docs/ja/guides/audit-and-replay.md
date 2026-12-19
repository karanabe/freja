---
title: 監査記録を別のポリシーで再評価する
description: 最初の GET が別のルールではどう判定されるか、再送せずに調べます。
publishedAt: 2026-08-31
updatedAt: 2026-12-20
tags:
  - 監査
  - replay
  - integrity
sidebar:
  order: 5
---

TUI の **Repeat** は新しいリクエストを送ります。**`freja replay`** は監査ファイルに残った情報をオフラインで評価します。テストサーバーは終了して構いません。

<a id="candidate-policyでreplayする"></a>

## 最初の GET に別のルールを当てる

1. [最初の GET](/ja/guides/getting-started/) を通した後、Freja で `2` を押します。**Operational logs** の `audit segment created path=...` にあるファイル名を控え、`Q` で終了して書き込みを完了させます。
2. リポジトリのルートで、次のファイル名を手元のものに置き換えます。今回の起動で作られたファイルを先頭から丸ごと 1 つ指定します。原本は編集しません。`RUST_LOG=off` で運用ログを抑え、JSON の行だけを取り出します。

```sh wrap
RUST_LOG=off cargo run -p freja -- replay \
  --audit ./freja-1797711967118-12-00.jsonl \
  --config examples/config/tui/freja.rules.toml
```

3. **コマンドが正常終了したことを確認します。** Freja は 1 行ずつ連番、前の行への参照、ハッシュ、署名があればその内容を検証してから処理します。後の行の異常や必須の署名の欠落で最後に失敗する場合があります。異常終了したら途中までの出力も破棄します。
4. 元の `transaction_id` と同じ行のうち、`decision.trace.evaluated_stage` が `http-request` のものを探します。以下はその判定の抜粋です。

```json wrap
{
  "evaluated_stage": "http-request",
  "matched_rule": "lab-compound",
  "final_action": "http-reject",
  "policy_generation": 101
}
```

世代 101 の[サンプルの ACL](/ja/guides/policy-and-inspection/) では、GET、ポート、パスなどの条件が一致して拒否と判定されました。元の通信でサーバーが返した 200 は変わりません。同じ ID のほかの行には前後の段階の評価が出ます。`source_sequence` から元の記録をたどれます。

再評価では形式のバージョン 1 と 2 を扱えます。接続先や HTTP の情報、検出結果、明示的に保存した先頭部分を使います。伏せた値や保存しなかった本文は復元できません。1 行が 16 MiB を超える場合や保存分が候補設定の `limits.body_prefix_bytes` を超える場合は失敗します。

<a id="監査pathを選ぶ"></a>

## 保存先を決める

初期値 `path = "."` では起動ごとに作業ディレクトリにファイルができます。サービスで使う場合は実行ユーザーが書き込める保護されたディレクトリを用意し、既存の設定を変更します。

```toml wrap
[audit]
path = "/var/lib/freja"
channel_capacity = 1024
failure_policy = "fail-closed"
redact_query_parameters = ["access_token", "api_key", "password", "secret", "token"]
checkpoint_interval = 1000
```

既存ディレクトリを指定すると `freja-<unix-ms>-<pid>-<counter>.jsonl` が作られます。ファイル名を指定する場合は未使用の名前が必要です。Unix では作成時の権限は `0600` です。

- `fail-closed` はキューに空きができるまで待ち、受け手がいなくなると失敗を通知します。
- `fail-open` は記録を渡せなくても通信を続けられます。欠落の件数は `audit_rejected_events` で確認します。
- どちらも CLI はイベントごとにバッファーを書き出し、書き込み処理に失敗すると停止します。

<a id="capture-policy"></a>

## 本文の保存が必要かを判断する

保存したバイト列に検出器を再適用する必要がなければ、`mode = "metadata-only"` のままにします。ハッシュを計算する前に Authorization、Proxy-Authorization、Cookie、Set-Cookie、設定したクエリ項目、再評価用の機密ヘッダーを伏せます。操作中の TUI 表示は別扱いです。

:::caution[先頭部分を保存すると本文が読めます]
16 進表現から元の値に戻せるため、機密情報も残ります。閲覧者と保存期間を制限します。`max_bytes` は正の値で、`limits.body_prefix_bytes` 以下にします。
:::

```toml wrap
[capture]
mode = "prefix"
max_bytes = 4096
```

<a id="定期checkpointへ署名する"></a>

## チェックポイントに署名する

署名を使う場合は、新しい 32 バイトの Ed25519 シードを 16 進 64 文字で保存し、Freja の実行ユーザーだけが読めるようにします。Unix では `0600` とし、親ディレクトリも保護します。公開鍵は信頼できる別の場所に保管します。`[audit]` に次の項目を重複しないように設定します。

```toml wrap
checkpoint_signing_key = "/etc/freja/audit-ed25519-seed.hex"
checkpoint_interval = 1000
```

チェックポイントは直前の連番とハッシュに署名します。再評価時に `--checkpoint-public-key` で別に保管した 64 文字の公開鍵を指定します。その鍵の有効な署名が 1 件以上必要なため、短い記録では失敗する場合があります。

外部の信頼できる鍵と照合しなければ、ファイル内の署名から分かるのは内部の整合性までです。末尾が削除されても残った記録だけでは分かりません。チェックポイントかファイルを別の場所にも保管します。[監査記録の項目とイベント](/ja/reference/audit-schema/)も参照してください。
