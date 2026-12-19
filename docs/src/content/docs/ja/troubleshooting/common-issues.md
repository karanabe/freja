---
title: 通信がうまくいかないとき
description: curl の待ち状態、画面の表示、エラー番号から、どの段階で問題が起きているかを切り分けます。
publishedAt: 2026-08-31
updatedAt: 2026-12-20
tags:
  - トラブルシューティング
  - エラー
sidebar:
  order: 1
---

<a id="no-traffic"></a>

## curl が待ち続ける、一覧が空のままになる

[最初の GET](/ja/guides/getting-started/) では **3001 がサーバー**、**8080 が Freja** です。次の順に確認します。

1. curl を使う環境からサーバーに直接接続します。

```sh wrap
curl --noproxy '*' -i http://127.0.0.1:3001/healthz
```

2. `200` と `{"status":"ok"}` が返ればサーバーは動いています。失敗したら端末 A、ポート 3001、コンテナや仮想マシンでループバックの接続先が分かれていないかを確認します。
3. 今度は Freja を通します。

```sh wrap
curl --noproxy "" --proxy http://127.0.0.1:8080 -i \
  'http://127.0.0.1:3001/get?commit=a02a8279fa'
```

| 症状 | 次に確認すること |
| --- | --- |
| 8080 への接続が拒否される | B の Diagnostics で待ち受け先を確認。同じポートを使う別の実習を終了 |
| `HTTP paused` と出て curl が待つ | `1` で行を選び、期限内に `c` を押す。時間切れなら GET を再実行 |
| 止まらずに応答が返る | `--noproxy ""`、設定ファイル、`runtime.hooks` を確認。ルール確認用と画面なしの設定例は操作待ちにならない |
| 転送されたのに行が見つからない | **2 → Statistics** で表示の取りこぼしを調べ、行数の上限を確認。監査記録とサーバーのログも照合 |
| ブラウザーでフォームが有効にならない | `/lab` に続き `/lab/app.js` も転送。[実習の復旧手順](/ja/use-cases/browser-form-lab/cleanup-and-recovery/#failure-and-re-entry)を参照 |

<a id="httpが403407502504を返す"></a>

## HTTP エラーが返る

接続先のサーバーも同じステータスを返すことがあります。取引 ID を手がかりに、監査イベントとサーバーのログを照合します。

| ステータス | 最初に確認すること |
| --- | --- |
| 403 | `rejected by operator` なら `r` で拒否した結果。ポリシーによる拒否は適用モード、CONNECT の許可ポート、`acl-evaluated`、`inspection-evaluated`、`action-executed` を確認 |
| 407 | プロキシの認証情報。設定値は改行を含まない `username:password` のハッシュ |
| 413 | 対話モードの `limits.body_prefix_bytes` とサーバー自身の上限を本文の長さと比較 |
| 502 | 名前解決、接続先への到達性、プロトコル、TLS の信頼関係 |
| 504 | 待ち時間を延ばす前に、どの処理が時間切れになったかを確認 |

<a id="local-upstreamが拒否される"></a>

## 手元のサーバーへの接続が拒否される

ループバックで待ち受ける設定と、ループバックへの接続を許可する設定は独立しています。Enforce では既定の保護がローカル宛ての通信を遮断します。`protect-loopback-destination` を探してください。隔離した実習では `examples/config/tui/freja.interactive.toml` を使えます。`safety.loopback_destinations = "allow"` はループバック全体を許可するので、そのまま本番に持ち込まないでください。

## 設定が拒否される

実際に読み込むファイルに対して 1 行目を実行します。検証に成功し、ポートが空いてから 2 行目で起動します。

```sh wrap
freja check-config --config freja.toml
RUST_LOG=freja=debug,freja_proxy=debug freja run --config freja.toml
```

| 症状 | 対処 |
| --- | --- |
| 待ち受け設定がない、未知のキーがある | `[[listeners]]` を 1 件以上指定。キーの綴りと所属するテーブルを確認 |
| 外部からの接続を受け付けられない | ループバックで使うか、外部公開の許可と HTTP / SOCKS5 認証の両方を設定。固定 TCP はループバック専用 |
| 画面なしで対話操作を指定した | TUI を選ぶか `hooks = "disabled"` に変更 |
| 上限値が不正 | [正の値と項目間の制約](/ja/reference/configuration/#limits)を確認 |
| 検出パターンが不正 | 空でない偶数桁の 16 進文字列を検査上限内で指定 |

<a id="tls-interceptionに失敗する"></a>

## TLS を復号できない

[TLS の設定](/ja/guides/tls-interception/)を確認します。IP アドレスの直接指定や対象外のホスト名ではトンネルのままです。CA のパス、Unix の鍵の権限、クライアント側の信頼設定、接続先のホスト名と公開ルート証明書、ALPN（`h2` または `http/1.1`）の順に確認します。元の証明書を固定するクライアントはトンネルのまま使います。

<a id="audit-fileがすでに存在する"></a>

## 監査ファイルが既にある

`audit.path` に新しいファイル名か既存のディレクトリを指定します。以前の記録は残し、サービスの実行ユーザーに書き込み権限があるか確認します。

<a id="replayがsegmentを拒否する"></a>

## 監査記録の再評価に失敗する

連番 1 から始まる未編集のファイルを 1 つ指定します。形式、連番、ハッシュの連鎖、署名、公開鍵、[再評価の上限](/ja/guides/audit-and-replay/)を確認します。鍵を指定した場合は対応する署名が必要です。先頭の数行が正常に見えても、途中までの結果は破棄します。

<a id="tui終了後にterminal表示が壊れる"></a>

## 終了後に端末の表示が崩れる

通常の終了時やパニックからの巻き戻し時には表示を復元します。強制終了した場合は、該当する端末で `reset` を実行するか新しい端末を開きます。次回は `Q` か Ctrl+C で終了してください。

<a id="reloadが反映されない"></a>

## 設定を読み直しても反映されない

SIGHUP を使えるのは Unix で設定ファイルを指定して起動した場合です。運用ログの警告を確認します。失敗すると以前の設定が維持されます。実際のファイルを検証し、[再起動が必要な項目](/ja/reference/configuration/#hot-reload互換性)を調べます。
