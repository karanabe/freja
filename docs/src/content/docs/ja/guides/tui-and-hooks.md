---
title: 通信と判断の根拠を読む
description: Traffic で選んだ通信を Diagnostics で追い、どのルールがどの接続先に適用されたかを調べます。
publishedAt: 2026-08-31
updatedAt: 2026-12-20
tags:
  - TUI
  - Hook
  - interception
sidebar:
  order: 2
---

<a id="tuiを有効にする"></a>

[最初の GET](/ja/guides/getting-started/) を通した後、端末 B の Freja を開いたままにします。終了していたら `cargo run -p freja` で起動し、もう一度 GET を通します。サンプルの TOML はローカル宛ての通信を明示的に許可しているため、判断が変わります。

**画面の共有には注意してください。** 監査ファイルで伏せた Cookie や認証情報、クエリの値、ルールの条件も、操作中の画面では読める場合があります。

<a id="navigationとinteractive操作"></a>

## 1 で通信を選ぶ

`1` を押すと **Traffic** の **Flows** に移ります。`j` / `k` または上下の矢印キーで、200 が返った GET を選びます。HTTP では 1 往復（`TransactionId`）、TCP では 1 接続（`SessionId`）が 1 行です。同じ URL が並んだら ID で見分けます。

| やりたいこと | キー |
| --- | --- |
| 長いリクエストや応答を読む | `h` でリクエスト、`l` で応答を選択。`v` で左右分割、左だけ、右だけの順に切り替え |
| 操作する欄を移す | Tab または Ctrl+`j` / Ctrl+`l` で次へ、Ctrl+`h` / Ctrl+`k` で前へ |
| 詳細をスクロールする | `j` / `k` または矢印で 1 行、PageDown / PageUp で 10 行 |
| 選んだ欄を拡大して戻る | Enter で拡大、`q` で閉じる。画面を切り替える前に拡大を解除 |
| 表示形式を変える | `m` で Pretty、Raw、Hex の順に切り替え |
| Freja を終了する | `Q` または Ctrl+C。編集中でも終了 |

**HTTP paused** なら `c` で転送、`r` で拒否、`e` または `i` で編集します。`x` は変更を取り消し、元の内容で転送します。**大文字の `R` は元のリクエストを直ちに転送**し、[再送用のコピー](/ja/guides/edit-and-repeat/)を残します。

## 評価で使ったルールを確認する

`2` で **Diagnostics** を開きます。図は同じ取引の一部を省略したものです。上段で `j` / `k` を押し、`>` を拒否の行に合わせます。ここでは矢印キーが本文のスクロール、`z` が拡大です。拡大すると長いリクエストの概要を最大 6 行まで読めます。

```text
+ Findings / DecisionTrace ---------+
| Transaction: <ID>                 |
| Request: GET .../get?commit=...   |
|   decision Allow rule=<default>   |
| > decision HttpReject             |
|  rule=protect-loopback-destination|
+ Operational logs -----------------+
| ... audit segment created ...     |
+ Statistics -----------------------+
| UI dropped=0 capture failures=0   |
+-----------------------------------+
```

選んだ行で Enter を押し、**Rule detail** で次の行を探します。

```text wrap
Evaluation #2 | generation=1 | stage=ResolvedDestination
Source: DestinationGuard | Enforcement at decision: Observe
Rule ID: protect-loopback-destination
...
destination-address-class: 127.0.0.1 (loopback)
```

世代 1 のポリシーが接続先を確認したとき、`127.0.0.1` はループバックに該当しました。組み込みの保護ルールは拒否と判断しましたが、**Observe** なので記録して転送を続けました。実際に届いたかはサーバーのログと Traffic の応答で確認します。`q` か Enter で元の位置に戻れます。

### 1 件の通信に複数の行がある理由

- 名前解決前の `evaluated=unresolved` は、要求されたホストとポートに対する評価です。その後は調べた各 IP アドレスが出ます。評価したアドレスへの接続が成功したとは限りません。
- **Finding** は検出した事実です。ポリシーが選んだ処理を見るには **Decision** を選びます。アクセス制御リスト（ACL）では、条件の不一致、必要な情報がまだない場合、先のルールが一致して評価を省いた場合を区別します。たとえば名前解決の段階では HTTP のパスを判定できません。
- 詳細には当時の条件と設定された動作、条件式全体の評価結果が出ます。ACL が空でも接続先の保護や本文の検査は別に働きます。[ACL が一致する例を試す](/ja/guides/policy-and-inspection/)。

新しい通信が届いたり設定が変わったりしても、開いている詳細は当時の評価を示します。Home で先頭に戻れます。履歴の上限で評価が消えたら、`j` / `k` で別の評価を選ぶか、Traffic に戻ります。省略や定義の欠落は画面に表示されます。[ルールの記録方法](/ja/developer/architecture/)も参照してください。

<a id="repeat-workspace"></a>

## 3 で再送結果を見比べる

`3` で **Repeat** に保存した下書きに戻れます。一覧の ID は**コピー元**の取引です。送信のたびに Traffic に新しい行ができます。[POST を編集して再送する](/ja/guides/edit-and-repeat/)手順で応答を比べてみてください。

## Raw が表示されないとき

**Pretty** は解析したヘッダーと本文を折り返し、正しい JSON には字下げを付けます。**Raw** は受信したバイト列を保持した範囲で表示し、制御文字をエスケープします。**Hex** では同じ内容を位置と ASCII 表示付きで読めます。

| 通信 | Raw と Hex の内容 |
| --- | --- |
| 明示プロキシを通った平文の HTTP/1 | 受信したバイト列を上限まで表示 |
| Freja 自身の応答、TLS を復号した HTTP/1、HTTP/2、Repeat の結果 | 利用不可。解析結果は Pretty で確認 |
| TCP | 各方向で保持できた範囲のバイト列 |

**Statistics** に画面更新の取りこぼし、取得失敗、切り詰めの件数が出ます。負荷が高いと表示や運用ログが一部抜けても通信は続きます。監査には独立した[書き込みの設定](/ja/guides/audit-and-replay/)があります。

<a id="hook-mode"></a>

## 操作待ちの有無を変える

組み込み設定では `ui` が画面の有無、`enforcement` がポリシーの適用、`hooks` が手動操作の有無を決めます。

```toml wrap
[runtime]
ui = "tui"
enforcement = "observe"
hooks = "interactive"
```

- `interactive` には TUI が必要です。対象のリクエストを転送前に 1 回だけ止めます。CONNECT を止められるのは本文が空でトンネル確立前のときだけです。応答や TCP 通信は操作を待ちません。
- `disabled` では操作を待ちません。通信を流しながら画面で観察するには `examples/config/tui/freja.rules.toml` を使えます。
- `automatic` は組み込み先のアプリケーションが登録したフックを呼び出します。同梱 CLI に登録済みのフックはありません。[フックを呼び出す 6 つの段階](/ja/developer/hooks/)を参照してください。
