---
title: 開発とテスト
description: ワークスペースと実習用サーバーを検証し、設定の再読み込み後も当時のルールを確認できるか試します。
publishedAt: 2026-08-31
updatedAt: 2026-12-20
tags:
  - テスト
  - contribution
  - 開発者
sidebar:
  order: 5
---

Rust のエディションは 2024、最小バージョンは 1.98 です。Pingora の互換性は 0.8.1 で検証します。[ブラウザーのテスト](#browser-form-fixture)は独立したワークスペースで行います。[ルール表示の実習](#rule-inspection-lab)では実行中に設定を編集できるよう、コピーを使います。

<a id="必須gate"></a>

## 変更を終える前の検証

リポジトリのルートからすべて実行します。

```sh wrap
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo check --manifest-path fuzz/Cargo.toml --bins
(cd docs && pnpm check)
```

同梱 CLI は Tokio を使います。全機能を有効にすると Pingora アダプターもコンパイルします。局所的なロジックには単体テストを、ネットワークや CLI から見える変更には公開サービスに依存しないローカルの結合テストを追加します。

<a id="test-ownership"></a>

## どのテストを追加するか

| 対象 | 主な確認内容 |
| --- | --- |
| `freja-policy` | 最初に一致したルールと根拠、接続先の保護、分割パターン、変更の型、期限、同時停止数 |
| `freja-audit` | ハッシュ計算前のマスキング、連番とハッシュの連鎖、署名の改変検出 |
| `freja-proxy/tests/http_forward.rs` | 絶対 URL、メッセージ境界、CONNECT、認証、応答ポリシー、検査、フック、再読み込み |
| 同じ HTTP の結合テスト | TLS 復号後の HTTP/1.1 と HTTP/2、証明書固定による失敗、平文 HTTP/1 の受信データ |
| `http_forward/repeat.rs` | HTTP/1.1 の再送時に新しい ID が付き再び一時停止しないこと、上流 TLS の認証、接続前のリクエスト拒否、応答拒否、変更後の本文の保持上限、本文受信中の再読み込みと監査の世代、応答待ちでの終了 |
| `tcp_static.rs` / `socks_forward.rs` | 中継、名前解決後の再評価、転送先変更、上限、認証 |
| CLI | 同梱設定の検証、監査の上書き防止、公開鍵を指定した再評価、Cargo メタデータによる依存方向と Pingora の隔離 |
| UI | ratatui のテスト用画面での分割、拡大、判断、再送、編集、終了、制御文字の処理、キュー飽和時の動作 |

手動でヘッダーと本文を一括変更したときは、上流で受け取った内容とメッセージ境界を確認します。Diagnostics では同じ URL の別取引、複数の評価、情報の遅延や破棄、CONNECT、不完全な宛先を区別します。最小の端末と拡大表示の両方で、長い Unicode 文字列、見出しを固定したスクロール、TCP の接続 ID も調べます。

各評価と IPv4 / IPv6 の対応が保持上限内で崩れないこと、情報がない場合は欠落と表示することを確認します。CONNECT の結合テストでは画面用の接続先と実際の評価入力を照合します。HTTP 本文の検査では、本文を監査に保存しなくても判断に接続先が付くことを確認します。

<a id="ローカルhttpテストorigin"></a>

## ローカルの HTTP テストサーバー

`examples/http-test-server` は開発用の Axum サーバーです。既定では `127.0.0.1:3001` で待ち受けます。最初の 2 行はそれぞれ別の端末、curl は 3 つ目の端末で実行します。

```sh wrap
cargo run --manifest-path examples/http-test-server/Cargo.toml
cargo run -p freja -- run --config examples/config/headless/freja.toml
curl --noproxy "" --proxy http://127.0.0.1:8080 \
  'http://127.0.0.1:3001/get?name=freja'
curl --noproxy "" --proxy http://127.0.0.1:8080 \
  http://127.0.0.1:3001/post --data 'hello through Freja'
```

`--noproxy ""` でローカル宛てのプロキシ除外を解除します。サーバーはメソッド、URI、ヘッダー、本文の長さと先頭 4 KiB までを表示します。バイナリは Base64、制御文字はエスケープして表示します。認証情報や Cookie は伏せないため合成データだけを使います。

GET、POST、PUT、PATCH、DELETE、HEAD、OPTIONS、任意のメソッドに加え、ステータス、リダイレクト、遅延、ストリーム、固定長応答を試せます。詳細は `examples/http-test-server/README.md` と[設定例の一覧](../../reference/configuration/#サンプル設定)にあります。

<a id="browser-form-fixture"></a>

## フォームのテスト

[ブラウザー実習](../../use-cases/browser-form-lab/)を提供するサーバーは 7 クレートのワークスペースの外にあります。個別に検証します。

```sh wrap
cargo fmt --manifest-path examples/http-test-server/Cargo.toml -- --check
cargo clippy --manifest-path examples/http-test-server/Cargo.toml --all-targets --all-features -- -D warnings
cargo test --manifest-path examples/http-test-server/Cargo.toml --all-features
```

`tests/browser_form.rs` は HTTP の仕様、フォームの解釈、不正な編集後の本文、ヘッダーと表示の上限、既存の JSON API を検証します。`tests/freja_form.rs` は実際の Freja とサーバーを起動し、対話処理の仲介役を通して転送、編集、拒否、期限切れ、再送の取引 ID を検証します。TCP 接続と HTTP リクエストの到着を区別し、直接接続やサーバー停止時とも比べます。TUI のキーは操作しません。

ブラウザーテストは Node.js 22 以降、pnpm 11 以降、Chromium の実行に必要なライブラリを用意して実行します。

```sh wrap
cd examples/http-test-server
pnpm install --frozen-lockfile
pnpm exec playwright install chromium
pnpm test:browser
```

`tests/browser.mjs` は一時サーバーを起動し、GET と POST のエンコード、空欄、日本語、UTF-8 の上限、再入力、キー送信、文字の表示、明暗両モードの狭い画面、失敗、待機、期限切れ、応答の上限を検証します。失敗や遅延は模擬応答を使います。保守担当者がブラウザーと TUI を通して操作した結果は別に[記録](../../use-cases/browser-form-lab/cleanup-and-recovery/#bounds-and-observation-record)します。

<a id="browser-lab-visuals"></a>

## 画面例を更新する

日英の[最初の GET](../../use-cases/browser-form-lab/first-get/) は `docs/public/images/browser-form-lab/get-ready.png` を共有します。操作部や配置を変更したら、上記の Playwright と Chromium を使い、リポジトリのルートから撮り直します。

```sh wrap
cargo build --manifest-path examples/http-test-server/Cargo.toml
node docs/scripts/capture-browser-form-lab.mjs
(cd docs && pnpm check)
```

スクリプトは空きポートでローカルサーバーを起動し、撮影後に停止します。Chromium は 1100 × 2400 CSS ピクセル、倍率 1、`en-US`、明色、動きを減らす設定です。GET、`get-01`、`hello origin` を入力し、送信ボタンにキーボードで移動します。エンコード内容と未送信状態を確認し、フォントの準備を待って入力欄と結果欄を切り出します。DOM に手を加えず、アドレスバーや実際の認証情報を含めません。

基準画像は Linux と Chromium 153.0.8010.12（ビルド 1243）で撮影しました。OS によって文字やボタンの外観が変わるため、ボタンのフォーカスと例の文字を目視で確認します。日英の代替テキスト、説明、B1～B7 の凡例もそろえます。未送信の画像からプロキシの経路は判断できません。

TUI の略図は Traffic の Pretty と左右分割を使い、空行を省いて文書用の T1～T4 を付けています。`crates/freja-ui/src/tui/render.rs` とキー処理に照らし、手元の `/lab/get` の停止中にも `1` で行を選んで Request と Response の位置を確かめます。折り返しやキーの案内は幅とデータで変わります。実際の通信内容を含む録画は使いません。

<a id="fuzz-target"></a>

## ファズテスト

```sh wrap
cargo check --manifest-path fuzz/Cargo.toml --bins
```

対象は設定、宛先、HTTP の変更計画、バイナリ検査、HTTP のメッセージ境界、ブラウザー実習の入力です。境界のテストでは Raw 表示専用の処理にも入力します。`browser_form` はサーバーの `fuzzing` 機能を使い、最大 2 KiB を実際のフォームデコーダーに渡します。ビルドに加え、リリース前には入力例を保持し、時間を区切って `cargo-fuzz` で実行します。

<a id="code-constraint"></a>

## コードの制約

- ライブラリでは `#![forbid(unsafe_code)]` を指定し、`anyhow` や `thiserror` は使いません。
- テスト以外では `unwrap`、`expect`、`panic`、`todo`、`unimplemented` を使いません。
- 元のエラーを保持し、処理の境界で状況を補足します。
- チャネルには上限を設け、画面更新で転送を待たせません。
- 公開する型と自明でない制約に rustdoc を書きます。

<a id="documentation-site"></a>

## ドキュメントの検証

```sh wrap
cd docs
pnpm install --frozen-lockfile
pnpm check
```

日英の同じパスを一緒に更新します。実装、設定例、配布用ファイル、結合テストと記述が一致するか確認します。

`pnpm check` はサイトの一時コピーをビルドし、サイトマップのリンク、各言語の更新日、下書きの除外を検証します。
公開時は `docs/` で `pnpm build` を実行します。公開先は `astro.config.mjs` で設定しています。
`dist/robots.txt` が `https://freja.foundation2.dev/sitemap-index.xml` を指し、そこに記載されたサイトマップに英語と日本語のページが含まれることを確認します。
各ページの `<lastmod>` には、その言語の `updatedAt` を UTC の日付で出力します。未指定または空欄の場合は省略します。

<a id="rule-inspection-lab"></a>

## ルール表示を検証する

`examples/config/tui/freja.rules.toml` は Observe、フック無効、8 行保持の設定です。リポジトリのルートで端末 A にサーバー、B に Freja を起動します。B に表示される一時ファイルのパスを控えます。

```sh wrap
cargo run --manifest-path examples/http-test-server/Cargo.toml
```

```sh wrap
cargo build -p freja
rules_dir=$(mktemp -d) &&
  cp examples/config/tui/freja.rules.toml "$rules_dir/freja.toml" &&
  printf '%s\n' "$rules_dir/freja.toml" &&
  ./target/debug/freja run --config "$rules_dir/freja.toml"
```

端末 C で 1 件ずつ送ります。

```sh wrap
curl --noproxy "" -x http://127.0.0.1:8080 http://127.0.0.1:3001/get
curl --noproxy "" -x http://127.0.0.1:8080 http://127.0.0.1:3001/get
curl --noproxy "" -x http://127.0.0.1:8080 http://127.0.0.1:3001/healthz
curl --noproxy "" -x http://127.0.0.1:8080 http://127.0.0.1:3001/post --data freja-deny
curl --noproxy "" -x http://127.0.0.1:8080 --proxytunnel http://127.0.0.1:3001/healthz
```

| 送信内容 | 確認すること |
| --- | --- |
| 最初の GET 2 件 | 別の取引 ID。`lab-compound` が拒否と判定しても Observe なので応答は 200。[ルールの 4 条件](../../guides/policy-and-inspection/)を確認 |
| `/healthz` | HTTP の評価では 2 件の ACL と既定の許可。接続先の評価では HTTP の情報がまだない |
| POST | `lab-post` と検査の `lab-body-deny` の両方が出る |
| `--proxytunnel` | CONNECT は 443 だけを許可。Observe なので 3001 への拒否判定を記録して続行 |

比較用に別のコピーで `[[policy.rules]]` を 2 つとも削除し、`[policy]` に `rules = []` を指定すると 0 件と表示されます。`loopback_destinations = "protect"` と `enforcement = "enforce"` に変えて別途起動すると、ループバックのリクエストを拒否します。以降は元の実習設定に戻します。

1. Traffic で行を選び、`2`、`j` / `k`、Enter で条件、動作、理由、世代を確認します。`z` で拡大し、Enter と `q` の両方で閉じたときに選択と位置が保たれるか、通信が増えても対象が変わらないかを試します。
2. Unix では世代 101 の詳細を開いたままコピーの世代を 102 にし、`lab-compound` の動作だけを `allow` に、2 つ目のパスを `/anything/reloaded` にします。この Freja の PID に SIGHUP を送り、`/get` を再送します。旧詳細は世代 101、拒否、`/anything/private` のままで、新しい取引は世代 102、許可、新しいパスになります。実行中の検査が使った世代は個別に確認します。
3. 詳細を開いたまま別々の curl で 10 件を順に送ります。8 行の上限で元の行が消えたとき、詳細に欠落が示され、閉じても別の評価が自動選択されないことを確認します。Traffic に戻って残った行を選びます。

`freja-policy/src/evidence/tests.rs`、`freja-ui/src/tui/evidence_tests.rs` とプロキシの HTTP 結合テストで、条件不一致、入力不足、先行一致による省略、複合条件、識別子の衝突、長い定義、上限、制御文字、画面操作、同じ URL、再読み込み中の検査、画面の待ち行列が読まれない場合を検証します。

手動確認ではルール、世代、外部設定を見直した回数、誤選択、迷った操作、不足情報、理由を説明できたかを記録し、未実施は未確認とします。実際の認証情報や本文は保存しません。
