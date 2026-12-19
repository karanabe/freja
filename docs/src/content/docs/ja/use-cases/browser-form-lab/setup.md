---
title: 実習の準備
description: ローカルサーバーと Freja を起動し、実習用のブラウザーをプロキシに接続します。
publishedAt: 2026-09-06
updatedAt: 2026-12-20
tags:
  - tui
  - interception
  - testing
sidebar:
  order: 2
  label: 実習の準備
prev:
  link: /ja/use-cases/browser-form-lab/
  label: 概要
next:
  link: /ja/use-cases/browser-form-lab/first-get/
  label: 最初の GET
---

[実習の全体像](../#page-map)を確認し、**Send GET query** を押せる状態まで準備します。どの画面にも通信内容がそのまま出るため練習用の値だけを使います。一時プロファイルを作る前に[後片付け](../cleanup-and-recovery/#cleanup)も確認してください。

## Quickstart

<a id="step-1"></a>
<a id="1-前提条件と三つのterminalを準備する"></a>
<a id="prerequisites"></a>
<a id="前提条件と三つのterminalを準備する"></a>

### 端末を 3 つ用意する

[Freja のソースと Rust 1.98 以降](../../../guides/getting-started/)、curl、JavaScript が有効なブラウザーを用意します。Node.js、pnpm、CA の設定は不要です。3001 や 8080 を使う別の実習を終了し、リポジトリのルートで端末を 3 つ開きます。

| 端末 | 開いておくもの |
| --- | --- |
| A | テストサーバーと `[received]` のログ |
| B | Freja の操作画面（80 列 × 24 行以上） |
| C | 起動確認、ブラウザーの起動、一時プロファイルの削除に使うシェル |

サーバー、Freja、ブラウザーが同じループバック環境を使えるか確認します。仮想マシン、WSL、コンテナでは接続先が分かれる場合があります。

<a id="step-2"></a>
<a id="2-originを起動しreadyを確認する"></a>
<a id="origin-readiness"></a>
<a id="originを起動しreadyを確認する"></a>

### A でサーバーを起動し、C で応答を確かめる

A で実行し、そのまま動かしておきます。

```sh wrap
cargo run --manifest-path examples/http-test-server/Cargo.toml
```

```text wrap
freja HTTP test server listening on http://127.0.0.1:3001
browser form lab: http://127.0.0.1:3001/lab (HTTP/1.1; verify the proxy path in Freja)
```

C から直接接続します。200 と `{"status":"ok"}` が返り、A に `[received] GET /healthz` が出ればサーバーは正常です。この段階では Freja は通っていません。

```sh wrap
curl --noproxy '*' --http1.1 -i http://127.0.0.1:3001/healthz
```

<a id="step-3"></a>
<a id="3-configを検証してfreja-tuiを起動する"></a>
<a id="freja-startup"></a>
<a id="configを検証してfreja-tuiを起動する"></a>

### B で設定を検証し、Freja を起動する

```sh wrap
cargo run -p freja -- check-config --config examples/config/tui/freja.interactive.toml
```

`configuration valid: 1 listener(s), policy generation 4` を確認し、同じ B で起動します。

```sh wrap
cargo run -p freja -- run --config examples/config/tui/freja.interactive.toml
```

**Flows [1 Traffic]** が開きます。この設定はポリシーを適用し、ループバック宛てを許可します。対話操作の本文上限は 16 KiB、**一時停止ごとの制限時間は 30 秒**です。監査ファイルは作業ディレクトリにできます。[画面図](../first-get/#tui-map)も開いておくと操作しやすくなります。

<a id="step-4"></a>
<a id="4-専用browserで開き入口requestをcontinueする"></a>
<a id="dedicated-browser"></a>
<a id="専用browserで開き入口requestをcontinueする"></a>

## 実習用のブラウザーを開いてページを読み込む

次からブラウザーを **1 つ**選び、C で Unix 用のコマンドを実行します。必要なら実行ファイル名を置き換えます。ページ自体も一時停止するので、起動前に末尾の操作を読んでください。

`mktemp -d` で Cookie、キャッシュ、設定を分ける一時ディレクトリを作ります。表示したパスはシェル変数に残るため `export` は不要です。作成に失敗したら起動を中止します。後片付けまで C を残し、専用のプロファイルだけを使います。ログイン、データの取り込み、既定ブラウザーへの変更はしません。

### A. Chromium

```sh wrap
if lab_proxy_profile="$(mktemp -d /tmp/freja-lab-proxy.XXXXXX)"; then
  printf '%s\n' "$lab_proxy_profile"
  chromium --user-data-dir="$lab_proxy_profile" \
    --proxy-server="http://127.0.0.1:8080" \
    --proxy-bypass-list="<-loopback>" \
    http://127.0.0.1:3001/lab &
fi
```

`--user-data-dir` が一時プロファイルを指定します。`<-loopback>` は [Chromium が標準でローカル通信をプロキシから除外する動作](https://chromium.googlesource.com/chromium/src/+/HEAD/net/docs/proxy.md#overriding-the-implicit-bypass-rules)を解除します。Firefox の説明を飛ばし、[端末 B の操作](#入口request--どちらのbrowserでも共通)へ進みます。

### B. Firefox

```sh wrap
if lab_firefox_profile="$(mktemp -d /tmp/freja-lab-firefox.XXXXXX)"; then
  printf '%s\n' "$lab_firefox_profile"
  firefox --no-remote --profile "$lab_firefox_profile" about:blank &
fi
```

[Firefox の起動オプション](https://firefox-source-docs.mozilla.org/browser/CommandLineParameters.html)で別のプロセスを開きます。プロキシはこのウィンドウ内で設定します。macOS では実行ファイルが `"/Applications/Firefox.app/Contents/MacOS/firefox"` の場合があります。Firefox と macOS は実機未確認です。

1. `about:support` でプロファイルの場所が C の表示と一致するか確認します。ブラウザーがアクセスできる場所を使い、同じプロファイルを二重に開かないでください。
2. `about:preferences` で「プロキシ」を検索します。[接続設定](https://support.mozilla.org/en-US/kb/connection-settings-firefox)で手動設定を選び、HTTP に `127.0.0.1`、ポートに `8080` を指定します。プロキシ除外欄を空にし、HTTPS との共有はオフ、HTTPS と SOCKS は未設定にします。
3. この一時プロファイルでのみ `about:config` を開き、[ループバックを通す設定](https://github.com/mozilla-firefox/firefox/blob/main/netwerk/base/nsProtocolProxyService.cpp)の `network.proxy.allow_hijacking_localhost` を `true` にします。管理者が設定を固定しているときも普段のプロファイルは変更しません。
4. 次の値を照合し、`http://127.0.0.1:3001/lab` を開きます。

| 設定名 | 値 |
| --- | --- |
| `network.proxy.type` | `1` |
| `network.proxy.http` | `127.0.0.1` |
| `network.proxy.http_port` | `8080` |
| `network.proxy.no_proxies_on` | 空文字列 |
| `network.proxy.allow_hijacking_localhost` | `true` |

<a id="入口request--どちらのbrowserでも共通"></a>

### B でページ本体と関連ファイルを転送する

1. B で `1` を押し、`j` / `k` で `/lab` の `HTTP paused` を選び、`c` を押します。
2. `/lab/app.js` と `/lab/style.css` も同様に転送します。順序は前後します。A の GET を確認します。期限が切れたら `/lab` を再読み込みします。
3. **Send GET query** が有効になったら[最初の GET](../first-get/) へ進みます。**Waiting for the local script** が出たら `app.js`、装飾がなければ `style.css` を確認します。一度も停止しなければ[プロキシ経路を確認](../cleanup-and-recovery/#failure-and-re-entry)します。
