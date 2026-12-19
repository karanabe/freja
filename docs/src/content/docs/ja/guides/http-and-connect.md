---
title: HTTP 転送と CONNECT
description: プロキシが受け取った行とサーバーに届いた行を比べ、HTTPS で見える範囲を確認します。
publishedAt: 2026-08-31
updatedAt: 2026-12-20
tags:
  - HTTP
  - CONNECT
  - 認証
sidebar:
  order: 6
---

クライアント側で Freja をプロキシに指定します。[テストサーバーと組み込み設定で起動した Freja](/ja/guides/getting-started/) を使います。

<a id="loopback-listenerを設定する"></a>

## 接続するポートを決める

組み込みの待ち受け設定は次の TOML と同じです。HTTP も HTTPS もクライアントからは `8080` に接続します。`connect_ports` は CONNECT の接続先に許すポートです。リスト外のポートを遮断するには Enforce を選びます。

```toml wrap
[[listeners]]
kind = "http-forward"
bind = "127.0.0.1:8080"
connect_ports = [443]
```

## リクエスト処理

```sh wrap
curl --noproxy "" --proxy http://127.0.0.1:8080 -i \
  'http://127.0.0.1:3001/get?commit=a02a8279fa'
```

Freja で `c` を押し、**Request** の先頭行とサーバーのログを比べます。

```text wrap
curl -> Freja
GET http://127.0.0.1:3001/get?commit=a02a8279fa HTTP/1.1

Freja -> server
GET /get?commit=a02a8279fa HTTP/1.1
Host: 127.0.0.1:3001
```

Hyper が HTTP/1.1 を解析します。Freja は絶対 URL から宛先を決め、サーバーに渡すパスと `Host` を組み立て、プロキシの認証情報や接続ごとのヘッダーを取り除きます。曖昧な宛先、不正なポート、大きすぎるヘッダー、`Transfer-Encoding` と `Content-Length` の競合は拒否します。

ポリシーは名前解決前の要求先、解決後の全アドレス、HTTP のメソッド、パス、ヘッダーを調べます。本文は検査やフックで一時保持が必要な範囲を除き、順次転送します。

### HTTPS の場合

HTTPS の URL を開くと、多くのクライアントは最初にトンネルを要求します。図のホスト名は例です。

```text wrap
client -> Freja   CONNECT api.example.test:443 HTTP/1.1
          Freja  -> upstream TCP connection
client <- Freja   200
client <========== encrypted TLS ==========> server
```

Freja はポートと接続先を確認し、上流への TCP 接続を確立してから 200 を返します。ここでの 200 はトンネルが開いたことを示します。以後の失敗時はトンネルを閉じて監査に残します。途中から拒否ページは挿入できません。[TLS の復号](/ja/guides/tls-interception/)を設定しなければ、中の URL や応答は暗号化されたままです。

他のアプリケーションでは `HTTP_PROXY`、`HTTPS_PROXY`、`NO_PROXY` の扱いを個別に確認します。curl の `--proxy` ならシェル全体の設定を変えずに試せます。

<a id="responseの意味"></a>

## 応答を読み分ける

403 はポリシーや手動の拒否、407 はプロキシ認証、502 は接続先との通信失敗、504 は時間切れを調べます。[ステータス別の確認方法](/ja/troubleshooting/common-issues/#httpが403407502504を返す)でサーバー自身のエラーと区別します。

## 認証付きでのみ外部公開する

:::danger
HTTPS の宛先でも、クライアントとプロキシの間で HTTP Basic の認証情報は暗号化されません。通信経路を保護し、強い認証情報を用意します。Freja は認証の試行回数を制限しないため、外部で制限します。
:::

まずループバックで認証を試します。HTTP の待ち受け設定の直後にこのテーブルを追加し、仮の値を次の Bash の例で得る 16 進 64 文字に置き換えます。

```toml wrap
[listeners.authentication]
realm = "Freja"
credential_sha256 = "<64 hex characters>"
```

```bash wrap
read -rsp 'username:password: ' FREJA_CREDENTIAL
echo
printf '%s' "$FREJA_CREDENTIAL" | sha256sum
unset FREJA_CREDENTIAL
```

改行を含めずに `username:password` をハッシュ化します。再起動後、認証情報なしで同じ GET を送り、407 を確認します。次に `--proxy-user username` の username を実際の名前に替えて追加し、curl の入力欄でパスワードを渡します。外部公開には `[safety]` の `allow_non_loopback = true` も必要です。待ち受け先を変える前に[接続先の保護](/ja/reference/configuration/#safety)を確認します。
