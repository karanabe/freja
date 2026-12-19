---
title: 指定したホストの HTTPS を調べる
description: 対象のホスト名を絞り、テスト用の認証局を保護して、両側の TLS 接続を確認します。
publishedAt: 2026-08-31
updatedAt: 2026-12-20
tags:
  - TLS
  - 証明書
  - セキュリティ
sidebar:
  order: 7
---

接続先とポートだけを確認するなら `handling = "tunnel"` のまま使えます。HTTPS のヘッダーや本文を読むには、対象のホスト名に限って Freja が TLS を終端します。その場合、接続は 2 つに分かれます。

```text wrap
tunnel      client <=========== TLS ===========> server
intercept   client <── TLS ──> Freja <── TLS ──> server
```

:::danger[信頼する端末を限定する]
許可されたテスト端末と宛先だけを使います。認証局（CA）の秘密鍵が漏れると、この CA を信頼する端末に対してサイトを偽装できます。秘密鍵を配布したり管理外の端末に CA を導入したりしないでください。復号した内容は端末画面に表示されることがあります。
:::

<a id="local-caを準備する"></a>

## テスト用の認証局を用意する

組織に認証局の運用手順があれば従います。隔離した OpenSSL のテストでは、リポジトリの外で自分だけが読める新しい作業場所を使います。`private` が既にある場合は別の場所を選びます。以下で PKCS#8 の鍵と CA 証明書を作ります。

```sh wrap
(
  umask 077 &&
  mkdir -m 0700 ./private &&
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
    -out ./private/freja-ca-key.pem &&
  openssl req -x509 -new -sha256 -days 365 \
    -key ./private/freja-ca-key.pem \
    -out ./private/freja-ca.pem \
    -subj '/CN=Freja local interception CA' \
    -addext 'basicConstraints=critical,CA:TRUE' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' &&
  chmod 0600 ./private/freja-ca-key.pem
)
```

テスト端末に渡すのは `freja-ca.pem` だけです。Unix ではグループやその他のユーザーに権限がある秘密鍵は使えません。次の相対パスを使うときは、今の作業場所から Freja を起動します。

<a id="allowlistを設定する"></a>

## 復号するホスト名を指定する

HTTP の待ち受けを含む設定の `[tls]` を差し替えます。例の名前は、公開ルート証明書で検証できる管理対象の宛先に置き換えます。最初は `exact` で 1 件だけ指定します。`suffix` は DNS ラベルの区切りでサブドメインも含みます。

```toml wrap
[tls]
handling = "intercept"
ca_certificate = "./private/freja-ca.pem"
ca_private_key = "./private/freja-ca-key.pem"
intercept_hosts = [
  { kind = "exact", value = "api.example.test" },
  { kind = "suffix", value = "example.internal" },
]
leaf_cache_entries = 256
```

`freja check-config -c freja.toml` で検証し、`freja run -c freja.toml` で再起動します。ファイルを読むのは起動時です。IP アドレスの直接指定やリストにないホスト名はトンネルのままです。

<a id="handshakeとprotocol"></a>

## 接続と表示を確認する

1. HTTP プロキシ経由で HTTPS リクエストを送ります。CONNECT が停止したら転送します。Freja は上流への TCP 接続を確立してから 200 を返し、ホスト名を SAN に含む証明書を生成または再利用します。
2. クライアントと `h2` または `http/1.1` を選び、同じ ALPN で上流にも接続します。公開 WebPKI ルートを使ってホスト名と証明書を検証します。元の証明書を固定する端末では生成した証明書が拒否されることがあります。失敗した接続はそのまま閉じます。復号せずに中継する場合は、そのホストに一致する設定を許可リストから外して再起動し、接続し直します。
3. **Traffic → Pretty** で内側のリクエストを探します。対話モードではこちらも転送します。Raw と Hex は使えません。監査記録でホスト名、証明書のキャッシュ利用、ALPN、接続結果を確認できます。CA の秘密鍵は記録されません。

内側の HTTP/1.1 と HTTP/2 は Hyper が処理します。Freja は接続先を CONNECT の宛先に固定し、`Host` または `:authority` を作り直します。入れ子の CONNECT は拒否し、通常の HTTP と同じポリシー、検査、フック、監査、再評価用の記録を適用します。

終了時は `handling = "tunnel"` に戻して再起動し、端末からテスト用 CA の信頼設定を外します。[接続に失敗した場合](/ja/troubleshooting/common-issues/#tls-interceptionに失敗する)も参照してください。
