---
title: ルールを試してから遮断する
description: 通信を流したまま ACL の判定を比べ、次に本文の検査で特定の POST だけを止めます。
publishedAt: 2026-08-31
updatedAt: 2026-12-20
tags:
  - ポリシー
  - 検査
  - セキュリティ
sidebar:
  order: 4
---

A では[手元のテストサーバー](/ja/guides/getting-started/)を動かしておきます。B の Freja は設定を切り替える前に `Q` で終了します。どちらの例もポート 8080 を使い、ループバック宛ての接続を許可しています。

<a id="observeまたはenforceを選ぶ"></a>

## 判断を記録するか、実行するかを選ぶ

| 設定 | 動作 |
| --- | --- |
| `enforcement = "observe"` | 拒否や接続先の変更を記録し、通信を続ける |
| `enforcement = "enforce"` | ポリシーが選んだ動作を実行する |
| `hooks = "disabled"` | 手動の操作を待たない。以下の例では両方ともこの設定 |

いずれの場合もプロトコルの検証や認証は有効です。対話操作を有効にすれば、Observe でも手動の拒否はその場で反映されます。

<a id="ordered-acl"></a>

## GET がどのルールに一致したかを調べる

B でルール確認用の設定を起動し、C から GET を送ります。

```sh wrap
cargo run -p freja -- run -c examples/config/tui/freja.rules.toml
```

```sh wrap
curl --noproxy "" --proxy http://127.0.0.1:8080 -i \
  'http://127.0.0.1:3001/get?commit=a02a8279fa'
```

curl に **200** が返ります。B で GET を選び `2` を押します。**Findings / DecisionTrace** で `j` を押して `decision HttpReject rule=lab-compound generation=101` を選び、Enter で開きます。

このアクセス制御ルールは 4 条件すべての一致を求めます。メソッドは GET、ポートは 3000～3010、パスは `/get` か `/anything/private` で始まり、`x-lab-bypass` ヘッダーに `yes` が含まれないことです。最後の条件だけを変えてみます。`q` で詳細を閉じ、`1` で戻ってから C で実行します。

```sh wrap
curl --noproxy "" --proxy http://127.0.0.1:8080 -i \
  -H 'x-lab-bypass: yes' 'http://127.0.0.1:3001/get?commit=a02a8279fa'
```

どちらも応答は 200 です。2 件目を選び、HTTP リクエストの評価を開きます。先頭のルールは条件が合わず、次のルールは POST 専用なので、既定の `allow` が選ばれます。**各評価では、宣言順で最初に一致したルールが採用されます。** 接続先の保護などは別に評価されます。

### 自分の条件を書く

設定ファイルのコピーで、ポリシーとルールの部分を次の例に差し替えます。対象のドメインまたはそのサブドメインで、指定の文字列から始まるパスに一致します。`/administrator` も対象です。通常の CONNECT トンネルの中のパスは見えません。

```toml wrap
[policy]
generation = 42
default_action = "allow"

[[policy.rules]]
id = "deny-example-admin"
matcher = { kind = "all", value = [
  { kind = "destination-host", value = { kind = "suffix", value = "example.com" } },
  { kind = "http-path-prefix", value = "/admin" },
] }
action = "deny"
```

ルール ID を重複させず、ポリシーを変えるたびに `generation` を増やします。設定全体を `freja check-config -c freja.toml` で検証します。`all`、`any`、`not`、ホスト名、ネットワーク、ポート、メソッド、ヘッダーの指定は[条件の一覧](/ja/reference/configuration/#acl-rule)で確認できます。

<a id="destination保護"></a>

## 接続先の保護を確認する

Freja は名前解決前に要求先を評価し、名前解決後に返された全アドレスを調べます。既定ではループバック、プライベート、リンクローカル、既知のメタデータサービス宛てを保護します。未指定アドレスとマルチキャストは常に拒否の判定です。実際に遮断するには Enforce を選びます。`allow` は指定したアドレスの区分全体に及ぶため、例外は必要な範囲に絞ります。

<a id="固定byte検査"></a>

## 特定の本文を転送前に止める

B を `Q` で終了し、今度は画面を使わずに Enforce と転送前検査を有効にします。起動後、C で 2 件送ります。

```sh wrap
cargo run -p freja -- run -c examples/config/headless/freja.enforce.toml
```

```sh wrap
curl --noproxy "" --proxy http://127.0.0.1:8080 -i \
  --data 'allowed' http://127.0.0.1:3001/post
curl --noproxy "" --proxy http://127.0.0.1:8080 -i \
  --data 'freja-deny' http://127.0.0.1:3001/post
```

`allowed` には **200**、`freja-deny` には **403** と `Request blocked` が返ります。A に届く本文は 1 件目だけです。B は Ctrl+C で終了します。

この設定は HTTP リクエスト本文から、`freja-deny` を 16 進数で表した `6672656a612d64656e79` を探します。検出器 `freja-deny-marker` が一致を報告し、ルール `deny-freja-marker` が拒否を選びます。パターンの長さは `limits.body_prefix_bytes` 以下にします。読み取りの境目をまたぐ一致も、直前の末尾を保持して検出します。

<a id="streamingとpreflight"></a>

### 検査のタイミングを選ぶ

どちらも各方向の先頭から設定した範囲だけを調べます。この例では 16 KiB です。**preflight** はその範囲をいったん保持してから転送するため、送る前に止められます。TCP で待ち時間が過ぎ、短いデータを送り出した後は、その方向の検査を再開しません。**streaming** は転送しながら調べるため、途中から止められても送信済みのデータは取り消せません。

[検査の設定項目](/ja/reference/configuration/#inspection)や[記録を使ったポリシーの比較](/ja/guides/audit-and-replay/)も参照してください。
