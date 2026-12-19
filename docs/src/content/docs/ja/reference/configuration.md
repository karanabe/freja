---
title: 設定リファレンス
description: 目的に合う TOML の例、待ち受けの種類、各項目の初期値、上限、再起動の要否を調べます。
publishedAt: 2026-08-31
updatedAt: 2026-12-20
tags:
  - 設定
  - リファレンス
  - ポリシー
sidebar:
  order: 2
---

引数なしの `freja` はループバックで HTTP を待ち受けます。`-c` で指定した TOML は設定全体を置き換えます。`[[listeners]]` が少なくとも 1 件必要です。省略したセクションには初期値が使われます。最上位や厳密に検証するセクションに未知のキーがあるとエラーになります。

## サンプル設定

`examples/config/` 配下のファイルを 1 つ選びます。5 件とも HTTP に 8080 を使うので同時には起動しません。テストサーバー用にループバック宛ての接続を許可しています。運用上不要ならこの例外を削除します。

| ファイル | 用途 | 適用 | 操作待ち |
| --- | --- | --- | --- |
| `tui/freja.interactive.toml` | [ブラウザー実習](/ja/use-cases/browser-form-lab/)、HTTP 専用 | Enforce | あり |
| `tui/freja.rules.toml` | [ACL を確認](/ja/guides/policy-and-inspection/)、8 行保持 | Observe | なし |
| `tui/freja.toml` | HTTP + SOCKS5 + TCP | Enforce | HTTP のみ |
| `headless/freja.enforce.toml` | POST 本文の `freja-deny` を遮断 | Enforce | なし |
| `headless/freja.toml` | HTTP + SOCKS5 + TCP | Enforce | なし |

```sh wrap
cargo run -p freja -- check-config -c examples/config/tui/freja.toml
cargo run -p freja -- run -c examples/config/tui/freja.toml
```

以降のコードはセクションごとの記入例です。同じテーブルに複数の例がある場合は 1 つ選びます。繰り返し書けるのは `[[listeners]]` のようなテーブルの配列です。

## Runtime

```toml wrap
[runtime]
ui = "tui"
enforcement = "observe"
hooks = "interactive"
```

| 項目 | 初期値 | 選択肢と意味 |
| --- | --- | --- |
| `ui` | `tui` | 端末画面を開く。`headless` なら画面なし |
| `enforcement` | `observe` | 拒否や転送先変更を記録。`enforce` は実行もする |
| `hooks` | `interactive` | TUI で確認。`automatic` は登録済みフックを実行。`disabled` は無効化 |

`interactive` には `ui = "tui"` が必要です。Observe でも手動の拒否は有効です。画面なしでポリシーを適用するには、上から順に `headless`、`enforce`、`disabled` を指定します。

## Listeners

`bind` は `127.0.0.1:8080` や `[::1]:8080` のように IP アドレスとポートで指定します。認証テーブルは直前の待ち受け設定に属します。認証情報の仮の値は[ユーザー名とパスワードから計算したハッシュ](/ja/guides/http-and-connect/#認証付きでのみ外部公開する)に置き換えます。

### HTTP forward proxy

```toml wrap
[[listeners]]
kind = "http-forward"
bind = "127.0.0.1:8080"
connect_ports = [443]
```

`connect_ports` の初期値は `[443]` で、空にはできません。ループバック以外では認証が必須です。`realm` の初期値は `Freja` です。引用符とバックスラッシュを含まない空でない表示可能な ASCII 文字列を使います。

```toml wrap
[listeners.authentication]
realm = "Freja"
credential_sha256 = "<64 hex characters>"
```

### Static TCP

```toml wrap
[[listeners]]
kind = "tcp-static"
bind = "127.0.0.1:9000"
upstream = "db.example.internal:5432"
```

待ち受けはループバック専用です。転送先には ASCII の DNS 名か IP アドレスと 0 以外のポートを指定します。

### SOCKS5

```toml wrap
[[listeners]]
kind = "socks5"
bind = "127.0.0.1:1080"
```

ループバック以外では次の認証設定が必須です。ループバックでも使えます。

```toml wrap
[listeners.authentication]
credential_sha256 = "<SHA-256 of exact username:password>"
```

## Safety

```toml wrap
[safety]
allow_non_loopback = false
private_destinations = "protect"
link_local_destinations = "protect"
loopback_destinations = "protect"
metadata_destinations = "protect"
```

`allow_non_loopback` で認証付きの HTTP と SOCKS5 の外部公開を許可できます。固定 TCP は常にローカル専用です。

接続先の区分ごとに `protect` または `allow` を選べます。名前解決で得た全アドレスが検査対象です。既知のメタデータサービスには `169.254.169.254`、`100.100.100.200`、`fd00:ec2::254` があります。未指定アドレスとマルチキャストは常に拒否の判定です。遮断には Enforce が必要です。

## Limits

`[limits]` にはすべて正の値を指定します。時間はミリ秒、サイズはバイト単位です。

| 項目 | 初期値 | 制限するもの |
| --- | ---: | --- |
| `connections` | 1024 | 待ち受けごとの同時接続数 |
| `header_bytes` | 65536 | HTTP ヘッダーの長さ |
| `body_prefix_bytes` | 65536 | 検査する先頭部分。対話操作ではリクエスト本文全体 |
| `connect_timeout_ms` | 10000 | 名前解決、上流への接続、該当するハンドシェイク |
| `read_timeout_ms` | 30000 | HTTP リクエストヘッダーや本文フレームの読み取り |
| `idle_timeout_ms` | 60000 | 中継中の無通信時間 |
| `paused_flows` | 16 | 同時に操作を待てる件数 |
| `interception_timeout_ms` | 30000 | フックや手動操作の待ち時間 |
| `ui_event_capacity` | 1024 | 画面更新の待ち行列の容量 |
| `ui_content_bytes` | 65536 | 片方向あたりの表示内容、または最新の再送結果 |
| `ui_retained_rows` | 128 | 通信の行数と再送用の下書き数 |

- `ui_retained_rows ≥ paused_flows`
- `ui_content_bytes ≥ body_prefix_bytes` （対話モード）
- `header_bytes + ui_content_bytes` が `usize` に収まること。

`ui_retained_rows` は再送要求と結果の待ち行列にも適用します。下書きが上限に達したら送信中でないものを削除します。画面への保持と監査への保存は独立しています。

## Policy

```toml wrap
[policy]
generation = 1
default_action = "allow"
```

世代は正の値、既定の動作は `allow` または `deny` です。[TCP の転送先変更](/ja/guides/tcp-and-socks5/#tcp-detour)は `tcp` を明示し、名前解決前の情報だけを使うルールに限ります。

<a id="acl-rule"></a>

### ACL の条件

```toml wrap
[[policy.rules]]
id = "deny-admin"
matcher = { kind = "all", value = [
  { kind = "destination-host", value = { kind = "suffix", value = "example.com" } },
  { kind = "http-method", value = ["POST", "DELETE"] },
  { kind = "http-path-prefix", value = "/admin" },
] }
action = "deny"
```

ID は重複させず、条件を `{ kind = "...", value = ... }` の形で書きます。宣言順で最初に一致したルールが採用されます。

| `kind` | `value` |
| --- | --- |
| `all` | 空でない配列の全条件に一致 |
| `any` | 空でない配列のいずれかに一致。理由は最初に一致した条件 |
| `not` | 内側の条件 1 つを否定 |
| `source-ip` | IPv4 / IPv6 CIDR |
| `destination-ip` | IPv4 / IPv6 CIDR （名前解決後） |
| `destination-host` | `{ kind = "exact", value = "example.com" }` または `suffix` を使用 |
| `destination-port` | `{ start = 1, end = 65535 }` （両端を含む） |
| `protocol` | `http` または `tcp` |
| `http-method` | メソッド名の配列。大文字小文字を区別しない |
| `http-path-prefix` | パスの先頭に一致する文字列 |
| `http-header` | `{ name = "x-name", value_contains = "abc" }` |

HTTP 固有の条件には HTTP の情報が必要です。ヘッダー名は大文字小文字を区別しません。任意の `value_contains` はバイト列の部分一致です。

## Inspection

```toml wrap
[inspection]
mode = "streaming"

[[inspection.patterns]]
detector_id = "marker"
rule_id = "deny-marker"
pattern_hex = "deadbeef"
severity = "high"
confidence = "confirmed"
directions = ["client-to-upstream", "upstream-to-client"]
action = "deny"
tags = ["signature"]
```

`streaming`（初期値）または `preflight` を指定します。[遮断のタイミングの違い](/ja/guides/policy-and-inspection/#streamingとpreflight)も参照してください。

| 項目 | 必須項目または初期値 |
| --- | --- |
| `detector_id` | 必須。空文字列と重複は不可 |
| `rule_id` | 必須。空でない判定用の識別子 |
| `pattern_hex` | 必須。16 進数で 1 バイト以上、`limits.body_prefix_bytes` 以下 |
| `severity` | `high` が初期値。ほかに `informational`, `low`, `medium`, `critical` |
| `confidence` | `confirmed` が初期値。ほかに `heuristic`, `probable` |
| `directions` | 下記の全 4 方向 |
| `action` | `deny` が初期値。`allow` も可 |
| `tags` | `[]` |

方向の指定 — `client-to-upstream`, `upstream-to-client`, `http-request-body`, `http-response-body`.

## TLS

初期値は `handling = "tunnel"` です。[復号](/ja/guides/tls-interception/)には証明書、秘密鍵、空でないホスト名のリストが必要です。

```toml wrap
[tls]
handling = "intercept"
ca_certificate = "/etc/freja/ca.pem"
ca_private_key = "/etc/freja/ca-key.pem"
intercept_hosts = [
  { kind = "exact", value = "api.example.test" },
  { kind = "suffix", value = "example.internal" },
]
leaf_cache_entries = 256
```

`leaf_cache_entries` の初期値は 256 で、正の値が必要です。IP アドレスの直接指定には一致しません。

## Audit

```toml wrap
[audit]
path = "."
channel_capacity = 1024
failure_policy = "fail-closed"
redact_query_parameters = ["access_token", "api_key", "password", "secret", "token"]
checkpoint_interval = 1000
# checkpoint_signing_key = "/etc/freja/audit-ed25519-seed.hex"
```

`fail-closed` または `fail-open` を選び、キューの容量は正の値にします。既存ディレクトリを指定すると起動ごとに別のファイルを作ります（Unix では `0600`）。ファイル名を指定する場合は未使用のものにします。保存先のディレクトリも保護します。

署名する場合は間隔を正の値にし、32 バイトのシードを 16 進 64 文字で用意します。Unix ではグループとその他のユーザーに鍵の権限を与えません。[監査と再評価](/ja/guides/audit-and-replay/)を参照してください。

## Capture

初期値の `mode = "metadata-only"` では本文を保存しません。次の例では復元可能なバイト列を 16 進表現で保存します。`max_bytes` は 1 以上、`limits.body_prefix_bytes` 以下にします。

```toml wrap
[capture]
mode = "prefix"
max_bytes = 4096
```

<a id="hot-reload互換性"></a>

## 再起動が必要な設定

Unix の SIGHUP で更新できるのはポリシーと世代、接続先の保護、適用モード、検査のルールと方式です。ほかの変更には再起動が必要です。ファイル全体を検証し、失敗したら現在の設定を維持します。[systemd での反映手順](/ja/guides/production-deployment/#policyをreloadする)も参照してください。
