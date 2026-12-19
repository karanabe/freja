---
title: CLI リファレンス
description: コマンドごとの引数、読み込む設定、終了コード、ログ、Unix シグナルを確認できます。
publishedAt: 2026-08-31
updatedAt: 2026-12-20
tags:
  - CLI
  - リファレンス
sidebar:
  order: 1
---

```text wrap
freja
freja check-config [-c PATH]
freja run [-c PATH]
freja replay -a JSONL -c PATH [--checkpoint-public-key HEX]
```

ヘルプは `freja --help`（`-h`）や `freja help run`、バージョンは `freja --version`（`-V`）で確認します。ソースから実行する場合は `freja` を `cargo run -p freja --` に置き換えます。角括弧内は省略でき、大文字の部分には実際の値を入れます。

| コマンド | 待ち受け | 読み込むもの |
| --- | --- | --- |
| `freja` または `freja run` | あり | 組み込み設定 |
| `check-config` | なし | 組み込み設定または `--config` のファイル |
| `run -c PATH` | あり | 指定した設定ファイル |
| `replay` | なし | 監査ファイル 1 つと評価用の設定 |

どのコマンドも成功時の終了コードは 0 です。失敗時はエラーとその原因を表示し、0 以外で終了します。

## `check-config`

```sh wrap
freja check-config -c examples/config/tui/freja.interactive.toml
```

```text wrap
configuration valid: 1 listener(s), policy generation 4
```

`-c` / `--config` で設定全体を記述した TOML ファイルを指定します。省略時は、作業ディレクトリに `freja.toml` があっても組み込み設定を使います。

キー、アドレス、動作モード、上限、公開範囲、認証項目、TLS 設定、ACL、検出器を検証します。ポートの空き、監査ファイルの作成可否、CA ファイルの読み込みや証明書の検証は `run` で確認します。

## `run`

```sh wrap
RUST_LOG=freja=debug,freja_proxy=trace freja run -c freja.toml
```

組み込み設定は `127.0.0.1:8080` で HTTP を待ち受けます。TUI、Observe、Interactive が有効で、CONNECT の許可ポートは 443、TLS はトンネル、監査はメタデータのみです。Observe では接続先やポートの拒否、転送先の変更などの判断は記録にとどまります。手動の拒否は有効です。

`RUST_LOG` で運用ログを調整します。TUI では **2 → Operational logs** を開きます。監査イベントは独立して設定先の JSONL に出力します。待ち受け処理や監査の書き込み処理が異常終了するとプロセスも停止します。

## `replay`

- `-a` / `--audit` は、開始から終了までの監査ファイル 1 つが必須です。形式はバージョン 1 と 2 に対応します。
- `-c` / `--config` は、再評価に使う TOML ファイルが必須です。
- `--checkpoint-public-key` には、信頼する 32 バイトの Ed25519 公開鍵を 16 進 64 文字で指定できます。チェックポイントが 1 件以上あり、すべてがその鍵で検証できる必要があります。

検証が済んだ行から順に、判定が標準出力に出ます。JSON の行だけを得るには `RUST_LOG=off` を指定します。**終了コードが 0 のときだけ結果を使います。** 後続の行などで失敗したら、途中までの出力も破棄します。元のファイルは変更しません。[結果を読む例](/ja/guides/audit-and-replay/)も参照してください。

<a id="signal"></a>

## Unix シグナル

SIGINT と SIGTERM で処理を順に終了します。SIGHUP では指定したファイルから[対応する項目](/ja/reference/configuration/#hot-reload互換性)を読み直します。組み込み設定では警告を出して SIGHUP を無視します。新しい設定が拒否された場合は以前の設定が有効なままです。
