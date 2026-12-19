---
title: systemd で運用する
description: 画面なしで起動し、サービスの実行権限を確認して、ポリシーの変更を反映します。
publishedAt: 2026-08-31
updatedAt: 2026-12-20
tags:
  - 運用
  - systemd
  - 配置
sidebar:
  order: 9
---

systemd を使う Linux に新規導入する手順です。インストールコマンドは同名のファイルを上書きします。既に運用中なら先に差分を確認し、現在のファイルを保管します。

<a id="buildとinstall"></a>

## ビルドして配置する

```sh wrap
cargo build --release -p freja
sudo install -Dm0755 target/release/freja /usr/bin/freja
sudo install -Dm0644 packaging/freja.service /etc/systemd/system/freja.service
sudo install -Dm0644 packaging/freja.sysusers /usr/lib/sysusers.d/freja.conf
sudo install -Dm0644 packaging/freja.tmpfiles /usr/lib/tmpfiles.d/freja.conf
sudo systemd-sysusers /usr/lib/sysusers.d/freja.conf
sudo systemd-tmpfiles --create /usr/lib/tmpfiles.d/freja.conf
sudo install -o root -g freja -m 0640 examples/config/headless/freja.toml /etc/freja/freja.toml
```

起動前に `/etc/freja/freja.toml` を編集します。サービスは `freja` ユーザーで動くので、設定ファイルは `freja` グループで読めるようにします。

- `[audit]` に `path = "/var/lib/freja"` を指定します。サービスの書き込み先は `/var/lib/freja` と `/run/freja` に限定されています。
- 不要な待ち受け、特に例の SOCKS5 と固定 TCP は削除します。ローカルの接続先が不要なら `loopback_destinations = "allow"` も削除します。
- 無人運用では `headless`、`enforce`、`disabled` を使います。実行ユーザーで設定を読み、配置先でユニットを検証します。ユニットはケーパビリティをすべて外し、ファイル、プロセス、システムコール、ソケットの種類を制限します。

```sh wrap
sudo -u freja /usr/bin/freja check-config --config /etc/freja/freja.toml
systemd-analyze verify /etc/systemd/system/freja.service
systemd-analyze security --offline=yes /etc/systemd/system/freja.service
```

検証に成功したら、サービスを起動して自動起動を有効にします。

```sh wrap
sudo systemctl daemon-reload
sudo systemctl enable --now freja.service
```

<a id="processを観測する"></a>

## 起動を確認する

```sh wrap
systemctl status freja.service
journalctl -u freja.service -f
```

サービスが稼働中であること、意図したポートだけで待ち受けていること、監査ファイルが `/var/lib/freja` に作成されたことを確認します。Ctrl+C でログの表示を終えます。監査ファイルは `0600`、保存先は `0750` です。監査の保存期間や外部保管は運用ログと別に決めます。

CLI は HTTP でメトリクスを公開しません。組み込み時は `DataPlaneServices::metrics_snapshot` から通信量、接続数、判断、検出、TLS とキャッシュ、手動操作、監査の受付失敗、画面更新の欠落を参照できます。

<a id="policyをreloadする"></a>

## ポリシーを読み直す

現行ファイルを保管し、同じ場所に `/etc/freja/freja.toml.new` を用意して `policy.generation` を増やします。SIGHUP で変更できるのは ACL、接続先の保護、適用モード、検査、世代だけです。待ち受け、認証、上限、TLS、画面、フック、記録範囲、監査の変更には再起動が必要です。

```sh wrap
sudo chown root:freja /etc/freja/freja.toml.new &&
sudo chmod 0640 /etc/freja/freja.toml.new &&
sudo -u freja /usr/bin/freja check-config --config /etc/freja/freja.toml.new &&
sudo mv /etc/freja/freja.toml.new /etc/freja/freja.toml &&
sudo systemctl kill --signal=HUP freja.service
```

同梱ユニットに `ExecReload` はありません。シグナル送信後は運用ログと新しい判断の世代を確認します。互換性があれば設定は一括で切り替わります。拒否された場合、メモリー上は以前の設定でもディスク上のファイルは変更済みです。再起動前に復元または修正してください。

<a id="graceful-shutdown"></a>

## サービスを停止する

`sudo systemctl stop freja.service` で停止します。SIGTERM または SIGINT で新規接続の受け付けを止め、中継処理に通知し、タスクの終了を待って監査記録を書き出します。強制終了までの猶予は 90 秒です。無通信の制限時間はその範囲内に設定します。
