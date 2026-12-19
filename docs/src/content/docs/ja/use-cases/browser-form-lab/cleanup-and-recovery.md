---
title: 終了と復旧
description: ブラウザーを元に戻し、今回のファイルを確認します。送信に失敗した場合の対処法も調べられます。
publishedAt: 2026-09-06
updatedAt: 2026-12-20
tags:
  - tui
  - interception
  - testing
sidebar:
  order: 5
  label: 終了と復旧
prev:
  link: /ja/use-cases/browser-form-lab/interventions/
  label: POST の編集・拒否・再送
next:
  link: /ja/use-cases/browser-form-lab/http-contract/
  label: フォームの送信先と応答
---

送信したまま応答がない場合は、終了前に[状態を確認](#failure-and-re-entry)します。[準備](../setup/)で使った端末は開いたままにします。[実習の全体像](../#page-map)に戻れます。

<a id="cleanup"></a>
<a id="step-11"></a>
<a id="11-終了して後片付けする"></a>

## 終了して後片付けする

1. 一時停止中の通信を転送または拒否し、再送の終了を待ちます。実習用ブラウザーを閉じ、専用プロファイル以外のプロキシ設定を変更していたら元に戻します。
2. B の **2 → Operational logs** で `audit segment created` のパスを控え、`Q` か Ctrl+C で終了します。A は Ctrl+C で終了します。今回起動したプロセスだけを止めてください。
3. C で今回作成した一時ディレクトリを確認します。空行は変数が未設定または空の場合に出ます。

```sh wrap
printf '%s\n' "${lab_proxy_profile:-}" "${lab_direct_profile:-}" "${lab_firefox_profile:-}"
```

:::caution[削除前にパスを照合する]
ブラウザーのプロセスが終了してから、準備時に表示したパスと 1 件ずつ照合します。`${variable:?}` が防ぐのは未設定と空の値だけです。特定できないディレクトリは削除せず、ワイルドカードも使いません。実際に作ったものだけ次のコマンドで削除できます。
:::

Freja 経由の Chromium

```sh wrap
rm -r -- "${lab_proxy_profile:?}"
```

[直接接続用の Chromium](../interventions/#direct-control) も使った場合のみ

```sh wrap
rm -r -- "${lab_direct_profile:?}"
```

Firefox の一時プロファイル

```sh wrap
rm -r -- "${lab_firefox_profile:?}"
```

フォームには送信履歴が残りません。ビルド成果物と `freja-*.jsonl` は残ります。監査ファイルは先ほど控えたものだけを保管・削除の対象にします。機密情報を含む画面録画などは残さないでください。

<a id="failure-and-re-entry"></a>

## 失敗からの復帰と再入力

**Last submitted bytes**、B の該当取引、A のログを見比べます。応答を待つ間は送信ボタンが無効になり、前の応答が消えます。自動再送はありません。処理が終わったら **Return to input** で値を残したまま入力欄に戻り、ラベルを変えて送信します。

| 症状 | 確認と復旧 |
| --- | --- |
| 入力エラー | 値を短くします。`界` は 86 文字で 258 バイトになり、画面の検証で送信が止まります。 |
| 画面が不完全 | JavaScript を有効にし、`/lab`、`/lab/app.js`、`/lab/style.css` を転送。期限切れなら `/lab` を再読み込みします。 |
| 応答がない | B の停止中の行を確認します。45 秒でブラウザーの待機が終わっても、既に届いた可能性があります。先に前の取引を確認します。 |
| キーが効かない | Esc か `jj` で Insert を抜け、Normal の `q` で編集を破棄します。拡大表示も `q` で閉じ、`1` で一覧へ戻ります。 |
| 400 / 415 | `received` と `interpretation.reason` で本文やヘッダーを確認します。 |
| 413 | 入力を短くします。上限による省略を空の値と混同しないでください。 |
| 502 | A が起動しているか確認し、[再起動して応答を確認](../setup/#origin-readiness)します。 |
| 504 | 30 秒の期限切れでは `interactive interception failed` と監査の `failed` が出ます。別の対話処理の失敗でも同じ表示になるため経過時間も確認します。 |
| 応答はあるが行がない | [直接接続](../interventions/#direct-control)か確認し、プロキシ設定を戻して新しいラベルで試します。 |

<a id="bounds-and-observation-record"></a>

## 上限と観察記録

| 対象 | 上限 |
| --- | --- |
| `case` | ASCII 英数字、`_`、`-` で 1～32 文字 |
| `message` | UTF-8 で 0～256 バイト。ブラウザーとサーバーの両方で検証 |
| 変換後のクエリまたは本文 | 2 KiB。上記 2 項目が 1 つずつ必要。エスケープと UTF-8 を検証 |
| 受信結果 | ヘッダー値は 32 件、名前と値の合計 1 KiB。URI は先頭 2 KiB。省略時は表示あり |
| 応答とブラウザー表示 | 各 64 KiB。整形後の表示が長い場合は省略を明記 |
| サーバーと対話設定 | サーバー本文 1 MiB、ログの抜粋 4 KiB、対話操作の本文 16 KiB、操作待ち 30 秒 |

手動で確認するときはリビジョン、ブラウザー、OS、プロキシ設定、ラベル、HTTP バージョン、元と再送の ID、到着、復旧、迷った操作を記録します。実施していない箇所は未確認とし、実データは残しません。[自動テスト](../../../developer/testing/#browser-form-fixture)だけでは使いやすさを判断できません。Firefox と macOS の実機、保守担当者による一連の手動操作は未確認です。[応答の項目](../http-contract/)も参照できます。
