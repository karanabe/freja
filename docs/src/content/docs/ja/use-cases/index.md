---
title: ユースケース
description: 手元の HTTP 通信で確かめたいことから、実習を選べます。
publishedAt: 2026-09-06
updatedAt: 2026-12-20
tags:
  - testing
sidebar:
  order: 1
prev:
  link: /ja/
  label: ドキュメントホーム
next:
  link: /ja/use-cases/browser-form-lab/
  label: ブラウザーのフォーム実習
---

<a id="現在利用できるユースケース"></a>

## ブラウザーから送る

[ブラウザーのフォーム実習](./browser-form-lab/)では、短いメッセージを送信して、入力した内容と実際にサーバーへ届いた内容を比べます。実習用のブラウザープロファイル、同梱サーバー、Freja の端末を使います。

| 確かめたいこと | 読むページ |
| --- | --- |
| Freja を経由したか | [準備](./browser-form-lab/setup/) → [最初の GET](./browser-form-lab/first-get/) |
| 編集、拒否、再送で何が変わるか | [POST の実習](./browser-form-lab/interventions/) |
| 時間切れからの復帰や専用プロファイルの削除 | [終了と復旧](./browser-form-lab/cleanup-and-recovery/) |

## curl で試す

端末だけで完結する[最初のリクエスト](../guides/getting-started/)から、[POST の本文を比較する](../guides/edit-and-repeat/)手順や[ルールを試す](../guides/policy-and-inspection/)手順へ進めます。
