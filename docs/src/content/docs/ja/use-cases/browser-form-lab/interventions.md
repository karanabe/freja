---
title: POST の編集・拒否・再送
description: ブラウザーが送った本文と、操作ごとにサーバーが受け取った本文を比べます。
publishedAt: 2026-09-06
updatedAt: 2026-12-20
tags:
  - tui
  - interception
  - testing
sidebar:
  order: 4
  label: POST の編集・拒否・再送
prev:
  link: /ja/use-cases/browser-form-lab/first-get/
  label: 最初の GET
next:
  link: /ja/use-cases/browser-form-lab/cleanup-and-recovery/
  label: 終了と復旧
---

[最初の GET](../first-get/) の環境を使います。**Return to input** で戻り、POST を選び、1 件ずつ入力して **Send POST body** を押します。B で `1` を押し、新しい取引 ID と本文を照合します。4 件とも宛先は `POST /lab/post` なので本文で区別します。制限時間はそれぞれ 30 秒です。[実習の全体像](../#page-map)に戻れます。

| Case label | Message | B のキー | A への到着数 |
| --- | --- | --- | ---: |
| `post-02` | `hello origin` | `c` | 1 |
| `edit-03` | `before` | `i` → Esc → `s` | 1 |
| `reject-04` | `do-not-forward` | `r` | 0 |
| `repeat-05` | `repeat me` | `R` → `s` | 2 |

<a id="post編集rejectrepeat"></a>
<a id="post編集reject"></a>

## 転送・編集・拒否の違いを見る

<a id="step-6"></a>
<a id="6-postを変更せずcontinueする"></a>
<a id="continue-post"></a>
<a id="postを変更せずcontinueする"></a>

### 元の本文を転送する

`post-02` の **Prepared encoding** を次と比べ、B で `c` を押します。

```text wrap
POST /lab/post
Content-Type: application/x-www-form-urlencoded

case=post-02&message=hello+origin
```

A に出た本文とブラウザーの `received.body.utf8` には `hello+origin` が含まれます。変換後の `interpretation.message` では `hello origin` と空白に戻ります。

別のラベルで空欄（`message=`）、空白 1 文字（`message=+`）、`日本語 &=+` も試せます。日本語は UTF-8 のパーセント表現になります。GET でも POST でも、値の中の `&`、`=`、`+` はそれぞれ `%26`、`%3D`、`%2B` です。

<a id="step-7"></a>
<a id="7-別のpostをorigin到達前に編集する"></a>
<a id="edit-post"></a>
<a id="別のpostをorigin到達前に編集する"></a>

### 本文を書き換えて転送する

1. `edit-03` で `before` を送信し、停止した行で `i` を押します。Insert で本文の行の End を押し、Backspace を 6 回押して `after` を入力します。`case=edit-03&message=after` になったことを確認します。
2. ヘッダーも追加するなら、Home、上矢印の順に押して区切りの空行に移ります。`X-Lab-Edit: yes` と入力し、Enter を押して本文の前に空行を残します。
3. Esc または `jj` の後に `s` で検証して送信します。Ctrl+S でも送れます。検証エラーは期限内に修正します。Normal の `q` は編集だけを破棄します。[編集方法と変更できない項目](../../../guides/edit-and-repeat/)も参照してください。

```text wrap
Last submitted bytes   message=before
A  [received]          message=after
Latest response        message=after
```

`interpretation.message` が `after` で、ヘッダーも追加した場合は `received.headers["x-lab-edit"]` が `["yes"]` になります。`Content-Length` は Freja が再計算します。GET のクエリは宛先に含まれるため変更できません。

別の POST の本文全体を `changed text` にすると、400 が返ります。`received.body.utf8` にその文字列が残り、`interpretation.kind` は理由付きの `unavailable` になります。本文は届いていますが 2 項目のフォームとして読めなかったと分かります。

<a id="step-8"></a>
<a id="8-新しいrequestをrejectする"></a>
<a id="reject-request"></a>
<a id="新しいrequestをrejectする"></a>

### 新しい POST を拒否する

`reject-04` を選び、エディターの外で小文字の `r` を押します。その取引とブラウザーに返った **403** と `rejected by operator` を照合します。A に `reject-04` の本文が届いていないことも確認します。ログの欠落や Observe の拒否判定だけでは遮断を確認できません。入力に戻っても自動再送されません。

<a id="step-9"></a>
<a id="9-元requestをcontinueしrepeat-draftを送る"></a>
<a id="repeat-request"></a>
<a id="元requestをcontinueしrepeat-draftを送る"></a>

## 元の POST を通してコピーを送る

1. `repeat-05` の ID を控え、大文字の `R` を押します。A に 1 件届き、ブラウザーにはその応答が出ます。Repeat の `ready` の行には元の ID が出ます。
2. `3` の画面で下書きを選び、`s` を一度押します。`sending` から `complete` に変わり、**Latest result** を Pretty で読めます。Tab で欄を移動します。再送時は一時停止せず A にもう 1 件届き、ブラウザーには最初の結果が残ります。
3. `1` で追加の `/lab/post` と新しい取引 ID を確認します。接続 ID も変わります。下書きの一覧には元の ID が残ります。`q` で戻り、送信中でなければ `d` で削除できます。

<a id="step-10"></a>
<a id="10-直通の対照例を確認しproxy経由へ戻す"></a>
<a id="direct-control"></a>
<a id="直通の対照例を確認しproxy経由へ戻す"></a>

## 直接接続と比べてから元に戻す

**Chromium** では C からもう 1 つの使い捨てプロファイルを開きます。プロキシを使うウィンドウと見分けられるようにします。

```sh wrap
if lab_direct_profile="$(mktemp -d /tmp/freja-lab-direct.XXXXXX)"; then
  printf '%s\n' "$lab_direct_profile"
  chromium --user-data-dir="$lab_direct_profile" \
    --proxy-server="direct://" http://127.0.0.1:3001/lab &
fi
```

**Firefox** では実習用プロファイルだけで **プロキシを使用しない**（`network.proxy.type = 0`）を選びます。

GET で `direct-control` と `hello` を送ります。B に対応する取引がなくても A とブラウザーでは成功します。応答だけでは経路を判断できない理由が分かります。

Chromium は元のウィンドウに戻り、Firefox は[設定 5 項目](../setup/#dedicated-browser)を元に戻します。`proxy-again` で [GET](../first-get/#get-round-trip) を送り、新しい ID を確認して転送します。行が出なければ[経路を確認](../cleanup-and-recovery/#failure-and-re-entry)します。最後に[後片付け](../cleanup-and-recovery/#cleanup)をします。
