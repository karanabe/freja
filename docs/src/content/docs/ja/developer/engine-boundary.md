---
title: 接続とプロトコルの責務
description: 接続の所有者、HTTP の解析、CONNECT がトンネルに切り替わるタイミングを整理します。
publishedAt: 2026-08-31
updatedAt: 2026-12-20
tags:
  - アーキテクチャ
  - Pingora
  - Hyper
sidebar:
  order: 2
---

失敗した時点から担当を判断します。不正なリクエストは HTTP 側、CONNECT の成功応答を返した後の接続失敗はトンネル側が処理します。これによって HTTP のエラー応答を返せるかが変わります。

<a id="runtime-adapter"></a>

## 接続を受け付ける処理

同梱 CLI は Tokio の待ち受けを所有し、HTTP、固定 TCP、SOCKS5 の上限、終了処理、画面、監査をまとめて管理します。接続を受け付けるループは `freja-proxy` にあり、同クレートが定義した設定型だけを受け取ります。

`pingora-adapter` 機能を有効にすると Pingora 0.8.1 の `ServerApp` もビルドします。`process_new` が 1 本の `Stream` を `PingoraConnectionHandler` に渡し、処理の完了を待って `None` を返します。処理済みの接続が Pingora の再利用ループに戻るのを防ぐためです。ここにはポリシーやプロトコルのルールを置きません。

Tokio と Pingora はプロセスやサービスの起動・終了の手順が違うため、入口を分けます。Pingora 型は `freja-proxy` のアダプターに閉じ込めます。明示プロキシに `pingora-proxy::ProxyHttp` は使いません。

<a id="http-ownership"></a>

## HTTP を解析して転送する処理

Hyper 1.x が HTTP/1 の接続状態を管理し、CONNECT の後にトンネルへ接続を引き渡せるようアップグレードを有効にします。Freja が担当するのは次の処理です。

- 絶対 URL を検証し、上流向けのパスと `Host` を再生成する。
- 解析後のヘッダーからメッセージ境界と接続ごとのフィールドを検証する。
- 接続先を許可できるか判定し、上流への接続を確立する。
- 応答が確定する前に必要なエラーを返す。
- 順次転送する本文を検査し、型付きの変更計画を適用する。

<a id="connect-commitment"></a>

## CONNECT の成功応答が境目になる

```mermaid
stateDiagram-v2
    accTitle: CONNECT の状態遷移
    accDescr: 成功応答の前なら拒否できます。上流に接続して成功を返した後は、トンネル中継または TLS 復号に進み、失敗したら接続を閉じます。
    [*] --> Uncommitted
    Uncommitted --> Rejected: policy / port / connect failure
    Uncommitted --> UpstreamConnected: TCP connect succeeds
    UpstreamConnected --> TunnelCommitted: send 200
    TunnelCommitted --> BlindRelay: tunnel mode
    TunnelCommitted --> InterceptHandshake: allowlisted interception
    InterceptHandshake --> DecryptedRelay: both TLS handshakes succeed
    InterceptHandshake --> Closed: TLS or pinning failure
    BlindRelay --> Closed
    DecryptedRelay --> Closed
    Rejected --> [*]
    Closed --> [*]
```

`TunnelCommitted` 以降は、CONNECT に対して拒否やリダイレクトの応答を追加できません。失敗した場合はトンネルを閉じて監査に記録します。起動したトンネルのタスクを追跡し、終了時には通知して完了を待ちます。

<a id="relay-ownership"></a>

## 双方向の中継処理

固定 TCP、SOCKS5、通常の CONNECT では、方向ごとに検査とフックの状態を管理し、無通信の制限時間、バイト数の集計、終了通知を適用します。復号した HTTP は Hyper の HTTP/1.1 または HTTP/2 処理に渡します。

TCP の転送前検査で保持するのは設定した先頭部分までです。短いデータは読み取り期限までに問題が見つからなければ送り出します。転送しながらの検査では送信済みのバイト列を取り消せません。待ち受けを追加するときも、名前解決で得た全アドレスを評価してから接続先を選びます。

設計の経緯は [ADR 0001](/ja/developer/adr/0001-engine-boundary/)、[ADR 0002](/ja/developer/adr/0002-pingora-server-app/)、[ADR 0003](/ja/developer/adr/0003-forward-proxy-http-engine/) にあります。
