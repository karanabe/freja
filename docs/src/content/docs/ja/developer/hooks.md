---
title: 型付きHook設計
description: Hook stage、mutation contract、interactive flow state、拡張ruleです。
publishedAt: 2026-08-31
updatedAt: 2026-09-15
tags:
  - Hook
  - アーキテクチャ
  - 開発者
sidebar:
  order: 3
---

APIが安定するまでHookは`freja-policy::hook`に置きます。application defaultは上限付きinteractive brokerを使い、headless profileはHookを無効にします。native dynamic-library loading pathはありません。

## Stage contract

automatic Hookは6つの個別stageへin-process登録します。

- HTTP request head
- decoded HTTP request body
- HTTP response head
- decoded HTTP response body
- TCP client-to-upstream chunk
- TCP upstream-to-client chunk

interfaceをstage別にすることで、不正な`Option`組み合わせを持つ1つのcontext structを避けます。Hook contextはcopy済みidentityとbounded snapshotを持ち、live network sessionへのreferenceは持ちません。

HTTP head Hookは`HeadMutationPlan`、body Hookは`BodyMutationPlan`、TCP Hookはbounded chunk transformを返します。mutation validationはhop-by-hop fieldとproxy管理の`Content-Length`を拒否します。wire framingはHTTP engineだけが担い、decoded-body置換後に`Content-Length`を再計算します。wire/decoded bodyは別typeです。automatic/interactive置換とTCP chunk置換が`limits.body_prefix_bytes`を超える場合は共通data-plane境界で拒否します。preflightのdecoded置換では古いcontent encoding/validatorを除去し、head commit後に安全な修正ができないためstreaming body Hookはcontent-encoded messageを拒否します。

## 実行とfailure

`HookRunner`はruntime modeを適用し、一致するregistered Hookを呼び、timeoutを強制します。concrete `HookError`はpolicy/proxy layer内で保持します。fail-open/fail-closedはrunnerの明示choiceで、CLIはfail-closedを選びます。

同梱CLIは意図的にempty registryを使います。embedderがregistryを構築し、runnerを`DataPlaneServices`へ渡します。configurationからexecutable codeをdiscoverしません。

## Interactive HTTP request state

```mermaid
sequenceDiagram
    accTitle: interactive HTTP request decisionのsequence
    accDescr: network taskが上限付きrequestを収集・検査し、broker経由でTUI decisionを待って、選択されたactionをvalidateします。
    participant Flow as Network task
    participant Broker as Bounded broker
    participant TUI
    Flow->>Flow: bounded body収集、inspection、registered request Hook
    Flow->>Broker: complete HttpRequestSnapshot + oneshot sender
    Broker->>Broker: acquire paused-flow permit
    Broker->>TUI: bounded request
    TUI-->>Flow: InteractiveDecision via oneshot
    Flow->>Flow: validate and apply or reject
```

queue capacityとpaused-flow semaphoreは独立です。saturation、closed channel、timeout、dropped responderは別errorです。各HTTP requestはupstream forwarding前に1回pauseします。snapshotはparsed method、URI、version、header、および`limits.body_prefix_bytes`でboundedなcomplete bodyを持ちます。best-effort UI eventがdropされても操作できるよう、このsnapshotはreliable pause channelでcopyされます。上限超過bodyはpauseせず413になります。CONNECTはcommit前にempty bodyで1回pauseします。decisionはContinue、Reject、EditHeaders、ReplaceBody、ModifyRequest、CancelModificationのいずれかです。`ModifyRequest`は`HeadMutationPlan`と`BodyMutationPlan`を組み合わせ、TUIの1回の原子的editを表します。細粒度variantはembedder向けに維持します。

編集中の状態はdraftと、元の`TransactionId`を持つ`EditorTarget`を一緒に所有します。新しいrequestの到着でtrafficの選択行が変わっても、draftの送信先はそのtransactionだけです。期限切れならその旨を表示し、別flowへdecisionを送りません。UIはchannel内で期限切れになったsnapshotも含め、閉じたoneshot responderを回収します。interception channelを1回に取り出す件数はchannel容量までとし、その後に入力処理と回収を再実行します。

HTTP responseはTUIへ表示しますがpauseしません。TCP trafficもinteractive broker境界ではobserve-onlyで、paused-flow permitを取得せずoperatorを待ちません。registered typed response/TCP Hookはin-process embedding mechanismとして残し、manual TCP drop/mutationはdeferredです。TUIはHTTP/1.1 text draftを型付きheader/body変更へparseし、wire byteを直接出力しません。manual HTTP editはboundedで、contentではなくactionをauditします。Rejectはprotocol commit前だけ有効で、CONNECT commit後に別HTTP responseは生成できません。

repeat workspaceへ移したHTTP/1.1 snapshotはlive flowから切り離されます。元flowには`Continue`を返し、その後の送信は型付き`RepeatRequest`/`RepeatResult` channel contractとfresh correlation IDを使います。repeat executionは登録済みrequest/response Hookを呼びますが、recursive pauseを防ぐため`InteractiveBroker`は意図的に呼びません。proxyはattemptごとに編集済みtyped draftを再検証し、routingとframingを再構築します。

各repeat workspaceは`Ready`、`InFlight`、`Completed(RepeatResult)`のいずれか1つの`RepeatState`を持ちます。queue送信の成功で`InFlight`へ移り、以前の結果を消します。完了時にその結果だけを保持します。queue送信の失敗では状態を維持し、送信中のworkspaceは再送・削除できません。

## 拡張policy

Rust dynamic libraryをloadしません。Rustにはstable plugin ABIがなく、native codeはFrejaのmemory/capability境界を迂回します。external pluginを導入する場合は、明示capability、time、memory、execution budgetを持つWASM境界を別途reviewします。in-process contractが安定するまでhook SDKを公開しません。
