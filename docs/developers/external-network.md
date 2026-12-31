# 実ネットワークとの接続

[開発者ガイド](README.md)

## 三つの接続方法

仮想ネットワークは通常、アプリ内で完結します。「外部接続」を有効にすると、ホスト OS の TCP・UDP ソケットを使う経路が開きます。GUI の `sync_bridge` が `Network::sync_bridge` を呼び、`BridgeRuntime` の有効状態と公開ポートを同期します。起動時の外部接続は無効です。トポロジを切り替えると既存のソケットを閉じ、画面の外部接続設定と新しいトポロジに従って再同期します。 [GUI の同期処理](../../crates/yy-network/src/app.rs) · [エンジンの同期処理](../../crates/netsim-core/src/network.rs) · [OS ソケット管理](../../crates/netsim-core/src/bridge.rs)

| 接続方法 | 開始位置と宛先の決め方 |
| --- | --- |
| 外部公開 | 実クライアントが「インターネット(外部)」機器の `BridgeMapping` によって開いた OS のポートへ接続。マッピングにある仮想 IP とポートへ中継する |
| 外向き中継 | 仮想パケットが「インターネット(外部)」機器の転送処理に入り、仮想側に該当経路がなければ、許可設定に従って元の宛先へ実ソケットで接続する |
| プライベートエンドポイント | 仮想クライアントが仮想ネットワーク内の IP とポートへ接続。その機器のローカル配送処理が設定済みの実サービスへ中継する |

シミュレーション内の NAT ポート転送は IP パケットを書き換えます。外部公開は OS ソケットを開く処理なので、仮想 NAT と併用する場合でも、それぞれの設定とログを確認します。プライベートエンドポイントでは OS 側に着信用ポートを開きません。実宛先への発信には、yy-network を実行している OS の経路が使われます。

## プライベートエンドポイントの設定

[`bridge.rs`](../../crates/netsim-core/src/bridge.rs) の `PrivateEndpoint` は有効フラグ、プロトコル、仮想側ポート、実 IPv4 ソケットアドレスを保持します。専用機器は自身の仮想 IPv4 を使い、既存機器に追加する `BoundPrivateEndpoint` は対象の仮想 IPv4 を明示します。設定は `IpNode` の JSON に保存され、以前のトポロジに項目がなければ空の設定として復元されます。

[`Device::active_private_endpoints`](../../crates/netsim-core/src/device.rs) は、実宛先、機器への IPv4 割り当て、ポートと IP インターフェースの有効状態を確認します。`Network::sync_private_endpoints` が有効な組を保持し、各イベントの `Ctx` で仮想 IP 層に渡します。照合するのは仮想宛先 IPv4・プロトコル・ポートの組です。例えば `10.20.0.10` の TCP 8080 を中継に使い、同じ IP の TCP 80 は既存の仮想 HTTP サービスに届けられます。

## TCP 接続と切断

```mermaid
sequenceDiagram
    participant C as 仮想クライアント
    participant I as IpNode
    participant B as BridgeRuntime
    participant S as 実サービス
    C->>I: 仮想 IP の指定ポートへ SYN
    I->>B: BridgeOut::Connect
    B->>S: OS の TCP 接続
    S-->>B: 接続結果
    B-->>I: BridgeIn::Connected
    alt 接続成功
        I-->>C: 仮想 TCP の SYN-ACK
        C->>I: 仮想 TCP のデータ
        I->>B: BridgeOut::Data
        B->>S: 実 TCP のデータ
        S-->>B: 応答
        B-->>I: BridgeIn::Data
        I-->>C: 仮想 IP とポートから応答
    else 接続失敗
        I-->>C: 仮想 TCP の RST
    end
```

[`IpNode::local_deliver`](../../crates/netsim-core/src/ipnode.rs) から [`private_endpoint_input`](../../crates/netsim-core/src/internet.rs) を呼び、設定済みの組に一致したときだけソケット中継へ進みます。TCP は実 OS 接続の結果を待ってから仮想側の `TcpConn` を確立します。接続待ちの SYN が再送されても、同じ接続の実ソケットを重複して開かないように管理します。

`App::Bridge` と接続 ID が仮想 TCP を実ソケットに関連付けます。ソケットの読取・書込みはワーカースレッドで行われ、シミュレーションは `BridgeIn` と `BridgeOut` でデータや切断を交換します。書込み側だけを閉じる要求も区別します。TCP 接続、接続待ち、UDP セッションには上限やタイムアウトがあります。

## UDP と設定変更

UDP は [`bridge/udp.rs`](../../crates/netsim-core/src/bridge/udp.rs) の `UdpFlow` に機器 ID、仮想クライアント、仮想サーバ、実宛先を記録します。実宛先の応答は仮想サーバのアドレスとポートを送信元として返します。外部公開の UDP は OS 側の公開ソケットと実クライアントも識別し、別のクライアントの応答を混ぜません。アイドル状態の UDP セッションは期限切れで解放されます。

設定を無効化・変更したときは、`Network::sync_private_endpoints` が消えた組の TCP 接続・接続待ち、または UDP セッションを閉じます。外部接続を全体でオフにしたときは、公開ソケットと中継接続も閉じます。

この境界はアプリケーションデータを IPv4 の TCP・UDP で中継します。仮想端末の IP は実サービスへの TCP 接続の発信元として引き継がれず、実サービスはホスト OS の発信元を観測します。仮想機器の ping や traceroute は仮想ネットワーク内の確認に使います。

## 実装を確認する順序

1. 仮想側で宛先への到着と ACL の判定を [トレース画面](../../crates/yy-network/src/trace_view.rs) で確認します。
2. 設定した IP、プロトコル、ポートの組が有効になっているか調べます。
3. [外部診断](../../crates/yy-network/src/lab.rs) で実宛先、接続・送信の結果、送受信バイト数を確認します。記録は [`ExternalMonitor`](../../crates/netsim-core/src/observability.rs) が保持します。
4. 仮想側に応答がなければ、実ソケットの結果と仮想側の応答経路を確認します。[シナリオテスト](../../crates/netsim-core/tests/scenarios.rs) に実ソケットを用いた外部公開、外向き通信、専用機器、既存 IP でのケースがあります。
