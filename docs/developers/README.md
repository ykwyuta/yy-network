# yy-network 開発者ガイド

yy-network は、Windows のデスクトップ画面でネットワークを組み立て、その中を流れる通信をフレーム単位で再現するアプリです。画面を担当する `yy-network` と、機器・プロトコル・仮想時間を扱う `netsim-core` は、同じ [Cargo ワークスペース](../../Cargo.toml) にあります。このガイドは、画面操作からパケット処理までをソースコードで追う開発者を対象とします。画面の操作手順は [実践マニュアル](../manual.md) を参照してください。

## 章構成

1. [シミュレーションとプロトコル](simulation.md) — 機器、リンク、離散イベント、L2、IPv4/IPv6、動的ルーティング、TCP、アプリケーション層
2. [実ネットワークとの接続](external-network.md) — 外部公開、外向き中継、プライベートエンドポイント、TCP・UDP ソケットの寿命
3. [画面、保存、診断、テスト](development.md) — GUI とエンジンの境界、トポロジ JSON、パケットトレース、pcap、演習、変更の検証

## 全体構成

```mermaid
flowchart LR
    UI["eframe / egui の画面"] --> SH["共有状態 Shared"]
    SIM["シミュレーションスレッド"] --> SH
    SH --> NET["Network / NetRuntime"]
    NET --> DEV["Device / Switch / IpNode"]
    DEV --> CTX["Ctx の送信・ログ・中継イベント"]
    CTX --> NET
    NET --> OBS["トレース・状態テーブル・外部診断"]
    OBS --> UI
    NET <-->|"BridgeIn / BridgeOut"| BR["BridgeRuntime"]
    BR <-->|"TCP / UDP ソケット"| OS["ホスト OS と実サービス"]
```

入口は [GUI の `main.rs`](../../crates/yy-network/src/main.rs) です。サンプルトポロジを読み込み、GUI とシミュレーションスレッドで `Arc<Mutex<Shared>>` を共有します。フレームの到着順、各機器のタイマ、実ソケットからの通知は [`Network`](../../crates/netsim-core/src/network.rs) が処理します。仮想ネットワーク内の通信と実ソケットの中継は、ここで接続されます。

| 目的 | 最初に読む箇所 |
| --- | --- |
| ケーブル上にフレームが出るまでを追う | [`Network::transmit` と `Network::deliver`](../../crates/netsim-core/src/network.rs) |
| VLAN、ルーティング、ACL の判断を追う | [`Device`](../../crates/netsim-core/src/device.rs)、[`Switch`](../../crates/netsim-core/src/switch.rs)、[`IpNode`](../../crates/netsim-core/src/ipnode.rs) |
| TCP の状態遷移を追う | [`TcpConn`](../../crates/netsim-core/src/tcp.rs) と [`IpNode` の TCP 処理](../../crates/netsim-core/src/ipnode.rs) |
| 端末のコマンドから通信を追う | [GUI ターミナル](../../crates/yy-network/src/terminal.rs)、[仮想端末コマンド](../../crates/netsim-core/src/terminal.rs)、[名前解決と後続処理](../../crates/netsim-core/src/resolver.rs) |
| 実 OS と仮想端末の間を追う | [`BridgeRuntime`](../../crates/netsim-core/src/bridge.rs) と [仮想側の中継](../../crates/netsim-core/src/internet.rs) |
| 既存構成で仕様を確かめる | [サンプルの組み立て](../../crates/netsim-core/src/presets.rs) と [シナリオテスト](../../crates/netsim-core/tests/scenarios.rs) |

easy-sdnetwork は同じ `netsim-core` から TCP 状態機械、パケット型、CIDR、ACL、DNS の一部を再利用します。yy-network の仮想時間や LAN トポロジを動かす部分はこのリポジトリのエミュレータで使われます。
