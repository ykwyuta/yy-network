# シミュレーションとプロトコル

[開発者ガイド](README.md)

## トポロジと時刻

[`Network`](../../crates/netsim-core/src/network.rs) は機器とリンクを ID で管理します。[`Device`](../../crates/netsim-core/src/device.rs) は種類、物理ポート、必要に応じて `Switch` と `IpNode` を持ちます。L3 スイッチは両方を持ち、VLAN に対応する SVI を通して L2 スイッチングと L3 転送をつなぎます。リンクは両端の機器 ID とポート番号を保持します。

`SimTime` の単位はマイクロ秒です。`Network::transmit` はポートとリンクの状態、送信キュー、帯域、損失率を確認し、方向ごとの送信可能時刻と伝搬遅延からフレームの到着時刻を決めます。`NetRuntime` の優先度付きキューが到着時刻と連番を保持し、`advance` が次のフレーム到着と次の機器タイマを時刻順に処理します。GUI の一時停止やステップ実行は、進める仮想時刻や取り出す到着イベントを変えます。

`Network::run_device` は処理対象の機器に `Ctx` を渡します。機器は送信フレーム、ログ、実ソケットへの要求を `Ctx` に積み、`run_device` が処理後にそれらをネットワークへ反映します。機器が別の機器を直接呼び出すことなく、リンクの遅延とトレースを経由して次の受信処理へ進めます。

## Ethernet とスイッチング

[`packet.rs`](../../crates/netsim-core/src/packet.rs) に Ethernet、ARP、IPv4、TCP、UDP、ICMP の型とバイト列への変換があります。フレームが届くと `Device` が機器種別と受信ポートに応じて処理します。ハブはほかのポートへフレームを流し、PC やサーバは宛先 MAC などを確認して IP 処理へ渡します。

[`switch.rs`](../../crates/netsim-core/src/switch.rs) はアクセスポートとトランクで受信 VLAN を判定し、VLAN と送信元 MAC の組み合わせで転送表を学習します。既知のユニキャストは学習済みポートへ送り、未知ユニキャストとブロードキャストは同じ VLAN の送信可能なポートへ展開します。出口のポート設定でタグを付与・除去します。

[`stp.rs`](../../crates/netsim-core/src/stp.rs) は BPDU を受信し、ルートブリッジ、ポート役割、転送状態を更新します。古典 STP はタイマによる遷移、RSTP は Proposal / Agreement も用います。PVST+ / Rapid-PVST+ は VLAN ごと、MSTP はリージョン設定と VLAN のインスタンス割り当てに従って状態を管理します。決まった転送状態は通常フレームの出口選択に反映されます。

## IPv4、IPv6、ルーティング

[`IpNode::handle_ip`](../../crates/netsim-core/src/ipnode.rs) は必要な再構成、入力 ACL、外側インターフェースの入力 NAT を経て、ローカル配送か転送かを選びます。転送時は TTL と経路を確認し、該当する送信 NAT、出力 ACL を適用します。次ホップの MAC がなければ ARP を送り、解決までパケットを保留します。MTU を超える IPv4 パケットの分割、再構成、DF 時の ICMP エラーは [`frag.rs`](../../crates/netsim-core/src/frag.rs) と IP 処理が分担します。

| 経路・機能 | 実装と役割 |
| --- | --- |
| IPv4 RIB と経路検索 | [`rib.rs`](../../crates/netsim-core/src/rib.rs) が直接接続、静的経路、動的プロトコルから候補を集約。宛先の最長一致と経路の優先度で選び、等コスト候補も扱う |
| OSPFv2 | [`ospf.rs`](../../crates/netsim-core/src/ospf.rs) が Hello、隣接状態、LSA 交換、LSDB、SPF 計算を管理。エリア境界、外部経路、スタブ、NSSA などもここで扱う |
| RIPv2 | [`rip.rs`](../../crates/netsim-core/src/rip.rs) が UDP による経路交換、定期更新・トリガ更新、経路の失効を処理 |
| BGP-4 | [`bgp.rs`](../../crates/netsim-core/src/bgp.rs) が仮想 TCP 上でセッションと経路広告を管理し、選択した経路を RIB に提供 |
| IPv6 | [`ipv6.rs`](../../crates/netsim-core/src/ipv6.rs) が IPv6 パケット、Neighbor Discovery、直接接続・静的経路、Hop Limit、ICMPv6 を処理 |
| NAT と ACL | [`nat.rs`](../../crates/netsim-core/src/nat.rs) がポート転送および NAPT のアドレス・ポート変換を管理。[`acl.rs`](../../crates/netsim-core/src/acl.rs) のルールとフロー表が許可・拒否や戻り通信の判定に使われる |

例えば OSPF に経路が現れたのに届かない場合、OSPF の隣接・LSDB、RIB の採用経路、出力インターフェース、ARP、ACL の順に調べると、制御プロトコルと転送処理のどちらで止まったかを切り分けられます。

## TCP、UDP、アプリケーション

[`tcp.rs`](../../crates/netsim-core/src/tcp.rs) の `TcpConn` は、接続の確立、送受信ウィンドウ、輻輳制御、再送、FIN/RST を管理します。ローカルと相手の IP・ポートで接続を区別し、セグメントやタイマを入力として、送信セグメントと `TcpEvent` を返します。`IpNode` が経路や MTU を見てパケットを送り、データ・切断などのイベントを [`apps.rs`](../../crates/netsim-core/src/apps.rs) に定義されたアプリケーションへ渡します。UDP は、DHCP や DNS などの宛先ポートに対応する処理へデータグラムを渡します。

| アプリケーション | 実装の読み方 |
| --- | --- |
| DHCP | [`dhcp.rs`](../../crates/netsim-core/src/dhcp.rs) がメッセージ形式を定義し、[`ipnode.rs`](../../crates/netsim-core/src/ipnode.rs) がクライアント、リース、プール、更新を扱う |
| DNS | [`dns.rs`](../../crates/netsim-core/src/dns.rs) がメッセージ形式を定義。[`resolver.rs`](../../crates/netsim-core/src/resolver.rs) が権威応答、委任、キャッシュ、フォワーダ・反復解決、UDP から TCP への切替、AXFR を扱う |
| DNSSEC | [`dnssec.rs`](../../crates/netsim-core/src/dnssec.rs) と `resolver.rs` がゾーン署名、設定された信頼アンカーによる検証、結果の報告を分担 |
| HTTP・HTTPS | [`web.rs`](../../crates/netsim-core/src/web.rs) と [`tls.rs`](../../crates/netsim-core/src/tls.rs) が HTTP と仮想 HTTPS の証明書・TLS を扱う。パケットとしては仮想 TCP を経由する |
| 端末と Telnet | [`terminal.rs`](../../crates/netsim-core/src/terminal.rs) がコマンドを解析し、機器の API を呼ぶ。名前を使う操作は `resolver.rs` の `AfterResolve` で名前解決の完了後に再開する |

端末で `curl` を実行したときの読み順は、`Network::terminal_command`、コマンド解析、必要な DNS 名前解決、`TcpConn` の確立、HTTP リクエストと応答、ログと端末結果です。外部サービスへの接続では、接続先の仮想ノードが [実ソケットへの中継](external-network.md) を担当します。
