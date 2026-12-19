# yy-network

**Pure Rust 製の Windows 向けネットワーク設計ツール & 通信エミュレータ**

図を描くだけのツールではありません。配置した機器はそれぞれの層の動作を実際に再現し、
フレーム / パケットが 1 ホップずつどのように処理されて流れていくのかを観察できます。
さらに「仮想インターネット」機器と NAT ルータのポートフォワードを経由して、
**実 PC のブラウザや telnet からツール内の仮想サーバ・仮想ルータに接続**できます。

![screenshot](docs/screenshot.png)

## 主な機能

| 層 | 再現している動作 |
|----|------------------|
| L1 | ケーブル (伝搬遅延・帯域・送信キュー)、リンク断、ポート shutdown、ハブのリピート |
| L2 | スイッチの MAC アドレス学習 / エージング / 未知ユニキャスト・ブロードキャストのフラッディング / フィルタリング、IEEE 802.1Q (access / trunk, native VLAN, allowed VLAN)、NIC の宛先 MAC フィルタ |
| L2.5 | ARP (要求・応答・キャッシュ・再送・解決失敗時の ICMP Host Unreachable、解決待ちキュー) |
| L3 | IPv4 転送、最長一致ルーティング (直接接続 / スタティック / デフォルト)、TTL 減算、ICMP Echo / Time Exceeded / Destination Unreachable、ルータ・オン・ア・スティック (サブインターフェース)、L3 スイッチ (SVI) |
| L3/L4 | NAPT (PAT) と静的 NAT (ポートフォワード)、NAT テーブルのタイムアウト、NAT 越しの ICMP エラー変換 |
| L3/L4 | ACL (permit/deny, プロトコル, 送信元/宛先, ポート範囲, 暗黙の deny)、ステートフルファイアウォール |
| L4 | TCP (3 ウェイハンドシェイク、シーケンス/確認応答番号、再送タイマ、FIN による切断、RST)、UDP |
| L7 | DHCP (DISCOVER/OFFER/REQUEST/ACK, 実フォーマット)、HTTP サーバ / クライアント、Echo サーバ、Telnet コンソール (show ip route / show arp / ping / traceroute …) |

* **パケットトレース**: ケーブル上を流れたすべてのフレームを記録。クリックすると
  L2〜L7 の各ヘッダのデコード、16 進ダンプ、**受信した機器がそのフレームに対して下した判断**
  (MAC 学習・フラッディング・ルーティング・NAT 変換・ACL 判定・TCP 状態遷移…) と、
  そのフレームが送信される**きっかけになったフレームの因果チェーン**を表示します。
* **アニメーション**: ケーブル上をパケットが移動します (色 = プロトコル)。一時停止して
  「1ステップ」でフレーム到着を 1 つずつ進められます。
* **状態テーブル**: MAC アドレステーブル、ARP キャッシュ、ルーティングテーブル、
  NAT 変換テーブル、TCP 接続、DHCP リース、ACL をリアルタイム表示。
* **pcap 書き出し**: キャプチャを Wireshark で開けます (チェックサムも正しく計算しています)。
* **保存 / 読み込み**: トポロジと設定を JSON で保存。
* **サンプル**: NAT + 外部公開 / 基本 LAN / ルーティング / VLAN / L3 スイッチ + ファイアウォール / ハブとスイッチの比較。

## 外部 (実 PC) からの接続

```
 実PC のブラウザ                            ── yy-network の中 (エミュレーション) ──
 http://localhost:8080/ ──TCP──▶ [Internet 203.0.113.254] ──▶ [R1 NAT outside 203.0.113.1:8080]
                                                                      │ 静的NAT(ポートフォワード)
                                                                      ▼
                                          [SW1 (MAC学習)] ──▶ [WebServer 192.168.1.10:80]
```

1. 起動直後のサンプル「NAT + 外部公開」には、次の公開設定が入っています
   (「インターネット(外部)」機器の設定 → 外部公開)。

   | 実 PC 側 | 仮想ネットワーク内の宛先 | 内容 |
   |---|---|---|
   | `http://localhost:8080/` | 203.0.113.1:8080 → (NAT) → 192.168.1.10:80 | WebServer の HTTP |
   | `telnet localhost 2323` | 203.0.113.1:2323 → (NAT) → 192.168.1.10:23 | WebServer のコンソール |
   | `localhost:7007` | 203.0.113.1:7007 → (NAT) → 192.168.1.10:7 | Echo サーバ |
   | `telnet localhost 2300` | 203.0.113.1:23 | ルータ R1 自身のコンソール |

2. 上部の **「🌐 外部接続」を ON** にします。
3. ブラウザで `http://localhost:8080/` を開くと、仮想サーバが返したページが表示されます。
   そのとき仮想ネットワーク内では、仮想インターネット機器 → R1 (NAT 変換) → SW1 → WebServer と
   実際の TCP セグメント (SYN / SYN+ACK / ACK / データ / FIN) が流れ、ARP 解決や NAT 変換の様子も
   トレースに残ります。

仕組み: 実 OS の TCP ソケット (`std::net`) で待ち受け、受け付けた接続を「インターネット(外部)」機器が
仮想ネットワーク内に張る TCP 接続に 1:1 で中継します。送受信されるバイト列はすべて
エミュレートされた TCP スタック・NAT・スイッチを通過します。待受はデフォルトで 127.0.0.1 のみ
(設定で 0.0.0.0 にすると LAN 内の他の PC からも接続できます)。

> 速度スライダは「パケットが流れている間」のシミュレーション速度です (既定 1/200 倍 = リンク遅延 1ms が 0.2 秒に見える)。
> 外部からの通信を快適にしたい場合はスライダを右端 (1 倍) にしてください。

## ビルド

Rust (stable) が必要です。依存はすべて Rust クレートです (GUI: [egui/eframe](https://github.com/emilk/egui)、ファイルダイアログ: rfd)。

```powershell
# Windows
cargo build --release
.\target\release\yy-network.exe
```

* GitHub Actions (`.github/workflows/build.yml`) が Windows 用の `yy-network.exe` をビルドして成果物として保存します。
* Linux から Windows 向けにクロスビルドする場合:
  `rustup target add x86_64-pc-windows-gnu` と mingw-w64 を入れて
  `CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc cargo build --release --target x86_64-pc-windows-gnu -p yy-network`
* 描画は既定で wgpu (DirectX 12 / Vulkan)。環境によって問題がある場合は環境変数 `YYNET_RENDERER=glow` で OpenGL に切り替えられます。
* エンジン単体のテスト: `cargo test -p netsim-core` (外部接続は実ソケットを使って検証しています)

## 使い方

| 操作 | 方法 |
|---|---|
| 機器を追加 | 左パネルで種類を選び、キャンバスをクリック |
| ケーブル接続 | 「ケーブル接続」ツールで機器を 2 つ順にクリック (空きポート同士を接続。足りなければルータ/スイッチはポートを追加) |
| 移動 / 画面移動 / 拡大 | 機器をドラッグ / 空白をドラッグ / マウスホイール |
| 設定 | 機器をクリック → 右パネル「設定」(IP、VLAN、ルート、NAT、DHCP、ACL、サービス、外部公開) |
| 通信の実行 | 右パネル「操作 / ログ」から ping / traceroute / HTTP GET / DHCP 再取得 |
| 観察 | パケット (●) や下の一覧をクリック → 各層の詳細と機器の判断を表示 |
| 再生制御 | Space で実行/一時停止、一時停止中は「1ステップ」 |
| 削除 | 選択して Delete キー、または削除ツール |

## 構成

```
crates/
  netsim-core/   エミュレーションエンジン (GUI 非依存・std のみ + serde)
    packet.rs    Ethernet/802.1Q/ARP/IPv4/ICMP/UDP/TCP の構造化モデルとバイト列エンコード
    switch.rs    L2 スイッチング (MAC 学習, VLAN)
    ipnode.rs    IP スタック (ARP, ルーティング, ICMP, NAT, ACL, DHCP, TCP アプリ)
    tcp.rs       TCP ステートマシン
    nat.rs acl.rs dhcp.rs apps.rs
    network.rs   離散イベントシミュレータ (イベントキュー, リンク, トレース, ログ)
    bridge.rs    実 TCP ソケット ⇄ 仮想ネットワークの中継
    pcap.rs presets.rs
  yy-network/    Windows デスクトップアプリ (eframe/egui)
```

シミュレーションは別スレッドで進み、GUI を最小化していても外部からの接続を処理し続けます。

## 現時点の制限

* IPv6、STP、動的ルーティングプロトコル (OSPF 等)、IP フラグメント、DNS は未実装です
  (L2 ループを作るとブロードキャストストームになります。過負荷時はフレームを破棄して警告します)。
* TCP はウィンドウ制御・輻輳制御を簡略化しています (固定ウィンドウ、Go-Back-N 再送)。
* 外部接続は TCP のみ、方向は外部 → 仮想ネットワークです。
