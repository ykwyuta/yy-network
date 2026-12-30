# yy-network

**Pure Rust 製の Windows 向けネットワーク設計ツール & 通信エミュレータ**

図を描くだけのツールではありません。配置した機器はそれぞれの層の動作を実際に再現し、
フレーム / パケットが 1 ホップずつどのように処理されて流れていくのかを観察できます。
さらに「仮想インターネット」機器と NAT ルータのポートフォワードを経由して、
**実 PC のブラウザや telnet からツール内の仮想サーバ・仮想ルータに接続**できます。

![screenshot](docs/screenshot.png)

ブラウザで動く **WebAssembly 版** もあります (下記「Web 版」)。Web 版は実 PC との
外部接続 (仮想 NAT 経由の公開) を省いたもので、それ以外のエミュレーションはデスクトップ版と同じです。
**Android 版** (下記) は外部接続も含めてデスクトップ版と同じ機能を持ちます。

## 主な機能

| 層 | 再現している動作 |
|----|------------------|
| L1 | ケーブル (伝搬遅延・帯域・送信キュー)、リンク断、ポート shutdown、ハブのリピート |
| L2 | スイッチの MAC アドレス学習 / エージング / 未知ユニキャスト・ブロードキャストのフラッディング / フィルタリング、IEEE 802.1Q (access / trunk, native VLAN, allowed VLAN)、NIC の宛先 MAC フィルタ |
| L2 | **STP (IEEE 802.1D)**: BPDU 交換、ルートブリッジ選出、ポート役割 (Root / Designated / Alternate)、状態遷移 (Blocking → Listening → Learning → Forwarding)、Max Age、トポロジ変更 (TC) による MAC テーブルのフラッシュ、エッジポート自動判定 |
| L2 | **RSTP (IEEE 802.1w)**: Proposal / Agreement による即時転送 (sync)、Discarding / Learning / Forwarding、Alternate / Backup ポート、ルートポート喪失時の Alternate への瞬時切替、3×Hello での情報エージング、TC の即時伝搬、802.1D 機器との混在時はポート単位で旧 STP にフォールバック |
| L2 | **PVST+ / Rapid-PVST+**: VLAN ごとのスパニングツリー (システム ID 拡張付きブリッジ ID、VLAN ごとの優先度)、SNAP + VLAN TLV 付き BPDU (01:00:0c:cc:cc:cd)、VLAN ごとに別のリンクをブロックする負荷分散 |
| L2.5 | ARP (要求・応答・キャッシュ・再送・解決失敗時の ICMP Host Unreachable、解決待ちキュー) |
| L3 | IPv4 転送、最長一致ルーティング (直接接続 / スタティック / デフォルト)、TTL 減算、ICMP Echo / Time Exceeded / Destination Unreachable、ルータ・オン・ア・スティック (サブインターフェース)、L3 スイッチ (SVI) |
| L3 | **OSPFv2 (マルチエリア)**: Hello (224.0.0.5) による隣接検出とパラメータ照合、ブロードキャスト網での **DR / BDR 選出** (Wait タイマ, BackupSeen, 優先度 0)、ポイントツーポイント網、隣接状態機械 (Down → Init → 2-Way → ExStart → Exchange → Loading → Full) と **DBD のマスタ / スレーブ交換・LS Request・LS Update・LS Ack・再送リスト**、AllDRouters (224.0.0.6) への送信、Router / **Network** / **Summary (Type 3, 4)** / **AS-External (Type 5, E1/E2)** LSA、ABR によるエリア間経路、ASBR (default-information originate, スタティック再配布)、LSA のエージング・30 分リフレッシュ・MaxAge での削除、エリアごとの SPF (トランジット網を含む)、経路の優先 (O > O IA > O E1 > O E2) |
| L3/L4 | NAPT (PAT) と静的 NAT (ポートフォワード)、NAT テーブルのタイムアウト、NAT 越しの ICMP エラー変換 |
| L3/L4 | ACL (permit/deny, プロトコル, 送信元/宛先, ポート範囲, 暗黙の deny)、ステートフルファイアウォール |
| L4 | TCP (3 ウェイハンドシェイク、シーケンス/確認応答番号、再送タイマ、FIN による切断、RST)、UDP |
| L7 | **DNS** (RFC 1035 形式, 名前圧縮対応): A / AAAA / NS / CNAME / SOA / PTR / MX / TXT、権威ゾーン (ゾーン外は NXDOMAIN + SOA、子ゾーンへの**委任 = リファーラル + グルー**、ゾーン内 CNAME の追跡)、**キャッシュサーバ** (フォワーダ方式 または **ルートヒントからの反復問い合わせ**、TTL 付きキャッシュと否定キャッシュ)、逆引き (in-addr.arpa)、スタブリゾルバ (CNAME 追跡, 再送 / タイムアウト)、DHCP による DNS サーバ配布。ping / traceroute / HTTP / Telnet コンソールで**ホスト名が使えます** |
| L7 | DHCP (DISCOVER/OFFER/REQUEST/ACK, 実フォーマット)、HTTP サーバ / クライアント、Echo サーバ、Telnet コンソール (show ip route / show arp / show ip ospf neighbor / show ip ospf database / show ip ospf interface / show dns / ping / traceroute / nslookup -type=MX …) |

* **パケットトレース**: ケーブル上を流れたすべてのフレームを記録。クリックすると
  L2〜L7 の各ヘッダのデコード、16 進ダンプ、**受信した機器がそのフレームに対して下した判断**
  (MAC 学習・フラッディング・ルーティング・NAT 変換・ACL 判定・TCP 状態遷移…) と、
  そのフレームが送信される**きっかけになったフレームの因果チェーン**を表示します。
* **アニメーション**: ケーブル上をパケットが移動します (色 = プロトコル)。一時停止して
  「1ステップ」でフレーム到着を 1 つずつ進められます。
* **状態テーブル**: MAC アドレステーブル、ARP キャッシュ、ルーティングテーブル、
  NAT 変換テーブル、TCP 接続、DHCP リース、ACL、スパニングツリー、OSPF 隣接 / LSDB、
  DNS キャッシュをリアルタイム表示。キャンバス上でも STP のポート状態 (緑 = Forwarding、
  黄 = Listening/Learning、橙のバー = Blocking/Discarding) と役割 (RP / DP / ALT / BK)、ルートブリッジ (ROOT)、
  OSPF の Full 隣接数を確認できます (PVST+ では「表示」メニューで表示する VLAN を選べます)。
* **pcap 書き出し**: キャプチャを Wireshark で開けます (チェックサムも正しく計算しています)。
* **保存 / 読み込み**: トポロジと設定を JSON で保存。
* **サンプル**: NAT + 外部公開 (+ DNS) / 基本 LAN / ルーティング / VLAN / L3 スイッチ + ファイアウォール /
  ハブとスイッチの比較 / STP (ループのあるスイッチ網) / Rapid-PVST+ (VLAN ごとの負荷分散) /
  OSPF (4 台のルータのリング) / OSPF マルチエリア (DR/BDR・ABR・外部経路)。

### STP / OSPF / DNS を試す

* **STP**: サンプル「STP」を開くと 3 台のスイッチが三角形に接続されています。数秒で SW1 がルートブリッジになり、
  SW2-SW3 間のどちらかのポートが Blocking になってループが切れます (観察しやすいようタイマーを短くしています)。
  SW1-SW3 のケーブルを選んで「リンクアップ」を外すと、Blocking だったポートが Listening → Learning → Forwarding と
  遷移して迂回路ができる様子が見えます。スイッチ設定で STP を無効にするとブロードキャストストームを再現できます。
  方式を RSTP にすると Proposal / Agreement で 1 秒以内に収束し、リンク断でも Alternate ポートが即座に昇格します。
* **Rapid-PVST+**: サンプル「Rapid-PVST+」では VLAN 1/10 のルートが SW1、VLAN 20 のルートが SW2 なので、
  VLAN ごとに別のリンクがブロックされます (「表示」→「STP表示VLAN」で切替)。
* **OSPF**: サンプル「OSPF」では R1〜R4 がリングになっており、Hello の交換 → 隣接確立 → LSA のフラッディング →
  SPF 計算で `O` ルートがルーティングテーブルに入ります。PC1 から `192.168.3.11` へ traceroute した後、
  R1-R2 のケーブルを切ると、R4 経由の経路に切り替わります。
* **OSPF マルチエリア**: サンプル「OSPF マルチエリア」では SW0 のセグメント (エリア 0) で R3 が DR、R2 が BDR に
  選ばれ (R5 は優先度 0)、DROTHER 同士の R1-R5 は 2WAY のままになります。R1 は ABR としてエリア 1 (R4) に
  Summary-LSA を流し、R2 は ASBR としてデフォルトルートとスタティックルートを E2 で広告します。R4 のルーティング
  テーブルに `O IA` / `O E2` が並び、R3 の SW0 側ケーブルを切ると R2 が DR に昇格します。
* **DNS**: サンプル「NAT + 外部公開」では R1 が LAN 向け DNS サーバ (DHCP で PC に配布、ゾーン `lan` と逆引き)、
  Internet 機器がルートサーバ、ExtDNS が `example.com` の権威サーバです。PC1 から `ping web.lan` (権威応答)、
  `nslookup www.example.com` (R1 がルート → 委任 → ExtDNS と反復問い合わせ、CNAME を辿る)、
  `nslookup -type=MX example.com`、`nslookup 192.168.1.10` (逆引き)、`nslookup nothing.invalid` (NXDOMAIN)、
  HTTP で `www.example.com` などを試せます。
* パケット一覧では、定期的な BPDU と OSPF Hello を「定期制御を隠す」で隠せます。

![STP](docs/stp.png)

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

## Web 版 (WebAssembly)

同じ GUI をブラウザで動かせます。ブラウザからは OS のソケットを開けないため、
**外部 (実 PC) からの接続機能だけを省いています** (上部バーに「Web版 (外部接続なし)」と表示され、
インターネット機器の外部公開設定は出ません)。ネットワークの作成・各サンプル・パケットの観察・
pcap 書き出しはそのまま使えます。ファイルを開くとブラウザのファイル選択、保存と pcap 書き出しはダウンロードになります。

```bash
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.130   # Cargo.lock の wasm-bindgen と同じ版
web/build.sh                                       # → web/dist に出力
python3 -m http.server -d web/dist 8000            # http://localhost:8000/ を開く
```

* `web/dist` を静的ファイルとしてそのまま置けば公開できます (`file://` では動かないので HTTP で配信してください)。
* `?preset=ospf` のように URL でサンプルを指定して開けます (名前は「サンプル」メニューの各項目: `stp`, `pvst`, `mstp`, `ospf`, `bgp` など)。
* 日本語表示用に BIZ UDゴシック (SIL Open Font License 1.1) を `build.sh` がダウンロードして `web/dist/fonts` に置きます。
* 描画は WebGL2 (glow)。シミュレーションはブラウザの描画ループの中で進むため、タブが裏に回っている間は止まります。
* GitHub Actions が Web 版もビルドし、`yy-network-web` という成果物として保存します。

## Android 版

同じ GUI を Android (8.0 / API 26 以上) で動かせます。Web 版と違い**外部接続 (仮想 NAT 経由の公開) も使えます**。

* 上部の「🌐 外部」を ON にすると、スマホ自身のブラウザで `http://localhost:8080/` を開くと仮想ネットワーク内の Web サーバに届きます。
* インターネット機器の外部公開設定で「全IF」を ON にすると、同じ Wi-Fi にいる PC などから `http://<スマホのIP>:8080/` で接続できます
  (スマホの IP は ON にしたときの下部メッセージと、ℹ の説明に表示されます)。
* Android ではアプリが前面にある間だけ動きます。1024 未満のポートは待ち受けできません。
* 保存したネットワークと pcap はアプリのフォルダ (`Android/data/io.github.ykwyuta.yynetwork/files`) に入り、
  「開く」でその一覧から選びます。テキスト欄をタップすると画面キーボードが開きます。

#### タッチ操作 (幅 1000pt 未満の画面: スマホ・小さいブラウザ窓)

狭い画面ではキャンバスを広く使うレイアウトに切り替わり、操作はすべて上部のボタンから行えます
(マウスの右クリック・ホバー・キーボードショートカットは不要です)。

| ボタン | 動作 |
|---|---|
| ☰ | ファイル (開く・保存・pcap)・サンプル・表示・速度・リセット |
| ⏸ / ▶, ⏭ | 一時停止 / 実行、1フレームずつ進める |
| 🖱 🔌 🗑 | 選択・移動 / ケーブル接続 (機器を2つ順にタップ) / 削除。🖱 に戻すと配置や接続を取り消し |
| ＋機器 | 種類を選んでキャンバスをタップすると配置 |
| ⛶ | ネットワーク全体を画面に収める (読み込み時も自動) |
| 📦 | パケット一覧・イベントログを開閉。流れるパケット(●)をタップしても開きます |
| ℹ | 設定・状態パネル (機器をタップしても開き、その機器が隠れないよう画面が動きます) |
| 🌐 外部 | 外部接続の ON/OFF (Android・デスクトップ) |

* 1本指ドラッグで機器や画面を移動、2本指で拡大縮小。タッチを検出するとボタンと余白が指で押せる大きさになります。
* このタッチ操作は Web 版を 915×412 (横向きスマホ相当) のタッチエミュレーションで確認しています。
  Android 実機での確認はまだです (CI では APK のビルドまで)。

ビルド (Android SDK・NDK が必要):

```bash
rustup target add aarch64-linux-android x86_64-linux-android
cargo install cargo-ndk
export ANDROID_HOME=...  ANDROID_NDK_HOME=...
android/build.sh          # → android/app/build/outputs/apk/release/app-release.apk
adb install android/app/build/outputs/apk/release/app-release.apk
```

* Java/Kotlin のコードは無く、`android.app.NativeActivity` が Rust のライブラリ `libyy_network_android.so` を読み込みます (描画は OpenGL ES)。
* APK はデバッグ鍵で署名されているので、そのままサイドロードできます (ストア配布には独自の署名設定が必要です)。
* GitHub Actions が APK をビルドし、`yy-network-android` という成果物として保存します。

## 使い方

| 操作 | 方法 |
|---|---|
| 機器を追加 | 左パネルで種類を選び、キャンバスをクリック |
| ケーブル接続 | 「ケーブル接続」ツールで機器を 2 つ順にクリック (空きポート同士を接続。足りなければルータ/スイッチはポートを追加) |
| 移動 / 画面移動 / 拡大 | 機器をドラッグ / 空白をドラッグ / マウスホイール |
| 設定 | 機器をクリック → 右パネル「設定」(IP、VLAN、STP、ルート、OSPF、DNS、NAT、DHCP、ACL、サービス、外部公開) |
| 通信の実行 | 右パネル「操作 / ログ」から ping / traceroute / nslookup / HTTP GET / DHCP 再取得 (宛先はホスト名でも可) |
| 観察 | パケット (●) や下の一覧をクリック → 各層の詳細と機器の判断を表示 |
| 再生制御 | Space で実行/一時停止、一時停止中は「1ステップ」 |
| 削除 | 選択して Delete キー、または削除ツール |

## 構成

```
crates/
  netsim-core/   エミュレーションエンジン (GUI 非依存・std のみ + serde)
    packet.rs    Ethernet/802.1Q/ARP/IPv4/ICMP/UDP/TCP の構造化モデルとバイト列エンコード
    switch.rs    L2 スイッチング (MAC 学習, VLAN)
    stp.rs       スパニングツリー (802.1D / RSTP / PVST+)
    ipnode.rs    IP スタック (ARP, ルーティング, ICMP, NAT, ACL, DHCP, TCP アプリ)
    ospf.rs      OSPFv2 (DR/BDR, DBD/LSR/LSU/LSAck, LSA 1〜5, エリア, SPF)
    dns.rs resolver.rs  DNS メッセージ形式 / 権威サーバ・キャッシュサーバ (反復問い合わせ)・リゾルバ
    tcp.rs       TCP ステートマシン
    nat.rs acl.rs dhcp.rs apps.rs
    network.rs   離散イベントシミュレータ (イベントキュー, リンク, トレース, ログ)
    bridge.rs    実 TCP ソケット ⇄ 仮想ネットワークの中継
    pcap.rs presets.rs
  yy-network/    GUI ライブラリ + Windows デスクトップアプリ (eframe/egui)。Web 版・Android 版も共通
    files.rs     ファイルを開く・保存 (デスクトップ: ダイアログ / Web: ファイル選択とダウンロード / Android: アプリのフォルダ)
  yy-network-android/  Android の入口 (android_main)
web/             Web 版のページ (index.html) とビルドスクリプト
android/         Android の Gradle プロジェクト (NativeActivity) とビルドスクリプト
```

デスクトップ版・Android 版ではシミュレーションは別スレッドで進み、GUI を最小化していても外部からの接続を処理し続けます。

## 現時点の制限

* IPv6 (DNS の AAAA レコードの保持・応答のみ)、IP フラグメント、MSTP、BGP / RIP は未実装です。
* OSPF: スタブエリア / NSSA、仮想リンク、エリア範囲による経路集約、認証、ECMP (等コスト経路は 1 本を選択) は未対応です。
  DBD は 1 パケットに全 LSA ヘッダを載せます (MTU による分割なし)。
* DNS: UDP のみ (TCP フォールバック・ゾーン転送・DNSSEC なし)。
* TCP はウィンドウ制御・輻輳制御を簡略化しています (固定ウィンドウ、Go-Back-N 再送)。
* 外部接続は TCP のみ、方向は外部 → 仮想ネットワークです。
