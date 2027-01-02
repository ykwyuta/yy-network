# yy-network

**Rust 製の Windows 向けネットワーク設計ツール & 通信エミュレータ**

図を描くだけのツールではありません。配置した機器はそれぞれの層の動作を実際に再現し、
フレーム / パケットが 1 ホップずつどのように処理されて流れていくのかを観察できます。
さらに「仮想インターネット」機器と NAT ルータのポートフォワードを経由して、
**実 PC のブラウザや telnet からツール内の仮想サーバ・仮想ルータに接続**できます。

![screenshot](docs/screenshot.png)

[実践マニュアル](docs/manual.md) では、LAN の基本から障害対応、OSPF・BGP・DNSSEC まで9つのシナリオを順に試せます。アプリの「サンプル」には故障入りの演習も3つ用意しています。

「演習・診断」メニューには、DNS と HTTPS、NAT 越しの UDP、OSPF の迂回を扱う [自動採点つきの演習](docs/manual.md#自動採点つきの演習) が3本あります。構成と通信結果のスナップショット、実 OS との TCP・UDP 通信の診断もここから開けます。端末の「通信経路」からは直近のコマンドが通ったホップを確認できます。

ブラウザで動く **WebAssembly 版** もあります (下記「Web 版」)。Web 版は実 PC との
外部接続 (仮想 NAT 経由の公開) を省いたもので、それ以外のエミュレーションはデスクトップ版と同じです。
**Android 版** (下記) は外部接続も含めてデスクトップ版と同じ機能を持ちます。

## 主な機能

| 層 | 再現している動作 |
|----|------------------|
| L1 | ケーブル (伝搬遅延・帯域・送信キュー・損失率)、リンク断、ポート shutdown、ハブのリピート |
| L2 | スイッチの MAC アドレス学習 / エージング / 未知ユニキャスト・ブロードキャストのフラッディング / フィルタリング、IEEE 802.1Q (access / trunk, native VLAN, allowed VLAN)、NIC の宛先 MAC フィルタ |
| L2 | **STP (IEEE 802.1D)**: BPDU 交換、ルートブリッジ選出、ポート役割 (Root / Designated / Alternate)、状態遷移 (Blocking → Listening → Learning → Forwarding)、Max Age、トポロジ変更 (TC) による MAC テーブルのフラッシュ、エッジポート自動判定 |
| L2 | **RSTP (IEEE 802.1w)**: Proposal / Agreement による即時転送 (sync)、Discarding / Learning / Forwarding、Alternate / Backup ポート、ルートポート喪失時の Alternate への瞬時切替、3×Hello での情報エージング、TC の即時伝搬、802.1D 機器との混在時はポート単位で旧 STP にフォールバック |
| L2 | **PVST+ / Rapid-PVST+**: VLAN ごとのスパニングツリー (システム ID 拡張付きブリッジ ID、VLAN ごとの優先度)、SNAP + VLAN TLV 付き BPDU (01:00:0c:cc:cc:cd)、VLAN ごとに別のリンクをブロックする負荷分散 |
| L2 | **MSTP (IEEE 802.1s)**: リージョン、CIST と MST インスタンスへの VLAN 割り当て、リージョン境界でのポート処理 |
| L2.5 | ARP (要求・応答・キャッシュ・再送・解決失敗時の ICMP Host Unreachable、解決待ちキュー) |
| L3 | IPv4 転送、最長一致ルーティング (直接接続 / スタティック / デフォルト)、TTL 減算、ICMP Echo / Time Exceeded / Destination Unreachable、ルータ・オン・ア・スティック (サブインターフェース)、L3 スイッチ (SVI) |
| L3 | **OSPFv2 (マルチエリア)**: Hello (224.0.0.5) による隣接検出とパラメータ照合、ブロードキャスト網での **DR / BDR 選出** (Wait タイマ, BackupSeen, 優先度 0)、ポイントツーポイント網、隣接状態機械 (Down → Init → 2-Way → ExStart → Exchange → Loading → Full) と **DBD のマスタ / スレーブ交換・LS Request・LS Update・LS Ack・再送リスト**、AllDRouters (224.0.0.6) への送信、Router / **Network** / **Summary (Type 3, 4)** / **AS-External (Type 5, E1/E2)** LSA、ABR によるエリア間経路、ASBR (default-information originate, スタティック再配布)、LSA のエージング・30 分リフレッシュ・MaxAge での削除、エリアごとの SPF、スタブ / NSSA、仮想リンク、エリア範囲による集約、認証、ECMP、インターフェース MTU に合わせた DBD 分割 |
| L3 | **IPv6**: 手動アドレス設定、Neighbor Discovery、直接接続・静的・デフォルト経路、Hop Limit、ICMPv6、TCP/HTTP、ping / traceroute |
| L3 | **RIPv2 / BGP-4**: RIP の定期・トリガ更新とポイズンリバース、TCP 上の eBGP / iBGP と最適経路選択、管理距離による経路の選択、等コストマルチパス |
| L3 | **IPv4 フラグメント**: MTU に応じた分割、宛先での再構成、DF 設定時の ICMP Fragmentation Needed |
| L3/L4 | NAPT (PAT) と静的 NAT (ポートフォワード)、NAT テーブルのタイムアウト、NAT 越しの ICMP エラー変換 |
| L3/L4 | ACL (permit/deny, プロトコル, 送信元/宛先, ポート範囲, 暗黙の deny)、ステートフルファイアウォール |
| L3/L4 | **iptables / ip6tables / ipset (Linux netfilter)**: 5 テーブル × 5 フック、conntrack (ヘルパー・ウィンドウ検査)、NAT、TPROXY、ポリシールーティング、`iptables-save` / `-restore` / `conntrack` などのコマンド。**適用前のシミュレーション**とフロー図・到達表による可視化 |
| L4 | TCP (3 ウェイハンドシェイク、シーケンス/確認応答番号、MSS、スロースタート、輻輳回避と高速再送、RTO、受信ウィンドウ、Path MTU Discovery、FIN による切断、RST)、UDP |
| L7 | **DNS** (RFC 1035 形式, 名前圧縮対応): A / AAAA / NS / CNAME / SOA / PTR / MX / TXT、権威ゾーン (ゾーン内の不存在には NXDOMAIN + SOA、子ゾーンへの**委任 = リファーラル + グルー**、ゾーン内 CNAME の追跡)、**キャッシュサーバ** (フォワーダ方式 または **ルートヒントからの反復問い合わせ**、TTL 付きキャッシュと否定キャッシュ)、逆引き (in-addr.arpa / ip6.arpa)、UDP 応答の切り詰めに対する TCP フォールバック、許可クライアントへの AXFR、DNSSEC 署名と直接の信頼アンカーによる検証、DHCP による DNS サーバ配布。ping / traceroute / HTTP / Telnet コンソールで**ホスト名が使えます** |
| L2/L3 | **冗長化**: LACP / 静的リンク集約 (ハッシュ方式の選択、断線時の切り替え)、VRRPv3 (仮想 MAC、優先度、プリエンプト、インターフェース監視) |
| L2 | **有線ポートの保護**: 802.1X (PEAP / EAP-TLS)、MAC アドレス認証、ゲスト・隔離・緊急用 VLAN、ポートセキュリティ、DHCP スヌーピング、ARP 検査 (DAI)、IP ソースガード、RA ガード、BPDU ガード、ルートガード、ループ検知、ストーム制御、分離ポート、止めたポートの自動復旧 |
| L1/L2 | **社内配線の機能**: LLDP (LLDP-MED による音声 VLAN の通知)、PoE の給電と電力不足、Wake-on-LAN、IGMP スヌーピング、DSCP による優先制御 (QoS) |
| L3〜L7 | **管理の機能**: L2 スイッチの管理 IP、DHCP リレー・固定割当・オプション・更新と返却、動的 DNS、IPv6 のルータ広告と SLAAC、マルチキャスト (IGMPv2 とネットワーク間の中継)、NTP、Syslog、SNMP v2c (トラップと死活監視)、mDNS |
| L7 | **仕事で使うサービス**: ドメインの利用者管理 (LDAP / LDAPS とログオン、アカウントロック、Kerberos、グループポリシー)、ファイル共有 (SMB 2 / 3、署名と暗号化)、印刷 (IPP / TCP 9100)、メール (SMTP / IMAP / POP3 と TLS、MX による配送と返送)、SSH (公開鍵、scp / sftp)、IP 電話 (SIP / RTP、PBX、遅延・欠落から求めた通話品質) |
| L2 | **無線 LAN**: IEEE 802.11 の実フレーム形式と CCMP 暗号、距離と壁の材質による電波強度と速度、チャネルの自動選択と共有、隠れ端末との衝突と再送、ビーコン、SSID ごとの VLAN、非公開 SSID、ローミング、コントローラによる AP の一括管理と集中転送 |
| L2 | **無線 LAN の認証**: オープン、OWE、WPA2 / WPA3-Personal (4 ウェイハンドシェイク、SAE) と混在モード、WPA2 / WPA3-Enterprise (802.1X: PEAP-MSCHAPv2、EAP-TLS)、MAC アドレス認証、管理フレームの保護 (PMF)、高速ローミング (802.11r)、認証済みの鍵の再利用 (PMKSA)、AP をまたぐ端末間通信の禁止、来客用の Web ログイン |
| L7 | **RADIUS サーバ**: 利用者ごと・機器ごとの VLAN 割り当て、利用記録 (Accounting)、再認証の間隔、2 台目への自動切り替え |
| L3 | **VPN・トンネル**: GRE、IPIP、IPsec (IKEv2 + ESP、トンネル / トランスポート、NAT-T、DPD、鍵の更新)、WireGuard、VXLAN。中身は実際に暗号化されます |
| L4/L7 | **ロードバランサ**: L4 NAT / DSR / L7 HTTP、ラウンドロビン・最小接続・送信元ハッシュ・重み、TCP / HTTP 死活監視、送信元 IP / Cookie による固定、ホスト名・パスによる振り分け、HTTPS 終端、X-Forwarded-For、キャッシュ |
| L7 | **プロキシ**: フォワードプロキシ (CONNECT、サイト制限、利用者認証、キャッシュ)、リバースプロキシ |
| L7 | **クラウド ID (Entra ID 風)**: OpenID Connect / OAuth 2.0 / SAML 2.0、多要素認証 (認証アプリのコード)、条件付きアクセス、機器の登録、社内ドメインからの利用者の同期、サインインログ。ログインが必要なサイトと、仮想の機器のブラウザ |
| L7 | **セキュア Web ゲートウェイ (SWG)**: HTTPS の検査、サイトの分類、利用者・グループ・時間帯ごとの許可 / 警告 / 禁止、マルウェアとファイル形式の検査、情報の持ち出し防止 (DLP)、テナント制限、詳しいログ |
| L2〜L7 | **セキュリティ機器**: WAF (SQL インジェクション・XSS・パストラバーサル・コマンド実行・回数制限)、IDS / IPS (シグネチャ、ポートスキャン、SYN フラッド、総当たり)、ポートミラーリング (SPAN) |
| L7 | **FTP / TFTP**: ダウンロード、アップロード、ログイン、一覧、ディレクトリ |
| L7 | DHCP (DISCOVER/OFFER/REQUEST/ACK, 実フォーマット)、HTTP / HTTPS サーバとクライアント、Linux 風ターミナル、Echo サーバ、Telnet コンソール (show ip route / show arp / show ip ospf neighbor / show ip ospf database / show ip ospf interface / show dns / ping / traceroute / nslookup -type=MX …) |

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
* **パケット分析**: Wireshark のように、仮想ネットワークを流れるパケットを集めて調べられます ([詳しく](#パケット分析))。
* **pcapng 書き出し**: キャプチャを Wireshark で開けます (チェックサムも正しく計算しています)。無線のフレームも 802.11 として解析され、Wireshark に SSID のパスワードを登録すると WPA2-Personal の通信を復号できます。
* **保存 / 読み込み**: トポロジと設定を JSON で保存。
* **サンプル**: NAT + 外部公開 (+ DNS) / クラウド (Entra ID 風のサインインと SWG) / 社内 LAN 有線編 (ドメイン・共有・印刷・メール・IP 電話・監視) / 実機のドメイン参加 / 基本 LAN / ルーティング / VLAN / L3 スイッチ + ファイアウォール /
  ハブとスイッチの比較 / STP (ループのあるスイッチ網) / Rapid-PVST+ (VLAN ごとの負荷分散) /
  MSTP / OSPF (4 台のルータのリング) / OSPF マルチエリア (DR/BDR・ABR・外部経路) /
  OSPF 仮想リンク / RIPv2 / BGP-4 / iptables (LAN・DMZ・WAN を分ける Linux ルータ) / Web (HTTP・HTTPS・ターミナル) /
  冗長化 (VRRP・LACP) / ロードバランサ / セキュリティ (IPS・WAF・IDS) / プロキシとファイルサーバ / VPN / VXLAN / 無線 LAN / 社内 LAN (802.1X・来客用 Web ログイン・壁のあるフロア)。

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

### IPv6・DNS の設定

* **IPv6**: 各機器の「設定」で「IPv6/プレフィックス」を入力します。別セグメントへ到達するには「IPv6 スタティックルート」で宛先プレフィックスと同一リンク上のネクストホップを指定します。デフォルトルートの宛先は `::/0` です。「操作 / ログ」から IPv6 アドレスへの ping・traceroute・HTTP GET を実行できます。状態テーブルに IPv6 経路と近隣キャッシュが表示されます。
* **DNS AXFR**: 権威サーバの「AXFR 許可クライアント」に要求元の IPv4 アドレスを登録します。クライアントは参照 DNS サーバをその権威サーバに設定し、ゾーン名を指定して `nslookup -type=AXFR example.com` を実行します。「操作 / ログ」のレコード種別からも AXFR を選べます。転送したレコードはログに表示します。
* **DNSSEC**: 権威ゾーンを設定した DNS サーバにシミュレーション用の署名シードを入力し、「公開鍵をコピー」で取得した `ゾーン=公開鍵` をクライアントの「DNSSEC 信頼アンカー」に貼り付けます。クライアントの参照 DNS サーバには、署名する権威サーバを指定します。対象ゾーンへの問い合わせで署名と否定応答を検証し、結果をログに表示します。

## 専用機器

左パネルには、基本の機器のほかに次の機器があります。設定は右パネルにあり、動作中の様子は「状態(テーブル)」と機器の横のバッジで分かります。
ロードバランサやプロキシ、VRRP、トンネルなどは専用機器以外でも「その他の機能」から使えます。

| 機器 | 試せること | サンプル |
|---|---|---|
| ルータ 2 台 + スイッチ | R1 のケーブルを切ると R2 が仮想 IP を引き継ぐ。束ねたケーブルを 1 本切っても通信が続く | 冗長化 |
| ロードバランサ | `curl http://10.0.0.100/` を繰り返すとサーバが変わる。サーバのケーブルを切ると外れる | ロードバランサ |
| WAF、IDS/IPS | `curl "http://203.0.113.80/?id=1' or 1=1"` が 403 になる。`nmap -p 1-60 203.0.113.80` が検知される | セキュリティ |
| プロキシ、ファイルサーバ | `curl http://www.games.test/` が拒否される。`curl -u taro:himitsu ftp://192.168.1.20/readme.txt` | プロキシとファイルサーバ |
| VPN ゲートウェイ | 拠点間の ping が ESP で運ばれる。ノート PC が WireGuard で社内に入る | VPN |
| L3 スイッチ (VXLAN) | 離れた 2 か所が 1 つの L2 ネットワークになる | VXLAN |
| アクセスポイント、無線コントローラ、ノート PC、スマートフォン | 実行中に端末をドラッグすると電波の強さが変わり、別の AP へ移る。端末か AP を選ぶと電波の届く範囲が表示される | 無線LAN |
| ドメインコントローラ、メールサーバ、プリンタ、IP 電話、IP-PBX、ネットワークカメラ、監視サーバ | 下の「社内 LAN 有線編」 | 社内LAN 有線編 |
| クラウド ID、SWG | 下の「クラウドのサインインと SWG」 | クラウド |
| 認証サーバ (RADIUS) | 社員の PC が名前とパスワード、または証明書で接続し、部署の VLAN に入る。AUTH1 のケーブルを切っても AUTH2 で認証できる | 社内LAN |

端末の確認用コマンド: `show lb` `show proxy` `show alerts` `show vrrp` `show etherchannel` `show tunnel` `show ipsec` `show wg` `show vxlan` `show wifi` `show radius` `show guard` `show lldp` `show qos` `show syslog` `show monitor` `show voice` `show printer` `show mail` `show signin` `show sync` `show swg` `klist` `gpresult`

`nmap` は仮想ネットワーク内のアドレスだけを調べます。実際のネットワークには送りません。

![無線LAN](docs/wifi.png)

### 社内 LAN を試す

サンプル「社内LAN」は、2 台の AP があるフロアです。

* **社員 (corp)**: WPA2-Enterprise。田中さんは名前とパスワード (PEAP) で VLAN 10、鈴木さんは証明書 (EAP-TLS) で VLAN 20 に入ります。RADIUS サーバの「状態」タブで、だれがいつ接続したかを確認できます。
* **機器 (iot)**: プリンタを MAC アドレスで確認して VLAN 40 に入れます。
* **来客 (guest)**: スマホを選び「操作 / ログ」タブでログインします (名前 `guest`、パスワード `welcome`)。ターミナルなら `curl -d "user=guest&password=welcome" http://192.0.2.1/login` です。ログイン後は社外サイトだけに届きます。
* **ローミング**: ノート PC を隣の部屋へドラッグすると、もう一方の AP に 802.11r で移ります。接続にかかった時間は PC の「Wi-Fi」に表示されます。
* **壁**: 「壁を描く」で材質を選び、ドラッグで追加します。AP を選ぶと、壁を考慮した電波の範囲が表示されます。

![社内LAN](docs/office.png)

### 社内 LAN 有線編を試す

サンプル「社内LAN 有線編」は、サーバ室と 2 つのフロアです。機器のアドレスは DC (ドメインコントローラ) の DHCP が CORE のリレー経由で配ります。

* **仕事をする**: PC-tanaka を選び「操作 / ログ」の「試す」を押します。ログオン、メール、共有フォルダ、印刷がボタンで動きます。田中さんは営業部のフォルダ `sales` を開けますが、鈴木さんは拒否されます。
* **電話**: 電話 201 を選ぶと、内線 202 にかけるボタンが出ます。通話中は遅延・欠落と音質 (MOS) が表示されます。電話は LLDP で音声 VLAN 50 を知り、後ろの PC は 802.1X で部署の VLAN に入ります。
* **ポートの保護**: SW-1F の空きポートに、ログイン設定のない PC をつなぐと通信できません。SW-1F の Fa0/3 と Fa0/4 を、STP を切った別のスイッチでつないで輪にすると、ポートが止まります。「ポートの保護」で赤いポートを選ぶと理由と復旧ボタンが出ます。
* **給電**: SW-2F の「電源・近隣・優先制御」で PoE の給電電力を 10 W にすると、電話とカメラの両方には足りず、片方が止まります。
* **監視**: FILES を「切る」と、しばらくして MON のバッジが「応答なし 1」になります。MON の「操作 / ログ」の「FILES を起こす」で電源が入ります (Wake-on-LAN)。MON の「状態」タブに、全機器のログが集まります。
* **スイッチの管理**: PC の端末で `ssh admin:pw-admin@10.0.1.2 show lldp` を実行します。ログインは DC が確かめます。
* **ドメイン**: ログオンすると Kerberos のチケットを受け取り (`klist`)、グループポリシーでネットワークドライブ `S:` が割り当てられます (`gpresult`)。`smbclient S: -c ls` で、パスワードを送らずに共有フォルダを開けます。

デスクトップ版で外部公開すると、実 PC の `ssh`・`smbclient`・`ldapsearch`・`kinit`・`scp`・`sftp`・`snmpwalk -v3`・メールソフト (SMTP / IMAP / POP3、TLS あり・なし) からも使えます。TLS の証明書はこのアプリの認証局が発行するため、相手側で信頼するか、確認を省く設定が要ります。

![社内LAN 有線編](docs/company.png)

### クラウドのサインインと SWG を試す

サンプル「クラウド」は、社内の PC が SWG だけを通って Web を見る会社と、外にあるクラウド ID・社員ポータル・経費精算・SNS・ファイル置き場、そして自宅の PC です。利用者は `tanaka@corp.example` / `pw-tanaka` (営業部) と `suzuki@corp.example` / `pw-suzuki` (開発部) です。

メニューの「演習・診断」→「仮想の機器のブラウザ」か、PC の設定の「ブラウザを開く」から始めます。「☆ サイト」で行き先を選べます。「通信の流れ」タブには、サイトとクラウド ID の間の行き来と、運ばれた値の意味が出ます。

* **自宅から**: 社員ポータルを開くとサインインの画面へ移り、社外なので多要素認証を求められます。「コードを入れる」で認証アプリのコードが入ります。経費精算 (SAML) は「登録済みの機器だけ」なので、はじめは断られます。PC の設定でクラウドに登録すると入れます。
* **社内から**: 一度 SWG でサインインすると、社員ポータルと経費精算にはそのまま入れます。SNS は営業部だけが見られます。ファイル置き場は警告のあとで開けますが、`tool.exe` は止められます (このツール専用の無害な目印を使います)。
* **持ち出し**: PC-tanaka の端末で `curl -d memo=社外秘 https://storage.example/` が止められます (先にブラウザでサインインしておきます)。
* **記録**: クラウド ID と SWG の設定にある「ログ」タブに、だれが何をして、どのルールが効いたかが残ります。
* **同期**: DC で利用者のパスワードや所属を変えると、すぐにクラウドにも反映されます。

端末からも使えます: `browser -u 名前@ドメイン:パスワード <URL>`、`browser submit 項目=値`、`authenticator`、`entra join`。プログラム向けのトークン発行 (認可コード + PKCE、更新トークン、クライアント資格情報、機器コード、パスワード) は `curl -d` で試せます。

SWG は、端末にプロキシを設定しなくても、`iptables -t nat -A PREROUTING -i eth0 -p tcp -m multiport --dports 80,443 -j REDIRECT --to-ports 3128` で通信を引き込んで検査できます。

![クラウド](docs/cloud.png)

## iptables

IP を持つすべての機器 (PC・サーバ・ルータ・L3 スイッチなど) で、Linux と同じ規則の iptables / ip6tables / ipset が動きます。
サンプル「iptables」は、ルータ **FW** が LAN / DMZ / WAN を分け、DMZ の Web サーバを DNAT で公開する構成です。

機器を選んで右パネルの **iptables** を押す (タッチ操作では機器を長押し → 🛡 iptables) と、専用の画面が開きます。

| タブ | できること |
|---|---|
| フロー図・シミュレーション | 出発点の機器・宛先・ポートなどを入れると、そのパケットと応答が**経路上のすべての機器**をどう通るかを判定します。各機器の iptables・ACL・ステートフル検査・NAPT・ルーティング・VLAN / STP・待ち受けの有無まで含みます。経路の機器を押すと、その中の PREROUTING → … → POSTROUTING の図、一致したルール、一致しなかった理由、NAT の変換結果を表示します。出発点に「○○ に届く」を選ぶと、この機器だけを判定します。「実際の通信」では本当に流れたパケットの経路を、「通信量」ではフックごとの通過数を表示します |
| (同) 到達表 | 各ネットワークとこの機器の全組み合わせを、指定したポートで一度に判定。「経路全体で判定」で、途中の機器と戻りの経路も含めます |
| ルール | テーブル・チェイン・カウンタの表示、ルールの追加・編集・並べ替え・削除、ポリシーの変更。コマンド入力のほか、フォームからも作れます |
| ipset・経路 | ipset の作成・追加・削除、ポリシールーティング (`ip rule` / `ip route … table N`)、関係する sysctl の切り替え |
| スクリプト | iptables / ip6tables / ipset / ip rule などのシェルスクリプト (変数・`sudo`・`sysctl`・行継続・ヒアドキュメント)、または `iptables-save` の出力を貼り付けて検証・一括適用。1 行でもエラーがあれば適用しません。「適用せずに試す」で、機器に触れずにシミュレーションできます |
| 接続・ログ | conntrack の接続一覧、ヘルパーが予約した接続、LOG / TRACE の出力 (`dmesg`)、recent のリスト |

画面上部の **IPv4 / IPv6** で iptables と ip6tables を切り替えます。

シミュレーションは実際の通信と同じエンジンを複製の上で動かすため、結果が実際の動作とずれません。カウンタや接続は変わりません。

ターミナルと Telnet でも次のコマンドが使えます。ターミナルには複数行をまとめて貼り付けられます。

* `iptables` / `ip6tables` (`-A -I -D -R -C -L -S -F -Z -N -X -P -E`)、`iptables-save` / `iptables-restore` (`ip6tables-…` も)
* `ipset`、`conntrack -L | -C | -F | -D | -L expect`、`nfct timeout`、`nfqueue`、`dmesg`、`sysctl`、`ip rule`、`ip route … table N`
* ファイルとリダイレクト: `iptables-save > rules.v4`、`iptables-restore < rules.v4`、`<<EOF`、`| grep …`、`echo 1 > /proc/sys/net/ipv4/ip_forward`

* **テーブル**: raw / mangle / nat / filter / security。評価順はカーネルと同じで、nat は接続の最初のパケットだけが参照します。
* **マッチ**: tcp, udp, icmp, multiport, state, conntrack, limit, hashlimit, recent, connlimit, iprange, mac, mark, connmark, comment,
  length, ttl, tos, dscp, pkttype, addrtype, string, time, owner, statistic, quota, connbytes, tcpmss, rpfilter,
  set, u32, bpf, socket, helper, realm, cgroup, policy, physdev。ip6tables では icmp6, hl も
* **ターゲット**: ACCEPT, DROP, RETURN, REJECT, LOG, NFLOG, NFQUEUE, SNAT, DNAT, MASQUERADE, REDIRECT, NETMAP, MARK, CONNMARK, TOS, DSCP, TTL,
  TCPMSS, TRACE, TPROXY, TEE, SET, CLASSIFY, CHECKSUM, HL, CT (`--notrack --helper --zone --timeout --ctevents`)、ユーザー定義チェイン (`-j` / `-g`)
* **conntrack**: TCP のウィンドウ検査 (範囲外は INVALID)、ゾーン、タイムアウトの変更、FTP / TFTP / IRC のヘルパーと RELATED、NAT 越しのアドレスの書き換え。
* **ヘルパーを試す**: サーバの設定で「FTPサーバ」を有効にし、別の機器から `curl ftp://アドレス/readme.txt` (パッシブ)、`curl -P - ftp://…` (アクティブ) を実行します。データ接続を通すには `iptables -t raw -A PREROUTING -p tcp --dport 21 -j CT --helper ftp` が必要です。
* **NFQUEUE**: 受信プログラムの代わりに `nfqueue 番号 accept | drop | off` で判定を決めます。
* **`lo`**: `127.0.0.1`・`localhost`・`::1` は機器自身のサービスにつながり、`lo` としてルールを通ります。
* ルールはネットワークの JSON に `iptables-save` 形式で保存されます。ipset、ポリシールーティング、sysctl、端末で作ったファイルも保存されます。

## パケット分析

メニューの「演習・診断」→「パケット分析」、機器やケーブルの「パケットを分析」、下のパケット一覧の「🔍 分析」から開きます。
対象は仮想ネットワークの中だけで、この PC の実際の通信は見ません。

* **場所を選ぶ**: 全体、機器、ポート、ケーブル、無線 (電波)。ポートを選ぶと、そこに届く前に失われたフレームは見えません (実物と同じです)。
  全体を選んだときは、ケーブルごとに別の通信として数えるので、ルータを越えただけのパケットを再送と間違えません。
* **項目とバイト**: パケットを選ぶと、項目の木と 16 進表示が連動します。項目を押すと、その値で絞り込めます。
  分解できるもの: Ethernet・VLAN・ARP・IPv4/IPv6・ICMP・TCP・UDP・DNS/mDNS・DHCP・HTTP・TLS・STP・LLDP・LACP・IGMP・OSPF・BGP・RIP・VRRP・
  GRE・VXLAN・ESP・IKE・WireGuard・802.11・EAPOL・EAP・RADIUS・NTP・SNMP・Syslog・SIP・RTP・TFTP・FTP・SMTP・IMAP・POP・SSH・LDAP・Kerberos・SMB2/3・DCE/RPC。
  OSPF の Hello 以外と、IKE・SSH・RPC の中身などは、見出しまでです。
* **表示フィルタ**: Wireshark と同じ書き方です (`ip.addr == 10.0.0.0/8 and tcp.port in {80, 443}`、`http.host contains "www"`、`dns.qry.name matches "^www"`、`eth.src[0:3] == 02:00:00` など)。
  項目の名前も同じで、入力中に候補が出ます。間違いは理由と直し方を表示します。独自の項目は `sim.device` と `sim.cable` です。
* **診断**: TCP の再送・重複 ACK・順番の入れ替わり・ゼロウィンドウ、HTTP や DNS のエラー、認証の失敗などを、重さの順にまとめます。
* **会話・端末・プロトコル・応答時間・グラフ・やり取りの図**: どれもフィルタに合うパケットだけを集計します。
* **ストリームを読む**: TCP / UDP のデータを順番どおりにつなげて表示します。分割された IP や、複数のセグメントに分かれたメッセージも組み立てます。
* **TLS を復号して見る**: 仮想の機器が使った鍵で HTTPS・SMTPS・LDAPS などの中身を読みます (TLS 1.2 / 1.3)。実物でブラウザの `SSLKEYLOGFILE` を使うのと同じです。
  EAP の中の TLS、SMB 3 の暗号化、IPsec、WireGuard、無線の暗号は復号しません。
* **HTTP ファイル**: 運ばれたファイルを取り出して保存します。
* **保存**: pcapng (復号中は鍵も一緒に入り、本物の Wireshark でもそのまま復号できます)、CSV、TLS の鍵。

一度に残せるのは 30 万パケットまたは 192 MB までです。

## 仮想 Web サーバとターミナル

「サンプル」→「Web: HTTP / HTTPS サーバとターミナル」を開き、キャンバスの **TerminalServer** を選んで右パネルの **ターミナル** を開きます。Enter または「実行」でコマンドを送り、上下キーで履歴を呼び出せます。

```text
ip addr
ip route
ip neigh
ss -lnt
ping -c 2 https.web.test
traceroute -n https.web.test
dig `192.0.2.10 https.web.test A
nc -zv https.web.test 443
curl -i http://http.web.test/
curl -I https://https.web.test/
curl https://https.web.test/
```

`help` でコマンドと対応オプションを表示します。通信コマンドは選択した機器の仮想 DNS・経路・インターフェースを使います。`tcpdump -n -i eth0 -c 10` は次に流れる仮想フレームを表示します。キャプチャ中は別の機器から通信を開始でき、「キャプチャ停止」で終了できます。

新規サーバの「設定」→「サービス (L4/L7)」で HTTP (TCP 80) と HTTPS (TCP 443) を個別に切り替え、応答ページのメッセージを編集できます。HTTPS は HTTP/1.1 を TLS で転送します。証明書には有効なインターフェースの IP を含めます。DNS 名でアクセスする場合は、DNS レコードと「証明書の追加 DNS 名」の両方に名前を登録してください。仮想クライアントはトポロジごとの CA を信頼し、接続先の証明書を検証します。

外部接続から HTTPS を使う場合は、既存のポート転送で仮想 TCP 443 に接続し、「CA 証明書をコピー」で取得した PEM をクライアントに渡します。CA はトポロジを開き直すたびに生成されます。

## 外部接続

### 実 PC から仮想ネットワークに接続する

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
   | `localhost:7007` (TCP / UDP) | 203.0.113.1:7007 → (NAT) → 192.168.1.10:7 | Echo サーバ |
   | `telnet localhost 2300` | 203.0.113.1:23 | ルータ R1 自身のコンソール |

2. 上部の **「🌐 外部接続」を ON** にします。
3. ブラウザで `http://localhost:8080/` を開くと、仮想サーバが返したページが表示されます。
   そのとき仮想ネットワーク内では、仮想インターネット機器 → R1 (NAT 変換) → SW1 → WebServer と
   実際の TCP セグメント (SYN / SYN+ACK / ACK / データ / FIN) が流れ、ARP 解決や NAT 変換の様子も
   トレースに残ります。

外部公開の各行で TCP と UDP を選べます。同じポート番号を TCP と UDP で別々に公開できます。
NAT ルータを経由する場合は、同じプロトコルのポートフォワードも設定してください。
仮想網内には TCP セグメントまたは UDP データグラムが流れ、NAT の変換と各ホップをトレースで確認できます。
待受はデフォルトで `127.0.0.1` です。「全IF」をオンにすると `0.0.0.0` で待ち受けます。

UDP Echo を実 PC の PowerShell から確認するには、既定の「NAT + 外部公開」で外部接続をオンにし、以下を実行します。

```powershell
$client = [System.Net.Sockets.UdpClient]::new()
try {
    $client.Client.ReceiveTimeout = 3000
    $client.Connect('127.0.0.1', 7007)
    $data = [Text.Encoding]::UTF8.GetBytes('hello UDP')
    [void]$client.Send($data, $data.Length)
    $peer = [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Any, 0)
    [Text.Encoding]::UTF8.GetString($client.Receive([ref]$peer))
} finally {
    $client.Dispose()
}
```

### 実機の Windows PC を仮想のドメインに参加させる

本物の Windows PC (Pro / Enterprise / Education) を WireGuard で仮想ネットワークにつなぎ、仮想のドメインコントローラで管理できます。

1. サンプル **「実機のドメイン参加」** を開きます。自分で作った構成でも使えます (WireGuard のある機器とドメインコントローラが必要です)。
2. **「演習・診断」→「実機の PC をドメインに参加させる」** を開きます。ドメインコントローラの設定画面のボタンからも開けます。
3. 画面の手順に沿って進みます。構成の確認と自動修正、PC 用の接続ファイル (`.conf`) の作成、外部接続、PC で入力するコマンドがそろっていて、済んだ手順には ✔ が付きます。

参加した PC では、仮想ドメインの利用者でサインインでき、グループポリシー (ネットワークドライブ、ログオン時の知らせ、プロキシ、時刻の相手) と共有フォルダが使えます。

* ふだん使う PC ではなく、試験用の PC か仮想マシンを使ってください。元に戻すコマンドも画面に出ます。
* 接続ファイルには秘密鍵が入っています。ツールには保存されないので、作ったときに PC へ移してください。
* 仮想ネットワークのアドレスは、実際の LAN と重ならないようにします (重なると画面に警告が出ます)。
* **本物の Windows PC ではまだ確認していません。** 実際の WireGuard 越しに、Samba (`net ads join`、winbind、`rpcclient`)、adcli、impacket、`kinit`、`ldapsearch`、`nsupdate` で確認したものです。

### 仮想ネットワークから外部に接続する

1. 外向きのデフォルトルートが「インターネット(外部)」機器へ届くようにします。「NAT + 外部公開」には PC から R1、R1 から Internet への経路が設定済みです。
2. 上部の **「外部接続」** をオンにします。Internet の設定で **「仮想ネットワークから外向き TCP / UDP を許可」** をオンにします。旧 JSON を読み込んだ場合も、この欄から有効にできます。
3. 仮想 PC のターミナルから `curl -I https://example.com/` や `nc -zv example.com 443` を実行します。名前を使う場合は、仮想 PC の参照 DNS または R1 の「フォワーダ」に、到達可能な実環境の IPv4 DNS サーバを指定します。`dig @DNSサーバのIPv4アドレス example.com A` のサーバ部分を実際の IPv4 アドレスに置き換えると、DNS を個別に確認できます。
4. UDP は DNS のほか、ターミナルの `udp <IPv4> <ポート> <文字列>` で試せます。宛先の UDP サービスが応答すると、返送された文字列を表示します。

仮想側に直接接続または設定済みの経路があれば、そちらが優先されます。外向き中継はルートがない宛先について、実 PC の OS が持つ経路とソケットを使用します。宛先 `127.0.0.1` は、その仮想機器が同じポートで待ち受けていなければ実 PC のループバックです。
上部の外部接続をオフにすると、公開と外向き中継を停止します。

### プライベートエンドポイントで外部サービスに接続する

仮想 LAN 内の専用 IPv4 アドレスとポートから、実 PC が到達できる TCP または UDP サービスへ中継できます。仮想クライアントと同じサブネットなら、インターネット機器やデフォルトゲートウェイを追加せずに使えます。

1. 仮想 LAN に **「プライベートエンドポイント」** 機器を置いてケーブルでつなぎます。
2. **「IPインターフェース」** に、例として `192.168.0.50/24` を設定します。
3. **「外部サービス」** で TCP、仮想側ポート `8080`、実宛先 `127.0.0.1:8000` を設定し、**「中継を有効にする」** と上部の **「外部接続」** をオンにします。
4. 実 PC で HTTP サービスをポート 8000 で起動し、仮想 PC のターミナルで `curl http://192.168.0.50:8080/` を実行します。UDP を選択した場合は `udp 192.168.0.50 8080 hello` で試せます。

設定した宛先への接続は yy-network を動かす OS から発信されます。応答は専用の仮想 IPv4 アドレスとポートから返ります。実 OS 側の待受ポートは作成されません。実宛先や転送結果は **「演習・診断」→「外部診断」** で確認できます。

#### 既存の仮想 IPv4 アドレスを使う

既存機器の設定で **「プライベートエンドポイント (既存IP)」→「ポート追加」** を開き、その機器に割り当て済みの IPv4 アドレス、TCP または UDP、仮想側ポート、実宛先を指定します。中継と上部の **「外部接続」** を有効にすると、その IPv4・プロトコル・ポートの組み合わせを外部サービスに割り当てられます。たとえば既存サーバの TCP 8080 を中継しつつ、TCP 80 の仮想 HTTP サービスも使えます。同じ IPv4・プロトコル・ポートに仮想サービスがある場合は、有効な中継が新規アクセスに優先します。

> 速度スライダは「パケットが流れている間」のシミュレーション速度です (既定 1/200 倍 = リンク遅延 1ms が 0.2 秒に見える)。
> 外部からの通信を快適にしたい場合はスライダを右端 (1 倍) にしてください。

## ビルド

依存クレートを含む GUI ビルドには Rust 1.96 以上が必要です。GUI は [egui/eframe](https://github.com/emilk/egui)、ファイルダイアログは rfd、TLS は rustls と ring を使用します。Windows では MSVC のビルドツールが必要です。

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
インターネット機器の外部公開・外向き中継の設定は出ません)。ネットワークの作成・各サンプル・パケットの観察・
pcap 書き出しはそのまま使えます。ファイルを開くとブラウザのファイル選択、保存と pcap 書き出しはダウンロードになります。

デスクトップ版の機能のうち、Web 版で使えるもの・使えないものは次のとおりです。

| 機能 | Web 版 |
|---|---|
| ターミナル (ping / curl / nslookup など)・通信経路 | ○ |
| 仮想 HTTPS (TLS) サーバ・クライアント | ○ (乱数とTLSはブラウザの暗号APIで動作) |
| 演習・診断: 自動採点つきの演習 | ○ (採点中は画面が一瞬止まります) |
| 演習・診断: スナップショット | ○ (読み込みはファイル選択、書き出しはダウンロード) |
| 演習・診断: 外部通信の診断 | 仮想ネットワーク内の NAT・名前解決・経路のログのみ |
| 外部公開 (実PC→仮想網)・外向き中継・プライベートエンドポイント | × (設定は保存され、デスクトップ版・Android 版で開くと動きます) |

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
* Cloudflare Workers で公開するときは `npx wrangler deploy` を実行します。`wrangler.toml` の設定で、公開の直前に
  `web/cloudflare-build.sh` が Rust・wasm-bindgen・clang のうち足りないものを入れ、`web/dist` をビルドします。
* GitHub Actions が Web 版もビルドし、`yy-network-web` という成果物として保存します (ライセンス本文と同じコミットのソースアーカイブを同梱)。

## Android 版

同じ GUI を Android (8.0 / API 26 以上) で動かせます。Web 版と違い**外部接続 (仮想 NAT 経由の公開) も使えます**。

* 上部の「🌐 外部」を ON にすると、スマホ自身のブラウザで `http://localhost:8080/` を開くと仮想ネットワーク内の Web サーバに届きます。
* インターネット機器の外部公開設定で「全IF」を ON にすると、同じ Wi-Fi にいる PC などから `http://<スマホのIP>:8080/` で接続できます
  (スマホの IP は ON にしたときの下部メッセージと、ℹ の説明に表示されます)。
* Android ではアプリが前面にある間だけ動きます。1024 未満のポートは待ち受けできません。
* 保存したネットワークと pcap はアプリのフォルダ (`Android/data/io.github.ykwyuta.yynetwork/files`) に入り、
  「開く」でその一覧から選びます。テキスト欄をタップすると画面キーボードが開きます。

#### タッチ操作 (幅 1000pt 未満の画面: スマホ・小さいブラウザ窓)

狭い画面ではキャンバスを広く使うレイアウトに切り替わり、操作はすべてボタンから行えます
(マウスの右クリック・ホバー・キーボードショートカットは不要です)。
Android は縦向き・横向きのどちらでも使えます (端末の自動回転に従います)。

* **縦向き**: ツールは画面下部にラベル付きで並び、設定パネルとパケット一覧は下から出るシートで開きます
  (どちらか一方を表示。✖ 閉じる か 戻るボタンで閉じます)。
  横長のネットワークは図を縦横入れ替えて画面いっぱいに表示します (☰ → 表示 で切り替え可)。
* **横向き**: ツールは上部に並び、設定パネルは右、パケット一覧は下に開きます。

| ボタン | 動作 |
|---|---|
| ☰ | ファイル (開く・保存・pcap)・サンプル・演習・表示・速度・リセット |
| ⏸ / ▶, ⏭ | 一時停止 / 実行、1フレームずつ進める |
| 🖱選択 🔌接続 🗑削除 | 選択・移動 / ケーブル接続 (機器を2つ順にタップ) / 削除。選択に戻すと配置や接続を取り消し |
| ＋機器 | 種類を選んでキャンバスをタップすると配置 |
| ⛶ | ネットワーク全体を画面に収める (読み込み時・画面の向きが変わったときも自動) |
| 📦パケット | パケット一覧・イベントログを開閉。流れるパケット(●)をタップしても開きます |
| ℹ設定 | 設定・状態パネル (機器をタップしても開き、その機器が隠れないよう画面が動きます) |
| 🌐 外部 | 外部接続の ON/OFF (Android・デスクトップ) |

* 1本指ドラッグで画面を移動、2本指で拡大縮小。機器を動かすときは、タップで選んでからドラッグします
  (画面をスクロールしたつもりで機器が動いてしまうのを防ぐため)。
* 機器を**長押し**するとメニュー (設定・ターミナル・ここからケーブル接続・削除) が開きます。
* Android の**戻るボタン**はメニュー → ダイアログ → シート → 選択の順に閉じ、何も開いていなければ
  2回続けて押すと終了します。
* タッチを検出すると文字とボタンが大きくなり、ターミナル・演習などの窓は画面いっぱいに開きます。
  パケット一覧はスマホでは2行表示になり、タップで詳細、「← パケット一覧」で戻ります。
  ターミナルの長い行は折り返し、↑ ↓ ボタンで履歴を呼び出せます。
* このタッチ操作は Web 版を 412×915 (縦向きスマホ相当) と 915×412 (横向き) のタッチエミュレーションで確認しています。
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
* GitHub Actions が APK をビルドし、`yy-network-android` という成果物として保存します (ライセンス本文と同じコミットのソースアーカイブを同梱)。
* ターミナル・演習・スナップショット・HTTPS・外部公開 (TCP / UDP)・外向き中継・プライベートエンドポイントなど、デスクトップ版の機能はすべて使えます。
  スナップショットの保存先はネットワークと同じアプリのフォルダです。画面キーボードが開いている間は、キーボードより上の領域に画面を詰めて表示します。

## 使い方

| 操作 | 方法 |
|---|---|
| 機器を追加 | 左パネルで種類を選び、キャンバスをクリック |
| ケーブル接続 | 「ケーブル接続」ツールで機器を 2 つ順にクリック (空きポート同士を接続。足りなければルータ/スイッチはポートを追加) |
| 移動 / 画面移動 / 拡大 | 機器をドラッグ / 空白をドラッグ / マウスホイール |
| 設定 | 機器をクリック → 右パネル「設定」(IP、VLAN、STP、ルート、OSPF、DNS、NAT、DHCP、ACL、サービス、外部公開) |
| 通信の実行 | 右パネル「操作 / ログ」から ping / traceroute / nslookup / HTTP・HTTPS GET / DHCP 再取得 (宛先はホスト名でも可) |
| iptables | IP を持つ機器を選択 → 右パネル「iptables」 |
| ターミナル | IP を持つ機器を選択 → 右パネル「ターミナル」→ help |
| 観察 | パケット (●) や下の一覧をクリック → 各層の詳細と機器の判断を表示 |
| 再生制御 | Space で実行/一時停止、一時停止中は「1ステップ」 |
| 削除 | 選択して Delete キー、または削除ツール |

## 構成

```
crates/
  netsim-core/   エミュレーションエンジン (GUI 非依存)
    packet.rs    Ethernet/802.1Q/ARP/IPv4/ICMP/UDP/TCP の構造化モデルとバイト列エンコード
    switch.rs    L2 スイッチング (MAC 学習, VLAN)
    stp.rs       スパニングツリー (802.1D / RSTP / PVST+ / MSTP)
    ipnode.rs    IP スタック (ARP, ルーティング, ICMP, NAT, ACL, DHCP, TCP アプリ)
    ipv6.rs      IPv6 転送、静的経路、ICMPv6、Neighbor Discovery
    frag.rs      IPv4 フラグメントの再構成
    ospf.rs      OSPFv2 (DR/BDR, DBD/LSR/LSU/LSAck, LSA 1〜5・7, エリア, SPF)
    rip.rs bgp.rs rib.rs  RIPv2 / BGP-4 / IPv4 経路表
    dns.rs resolver.rs dnssec.rs  DNS メッセージ、権威・キャッシュサーバ、リゾルバ、DNSSEC
    tcp.rs       TCP ステートマシン
    web.rs tls.rs terminal.rs  HTTP/HTTPS、トポロジの CA、仮想ターミナル
    nat.rs acl.rs dhcp.rs ftp.rs apps.rs
    lacp.rs vrrp.rs  リンク集約とゲートウェイの冗長化
    lb.rs proxy.rs waf.rs ips.rs  ロードバランサ、プロキシ、WAF、IDS/IPS とミラーポート
    tunnel.rs ipsec.rs wg.rs crypt.rs  GRE/IPIP/VXLAN、IKEv2 + ESP、WireGuard、暗号
    wifi.rs      無線 LAN (電波, 壁, AP, 端末, コントローラ)
    dot11.rs dot11crypt.rs  IEEE 802.11 のフレームと鍵・暗号 (CCMP, SAE, OWE, 802.11r)
    eap.rs radius.rs portal.rs  802.1X の認証 (PEAP, EAP-TLS)、RADIUS、Web ログイン
    guard.rs lldp.rs mcast.rs  有線ポートの保護、LLDP と PoE、マルチキャスト
    leases.rs manage.rs  DHCP のサーバ・クライアント・リレー、NTP / Syslog / SNMP / mDNS
    desk.rs krb5.rs policy.rs smb.rs smb3.rs  ログオン、Kerberos、グループポリシー、ファイル共有
    ad.rs ldap.rs rpc.rs adrpc.rs ndr.rs gss.rs  ドメインコントローラ (ディレクトリ, MS-RPC, 署名と暗号化)
    cloud/       クラウド ID (OIDC / OAuth / SAML)、ログインが必要なサイト、ディレクトリ同期、ブラウザ
    swg.rs       セキュア Web ゲートウェイ
    printing.rs mail.rs ssh.rs sftp.rs usm.rs voice.rs  印刷、メール、SSH、SNMPv3、IP 電話
    tftp.rs scan.rs  TFTP、ポートスキャン
    netfilter/   iptables / ip6tables / ipset (conntrack, ルールの照合, コマンド解析, 1 台と経路全体のシミュレーション)
    network.rs   離散イベントシミュレータ (イベントキュー, リンク, トレース, ログ)
    bridge.rs internet.rs  実 TCP / UDP ソケット ⇄ 仮想ネットワークの中継
    analyze/        パケット分析 (分解・フィルタ・TCP の追跡・TLS の復号・集計)
    pcap.rs presets.rs presets_equipment.rs
  yy-network/    GUI ライブラリ + Windows デスクトップアプリ (eframe/egui)。Web 版・Android 版も共通
    equipment.rs 専用機器の設定画面
    office.rs    ポートの保護・電話・業務サービスの設定画面
    cloud.rs browser.rs  クラウド ID と SWG の設定画面、仮想の機器のブラウザ
    join.rs      実機の PC をドメインに参加させる案内
    iptables.rs  iptables の画面 (フロー図, 到達表, ルール編集, スクリプト)
    files.rs     ファイルを開く・保存 (デスクトップ: ダイアログ / Web: ファイル選択とダウンロード / Android: アプリのフォルダ)
  yy-network-android/  Android の入口 (android_main)
web/             Web 版のページ (index.html) とビルドスクリプト
android/         Android の Gradle プロジェクト (NativeActivity) とビルドスクリプト
```

デスクトップ版・Android 版ではシミュレーションは別スレッドで進み、GUI を最小化していても外部からの接続を処理し続けます。

## 現時点の制限

* IPv6 は手動設定と SLAAC のユニキャストが対象です。DHCPv6、IPv6 拡張ヘッダと送信元フラグメント、IPv6 の動的ルーティングは対象外です。機器の NAT (NAPT)・ACL・ステートフルファイアウォールの設定は IPv4 用です (IPv6 のフィルタと NAT には ip6tables を使います)。
* DNSSEC 検証の対象は、信頼アンカーを登録した権威ゾーンへの直接問い合わせです。親ゾーンから DS をたどる委任チェーンの検証、IXFR、セカンダリの自動同期は対象外です。
* iptables: bpf の `--object-pinned` (eBPF)、socket の `--restore-skmark`、SET の `--map-set` と ipset の `skbinfo` は未対応で、指定するとエラーになります。conntrack ヘルパーは FTP / TFTP / IRC だけです。IRC は仮想機器にアプリがないため、ヘルパーの動作だけを単体テストで確認しています。
* 次のものは Linux と同じ書式で指定できますが、対応する仕組みが仮想機器にないため結果は決まっています。cgroup は常に 0、realm は常に 0、CLASSIFY は値を付けるだけで帯域制御はしません。physdev が一致するのは L3 スイッチの SVI に届いたパケットの入力ポートだけで、ブリッジ内の転送は iptables を通りません。
* VRRP、IPsec、WireGuard の中を通せるのは IPv4 だけです。IPsec の認証は事前共有鍵だけで、証明書は使えません。
* ロードバランサとサーバの間は HTTP だけです (HTTPS の再暗号化はしません)。WAF と IPS の検査は代表的な攻撃の文字列を見つけるもので、実製品のルールを網羅したものではありません。IPS は暗号化された通信の中を検査できません。
* 無線の電波は距離と壁による減衰だけを計算し、反射や人の動きは考慮しません。減衰量は代表的な値です。速度は信号強度から決まる目安で、ビームフォーミング、複数端末への同時送信 (OFDMA / MU-MIMO)、RTS / CTS、6 GHz 帯は対象外です。
* 無線の認証: グループ鍵の定期更新、RADIUS からの強制切断 (CoA)、WPA3-Enterprise の 192 ビットモード、グループ宛て管理フレームの保護 (BIP) は未対応です。EAP-TLS の証明書は利用者名から自動で発行され、失効は RADIUS サーバ側で利用者を無効にして行います。
* ドメインコントローラは 1 台だけで、複製や信頼関係はありません。DNS の安全な動的更新 (GSS-TSIG)、NTLMv1、RC4 の Kerberos には対応しません。実機の Windows PC の参加は Samba などのツールで確かめたもので、本物の Windows では未確認です。仮想の共有フォルダが、参加していないドメインの NTLM の利用者を確かめる通信には、独自の拡張を使います。
* クラウド ID は Entra ID の考え方をまねた別物で、本物の Microsoft のサービスには接続しません。署名は ES256 です (本物は RS256)。エラー番号は本物に合わせていますが、リスク検出、パスキー、パスワードの書き戻し、管理用の画面や Graph API の大部分はありません。機器の登録とログインの引き継ぎ (PRT) は簡略化した独自の形式です。
* SAML の応答は、このツールのサイトが読める形だけに対応しています。ほかの製品の IdP の応答を読むことは想定していません。
* 仮想のブラウザは、文字・リンク・フォームを表示するもので、画像や JavaScript は動きません。Cookie はホストごとに保存し、Domain 属性は無視します。
* SWG の分類は代表的なサイト名と、ホスト名に含まれる語だけで決めます。マルウェアの検査は目印を見つけるだけで、圧縮ファイルの中は見ません。3 MB を超える応答は検査せずに通します。サインインした利用者は PC の IP アドレスで見分けます。
* マルチキャストの中継は、つながったネットワークの間だけです (PIM はありません)。IPv4 だけが対象です。
* JSON には設定のほか、メールボックス、DHCP の貸し出し、印刷待ち、集めたログも保存します。通信中の接続、ARP や MAC アドレスの表、パケット一覧は保存しません。
* コントローラと AP の通信は CAPWAP と同じポートを使う独自の形式で、暗号化 (DTLS) していません。802.11r で AP どうしが鍵を渡すメッセージも独自の形式です (規格でもメーカーごとに異なる部分です)。
* Web ログインが転送するのは HTTP だけです。ログイン前の HTTPS はつながりません。
* 無線の「データ」は暗号化されたまま記録されるため、パケット一覧では中身が見えません。中身は端末の `tcpdump` か、AP より先の有線側で確認します。
* 経路全体のシミュレーションはトンネルの出口まで進みますが、外側のパケットが途中の機器を通れるかは調べません。
* `127.0.0.1` の TCP / UDP ポートで機器自身が待ち受けておらず、外部への経路がある場合は、これまでどおり実 PC のループバックへつながります。このとき `lo` は通りません。
* シミュレーションは ARP / NDP を省き、機器は解決できるものとして判定します。実際のネットワークへ出たあとの応答は判定できません。
* 外部接続は IPv4 の TCP / UDP に対応しています。ICMP の ping や traceroute は仮想ネットワーク内の観察に使います。

## ライセンス

yy-network は **GNU General Public License v3.0 only** で提供します。ライセンス本文は [LICENSE](LICENSE) にあります。GitHub Actions の Windows・Web・Android の成果物には、それぞれ同じコミットのソースアーカイブおよびライセンス本文を同梱します。アプリの「表示 → このアプリについて・ライセンス」でも、版・ライセンス・ソースの入手先を確認できます。
