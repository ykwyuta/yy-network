# 画面、保存、診断、テスト

[開発者ガイド](README.md)

## GUI とエンジンの境界

| ソース | 担当範囲 |
| --- | --- |
| [`main.rs`](../../crates/yy-network/src/main.rs)、[`app.rs`](../../crates/yy-network/src/app.rs) | 起動、共有状態、シミュレーションスレッド、トポロジ選択・保存、外部接続の切替 |
| [`canvas.rs`](../../crates/yy-network/src/canvas.rs) | 機器・リンクの描画、配置やドラッグ、選択、フレームのアニメーション |
| [`inspector.rs`](../../crates/yy-network/src/inspector.rs) | 機器やリンクの設定編集、状態テーブル、機器操作。機器の可変借用が終わってから `Pending` の操作をネットワークに適用する |
| [`terminal.rs`](../../crates/yy-network/src/terminal.rs)、[`route_view.rs`](../../crates/yy-network/src/route_view.rs) | 仮想端末の入出力、直近のコマンドに対応する経路の表示 |
| [`trace_view.rs`](../../crates/yy-network/src/trace_view.rs)、[`lab.rs`](../../crates/yy-network/src/lab.rs) | パケットの一覧・詳細、ログ、演習、スナップショット、実ソケットの診断 |

GUI は共有ロックの中で設定を読み書きし、シミュレーションスレッドは実時間の経過、速度設定、停止状態から進行先の仮想時刻を決めます。`advance_slice` に実時間の予算を渡すことで、トポロジが混雑しても GUI に処理を返せるようにしています。エンジン単独のテストでは、GUI を起動せず `advance_to` で任意の仮想時刻まで進めます。実ソケットを使うテストは、OS 側の処理が進む時間も考慮します。

## トポロジ JSON と実行時状態

[`Network::to_json` と `Network::from_json`](../../crates/netsim-core/src/network.rs) が保存・読込みの入口です。トポロジ JSON に機器、リンク、IP、ルート、プロトコル、サービスなどの設定を保存します。読込み時の `rebuild` はポートとリンクの参照や ID の整合を取り直します。実行時の `NetRuntime` は保存対象から除外されます。

`reset_runtime` は、構成を保ったままキャッシュ、イベント、接続、トレースなどの実行時状態を初期化します。新しい設定項目を加えるときは、既存の JSON を読み込む際に妥当な初期値になるかを確認します。構成変更で旧ソケットを閉じる処理と、JSON に設定を保存する処理はそれぞれ検証します。

[サンプル](../../crates/netsim-core/src/presets.rs) は Rust から機器、インターフェース、ケーブルを組み立てます。[演習](../../crates/netsim-core/src/exercises.rs) は壊れた初期状態と採点条件を用意します。学習用のスナップショットは [`lab.rs`](../../crates/yy-network/src/lab.rs) が扱い、構成や状態、端末の結果を比較できます。

## 観測データの読み方

- **パケットトレース**は、フレームの送受信ポート、リンク、送信開始と到着の仮想時刻、状態、原因フレームを `TraceRecord` に記録します。`Ctx` からのログと合わせると、フレームの内容と機器の判断を追えます。
- **通信経路表示**は、直近の端末コマンドに対応するトレース範囲から要求と応答をたどります。記録の組み立ては [`observability.rs`](../../crates/netsim-core/src/observability.rs) にあります。
- **pcap** は [`pcap.rs`](../../crates/netsim-core/src/pcap.rs) で仮想リンクのフレームを出力します。外側の実ソケットのパケットを調べる場合はホスト OS 側のキャプチャが必要です。
- **外部診断**は実宛先、方向、プロトコル、状態、バイト数を保持します。実 OS で接続が成功していても応答が仮想端末に届かない場合は、同じ時刻帯のトレースとルーティング・NAT・ACL のログを確認します。

## ビルドとテスト

GUI のビルド要件は [リポジトリの README](../../README.md#ビルド) を参照してください。ワークスペースのルートから実行します。

```powershell
cargo build --workspace --locked
cargo test --workspace --locked
cargo test -p netsim-core --locked --test scenarios private_endpoint
```

[`tests/scenarios.rs`](../../crates/netsim-core/tests/scenarios.rs) は小規模なトポロジやサンプルを動かして、疎通、経路、フレーム、ログを比較します。MAC 学習や VLAN、動的ルーティングの回復、DNS、HTTPS、外部 TCP・UDP、トポロジ JSON の再読込みを確認できます。GUI 側にはキャンバス操作、トレース絞り込み、診断画面やスナップショットのテストがあります。変更した操作をどのエントリポイントから呼ぶか、仮想時間だけで再現できるか、実ソケットが必要かでテスト先を選びます。
