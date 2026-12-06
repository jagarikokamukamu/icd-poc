# Sans-I/O 分離と Linux POSIX トランスポート層

## 1. Sans-I/O アーキテクチャの責務境界

ソケットAPI（`recv` / `send`）やシステム時計（`clock_gettime`）をプロトコル処理クラス内部で直接呼び出すと、単体テストで実時間の `sleep` 待機やポート確保が必要になり、実行速度の低下やタイミング依存のテスト不安定化（Flaky Test）を招きます。

本PoCでは通信スタックを以下の2層に分離しています。

```mermaid
sequenceDiagram
    participant OS as Linux Kernel (epoll / timerfd / socket)
    participant TP as Layer 3: NodeEndpoint (POSIX Transport)
    participant CORE as Layer 2: Engine (Sans-I/O Core)

    OS->>TP: epoll_wait (TCP EPOLLIN)
    TP->>OS: recv() -> byte span
    TP->>CORE: on_tcp_bytes(bytes, now_ms)
    CORE->>CORE: StreamFramer 切り出し & 状態遷移 & ACK生成
    TP->>CORE: peek_tcp_tx() / next_deadline(now_ms)
    TP->>OS: send(..., MSG_NOSIGNAL)
    TP->>OS: timerfd_settime(next_deadline)
```

- **Sans-I/O コア層 (`include/icd_poc/protocol/`)**: OSヘッダを一切インクルードせず、標準C++20のみで記述されます。入力は「受信バイト列 (`std::span<const uint8_t>`)」と「論理時刻 (`TimestampMs`)」のみであり、出力は「固定長送信キュー (`FixedFrameQueue`)」と「次回タイマー期限 (`next_deadline()`)」のみです。
- **POSIX トランスポート層 (`include/icd_poc/transport/`)**: ファイルディスクリプタの寿命管理とイベント多重化のみを担当し、プロトコル仕様（電文構造や状態遷移ルール）を知りません。

## 2. TCP ストリームフレーミングと再同期 (`StreamFramer`)

TCPはメッセージ境界を保持しないバイトストリームであるため、1回の `recv()` で複数電文が連結される（粘着パケット）場合や、1電文が複数回の `recv()` に分割される場合があります。さらにノイズ混入や途中接続時にはフレーム先頭を見失います。

`StreamFramer` は固定長リングバッファ（4096 Byte）上で以下の手順を繰り返します。

1. バッファ残量が2バイト未満なら `ErrorCode::NeedMoreData` を返して待機する。
2. 先頭2バイトが同期ワード `0xAA55` でなければ、**1バイトだけ破棄**して `resync_bytes_dropped` をインクリメントし、再探索する。
3. 8バイトのヘッダを仮読みし、バージョン不一致・未知の `msg_id`・`max_payload_size` 超過のいずれかであれば、ゴミデータ中に偶然現れた偽同期（False Sync）と判定して先頭1バイトを破棄し再探索する。
4. `8 + payload_len + 2` バイトが揃った時点で CRC-16-CCITT を計算する。CRC不一致時も破損ペイロード内に次フレームの `0xAA55` が含まれる可能性を考慮し、先頭1バイトを破棄して再同期する。
5. CRCが一致した後にペイロードの値域・Enum検証エラーが発生した場合は、フレーム境界自体は正当であるためフレーム長全体（`total_len`）を破棄して次フレームへ進む。

## 3. UDP シーケンス番号追跡 (`TelemetryTracker`)

UDPテレメトリでは再送を行わず最新値を優先するため、16bit `seq_num` の差分を RFC 1982 に準拠した符号付き16bitキャストで評価します。

```cpp
const auto delta = static_cast<int16_t>(static_cast<uint16_t>(seq - last_seq_));
```

- `delta == 0`: 重複パケットとして破棄し、`duplicate_packets` を加算する。
- `delta < 0`: 順序逆転（遅延到着した古いパケット）として破棄し、`out_of_order_packets` を加算する。
- `delta > 0`: 正常受理して最新値を更新する。`delta > 1` の場合は `delta - 1` 個のパケット欠損として `sequence_gaps` に加算する。`65535 -> 0` のラップアラウンド時も `delta == +1` として連続判定される。

## 4. Linux POSIX 層の実装上の要点

- **RAII FD管理 (`UniqueFd`)**: 例外を使わないエラーリターン時にもファイルディスクリプタリークを防ぐため、全ソケット・`epoll`・`timerfd` をムーブ専用の `UniqueFd` で保持します。
- **`SIGPIPE` 抑止**: 切断済みTCPソケットへの送信でプロセスがシグナル終了しないよう、`::send` / `::sendto` には常時 `MSG_NOSIGNAL` を指定します。
- **Partial Write 対応**: ノンブロッキングTCPでカーネル送信バッファが飽和して一部バイトのみ送信された場合に備え、`TcpConnection` 内のリングバッファに残余バイトを保持し、`EPOLLOUT` 発火時に `flush_tx()` で続きを送信します。
- **`timerfd` の即時発火トラップ回避**: `timerfd_settime` は `it_value` の秒・ナノ秒の両方に `0` を渡すと「タイマー解除（Disarm）」として振る舞います。期限到来済み（`wait_ms == 0`）のタイマーを設定する際は `tv_nsec = 1`（1ナノ秒）を設定して確実に `epoll_wait` を起床させます。
