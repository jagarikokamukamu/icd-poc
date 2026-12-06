# 4層自動検証パイプライン

本PoCでは、単体テストから実パケット解析・ファジングまでをCTestに統合し、コンテナ内で一括実行できる構成としています。

## 検証レイヤの全体構成

```mermaid
flowchart TD
    L4["Layer 4: 実ソケット結合・Fault Injection・Wireshark Dissector 検証\n(test_posix_comm / test_fault_inject / verify_dissector)"]
    L3["Layer 3: メモリ安全性 & 構造的ファジング検証\n(ASan + UBSan + Clang LibFuzzer: fuzz_codec / fuzz_framer)"]
    L2["Layer 2: Sans-I/O 決定論的プロトコル検証\n(test_sans_io: 仮想時刻・1Byte分割・再同期・UDPラップアラウンド)"]
    L1["Layer 1: Codec境界値 & クロス言語対称性検証\n(test_codec / test_cross_lang / test_python_icd_gen)"]

    L1 --> L2 --> L3 --> L4
```

## 各検証レイヤの目的と検出対象

### Layer 1: Codec単体テスト & クロス言語対称性検証

自動生成されたシリアライザに対して同一のジェネレータから生成されたエンコーダとデコーダだけで往復テストを行うと、**対称性バグ（Symmetry Bug）** を見逃します。たとえば「仕様上はLittle-Endianであるべきフィールドを、ジェネレータのバグで送受ともにBig-Endianで出力していた」場合、C++単体の往復テストはパスしてしまいます。

- `test_codec`: 値域境界、ビットフィールド操作、上限付き可変長配列（0件・8件・上限超過）、CRC破損、ペイロード長不一致などの異常系を検証します。
- `test_cross_lang`: C++テンプレートとコードを共有しない独立したPython参照実装（`tools/icd_gen/src/icd_gen/ref_codec.py`）が出力したゴールデンバイナリをC++でデコード・再エンコードして1バイト単位の一致を確認し、逆方向（C++出力 → Python検証）も確認します。

### Layer 2: Sans-I/O 決定論的プロトコル検証

`test_sans_io` ではソケットやスレッド、実時間待機を一切使用せずに以下を検証します。

- ゴミバイト・偽Sync（`0xAA55` + 不正バージョン）・CRC破損フレームを含むバイト列を **1バイトずつ** `StreamFramer` に投入し、欠落なく有効フレームのみが抽出されること。
- 論理時刻 `TimestampMs` を進めるだけで、`300ms` 後のコマンドACKタイムアウトや `600ms` 後のHeartbeat途絶による `Fault` 遷移がミリ秒の誤差なく再現されること。
- UDP `uint16_t` シーケンス番号の `65534 -> 65535 -> 0` 境界跨ぎや、欠損・重複・順序逆転カウンタが正確に動作すること。

### Layer 3: Sanitizer + Clang LibFuzzer 検証

全テストを `-fsanitize=address,undefined`（ASan + UBSan）有効で実行し、バッファオーバーリード、符号付き整数オーバーフロー、未定義シフト、アライメント違反がないことを確認します。さらに `fuzzer` プリセットでは以下の2ターゲットを実行します。

- `fuzz_codec`: ランダム変異バイト列を `decode_any_frame` に与え、受理された任意のフレームに対して「再エンコード → 再デコードした結果が元の構造体およびバイト長と必ず一致する（Roundtrip Invariant）」ことを検証します。
- `fuzz_framer`: ランダムなチャンク長で `StreamFramer` に連続投入し、無限ループ（再同期ストール）やメモリ破壊が発生しないことを検証します。

### Layer 4: POSIX結合・Fault Injection・Wireshark Dissector 検証

- **非特権決定論的 Fault Injection (`test_fault_inject`)**: `CAP_NET_ADMIN` を持たない標準コンテナやCI上でも100%同一の障害パターンを再現するため、固定乱数シードで動作する `DeterministicFaultProxy` をControllerとDeviceの間に配置します。TCPの1〜4バイト細分化・フレーム前ノイズ混入、およびUDPのドロップ・重複・順序逆転・CRC破損を同時に発生させ、自動再同期と `comm_degraded` ビット通知、通信継続を確認します。
- **実パケット Lua Dissector 自動検証 (`verify_dissector`)**: `test_posix_comm` の実行中に `PcapWriter` で出力した `.pcap` ファイル（TCPセグメント分割ケースを含む）を、`tshark -X lua_script:generated/wireshark/device_protocol.lua -T json` に読み込ませます。自動生成されたDissectorがTCP再構成（`desegment_len`）、CRC検証、Little-Endian負数値を含めて全電文を正しくデコードできることを自動検証します。
- **OSカーネル `tc netem` 補助スクリプト (`scripts/netem_fault_test.sh`)**: `CAP_NET_ADMIN` / `CAP_NET_RAW` が付与された実機・特権コンテナ環境向けに、Linuxカーネルの `tc qdisc netem` と `tcpdump` を用いた検証手順も併設しています。
