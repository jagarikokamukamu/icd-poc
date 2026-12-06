# ICD駆動設計と Zero-Allocation Codec

## 1. バイナリ通信における典型的なアンチパターンと対策

C/C++でバイナリプロトコルを実装する際、以下の手法は移植性・安全性・保守性の欠陥を引き起こします。

| アンチパターン | 発生する問題 | 本PoCでの対策 |
| :--- | :--- | :--- |
| `#pragma pack` 構造体へのポインタキャスト (`reinterpret_cast`) | 未アライメントメモリアクセスによる未定義動作（UBSan違反 / ARM等でのFault）、ホストCPUエンディアン依存、パディング計算ミス | `ByteReader` / `ByteWriter` を介した1バイト単位のシフト演算による明示的シリアライズを自動生成 |
| C言語ビットフィールド (`uint8_t flag : 3;`) | ビット配置順序（LSB先頭かMSB先頭か）や境界跨ぎの挙動がコンパイラ・ABI規定依存であり、ワイヤー互換性が保証されない | ICD上で `bit_offset` と `bit_width` を数値定義し、シフトとマスク演算を行う型安全なアクセサメソッドを生成 |
| コード・仕様書・Dissectorの個別手書き管理 | 仕様変更時にドキュメントと実装、または解析ツールの定義が乖離する | 単一の `icd/device_protocol.yaml` からC++ヘッダ・仕様書・Lua DissectorをCMakeビルド時に一括生成 |
| 通信パスでの例外送出とヒープ確保 | 不正パケット受信時の例外巻き戻しコストや、長期稼働時のヒープ断片化・メモリ枯渇 | `-fno-exceptions -fno-rtti` を強制し、`Result<T, ErrorCode>` と固定長 `std::array` / `std::span` のみで処理 |

## 2. スキーマレベルでの静的検証

`tools/icd_gen/src/icd_gen/schema.py` では、コード生成前にPydanticモデルで以下の不変条件を検証します。

1. **ビットフィールド重複・幅超過の検出**: 各ビットメンバーが基底整数型（`uint8` / `uint16` / `uint32`）のビット幅を超えず、かつビット位置が重複しないこと。
2. **値域制約と型の整合性**: `min` / `max` がプリミティブ型の表現可能範囲内に収まり、`min <= max` を満たすこと。
3. **最大フレーム長の上限保証**: 上限付き可変長配列（`max_length`）が最大要素数になった場合でも、ペイロード合計サイズが `protocol.max_payload_size` を超えないこと。

## 3. Zero-Allocation の上限付き可変長配列

動的メモリ確保（`std::vector`）を使用せずに可変長データを扱うため、ICDの `type: array` はC++上で「有効要素数カウンタ」と「最大長固定配列」の組に変換されます。

- **構造体表現**: `uint8_t params_count` + `std::array<ParamEntry, 8> params`
- **ワイヤー表現**: 先頭1バイトに `params_count` を出力し、後続には有効な `0 .. params_count - 1` 要素のみをシリアライズします（未使用スロットはワイヤー上に送信されません）。
- **比較演算**: 自動生成される `operator==` は `params_count` の一致を確認した上で有効範囲 `0 .. params_count - 1` のみを比較します。
- **フレーム長整合性検証**: デコード完了時に `ByteReader::empty()` を確認し、ヘッダの `payload_len` と `params_count` から定まる実バイト数に過不足があれば `ErrorCode::PayloadLengthMismatch` を返します。

## 4. ビットフィールドのハイブリッド定義（インライン定義 ＋ 共通参照）

単一メッセージ固有のフラグ群をトップレベル型として切り出すと、スキーマ定義と仕様書の双方で視線の往復（スクロール）が発生します。本PoCのICDスキーマは以下のハイブリッド構成を採用しています。

- **メッセージ内インライン定義 (`type: bitfield`)**: 単一電文内でのみ使用するビットフィールドは、メッセージの `fields` 内に `underlying_type` と `bits` を直接記述します。C++コード生成時はフィールド名（例: `status_flags`）から型名が自動導出され、メッセージ内のネスト構造体（`SensorTelemetry::StatusFlags`）として型安全に出力されます。また仕様書生成時は該当メッセージの直下にビットレジスタ図（MSB..LSB）と詳細表がインライン展開されます。
- **トップレベル共通定義 (`bitfields:`)**: 複数電文で同一レイアウトを共有する場合のみトップレベルに定義し、型名参照で利用します。

## 5. ワイヤー上のパケットレイアウト例 (`SensorTelemetry`)

以下は、Big-Endian標準フィールド・インライン定義ビットフィールド（`SensorTelemetry::StatusFlags`）・レガシー互換Little-Endianフィールド（`temperature_cdeg`）が混在する `SensorTelemetry` 電文（全28 Byte = 224 bit）のワイヤーレイアウトです。

```mermaid
---
title: "SensorTelemetry Frame (msg_id=0x20, UDP, 28 Bytes)"
---
packet-beta
0-15: "sync = 0xAA55 (2B BE)"
16-23: "version = 1 (1B)"
24-31: "msg_id = 0x20 (1B)"
32-47: "seq_num (uint16 BE)"
48-63: "payload_len = 18 (uint16 BE)"
64-127: "timestamp_us (uint64 BE)"
128-135: "status_flags (bitfield:uint8)"
136-143: "mode (DeviceMode)"
144-159: "temperature_cdeg (int16 LE)"
160-191: "position_mm (int32 BE)"
192-207: "voltage_mv (uint16 BE)"
208-223: "crc16 (CRC-16-CCITT BE)"
```

