# TCP/UDP バイナリ通信 設計〜テスト一貫化 PoC

本プロジェクトは、機器・サブシステム間のバイナリ電文通信において、YAML形式のICD（インターフェース制御文書）を単一情報源（Single Source of Truth）とし、コード生成・通信実装・多層テスト・仕様書サイト生成までを一貫化する構成例です。

## 全体パイプライン

```mermaid
flowchart LR
    YAML["icd/device_protocol.yaml"] --> GEN["icd-gen (Pydantic + Jinja2)"]
    GEN --> HPP["C++20 Zero-Allocation Codec\n(generated/include/icd/messages.hpp)"]
    GEN --> MD["Markdown 通信仕様書\n(docs/generated/icd_spec.md)"]
    GEN --> LUA["Wireshark Lua Dissector\n(generated/wireshark/device_protocol.lua)"]
    HPP --> CORE["Sans-I/O コア層 + Linux POSIX 層"]
    CORE --> CTEST["CTest 自動検証パイプライン"]
    LUA --> CTEST
    MD --> ZENSICAL["Zensical 静的サイト生成"]
```

## 構成要素

| 領域 | 採用技術・実装方式 | 目的 |
| :--- | :--- | :--- |
| 単一情報源 (ICD) | YAML + Pydantic v2 | 電文構造・エンディアン・ビット幅・値域・最大長の静的検証 |
| C++ Codec / コア層 | C++20 (`-fno-exceptions -fno-rtti`) | `Result<T, E>` と固定長バッファ（`std::array` / `std::span`）による動的メモリ確保ゼロ処理 |
| プロトコル状態機械 | Sans-I/O パターン | OSソケットAPIと実時計を分離し、仮想時刻とメモリバッファのみで決定論的テストを実行 |
| OSトランスポート層 | Linux POSIX (`socket` / `epoll` / `timerfd`) | 外部通信ライブラリ非依存のノンブロッキング単一スレッド駆動 |
| 自動検証基盤 | CTest + GoogleTest + Clang LibFuzzer + `tshark` | 単体・異言語対称性・ファジング・障害注入・実パケットDissector検証の自動化 |
| ドキュメント基盤 | Zensical (`uv` 管理) | 自動生成されたICD仕様書と設計・テスト解説の統合ビルド検証 |

## クイックスタート（コンテナ実行）

### 1. 開発コンテナイメージのビルド

```bash
podman build -t icd-poc-dev -f .devcontainer/Dockerfile .
```

### 2. ASan + UBSan 有効ビルドと全自動テスト実行

```bash
podman run --rm -v .:/workspace -w /workspace icd-poc-dev bash -c "
  cmake --preset asan-ubsan &&
  cmake --build --preset asan-ubsan &&
  ctest --preset asan-ubsan --output-on-failure
"
```

### 3. LibFuzzer ファジングテスト実行

```bash
podman run --rm -v .:/workspace -w /workspace icd-poc-dev bash -c "
  cmake --preset fuzzer &&
  cmake --build --preset fuzzer &&
  ctest --preset fuzzer --output-on-failure
"
```

### 4. Zensical ドキュメントサイトのライブプレビュー

```bash
podman run --rm -p 8000:8000 -v .:/workspace -w /workspace icd-poc-dev \
  uv run --no-sync zensical serve --dev-addr 0.0.0.0:8000
```
