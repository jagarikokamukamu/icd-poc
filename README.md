# icd-poc: C++20 TCP/UDP バイナリ通信 設計〜テスト一貫化 PoC

YAML形式のICD（インターフェース制御文書）を単一情報源とし、C++20シリアライザ・仕様書・Wireshark Lua Dissectorの自動生成から、Sans-I/Oプロトコル実装、Linux POSIX（`socket` / `epoll` / `timerfd`）トランスポート実装、4層自動検証（CTest）、およびZensicalによるドキュメントサイト構築までを一貫して行うPoCです。

## 主な構成

- `icd/device_protocol.yaml`: プロトコル・列挙型・ビットフィールド・構造体・TCP/UDP電文の単一定義ファイル
- `tools/icd_gen/`: Pydantic v2 スキーマ検証、Jinja2 マルチ成果物ジェネレータ、およびクロス言語検証用の独立Python参照実装
- `include/icd_poc/core/`: `-fno-exceptions` 対応 `Result<T, E>`、`std::span` ベースの `ByteReader` / `ByteWriter`、`constexpr` CRC-16-CCITT
- `include/icd_poc/protocol/`, `src/protocol/`: 動的メモリ確保ゼロの Sans-I/O プロトコル層（`StreamFramer`、`TelemetryTracker`、`DeviceEngine`、`ControllerEngine`）
- `include/icd_poc/transport/`, `src/transport/`: `UniqueFd`、ノンブロッキングTCP/UDPソケット、`epoll` + `timerfd` 単一スレッドイベントループ
- `tests/`: 単体テスト、クロス言語対称性テスト、POSIX結合テスト、決定論的 `FaultProxy` テスト、`tshark` Dissector検証、Clang LibFuzzer ターゲット
- `docs/`, `zensical.toml`: Zensical による設計・テスト解説および自動生成ICD仕様書サイト

## 実行手順（Podman / Docker）

### 1. 開発コンテナのビルド

```bash
podman build -t icd-poc-dev -f .devcontainer/Dockerfile .
```

### 2. ビルドとCTest一括実行（ASan + UBSan 有効）

C++コード・Markdown仕様書・Wireshark Lua Dissectorの自動生成、全C++/Pythonテスト、`tshark` によるPCAP検証、および `zensical build` によるドキュメントサイト生成検証が一括で実行されます。

```bash
podman run --rm -v .:/workspace -w /workspace icd-poc-dev bash -c "
  cmake --preset asan-ubsan &&
  cmake --build --preset asan-ubsan &&
  ctest --preset asan-ubsan --output-on-failure
"
```

### 3. Clang LibFuzzer によるファジング実行

```bash
podman run --rm -v .:/workspace -w /workspace icd-poc-dev bash -c "
  cmake --preset fuzzer &&
  cmake --build --preset fuzzer &&
  ctest --preset fuzzer --output-on-failure
"
```

### 4. Zensical ドキュメントサイトのローカル起動

```bash
podman run --rm -p 8000:8000 -v .:/workspace -w /workspace icd-poc-dev \
  uv run --no-sync zensical serve --dev-addr 0.0.0.0:8000
```

ブラウザで `http://localhost:8000` を開くと、設計・テスト解説および自動生成されたICD通信仕様書を閲覧できます。
