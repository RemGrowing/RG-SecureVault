# SecureVault v0.2.1

Rust製のクロスプラットフォーム・ファイル暗号化ソフトウェアの開発版です。v0.2では、単一ファイルを `.svlt` コンテナへ暗号化し、認証検証後に復号するCLI機能を実装しました。

> **重要：v0.2は開発・評価版です。機密性が極めて高いデータの唯一の保管手段として使用しないでください。**
> 暗号化機能は実装されていますが、第三者による暗号設計レビュー、依存ライブラリ監査、複数OSでの検証は未完了です。重要データは必ず別途バックアップしてください。

## v0.2.1の修正とv0.2の実装内容

- AES-256-GCMによる認証付き暗号化
- Argon2idによるパスワードベース鍵導出
- HKDF-SHA-256による用途別データ鍵導出
- OSの暗号学的乱数源を使用したsalt、container ID、nonce prefixの生成
- 1 MiB単位のチャンク暗号化（設定可能範囲：4 KiB～4 MiB）
- ヘッダー・チャンク番号・チャンク長をAEADのAADとして認証
- 空ファイルに対応する認証済み終端レコード
- 復号時の認証失敗、切り詰め、余分な末尾データの検出
- 一時ファイルへのステージングと、成功後の非上書き出力
- CLIでの暗号化、復号、ヘッダー情報表示
- 暗号化、復号、改ざん、誤パスワード、複数チャンク、空ファイルのテスト

## 暗号仕様

| 項目 | v0.2 |
|---|---|
| AEAD | AES-256-GCM |
| KDF | Argon2id v1.3 |
| Argon2id parameters | memory=65536 KiB, iterations=3, parallelism=1 |
| Key separation | HKDF-SHA-256 |
| Salt | 16 bytes / container |
| Nonce | 8-byte random prefix + 32-bit record counter |
| GCM authentication tag | 16 bytes |
| Default chunk size | 1 MiB |
| Container format | `.svlt`, format version 2 |

v0.2ではArgon2idパラメータを固定しています。これは未認証ヘッダーを読み込んだ段階で、攻撃者が極端なKDFコストを要求することを防ぐためです。将来パラメータを変更する場合は、フォーマットプロファイルのバージョン管理が必要です。

各チャンクのAADにはコンテナヘッダー全体、レコードカウンター、平文長を含めます。復号はチャンクごとの認証に成功した後にのみ、そのチャンクの平文をステージング先へ書き込みます。最終レコードの認証とEOF確認まで成功しなければ、出力ファイルを公開しません。

## ビルド環境

- Rust stable（rustup）
- Cargo
- Windows / Ubuntu Linux / macOS（各OSでの実機検証は別途必要）

初回ビルド時はCargoが依存crateを取得するため、ネットワーク接続が必要です。

```powershell
rustup update stable
cargo check --workspace --all-targets
cargo test --workspace --all-targets
cargo test --workspace --doc
cargo build --workspace --release
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```

## CLIの使い方

プロジェクトルートで実行します。

```powershell
# バージョン
cargo run -p svlt-cli -- version

# 実装機能
cargo run -p svlt-cli -- info

# ファイル暗号化（パスワードは対話入力。コマンド引数に書かない）
cargo run -p svlt-cli -- encrypt .\private.txt .\private.svlt

# ファイル復号
cargo run -p svlt-cli -- decrypt .\private.svlt .\private-restored.txt

# ヘッダー表示（認証は行わない）
cargo run -p svlt-cli -- inspect .\private.svlt
```

出力先が既に存在する場合、SecureVaultは上書きせずにエラーにします。暗号化・復号先には新しいファイル名を指定してください。

## コンテナ形式 v2

128-byte header:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 8 | Magic: `SVLT\r\n\x1a\n` |
| 8 | 2 | Format version (little-endian, 2) |
| 10 | 2 | Header length (128) |
| 12 | 4 | Flags |
| 16 | 2 | Cipher suite ID (AES-256-GCM = 1) |
| 18 | 2 | KDF ID (Argon2id = 1) |
| 20 | 4 | Argon2id memory KiB |
| 24 | 4 | Argon2id iterations |
| 28 | 4 | Argon2id parallelism |
| 32 | 4 | Chunk size |
| 36 | 4 | Reserved (zero) |
| 40 | 16 | Container ID |
| 56 | 16 | Argon2id salt |
| 72 | 8 | Nonce prefix |
| 80 | 48 | Reserved (zero) |

Header後続の各レコードは `u32 little-endian plaintext_length` とAES-GCM ciphertext+tagです。`plaintext_length=0` のレコードは、終端を示す空平文の認証済みレコードです。各レコードのnonceは `nonce_prefix || counter_be` です。counterは0から始まり、レコードごとに増加します。

このフォーマットはv0.2開発版です。v0.1の64-byte format version 1とは互換性がありません。v1コンテナの移行機能はありません。

## セキュリティ上の制約と未実装事項

- 暗号化対象は単一ファイルです。複数ファイルをまとめるアーカイブ機能は未実装です。
- 仮想ドライブ/Vault、固定容量・動的容量ストレージ、VFSマウントは未実装です。
- Tauri 2 GUIは未実装です。
- Serpent、Twofish、Camelliaおよび4層カスケードは無効です。
- ファイル名・ファイルサイズ・タイムスタンプなど、コンテナ外のメタデータは秘匿しません。
- 元ファイルの安全な消去は行いません。
- OSのスワップ、クラッシュダンプ、メモリフォレンジックへの対策は実装していません。
- パスワード強度は利用者の責任です。長く推測困難なパスフレーズを使用してください。
- ヘッダー単独の `inspect` は構文情報を表示するだけで、パスワード検証や完全性検証を行いません。
- 暗号ライブラリ・依存関係の監査および独立した暗号設計レビューは未完了です。

## 次の開発段階

1. v0.2のWindows実機ビルド・テストとCLIの動作確認
2. 異常終了・ディスクフル・大容量ファイル・境界値の試験
3. 依存crateのバージョン固定と監査、SBOM生成
4. 暗号形式とnonce/レコード設計の独立レビュー
5. アーカイブ形式・複数ファイル暗号化
6. GUI
7. 仮想ドライブ/VFSとOS別マウントバックエンド


## Toolchain note (Windows)

This workspace does not pin a platform-specific Rust host. On Windows, use the MSVC toolchain:

```powershell
rustup default stable-x86_64-pc-windows-msvc
rustc -vV
```

Confirm that `host` is `x86_64-pc-windows-msvc` before building. If this project previously had a `rust-toolchain.toml` selecting generic `stable`, that file is intentionally absent in this release so it cannot override the selected host toolchain.
