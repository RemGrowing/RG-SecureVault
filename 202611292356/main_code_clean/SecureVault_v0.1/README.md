# SecureVault v0.1

Rust製のローカルファイル暗号化ソフトウェアの開発基盤です。GUI/CLI共通Core、暗号方式の識別、コンテナヘッダーの初期定義、アーカイブ/Vault/VFS/OSアダプターの境界を用意しています。

> **重要：v0.1は開発用スケルトンです。まだファイル暗号化・復号を行いません。**
> `encrypt` / `decrypt` は意図的に未実装であり、機密データを投入しないでください。
> 4層カスケードは暗号学的レビュー前の実験対象です。暗号を単純に重ねても安全性が自動的に高まるわけではありません。

## v0.1で実装したもの

- Cargo Workspaceと複数crateの分割
- 暗号スイート識別子（BASE-1 / CASCADE4-EXP-1）
- `.svlt` ヘッダーの固定バイナリレイアウトとパーサー
- ヘッダー入力の基本的な検証
- 共通Core APIの初期形
- CLI: `version`、`info`、`inspect`
- アーカイブ/Vault/VFS/Platformのモジュール境界
- 単体テスト

## 未実装

- 実際の暗号化・復号
- Argon2id / HKDFによる鍵導出
- 認証タグ・チャンク暗号化
- アーカイブの圧縮・展開
- 固定/可変容量ストレージ
- 仮想ドライブのマウント
- Tauri GUI
- クラッシュリカバリーとジャーナル

## 必要環境

- Rust stable（`rustup`経由）
- Cargo
- Windows / Ubuntu / macOS

## ビルドとテスト

```bash
rustup update stable
cargo build --workspace
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```

## CLI

```bash
cargo run -p svlt-cli -- version
cargo run -p svlt-cli -- info
cargo run -p svlt-cli -- inspect path/to/file.svlt
```

`inspect` はヘッダーの構文確認のみです。認証・復号・ファイル完全性を検証しません。

## ヘッダー形式 v1（暫定）

| Offset | Size | Field |
|---:|---:|---|
| 0 | 8 | Magic: `SVLT\r\n\x1a\n` |
| 8 | 2 | Format version (little-endian, 1) |
| 10 | 2 | Header length (little-endian, 64) |
| 12 | 4 | Flags |
| 16 | 2 | Cipher suite ID |
| 18 | 2 | KDF ID |
| 20 | 4 | Reserved (zero) |
| 24 | 16 | Container ID |
| 40 | 16 | Reserved (zero) |
| 56 | 8 | Reserved (zero) |

このレイアウトはv0.1の内部開発用です。v1.0での互換性を保証する公開フォーマットではありません。ヘッダー単独では認証されていないため、信頼できない入力として扱います。将来はヘッダーを認証対象に含めます。

## セキュリティ方針

- 暗号プリミティブを自作しない。
- 認証付き暗号を使用し、認証前の平文を外部へ返さない。
- パスワードや鍵をログに出さない。
- パスワードを直接暗号鍵として使わない。
- ファイル形式・暗号スイートの識別子を明示する。
- 暗号処理実装前に既知テストベクトル、改ざん試験、nonce管理、定時間性、依存監査を行う。

## 次の段階

1. 暗号スイートの安全な構成を決定し、専門レビューを受ける。
2. Argon2idと鍵ラッピングを実装。
3. 認証付きチャンク形式と原子的な出力を実装。
4. アーカイブ機能を実装。
5. CLIを拡張。
6. Tauri GUIを追加。
7. OS別VFSアダプターを実装。
