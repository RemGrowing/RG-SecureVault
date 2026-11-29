# SecureVault v0.2.1 実装状況

## v0.2.1での修正
- [x] `svlt-core` の一時ファイル可変借用エラーを修正
- [x] 暗号化・復号ストリーム呼び出しで可変参照を再借用
- [x] platform-specificなRust toolchain pinを削除

## 実装済み
- [x] Rust Cargo Workspace / crate分割を維持
- [x] `.svlt` format version 2 / 128-byte header
- [x] AES-256-GCM
- [x] Argon2id v1.3（固定パラメータ）
- [x] HKDF-SHA-256によるデータ鍵導出
- [x] OS CSPRNGによるsalt / container ID / nonce prefix生成
- [x] AEAD認証付きチャンクストリーミング
- [x] 認証済み終端レコード
- [x] 誤パスワード・改ざん・切り詰め・末尾データ検出
- [x] 一時ファイルへの復号と成功後の非上書き公開
- [x] CLI encrypt / decrypt / inspect / info / version
- [x] crypto / format / coreのユニットテスト

## 未実装
- [ ] 第三者による暗号設計レビュー
- [ ] 依存crate監査・SBOM・再現可能ビルド
- [ ] 大容量ファイル・ディスクフル・クラッシュ試験
- [ ] Linux/macOS実機ビルド・テスト
- [ ] v0.1 format version 1からの移行
- [ ] 複数ファイルアーカイブ
- [ ] GUI (Tauri 2)
- [ ] 固定/動的容量Vault
- [ ] VFS / 仮想ドライブマウント
- [ ] ジャーナル・クラッシュリカバリー
- [ ] Serpent / Twofish / Camelliaの評価・実装

## 完了判定

Windows PowerShellでプロジェクトルートから実行（MSVC hostであることを確認）:

```powershell
cargo check --workspace --all-targets
cargo test --workspace --all-targets
cargo test --workspace --doc
cargo build --workspace --release
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```

この生成環境にはRust toolchainがないため、コンパイル・テスト成功をここでは確認していません。実機で上記を実行し、ログを保存してください。
