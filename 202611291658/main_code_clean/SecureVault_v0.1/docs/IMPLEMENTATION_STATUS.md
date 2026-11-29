# SecureVault v0.1 実装状況

## 完了
- [x] Cargo Workspace
- [x] crate境界の初期化
- [x] 暗号スイートID
- [x] `.svlt` 固定ヘッダーのencode/parse
- [x] ヘッダーの基本テスト
- [x] CLI version/info/inspect
- [x] 暗号化未実装時にfail-closedとするスタブ
- [x] 仮想ドライブ・アーカイブのAPI境界

## 未完了
- [ ] GUI (Tauri 2)
- [ ] Argon2id / HKDF
- [ ] AEAD暗号化
- [ ] 4層カスケードの独立レビュー
- [ ] 認証付きコンテナレコード
- [ ] アーカイブ作成・展開
- [ ] 固定/可変容量Vault
- [ ] VFSマウント
- [ ] ジャーナル・クラッシュリカバリー
- [ ] OS別統合テスト

## v0.1完了判定
Rust stable環境で以下が成功すること。

```bash
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --workspace
```

この生成環境にはRust toolchainが存在しないため、ここではコンパイル成功を確認していない。実機で上記を実行し、エラーがあればログを保存して修正する。
