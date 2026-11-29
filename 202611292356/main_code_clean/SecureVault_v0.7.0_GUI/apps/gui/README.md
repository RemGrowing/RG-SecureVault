# SecureVault GUI v0.7.0

Tauri 2 + React + TypeScript のデスクトップGUIです。既存の Archive / Vault Core APIを使用し、v0.5 Vault移行用のGUIコマンドを追加しています。

## ビルド要件

Rust stable、Node.js LTS、対象OS向け Tauri 2 のビルド依存関係が必要です。

```powershell
cd apps/gui
npm ci
npm run build
npm run tauri dev
```

配布用バンドル:

```powershell
npm run tauri build
```

## GUI機能

- 概要: 機能状態、対応形式、OSマウント・監査状態の明示、直近操作履歴。
- Archive: 作成、一覧、全体検証、フォルダー展開、単一ファイル抽出、圧縮レベル設定。
- Vault Core: 作成、状態取得、全オブジェクト検証、一覧、Put / Get、CRUD、名前変更、最適化、容量変更、パスワード変更。
- v0.5 Vault移行: 旧Vaultの読み取り、新規パスへの移行、移行後の検証結果表示。元Vaultは保持。
- セキュリティ: Format v2/v3、暗号/KDF既定値、Key Slot追加・削除、コンテナ再暗号化、Cascade4および監査状態。
- 設定: Archive圧縮レベル、新規Vaultの容量モード・既定容量。現時点ではアプリ実行中の設定。
- 操作状態: operation ID、状態、開始/終了時刻、対象、結果。進捗を取得できない処理は不定表示にする。

## 明示された制限

- WinFsp / FUSE3 / macFUSE のOSマウントアダプターは未実装です。VaultはOSのドライブとしては表示されません。
- 現在のバックエンドコマンドに協調キャンセルAPIがないため、GUIから実行中処理をキャンセルできません。見せかけの進捗率やキャンセル成功表示は行いません。
- Archive / Vault / Migration の処理進捗率はバックエンドから取得できません。
- Format v3 の既定は AES-256-GCM / Argon2id Standard (64 MiB, 3 iterations, parallelism 1)。Cascade4は無効です。
- GUIのパスワードはフロントエンドの状態メモリに入力中保持されます。永続ストレージや操作履歴には保存しません。Rust側コマンドでは Zeroizing バッファを使用します。
- 独立レビュー、Fuzzing campaign、独立セキュリティ監査、署名付き正式配布は未完了です。開発プレビューとして扱ってください。

## 注意

Vaultへの Put は同名の既存ファイルを置き換えるため、GUIで確認を表示します。Vaultからの Get は既存ファイルを上書きしない方式です。通常削除は物理的なsecure eraseを保証しません。
