# SecureVault GUI v0.5.0

Tauri 2 + React + TypeScript desktop interface for the current Archive and Vault Core APIs.

## Build requirements

Install Rust stable (Rust 1.90 or later for the current Tauri dialog plugin), Node.js LTS, and the Tauri 2 platform prerequisites for the target OS.

```powershell
cd apps/gui
npm install
npm run tauri dev
```

Production build:

```powershell
npm run tauri build
```

## Current UI scope

- Encrypted archive create/list/verify/extract, including single-file extraction.
- Native open/save dialogs for archive inputs, containers, and extraction paths.
- Vault create/status/list/put/get, file/directory CRUD, rename, capacity update, and snapshot optimization.
- Passwords are entered in the UI and passed to the local Rust backend; the UI clears only when the user edits/closes the view. Treat the app as a development prototype.

The GUI does not mount a Vault as a native OS drive. The current Vault Core uses a temporary plaintext working tree while open. This GUI must not be used for sensitive production data until the Vault storage engine and OS drivers have been replaced/reviewed.
