# SecureVault GUI v6.0.0

Tauri 2 + React + TypeScript development interface for the Format-v3 Archive and encrypted Vault Core APIs.

## Build requirements

Install a supported Rust stable toolchain, Node.js LTS, and Tauri 2 platform prerequisites for the target OS.

```powershell
cd apps/gui
npm install
npm run build
npm run tauri dev
```

Production bundle:

```powershell
npm run tauri build
```

## Current GUI scope

- Archive create/list/verify/extract and single-file extraction.
- Native file/folder open and destination selection dialogs.
- Vault create/status/list/put/get, file/directory CRUD, rename, capacity management, optimize, and password change.
- Basic Format-v3 Key Slot listing, addition and removal.
- Passwords are passed only to the local Tauri Rust backend and wrapped in zeroizing buffers there; they still exist in UI process memory while entered.

## Limitations

- No native OS mount/unmount command is included. The GUI operates on the encrypted Vault Core API, not a drive visible to the OS file manager.
- Key Slot UI is basic; it does not yet expose KDF profile selection or a complete password/security policy screen.
- Progress/cancel UX, complete Settings/Security views, accessibility review, installer/signing, and full UI validation remain incomplete.
- Development build only; no independent audit or release validation.
