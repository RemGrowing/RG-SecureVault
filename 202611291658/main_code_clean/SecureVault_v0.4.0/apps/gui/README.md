# GUI application (planned)

The Tauri 2 + React frontend is intentionally not wired into the Rust workspace in v0.1.
The shared Core API is established first. The GUI will be added after the Core API stabilizes,
so the frontend cannot accidentally implement cryptographic operations itself.
