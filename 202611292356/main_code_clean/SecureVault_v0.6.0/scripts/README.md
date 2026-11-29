# SecureVault scripts

## Canonical final test runner

Run only after the implementation scope is frozen:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\scripts\test_all.ps1
```

The runner executes the workspace formatting, check, tests, Clippy, release build, CLI smoke checks, GUI dependency/build checks, and optional quality tools. It emits one consolidated JSON file:

`test_validation/SecureVault_test_results.json`

Missing Rust/Node/audit/fuzz/platform prerequisites are recorded as `BLOCKED`; failures are recorded as `FAIL`. It does not silently treat unsupported OS mount drivers as passing. Per-command stdout and stderr are embedded in the JSON report; transient files are removed when the run completes.

Historical v0.4.1 validation scripts are preserved under `legacy_v0.4.1/` for history only. They are not part of the current test workflow.
