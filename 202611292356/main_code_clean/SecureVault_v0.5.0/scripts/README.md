# SecureVault script policy

The scripts under `legacy_v0.4.1/` are historical validation scripts for v0.4.1. They are retained for traceability only and do not cover the v0.5.0 development features.

Per the project workflow, the final project-wide test runner will be a single PowerShell script created only after implementation is complete. It will run the planned build, unit/integration, CLI, archive, Vault, and platform checks, collect each result, and write exactly one consolidated JSON report. No new consolidated test runner is included in this development snapshot, and no tests were executed while preparing it.
