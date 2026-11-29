# Final test-runner requirements

This document records the required end-of-development test workflow. It is a specification only; the final `.ps1` runner is intentionally deferred until implementation is complete.

## Execution policy

- There will be one canonical PowerShell entry point under `scripts/`.
- The entry point will execute the project-wide test plan in a deterministic order.
- It will continue collecting independent results after a test failure where safe to do so.
- It will not silently skip a test because a prerequisite is missing; missing prerequisites must be recorded as `BLOCKED` with a reason.
- It will record build, formatting, lint, unit/integration, CLI, archive, Vault, GUI build, and supported-platform checks.
- It will not contain destructive operations outside a newly created test workspace.
- The runner will capture command, category, start/end timestamps, duration, exit code, status, stdout, stderr, and relevant artifact paths.
- It will emit exactly one consolidated JSON report per invocation. Temporary logs may be used while running, but the final user-facing result is one JSON file.

## JSON report shape

```json
{
  "schema_version": 1,
  "application": "SecureVault",
  "application_version": "0.5.0",
  "container_format_versions": [2],
  "started_at": "ISO-8601 timestamp",
  "completed_at": "ISO-8601 timestamp",
  "host": {
    "os": "Windows",
    "architecture": "x86_64",
    "rustc": "version",
    "cargo": "version",
    "powershell": "version"
  },
  "summary": {
    "total": 0,
    "passed": 0,
    "failed": 0,
    "blocked": 0,
    "skipped": 0,
    "overall": "PASS|FAIL|BLOCKED"
  },
  "results": [
    {
      "id": "CORE-BUILD-001",
      "category": "build",
      "name": "Cargo workspace build",
      "command": "cargo build --workspace --release",
      "status": "PASS|FAIL|BLOCKED|SKIPPED",
      "exit_code": 0,
      "duration_seconds": 0.0,
      "stdout": "captured output",
      "stderr": "captured error output",
      "artifacts": []
    }
  ]
}
```

## Required categories before release

- Rust workspace build, format, lint, and all unit/integration tests.
- Legacy v2 container compatibility and current-format round trips.
- Archive create/list/verify/extract, including path collision, traversal, malformed archive, and large-file cases.
- Vault capacity/CRUD/snapshot/lock/recovery cases.
- CLI success/failure exit-code checks.
- GUI frontend and Tauri backend build checks.
- Platform-specific checks only on platforms with the required OS dependencies installed.
- Dependency/license/security tooling, fuzz smoke checks, and release artifact metadata.

The JSON report must distinguish an executed failure from a test that could not run. A missing platform dependency is not a passing test.
