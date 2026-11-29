$ErrorActionPreference = "Stop"

function Invoke-NativeStep {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][scriptblock]$Command
    )

    Write-Host "`n========== $Name ==========" -ForegroundColor Cyan
    & $Command
    $exitCode = $LASTEXITCODE
    if ($exitCode -ne 0) {
        throw "$Name failed with exit code $exitCode"
    }
}

Invoke-NativeStep "Rust toolchain" { rustc -vV }
Invoke-NativeStep "Cargo check" { cargo check --workspace --all-targets }
Invoke-NativeStep "Unit and integration tests" { cargo test --workspace --all-targets }
Invoke-NativeStep "Documentation tests" { cargo test --workspace --doc }
Invoke-NativeStep "Release build" { cargo build --workspace --release }
Invoke-NativeStep "Formatting" { cargo fmt --all -- --check }
Invoke-NativeStep "Clippy" { cargo clippy --workspace --all-targets -- -D warnings }
Invoke-NativeStep "CLI version" {
    $version = & .\target\release\svlt.exe --version
    Write-Host $version
    if ($version -notmatch "0\.4\.1") { throw "Expected SecureVault 0.4.1, got: $version" }
}

Write-Host "`n========== ALL CHECKS PASSED ==========" -ForegroundColor Green
