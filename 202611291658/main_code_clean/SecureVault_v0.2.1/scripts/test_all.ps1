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
if ($env:OS -eq "Windows_NT") {
    $rustcInfo = rustc -vV | Out-String
    if ($LASTEXITCODE -ne 0) { throw "Unable to query rustc toolchain" }
    if ($rustcInfo -notmatch "host: x86_64-pc-windows-msvc") {
        throw "Windows MSVC toolchain required. Run: rustup default stable-x86_64-pc-windows-msvc"
    }
}
Invoke-NativeStep "Cargo check" { cargo check --workspace --all-targets }
Invoke-NativeStep "Unit and integration tests" { cargo test --workspace --all-targets }
Invoke-NativeStep "Documentation tests" { cargo test --workspace --doc }
Invoke-NativeStep "Release build" { cargo build --workspace --release }
Invoke-NativeStep "Formatting" { cargo fmt --all -- --check }
Invoke-NativeStep "Clippy" { cargo clippy --workspace --all-targets -- -D warnings }

Write-Host "`n========== ALL CHECKS PASSED ==========" -ForegroundColor Green
