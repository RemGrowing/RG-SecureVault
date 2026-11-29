$ErrorActionPreference = "Stop"

$Exe = ".\target\release\svlt.exe"
$RunId = [guid]::NewGuid().ToString("N")
$Dir = ".\test_validation\v0_4_1_cancel_$RunId"
$Container = Join-Path $Dir "cancel-test.svlt"
$Source = Join-Path $Dir "cancel-source.bin"

if (-not (Test-Path -LiteralPath $Exe -PathType Leaf)) {
    throw "Build the release executable first: cargo build --workspace --release"
}
New-Item -ItemType Directory -Force -Path $Dir | Out-Null

# Create a 256 MiB test source using the OS cryptographic RNG.
$Buffer = [byte[]]::new(1MB)
$Rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$Stream = [System.IO.File]::Open(
    $Source,
    [System.IO.FileMode]::CreateNew,
    [System.IO.FileAccess]::Write,
    [System.IO.FileShare]::None
)
try {
    for ($i = 0; $i -lt 256; $i++) {
        $Rng.GetBytes($Buffer)
        $Stream.Write($Buffer, 0, $Buffer.Length)
    }
}
finally {
    $Stream.Dispose()
    $Rng.Dispose()
}

Write-Host "Encrypting 256 MiB cancellation-test source. Enter the same password twice." -ForegroundColor Cyan
& $Exe encrypt $Source $Container
if ($LASTEXITCODE -ne 0) { throw "Test encryption failed: $LASTEXITCODE" }

Write-Host "`nCancellation test files prepared:" -ForegroundColor Green
Write-Host "Directory: $Dir"
Write-Host "Container: $Container"
Write-Host "Source:    $Source"
Write-Host "`nNext, run the following command in this PowerShell window, enter the correct password, then press Ctrl+C while decryption is running:"
Write-Host "& `"$Exe`" decrypt `"$Container`" `"$(Join-Path $Dir 'cancel-output.bin')`""
