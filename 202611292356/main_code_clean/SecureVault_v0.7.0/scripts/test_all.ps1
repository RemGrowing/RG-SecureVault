[CmdletBinding()]
param(
    [string]$ReportPath = ".\test_validation\SecureVault_test_results.json"
)

$ErrorActionPreference = "Stop"
$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$ReportFullPath = [System.IO.Path]::GetFullPath((Join-Path $ProjectRoot $ReportPath))
$ReportDirectory = Split-Path -Parent $ReportFullPath
New-Item -ItemType Directory -Force -Path $ReportDirectory | Out-Null

$RunId = [Guid]::NewGuid().ToString("N")
$RunDirectory = Join-Path $ReportDirectory (".svlt-test-run-" + $RunId)
New-Item -ItemType Directory -Force -Path $RunDirectory | Out-Null
$Results = New-Object System.Collections.Generic.List[object]
$StartedAt = [DateTimeOffset]::Now

function Get-CommandPath {
    param([string]$Name)
    $command = Get-Command $Name -ErrorAction SilentlyContinue
    if ($null -eq $command) { return $null }
    if ($command.Source) { return $command.Source }
    if ($command.Path) { return $command.Path }
    return $null
}

function Quote-WindowsArgument {
    param([string]$Value)
    if ($Value.Length -eq 0) { return '""' }
    if ($Value -notmatch '[\s"]') { return $Value }
    $builder = New-Object System.Text.StringBuilder
    [void]$builder.Append('"')
    $slashes = 0
    foreach ($character in $Value.ToCharArray()) {
        if ($character -eq '\') {
            $slashes++
            continue
        }
        if ($character -eq '"') {
            [void]$builder.Append(('\' * (($slashes * 2) + 1)))
            [void]$builder.Append('"')
            $slashes = 0
            continue
        }
        if ($slashes -gt 0) {
            [void]$builder.Append(('\' * $slashes))
            $slashes = 0
        }
        [void]$builder.Append($character)
    }
    if ($slashes -gt 0) { [void]$builder.Append(('\' * ($slashes * 2))) }
    [void]$builder.Append('"')
    return $builder.ToString()
}

function Add-BlockedResult {
    param(
        [string]$Id,
        [string]$Category,
        [string]$Name,
        [string]$Command,
        [string]$Reason
    )
    $Results.Add([PSCustomObject]@{
        id = $Id; category = $Category; name = $Name; command = $Command
        status = "BLOCKED"; exit_code = $null; duration_seconds = 0.0
        stdout = ""; stderr = $Reason; artifacts = @()
    })
}

function Invoke-RecordedCommand {
    param(
        [Parameter(Mandatory=$true)][string]$Id,
        [Parameter(Mandatory=$true)][string]$Category,
        [Parameter(Mandatory=$true)][string]$Name,
        [Parameter(Mandatory=$true)][string]$FileName,
        [string[]]$Arguments = @(),
        [string]$WorkingDirectory = $ProjectRoot,
        [string[]]$Artifacts = @()
    )

    $resolved = Get-CommandPath $FileName
    $commandText = ($FileName + " " + ($Arguments -join " ")).Trim()
    if (-not $resolved) {
        Add-BlockedResult -Id $Id -Category $Category -Name $Name -Command $commandText -Reason "Required executable '$FileName' was not found on PATH."
        return
    }

    $stdoutPath = Join-Path $RunDirectory ($Id + ".stdout.tmp")
    $stderrPath = Join-Path $RunDirectory ($Id + ".stderr.tmp")
    $timer = [System.Diagnostics.Stopwatch]::StartNew()
    $exitCode = $null
    $status = "FAIL"
    $exceptionText = ""
    $stdout = ""
    $stderr = ""

    try {
        $quotedArguments = @($Arguments | ForEach-Object { Quote-WindowsArgument ([string]$_) })
        $startInfo = New-Object System.Diagnostics.ProcessStartInfo
        $startInfo.FileName = $resolved
        $startInfo.Arguments = $quotedArguments -join " "
        $startInfo.WorkingDirectory = $WorkingDirectory
        $startInfo.UseShellExecute = $false
        $startInfo.CreateNoWindow = $true
        $startInfo.RedirectStandardOutput = $true
        $startInfo.RedirectStandardError = $true

        $process = New-Object System.Diagnostics.Process
        $process.StartInfo = $startInfo
        if (-not $process.Start()) { throw "Process could not be started." }
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        $process.WaitForExit()
        $stdout = $stdoutTask.GetAwaiter().GetResult()
        $stderr = $stderrTask.GetAwaiter().GetResult()
        $exitCode = $process.ExitCode
        $process.Dispose()
        if ($exitCode -eq 0) { $status = "PASS" }
    }
    catch {
        $exceptionText = $_.Exception.ToString()
        if ($stderr) { $stderr += [Environment]::NewLine }
        $stderr += $exceptionText
    }
    finally {
        $timer.Stop()
    }

    $Results.Add([PSCustomObject]@{
        id = $Id; category = $Category; name = $Name; command = $commandText
        status = $status; exit_code = $exitCode
        duration_seconds = [Math]::Round($timer.Elapsed.TotalSeconds, 3)
        stdout = $stdout; stderr = $stderr; artifacts = @($Artifacts)
    })
}

function Invoke-OptionalTool {
    param([string]$Id, [string]$Category, [string]$Name, [string]$Executable, [string[]]$Arguments)
    if (-not (Get-CommandPath $Executable)) {
        Add-BlockedResult -Id $Id -Category $Category -Name $Name -Command ($Executable + " " + ($Arguments -join " ")) -Reason "Optional quality tool '$Executable' is not installed. Install it to execute this check."
    } else {
        Invoke-RecordedCommand -Id $Id -Category $Category -Name $Name -FileName $Executable -Arguments $Arguments
    }
}

try {
    # Environment/toolchain metadata are embedded in the single report.
    $rustcPath = Get-CommandPath "rustc"
    $cargoPath = Get-CommandPath "cargo"
    $nodePath = Get-CommandPath "node"
    $npmPath = Get-CommandPath "npm"
    $rustcVersion = if ($rustcPath) { (& $rustcPath --version 2>&1 | Out-String).Trim() } else { $null }
    $cargoVersion = if ($cargoPath) { (& $cargoPath --version 2>&1 | Out-String).Trim() } else { $null }
    $nodeVersion = if ($nodePath) { (& $nodePath --version 2>&1 | Out-String).Trim() } else { $null }
    $npmVersion = if ($npmPath) { (& $npmPath --version 2>&1 | Out-String).Trim() } else { $null }

    Invoke-RecordedCommand -Id "RUST-FMT-001" -Category "format" -Name "Rust formatting" -FileName "cargo" -Arguments @("fmt", "--all", "--", "--check")
    Invoke-RecordedCommand -Id "RUST-CHECK-001" -Category "build" -Name "Workspace check" -FileName "cargo" -Arguments @("check", "--workspace", "--all-targets")
    Invoke-RecordedCommand -Id "RUST-TEST-001" -Category "test" -Name "Workspace unit and integration tests" -FileName "cargo" -Arguments @("test", "--workspace")
    Invoke-RecordedCommand -Id "RUST-CLIPPY-001" -Category "lint" -Name "Clippy with warnings denied" -FileName "cargo" -Arguments @("clippy", "--workspace", "--all-targets", "--all-features", "--", "-D", "warnings")
    Invoke-RecordedCommand -Id "RUST-RELEASE-001" -Category "build" -Name "Release workspace build" -FileName "cargo" -Arguments @("build", "--workspace", "--release")

    $cliPath = Join-Path $ProjectRoot "target\release\svlt.exe"
    if (-not (Test-Path $cliPath)) { $cliPath = Join-Path $ProjectRoot "target\release\svlt" }
    if (Test-Path $cliPath) {
        Invoke-RecordedCommand -Id "CLI-VERSION-001" -Category "cli" -Name "CLI version" -FileName $cliPath -Arguments @("version")
        Invoke-RecordedCommand -Id "CLI-INFO-001" -Category "cli" -Name "CLI feature information" -FileName $cliPath -Arguments @("info")
        Invoke-RecordedCommand -Id "CLI-HELP-001" -Category "cli" -Name "CLI help" -FileName $cliPath -Arguments @("--help")
    } else {
        Add-BlockedResult -Id "CLI-SMOKE-001" -Category "cli" -Name "CLI smoke checks" -Command "target/release/svlt --help" -Reason "Release CLI binary is missing; run the workspace release build successfully first."
    }

    $guiDirectory = Join-Path $ProjectRoot "apps\gui"
    $npmExecutable = if ($IsWindows -or $env:OS -eq "Windows_NT") { "npm.cmd" } else { "npm" }
    Invoke-RecordedCommand -Id "GUI-NPM-INSTALL-001" -Category "gui" -Name "Install locked GUI dependencies" -FileName $npmExecutable -Arguments @("install", "--no-audit", "--no-fund") -WorkingDirectory $guiDirectory
    Invoke-RecordedCommand -Id "GUI-FRONTEND-001" -Category "gui" -Name "TypeScript and Vite frontend build" -FileName $npmExecutable -Arguments @("run", "build") -WorkingDirectory $guiDirectory -Artifacts @((Join-Path $guiDirectory "dist"))
    Invoke-RecordedCommand -Id "GUI-TAURI-CHECK-001" -Category "gui" -Name "Tauri backend compile check" -FileName "cargo" -Arguments @("check", "--manifest-path", "src-tauri\Cargo.toml") -WorkingDirectory $guiDirectory

    Invoke-OptionalTool -Id "AUDIT-CARGO-001" -Category "security-tooling" -Name "Cargo dependency vulnerability audit" -Executable "cargo-audit" -Arguments @()
    Invoke-OptionalTool -Id "DENY-CARGO-001" -Category "dependency-tooling" -Name "Cargo license and dependency policy check" -Executable "cargo-deny" -Arguments @("check")
    if (Test-Path (Join-Path $ProjectRoot "fuzz\Cargo.toml")) {
        Invoke-OptionalTool -Id "FUZZ-SMOKE-001" -Category "fuzz" -Name "Cargo fuzz target listing" -Executable "cargo-fuzz" -Arguments @("list")
    } else {
        Add-BlockedResult -Id "FUZZ-SMOKE-001" -Category "fuzz" -Name "Cargo fuzz target listing" -Command "cargo fuzz list" -Reason "No fuzz/Cargo.toml or fuzz targets are included. Parser fuzzing remains an implementation blocker, not a passing test."
    }

    Add-BlockedResult -Id "PLATFORM-WINFSP-001" -Category "platform" -Name "Windows native drive mount integration" -Command "WinFsp mount integration" -Reason "WinFsp adapter is not implemented in this source release; this check cannot pass."
    Add-BlockedResult -Id "PLATFORM-FUSE-001" -Category "platform" -Name "Linux FUSE3 mount integration" -Command "FUSE3 mount integration" -Reason "FUSE3 adapter is not implemented in this source release; this check cannot pass."
    Add-BlockedResult -Id "PLATFORM-MACFUSE-001" -Category "platform" -Name "macOS macFUSE mount integration" -Command "macFUSE mount integration" -Reason "macFUSE adapter is not implemented in this source release; this check cannot pass."
}
finally {
    $CompletedAt = [DateTimeOffset]::Now
    $passed = @($Results | Where-Object status -eq "PASS").Count
    $failed = @($Results | Where-Object status -eq "FAIL").Count
    $blocked = @($Results | Where-Object status -eq "BLOCKED").Count
    $overall = if ($failed -gt 0) { "FAIL" } elseif ($blocked -gt 0) { "BLOCKED" } else { "PASS" }

    $report = [PSCustomObject]@{
        schema_version = 1
        application = "SecureVault"
        application_version = "0.7.0"
        container_format_versions = @(2, 3)
        run_id = $RunId
        started_at = $StartedAt.ToString("o")
        completed_at = $CompletedAt.ToString("o")
        host = [PSCustomObject]@{
            os = [System.Runtime.InteropServices.RuntimeInformation]::OSDescription
            architecture = [System.Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture.ToString()
            powershell = $PSVersionTable.PSVersion.ToString()
            powershell_edition = $PSVersionTable.PSEdition
            rustc = $rustcVersion
            cargo = $cargoVersion
            node = $nodeVersion
            npm = $npmVersion
        }
        summary = [PSCustomObject]@{
            total = $Results.Count
            passed = $passed
            failed = $failed
            blocked = $blocked
            overall = $overall
        }
        results = $Results.ToArray()
    }

    $reportRoot = $ProjectRoot.TrimEnd('\')
    foreach ($result in $report.results) {
        $result.stdout = $result.stdout.Replace($reportRoot, "<PROJECT_ROOT>")
        $result.stderr = $result.stderr.Replace($reportRoot, "<PROJECT_ROOT>")
        $result.artifacts = @($result.artifacts | ForEach-Object { ([string]$_).Replace($reportRoot, "<PROJECT_ROOT>") })
    }

    $json = $report | ConvertTo-Json -Depth 12
    $temporaryReport = $ReportFullPath + ".tmp-" + $RunId
    $encoding = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($temporaryReport, $json, $encoding)
    Move-Item -LiteralPath $temporaryReport -Destination $ReportFullPath -Force

    if (Test-Path $RunDirectory) {
        Remove-Item -LiteralPath $RunDirectory -Recurse -Force -ErrorAction SilentlyContinue
    }

    Write-Host "SecureVault test report: $ReportFullPath"
    Write-Host "Overall: $overall | PASS=$passed FAIL=$failed BLOCKED=$blocked"
}
