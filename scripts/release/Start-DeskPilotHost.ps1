<#
.SYNOPSIS
    Starts the DeskPilot Windows execution endpoint (Rust iroh-poc host + WPF control UI).
.DESCRIPTION
    Preserves the non-negotiable DeskPilot architecture: Android holds the sole AI orchestrator,
    while Windows runs strictly as an execution-only endpoint with DPAPI identity, peer allowlist,
    loopback FRAU/FRAK authentication, and a SQLite WAL execution journal.
#>
param(
    [switch]$StrictPairing,
    [switch]$ResetDemoWorkspace
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RustExe = Join-Path $ScriptDir "iroh-poc.exe"
$WinExe = Join-Path $ScriptDir "FreeRemote.Windows\FreeRemote.Windows.exe"

if (-not (Test-Path $RustExe)) {
    throw "Missing Rust host executable at '$RustExe'. Build or download the Windows release bundle first."
}
if (-not (Test-Path $WinExe)) {
    throw "Missing Windows WPF executable at '$WinExe'."
}

if ($ResetDemoWorkspace) {
    $demoDir = Join-Path ([Environment]::GetFolderPath("MyDocuments")) "DeskPilotDemo"
    if (Test-Path $demoDir) {
        Get-ChildItem -Path $demoDir -Filter "DeskPilot_Consolidated_Report*.pdf" -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
    }
    Write-Host "[DEMO] Cleared prior consolidated PDF outputs in $demoDir"
}

Write-Host "[DESKPILOT] Starting Rust networking & IPC host..."
$hostArgs = @("host")
if ($StrictPairing) {
    $hostArgs += "--strict-pairing"
}

try {
    $rustProc = Start-Process -FilePath $RustExe -ArgumentList $hostArgs -PassThru -ErrorAction Stop
    Write-Host "[DESKPILOT] Rust host started (PID $($rustProc.Id))."
}
catch {
    Write-Error "Failed to launch iroh-poc.exe: $($_.Exception.Message)`nIf Windows Smart App Control is enabled, deploy a publicly trusted RSA-SHA256 signed release package (Azure Trusted Signing or CA Code Signing certificate)."
    exit 1
}

Start-Sleep -Seconds 2

try {
    $winProc = Start-Process -FilePath $WinExe -PassThru -ErrorAction Stop
    Write-Host "[DESKPILOT] Windows WPF endpoint started (PID $($winProc.Id))."
}
catch {
    Write-Error "Failed to launch FreeRemote.Windows.exe: $($_.Exception.Message)"
    if ($rustProc -and -not $rustProc.HasExited) {
        Stop-Process -Id $rustProc.Id -Force -ErrorAction SilentlyContinue
    }
    exit 1
}
