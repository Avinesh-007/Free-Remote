param(
    [string]$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path,
    [string]$OutputDir = "",
    [string]$RustExePath = "",
    [string]$WindowsBuildDir = "",
    [string]$AndroidApkPath = ""
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $RepoRoot "dist\deskpilot-release"
}
if ([string]::IsNullOrWhiteSpace($WindowsBuildDir)) {
    $WindowsBuildDir = Join-Path $RepoRoot "apps\windows\src\FreeRemote.Windows\bin\Release\net10.0-windows10.0.19041.0"
}
if ([string]::IsNullOrWhiteSpace($RustExePath)) {
    $relRust = Join-Path $RepoRoot "core\experiments\iroh-poc\target\release\iroh-poc.exe"
    $ciRust = Join-Path $RepoRoot "target-ci\release\iroh-poc.exe"
    $dbgRust = Join-Path $RepoRoot "core\experiments\iroh-poc\target\debug\iroh-poc.exe"
    if (Test-Path $relRust) { $RustExePath = $relRust }
    elseif (Test-Path $ciRust) { $RustExePath = $ciRust }
    elseif (Test-Path $dbgRust) { $RustExePath = $dbgRust }
}
if ([string]::IsNullOrWhiteSpace($AndroidApkPath)) {
    $AndroidApkPath = Join-Path $RepoRoot "apps\android\app\build\outputs\apk\debug\app-debug.apk"
}

if (-not (Test-Path $WindowsBuildDir)) {
    throw "Windows Release build directory not found: $WindowsBuildDir. Run 'dotnet build apps/windows/src/FreeRemote.Windows/FreeRemote.Windows.csproj -c Release' first."
}

if (Test-Path $OutputDir) {
    Remove-Item -Recurse -Force $OutputDir
}

$winOut = Join-Path $OutputDir "windows\FreeRemote.Windows"
$winRootOut = Join-Path $OutputDir "windows"
$androidOut = Join-Path $OutputDir "android"

New-Item -ItemType Directory -Force -Path $winOut, $androidOut | Out-Null

# Copy Windows WPF execution endpoint + dependencies cleanly (skip PDBs from release bundle)
Copy-Item -Path (Join-Path $WindowsBuildDir "*") -Destination $winOut -Recurse -Force -Exclude "*.pdb"

if (-not [string]::IsNullOrWhiteSpace($RustExePath) -and (Test-Path $RustExePath)) {
    Copy-Item -Path $RustExePath -Destination (Join-Path $winRootOut "iroh-poc.exe") -Force
}

if (Test-Path $AndroidApkPath) {
    Copy-Item -Path $AndroidApkPath -Destination (Join-Path $androidOut "DeskPilot-debug.apk") -Force
}

Copy-Item -Path (Join-Path $PSScriptRoot "Start-DeskPilotHost.ps1") -Destination (Join-Path $winRootOut "Start-DeskPilotHost.ps1") -Force
Copy-Item -Path (Join-Path $PSScriptRoot "INSTALL.md") -Destination (Join-Path $OutputDir "INSTALL.md") -Force

# Generate SHA-256 + Authenticode inventory manifest
$manifestLines = New-Object System.Collections.Generic.List[string]
$manifestLines.Add("# DeskPilot Release Bundle Integrity & Signature Inventory")
$manifestLines.Add("# Generated UTC: $([DateTime]::UtcNow.ToString('O'))")
$manifestLines.Add("")

Get-ChildItem -Path $OutputDir -Recurse -File | Sort-Object FullName | ForEach-Object {
    if ($_.Name -eq "manifest.sha256") { return }
    $rel = $_.FullName.Substring($OutputDir.Length).TrimStart('\', '/')
    $hash = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    $sigStatus = "N/A"
    $signer = ""
    if ($_.Extension -in ".exe", ".dll", ".ps1") {
        $sig = Get-AuthenticodeSignature $_.FullName
        $sigStatus = $sig.Status.ToString()
        if ($sig.SignerCertificate) {
            $signer = " | Signer=$($sig.SignerCertificate.Subject)"
        }
    }
    $manifestLines.Add("$hash  $rel | Sig=$sigStatus$signer")
}

$manifestPath = Join-Path $OutputDir "manifest.sha256"
[System.IO.File]::WriteAllLines($manifestPath, $manifestLines, [System.Text.UTF8Encoding]::new($false))
Write-Host "[PACKAGE] DeskPilot release bundle staged at: $OutputDir"
