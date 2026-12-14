<#
.SYNOPSIS
    Signs all unsigned DeskPilot Windows executables, bundled DLLs, and PowerShell helpers
    using Microsoft-supported RSA-SHA256 Authenticode signatures and refreshes manifest.sha256.
.NOTES
    - Already validly Microsoft-signed assemblies (e.g., Microsoft.Data.Sqlite.dll, WinRT.Runtime.dll)
      are preserved untouched!
    - Unsigned app binaries and third-party NuGet native/managed DLLs (e_sqlite3.dll, SQLitePCLRaw.*.dll,
      FreeRemote.Windows.dll, FreeRemote.Windows.exe, iroh-poc.exe, Start-DeskPilotHost.ps1) are ALL signed,
      with inner DLLs signed BEFORE FreeRemote.Windows.exe so .NET apphost + PE checks remain intact.
    - Ephemeral test mode (-UseEphemeralTestCertForCiVerification) is strictly for CI PE/loading regression tests
      and MUST NEVER be shipped as Smart-App-Control-trusted.
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$BundleDir,

    [ValidateSet("Pfx", "EphemeralCiTestOnly")]
    [string]$Mode = "Pfx",

    [string]$PfxPath = "",
    [string]$PfxPassword = "",
    [string]$TimestampUrl = "http://timestamp.digicert.com",
    [switch]$SkipTimestampInTest
)

$ErrorActionPreference = "Stop"

function Find-SignTool {
    $cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }

    $kitBase = "${env:ProgramFiles(x86)}\Windows Kits\10\bin"
    if (Test-Path $kitBase) {
        $found = Get-ChildItem -Path $kitBase -Recurse -Filter "signtool.exe" -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match "\\x64\\signtool\.exe$" } |
            Sort-Object FullName -Descending |
            Select-Object -First 1
        if ($found) { return $found.FullName }
    }
    throw "signtool.exe not found. Install Windows 10/11 SDK Signing Tools."
}

$SignTool = Find-SignTool
Write-Host "[SIGN] Using signtool: $SignTool"

$tempCert = $null
$tempPfx = $null

try {
    if ($Mode -eq "EphemeralCiTestOnly") {
        Write-Warning "[SIGN:CI_TEST_ONLY] Generating ephemeral RSA-2048 test certificate. NOT trusted by Windows Smart App Control."
        $tempCert = New-SelfSignedCertificate `
            -Type CodeSigningCert `
            -Subject "CN=DeskPilot CI Pipeline Verification (NOT FOR PRODUCTION)" `
            -KeyAlgorithm RSA `
            -KeyLength 2048 `
            -HashAlgorithm SHA256 `
            -CertStoreLocation "Cert:\CurrentUser\My"
        $PfxPassword = [Guid]::NewGuid().ToString("N")
        $secPwd = ConvertTo-SecureString -String $PfxPassword -Force -AsPlainText
        $tempPfx = Join-Path ([IO.Path]::GetTempPath()) "deskpilot_ci_test_$([Guid]::NewGuid().ToString('N')).pfx"
        Export-PfxCertificate -Cert $tempCert -FilePath $tempPfx -Password $secPwd | Out-Null
        $PfxPath = $tempPfx
    }
    else {
        if ([string]::IsNullOrWhiteSpace($PfxPath) -or -not (Test-Path $PfxPath)) {
            throw "PfxPath is required and must exist in Pfx mode."
        }
        $secPwd = ConvertTo-SecureString -String $PfxPassword -Force -AsPlainText
        $pfxCert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($PfxPath, $PfxPassword)
        if ($pfxCert.PublicKey.Oid.FriendlyName -notmatch "RSA") {
            throw "Smart App Control requires an RSA code-signing certificate (found: $($pfxCert.PublicKey.Oid.FriendlyName))."
        }
        if ($pfxCert.Subject -eq $pfxCert.Issuer) {
            Write-Warning "PFX certificate is self-signed. Windows Smart App Control blocks self-signed certificates in Enforced mode."
        }
    }

    # Sign inner DLLs first, then EXEs, then PS1 scripts; preserve existing valid Microsoft vendor signatures.
    $allTargets = Get-ChildItem -Path $BundleDir -Recurse -File |
        Where-Object { $_.Extension -in ".dll", ".exe", ".ps1" } |
        Sort-Object @{ Expression = { switch ($_.Extension) { ".dll" { 1 } ".exe" { 2 } default { 3 } } } }, FullName

    $signedCount = 0
    $preservedCount = 0

    foreach ($file in $allTargets) {
        $existingSig = Get-AuthenticodeSignature $file.FullName
        if ($existingSig.Status -eq [System.Management.Automation.SignatureStatus]::Valid) {
            Write-Host "[SIGN:SKIP_VALID] $($file.Name) ($($existingSig.SignerCertificate.Subject))"
            $preservedCount++
            continue
        }

        $args = @("sign", "/fd", "SHA256", "/f", $PfxPath, "/p", $PfxPassword, "/d", "DeskPilot Endpoint Component")
        if (-not $SkipTimestampInTest -and -not [string]::IsNullOrWhiteSpace($TimestampUrl)) {
            $args += @("/tr", $TimestampUrl, "/td", "SHA256")
        }
        $args += $file.FullName

        & $SignTool @args
        if ($LASTEXITCODE -ne 0) {
            throw "signtool failed on '$($file.FullName)' with exit code $LASTEXITCODE"
        }

        if ($Mode -eq "Pfx") {
            & $SignTool verify /pa $file.FullName
            if ($LASTEXITCODE -ne 0) {
                throw "Public Authenticode trust verification (signtool verify /pa) failed on '$($file.FullName)'"
            }
        }
        else {
            $postSig = Get-AuthenticodeSignature $file.FullName
            if ($postSig.Status -eq [System.Management.Automation.SignatureStatus]::HashMismatch -or -not $postSig.SignerCertificate) {
                throw "Embedded test signature invalid on '$($file.FullName)' (Status=$($postSig.Status))"
            }
        }
        $signedCount++
    }

    Write-Host "[SIGN:DONE] Newly signed $signedCount file(s); preserved $preservedCount valid Microsoft-signed dependencies."

    # Refresh manifest.sha256
    $manifestLines = New-Object System.Collections.Generic.List[string]
    $manifestLines.Add("# DeskPilot Signed Release Bundle Manifest")
    $manifestLines.Add("# Signing Mode: $Mode | Timestamp UTC: $([DateTime]::UtcNow.ToString('O'))")
    $manifestLines.Add("")
    Get-ChildItem -Path $BundleDir -Recurse -File | Sort-Object FullName | ForEach-Object {
        if ($_.Name -eq "manifest.sha256") { return }
        $rel = $_.FullName.Substring($BundleDir.Length).TrimStart('\', '/')
        $hash = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $sigInfo = ""
        if ($_.Extension -in ".exe", ".dll", ".ps1") {
            $s = Get-AuthenticodeSignature $_.FullName
            $sub = if ($s.SignerCertificate) { $s.SignerCertificate.Subject } else { "None" }
            $sigInfo = " | Sig=$($s.Status) | Signer=$sub"
        }
        $manifestLines.Add("$hash  $rel$sigInfo")
    }
    [System.IO.File]::WriteAllLines((Join-Path $BundleDir "manifest.sha256"), $manifestLines, [System.Text.UTF8Encoding]::new($false))
}
finally {
    if ($tempPfx -and (Test-Path $tempPfx)) { Remove-Item -Force $tempPfx -ErrorAction SilentlyContinue }
    if ($tempCert) {
        Remove-Item -Path "Cert:\CurrentUser\My\$($tempCert.Thumbprint)" -Force -ErrorAction SilentlyContinue
    }
}
