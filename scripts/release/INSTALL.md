# DeskPilot Release Installation & Deployment Guide

## 1. Windows Smart App Control Compatibility Note

When **Windows Smart App Control** is active (`VerifiedAndReputablePolicyState = 1`), Windows rejects any unsigned binary or binary signed with an untrusted/self-signed certificate—even if that certificate is manually added to the local Trusted Root store.

To run on Smart App Control systems without weakening Windows security:
- **Use a publicly trusted RSA-SHA256 signed release bundle** built by `.github/workflows/deskpilot-signed-release.yml` using **Microsoft Azure Trusted Signing** (`PublicTrust` profile) or a **public CA-issued RSA Code Signing certificate**.
- Every unsigned executable and bundled third-party DLL must be signed (`iroh-poc.exe`, `FreeRemote.Windows.exe`, `FreeRemote.Windows.dll`, `e_sqlite3.dll`, `SQLitePCLRaw.*.dll`, `Start-DeskPilotHost.ps1`). Existing Microsoft-signed DLLs (`Microsoft.Data.Sqlite.dll`, `WinRT.Runtime.dll`, `Microsoft.Windows.SDK.NET.dll`) retain their original Microsoft signatures.

---

## 2. Package Contents

```text
deskpilot-release/
├── INSTALL.md
├── manifest.sha256
├── android/
│   └── DeskPilot-debug.apk
└── windows/
    ├── iroh-poc.exe
    ├── Start-DeskPilotHost.ps1
    └── FreeRemote.Windows/
        ├── FreeRemote.Windows.exe
        ├── FreeRemote.Windows.dll
        ├── FreeRemote.Windows.runtimeconfig.json
        ├── FreeRemote.Windows.deps.json
        ├── Microsoft.Data.Sqlite.dll
        └── ... (SQLite + WinRT runtime dependencies)
```

---

## 3. Windows Host Setup (Requires .NET 10 Windows Desktop Runtime)

1. Verify `manifest.sha256` integrity and signatures:
   ```powershell
   Get-AuthenticodeSignature .\windows\iroh-poc.exe, .\windows\FreeRemote.Windows\FreeRemote.Windows.exe
   ```
2. Launch DeskPilot Windows Host:
   - **If PowerShell scripts are enabled (`RemoteSigned`/`AllSigned`):**
     ```powershell
     .\windows\Start-DeskPilotHost.ps1 -ResetDemoWorkspace
     ```
   - **If PowerShell `ExecutionPolicy` is `Restricted` (Windows default):** start the two signed executables directly in separate terminals (no policy change needed):
     ```powershell
     # Terminal 1: Rust QUIC/Stream 6 networking core
     .\windows\iroh-poc.exe host

     # Terminal 2: Windows WPF execution endpoint
     .\windows\FreeRemote.Windows\FreeRemote.Windows.exe --reset-demo
     ```
3. Copy the **Hex Connection String** from the WPF **Host Identity** card or Rust terminal.

---

## 4. Android Setup

Install via ADB or device file manager:
```bash
adb install -r android/DeskPilot-debug.apk
```
Open **DeskPilot** -> **Computers** tab -> paste Connection String -> **Register & Connect**, then confirm pairing in the Windows host console (`y`).
