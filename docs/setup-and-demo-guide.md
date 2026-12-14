# DeskPilot Setup & Ideathon Judge Demonstration Guide

## 1. Prerequisites & Fresh Environment Setup

### A. Build & Run Windows Host Components
1. **Rust Networking Core (`iroh-poc`):**
   - Requires Rust toolchain (`cargo`, `rustc`) on Windows 10/11.
   - Build / run host:
     ```powershell
     cd core/experiments/iroh-poc
     cargo run --release -- host
     ```
   - Optional pairing management:
     ```powershell
     cargo run --release -- peers list
     cargo run --release -- peers approve <ANDROID_ENDPOINT_ID>
     cargo run --release -- peers revoke <ANDROID_ENDPOINT_ID>
     ```
   - Note: On Windows systems enforcing **Smart App Control** (`VerifiedAndReputablePolicyState = 1`), newly compiled unsigned binaries may be blocked locally (`os error 4551`). Run release/CI builds on an authorized developer/signing environment or approved Windows runner without disabling OS protections.

2. **Windows C# Execution Endpoint (`FreeRemote.Windows`):**
   - Requires `.NET 10 SDK` (Windows).
   - Build & launch:
     ```powershell
     dotnet build apps/windows/src/FreeRemote.Windows/FreeRemote.Windows.csproj -c Release
     dotnet run --project apps/windows/src/FreeRemote.Windows/FreeRemote.Windows.csproj -c Release
     ```
   - Observe top badges transition from `Disconnected` to green as authenticated loopback connections (`49152` Capture/Input, `49154` File Transfer, `49155` DeskPilot Stream 6) come online.

### B. Build & Install Android App (`DeskPilot`)
1. Requires Android SDK Platform 34 & JDK 17.
2. Build Debug APK and execute unit tests:
   ```bash
   cd apps/android
   ./gradlew assembleDebug testDebugUnitTest
   ```
3. Install APK on Android phone/emulator:
   ```bash
   adb install -r app/build/outputs/apk/debug/app-debug.apk
   ```
4. *(Optional)* Configure an External LLM API Key in the **Activity -> AI Provider** tab (saved via `AndroidKeyStore`). If left unconfigured, DeskPilot clearly states *"Local Deterministic Planner (No LLM API Key Configured)"*.

---

## 2. Step-by-Step Ideathon Judge Demo Script

### Scenario 1: First-Time Pairing & Persistence
1. Start the Rust host (`host`) and Windows WPF app (`FreeRemote.Windows`).
2. Copy the printed Hex or JSON Connection String from the Rust console.
3. On Android **Computers** tab -> enter alias `Workstation-A` + connection string -> tap **Register & Connect**.
4. Approve the Android `EndpointId` in the Windows host console (`y` or `peers approve`).
5. Restart the Rust host -> confirm the host `EndpointId` remains identical (loaded from DPAPI `host_identity.dpapi`) and Android reconnects seamlessly without re-pairing.

### Scenario 2: Autonomous Natural-Language End-to-End PDF Consolidation
1. On the Windows WPF host window, optionally click **Reset Demo Workspace** (provisions clean `%USERPROFILE%\Documents\DeskPilotDemo` with `Q4_Roadmap.md`, `Budget_Allocation.csv`, `Engineering_Architecture.txt`, and `Quarterly_Sales.xlsx`, clearing any prior `DeskPilot_Consolidated_Report*.pdf`).
2. On Android **Home AI** tab -> tap **Load Demo Prompt** (*"Inspect the DeskPilot demo workspace, list the available project documents, read the selected files, produce a consolidated summary, export it as a PDF and independently verify the resulting PDF."*) -> tap **Plan & Execute**.
3. Switch to **Tasks** tab:
   - Observe the DAG plan persisted to Android SQLite (`sys.info` -> `fs.list` -> `fs.search` + Android `doc.read_document` & synthesis -> `doc.export_pdf` -> `fs.verify_file`), plus separated Application Payload bytes vs 24-byte `DPCR` header bytes.
   - Observe the **Risk Gate** pause before writing the PDF (`APPROVAL_REQUIRED`). Tap **Approve Action**.
   - Windows Tier 1 generates a multi-page valid PDF in `%USERPROFILE%\Documents\DeskPilotDemo` and `fs.verify_file` independently confirms non-zero size, `%PDF-1.` header, and `%%EOF` trailer.
   - Inspect live counters on the Windows WPF window (*Host Identity, Paired Devices, Connected Android Controller, DeskPilot Executions*).

### Scenario 3: Hybrid Pause -> Manual Control -> State Refresh & Reconcile -> Resume
1. Start a multi-step task, tap **Pause (Hybrid)** -> Android switches to **Remote** tab (`Mode: HYBRID`).
2. Check *"Allow Remote Input Control"* on Windows (if demonstrating manual interaction), view live Stream 3 desktop frames, tap/type/send clipboard or transfer a file over Stream 5.
3. Return to **Tasks** -> tap **Reconcile & Resume** -> Android exchanges `RECONCILE_REQ` & `STATE_SNAPSHOT_REQ` with the Windows SQLite WAL journal before safely continuing.

### Scenario 4: Crash Recovery & Duplicate Prevention
1. Interrupt a task mid-execution -> notice Android reconstructs the interrupted task as `RECONCILIATION_REQUIRED` / `UNKNOWN_OUTCOME`, preventing blind duplicate writes (`ExecutionJournal` on Windows enforces the same rule).

### Scenario 5: Multi-Endpoint Demonstration Scope (Honest Note)
- With **two physical Windows computers** running `iroh-poc` + `FreeRemote.Windows`, register both in **Computers**. `MultiEndpointManager` schedules independent `fs.search` commands concurrently across both over separate Stream 6 sessions and consolidates results on Android.
- With **one Windows machine**, DeskPilot automatically targets the single connected computer, while multi-endpoint concurrent DAG execution is additionally verified in `DeskPilotOrchestratorTest` (`testMultiComputerParallelDocumentCompareExportAndVerify`).

---

## 3. Windows Smart App Control (SAC) Compatible Deployment & Code Signing

When running Windows 11 with **Smart App Control** enabled (`VerifiedAndReputablePolicyState = 1`), Windows blocks unsigned binaries (`iroh-poc.exe`, `FreeRemote.Windows.exe`) as well as unsigned third-party native/managed DLLs (`e_sqlite3.dll`, `SQLitePCLRaw.*.dll`). **Never disable Smart App Control, create exclusions, or trust self-signed certificates**—self-signed certificates are rejected by Smart App Control even when imported into local Windows certificate stores.

### Supported Production Signing Paths
1. **Option A — Microsoft Azure Trusted Signing (Recommended):**
   - Provisions short-lived **PublicTrust** RSA code-signing certificates chaining to Microsoft's Trusted Root Program with Microsoft RFC 3161 timestamps.
   - Configure repository secrets in GitHub: `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`, `TRUSTED_SIGNING_ENDPOINT`, `TRUSTED_SIGNING_ACCOUNT`, `TRUSTED_SIGNING_PROFILE`.
2. **Option B — Public CA Authenticode Certificate (RSA-2048/4096 + SHA-256 + RFC 3161):**
   - Configure GitHub Secrets `WINDOWS_SIGNING_PFX_BASE64` and `WINDOWS_SIGNING_PFX_PASSWORD` (or sign locally with `scripts/release/Sign-DeskPilotRelease.ps1 -Mode Pfx`).

### Building, Signing, and Launching a Release Bundle
1. Stage the release bundle locally or via `.github/workflows/deskpilot-signed-release.yml` (`workflow_dispatch`):
   ```powershell
   dotnet build apps/windows/src/FreeRemote.Windows/FreeRemote.Windows.csproj -c Release
   .\scripts\release\Package-DeskPilotRelease.ps1 -RustExePath "<path-to-iroh-poc.exe>"
   ```
2. Sign all unsigned binaries and bundled SQLite DLLs while preserving existing Microsoft signatures:
   ```powershell
   .\scripts\release\Sign-DeskPilotRelease.ps1 `
     -BundleDir "dist\deskpilot-release" `
     -Mode Pfx `
     -PfxPath "<path-to-ca-cert.pfx>" `
     -PfxPassword "<password>"
   ```
3. Verify `dist\deskpilot-release\manifest.sha256` shows valid signatures for every `.exe`, `.dll`, and `.ps1`, then launch the execution-only Windows host directly (or via `Start-DeskPilotHost.ps1` where PowerShell script execution is permitted):
   ```powershell
   # Terminal 1 (Rust QUIC host)
   .\dist\deskpilot-release\windows\iroh-poc.exe host

   # Terminal 2 (Windows WPF execution endpoint)
   .\dist\deskpilot-release\windows\FreeRemote.Windows\FreeRemote.Windows.exe
   ```
