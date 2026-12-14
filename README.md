# DeskPilot (Built on FreeRemote Core)

**Tagline:** *One AI. Your Entire Computer Network. Controlled from Your Phone.*

DeskPilot transforms the peer-to-peer **FreeRemote** platform into an **Android-centric intelligent remote computer orchestration system** built over mutually authenticated QUIC transport (`iroh`), structured low-bandwidth control protocols (`DPCR` on Stream 6), Windows 3-tier execution engines, durable crash-safe journaling, and preserved manual remote desktop control (Streams 3–5).

---

## Non-Negotiable Architecture: Single Central AI on Android

- **Exactly ONE DeskPilot AI agent** lives exclusively on the **Android device** (`com.freeremote.android.deskpilot.ai.DeskPilotOrchestrator`).
- Android owns natural-language understanding, DAG planning, policy/risk classification, human approval gating, multi-endpoint parallel scheduling, crash-safe reconciliation, and independent postcondition verification.
- **Windows computers are execution endpoints only** (`FreeRemote.Windows.DeskPilot.DeskPilotService`, reporting `"hasLocalAi": false` on capability registration). They execute allowlisted Tier 1/2/3 primitives with Windows owner permission boundaries and SQLite WAL execution journals—never autonomous planning or orchestration.

```mermaid
flowchart LR
    User["Mobile User"] --> AI["Android Central AI Agent (DeskPilotOrchestrator + SQLite)"]
    AI -->|"Stream 6 (DPCR) + Stream 3/4/5 (QUIC)"| HostA["Rust Core (Host A)<br/>DPAPI Identity + Allowlist<br/>127.0.0.1:49152/49154/49155 FRAU/FRAK"]
    AI -->|"Concurrent Authenticated Session"| HostB["Rust Core (Host B)<br/>DPAPI Identity + Allowlist"]
    HostA --> WinA["Windows Execution Endpoint A<br/>Tier 1 Native / Tier 2 UIA / Tier 3 Visual<br/>SQLite WAL Journal (No Local AI)"]
    HostB --> WinB["Windows Execution Endpoint B<br/>Tier 1 Native / Tier 2 UIA / Tier 3 Visual<br/>SQLite WAL Journal (No Local AI)"]
```

---

## Core Capabilities Implemented

1. **Stream 6 Structured Command Protocol (`DPCR`):**
   - 24-byte compact binary framing header (`DPCR`, LE, `FR_STREAM6_READY` 16-byte beacon) carrying JSON payloads (`< 200B` typical command packet size vs multi-KB/MB screen frames).
   - Monotonic sequence validation, bounded message caps (`64 KiB` commands / `2 MiB` visual crops), replay protection, capability discovery, heartbeats, state deltas, reconciliation, and cancellation.
2. **Android Central AI Agent (`deskpilot/ai`):**
   - Configurable modular LLM client (`OpenAiCompatibleLlmProvider` supporting OpenAI-compatible & Gemini HTTPS APIs with `AndroidKeystoreSecretStore` AES-256-GCM encryption).
   - Honest unconfigured local deterministic planner (`DeterministicTaskPlanner`) when no API key is configured.
   - Strict `PlanPolicyValidator` allowlist blocking arbitrary shells (`powershell`, `cmd`, `bash`), DPAPI/token access, traversal, and DAG cycles.
   - Persistent Android SQLite (`SqliteDeskPilotStore`, WAL mode) reconstructing interrupted orchestration tasks cleanly on restart.
3. **Windows Three-Tier Execution Engine (`DeskPilot/`):**
   - **Tier 1 Native:** Contained filesystem discovery/reading (`.txt`, `.md`, `.csv`, `.json`, `.docx`, `.xlsx`, `.pdf`), pure-C# valid multi-page `%PDF-1.4` generation (`PdfExportUtility`), independent PDF/file verification (`fs.verify_file`), system info, gated clipboard sync, and allowlisted app launcher.
   - **Tier 2 UI Automation:** Real `System.Windows.Automation` desktop tree inspection, versioned `stateVersion` delta tracking, and precondition-checked UI invocation (`InvokePattern`, `ValuePattern`, `SelectionItemPattern`).
   - **Tier 3 Adaptive Visual Fallback:** Cropped, resized JPEG capture (`visual.capture_region`) triggered only when UIA lacks accessibility controls, plus permission-gated `visual.click` / `visual.type_text`.
4. **Crash-Safe Recovery & Plan → Risk Gate → Act → Verify:**
   - Windows `ExecutionJournal` (`Microsoft.Data.Sqlite` WAL) persists `EXECUTING` receipts before performing side effects, prevents duplicate side effects by returning cached `SUCCEEDED` receipts, and marks interrupted commands `UNKNOWN_OUTCOME` (`RECONCILIATION_REQUIRED`) on restart rather than blind retry.
   - Sensitive write/export/high-risk steps block cleanly on human approval in the Android UI and log to `approvals`.
5. **Manual, Autonomous, and Hybrid Modes + Emergency Stop:**
   - Pause an autonomous DAG task -> switch directly into live Stream 3/4/5 remote desktop control -> click **Reconcile & Resume** (refreshes `stateVersion` + reconciles endpoint SQLite WAL journal) -> continue safely.
   - Global **Emergency Stop** revokes Windows `SendInput` & cancels all active Stream 6 commands.
6. **Multi-Endpoint Coordination & Security (Phase 0 Baseline Retained):**
   - Concurrent QUIC sessions up to bounded limits (`4` concurrent peer sessions on Rust host) + Android `MultiEndpointManager` executing independent DAG steps in parallel across connected endpoints.
   - Windows DPAPI persistent Ed25519 identity, DPAPI authorized peer allowlist, and `FRAU`/`FRAK` loopback IPC authentication across ports `49152` (Screen/Input), `49154` (File Transfer), and `49155` (DeskPilot Stream 6).

---

## Documentation Index

- Architecture & Stream Matrix: [docs/architecture.md](docs/architecture.md)
- Security & Relay Trust Boundaries: [docs/security.md](docs/security.md)
- Fresh Setup & Ideathon Judge Demo Guide: [docs/setup-and-demo-guide.md](docs/setup-and-demo-guide.md)
- Benchmarks & Honest Product Comparison: [docs/benchmarks-and-comparison.md](docs/benchmarks-and-comparison.md)
