# DeskPilot Benchmarking, Measurements & Product Comparison

## 1. Measurement Methodology

DeskPilot separates **control/result bytes on Stream 6 (`DPCR`)**, **manual visual bytes on Stream 3 (`FRFR`)**, and **external LLM API bytes**:
- Packet framing overhead on Stream 6 (`DPCR`) is **24 bytes** plus compact UTF-8 JSON.
- Typical native/UIA command requests measure **110–195 bytes** (`test_dpcr_roundtrip_and_bounds` in `stream6.rs`, `testStream6DpcrFramingAndRejections` in `DeskPilotOrchestratorTest.kt`, and `DeskPilot B1` in `DeskPilotTests.cs`).
- Continuous manual remote viewing in Stream 3 transmits `640x360` JPEG frames (`FRFR`, 29-byte header + compressed JPEG frame, typically ~25–45 KB/frame at 8–15 FPS ≈ 200–650 KB/s).

---

## 2. Observed Test & Benchmark Evidence (Strictly Verified vs. Unverified)

| Metric / Verification Item | Measured Result | Verification Environment | Notes / Scope |
| :--- | :--- | :--- | :--- |
| **Compact Command Wire Size (`DPCR`)** | `< 200 bytes` (`fs.list` command: ~100–130B verified) | Rust `stream6.rs`, C# `DeskPilotTests.cs`, Kotlin `DeskPilotOrchestratorTest.kt` | Executed in CI & local JUnit |
| **Synthetic / In-Memory Benchmark Suite (`BenchmarkRunner`, 3 runs)** | Bandwidth reduction `> 90%` vs Stream 3 baseline (`0` duplicate side effects) | `DeskPilotOrchestratorTest.testAdaptiveVisualFallbackAndBenchmarkSuite` | In-memory fake transport verifying math & dedup accounting |
| **Durable SQLite WAL Recovery & Dedup Guard** | `1` ambiguous interrupted command -> `RECONCILIATION_REQUIRED`; `0` duplicate writes on replay (`DuplicatesPrevented = 1`) | C# `DeskPilotTests` (`DeskPilot G1`) | Real `Microsoft.Data.Sqlite` WAL database in CI |
| **Multi-Computer Parallel Search + PDF Export + Verify** | `2` endpoints searched concurrently (`fs.search`), PDF exported (`doc.export_pdf`) & verified (`fs.verify_file`) | Kotlin `DeskPilotOrchestratorTest` + C# `DeskPilot C1` (real `%PDF-1.4` + real XLSX extraction) | Orchestrator verified with `FakeEndpointTransport`; real PDF/XLSX execution verified in Windows C# tests |
| **QUIC Stream 6 End-to-End Loopback** | Full `FR_STREAM6_READY` -> authenticated `127.0.0.1:49155` IPC -> DPCR response roundtrip | Rust `test_end_to_end_iroh_stream6_pipeline` & `test_stream6_ipc_auth_and_session_routing` | Real `iroh 1.4.1` endpoints & real TCP loopback sockets in CI |
| **Physical Multi-Computer Field Benchmarks (WAN / Packet Loss / Latency Shaping)** | **Not Executed Live** | N/A | Requires 2+ physical Windows machines + Android phone with `tc`/network-shaping WAN tests; **not claimed as tested** |

---

## 3. Honest Comparison Against Existing Solutions

1. **Conventional Remote Desktop Tools (TeamViewer, AnyDesk, Chrome Remote Desktop):**
   - Stream full continuous screen pixels and accept low-level mouse/keyboard events; reliable manual access, but high bandwidth under autonomous repetition and no built-in cross-machine semantic planning, risk gates, or command-level journal reconciliation.
2. **Existing AI Computer-Use / OS Agent Products (OpenAI Operator / Computer-Using Agent, Anthropic Computer Use, Windows Copilot / Local Desktop Agents):**
   - Modern AI computer-use products already exist and can control UI screens or OS features via screenshots, accessibility APIs, or vendor cloud backends.
   - **DeskPilot's Specific Design Niche (Prototype Contribution):**
     - Strictly centralizes orchestration on the user's **Android phone** across multiple heterogeneous Windows endpoints (zero autonomous AI agents on target PCs).
     - Combines **peer-to-peer mutual TLS (`iroh` + DPAPI allowlist)** with **intent-first Tier 1/2 commands (`< 200B`), SQLite WAL crash-safe reconciliation (`UNKNOWN_OUTCOME` before retry), adaptive cropped visual fallback, and seamless Hybrid human takeover** without mandatory proprietary cloud orchestration servers.

---

## 4. Capability Implementation Status Matrix

| Category | Implemented & Tested (CI / Local) | Partially Implemented / Hardware-Dependent | Not Run Live Yet |
| :--- | :--- | :--- | :--- |
| **Single Android AI + Zero Windows AI Architecture** | Orchestrator, `PlanPolicyValidator`, `OpenAiCompatibleLlmProvider`, `DeterministicTaskPlanner`, Android SQLite WAL store, Windows `hasLocalAi=false` | Live external LLM inference requires user-supplied API key in `AndroidKeyStore` | Live OpenAI/Gemini HTTP roundtrip with user key |
| **Stream 6 Protocol & Three-Tier Windows Engine** | `stream6.rs`, `DeskPilotProtocol.cs`, `Stream6Protocol.kt`, `Tier1NativeExecutor` (incl. XLSX/DOCX/PDF), `Tier2UiaExecutor` deltas, `DeskPilotService` | `Tier2UiaExecutor` live `AutomationElement` & `Tier3VisualExecutor` GDI region screen capture compile cleanly; headless CI tests use injected providers for screen/UIA nodes | Live interactive Win11 desktop UIA tree manipulation & GDI cropped capture |
| **Multi-Computer Orchestration & Streams 1–5** | Rust bounded concurrent sessions (`MAX=4`), `MultiEndpointManager`, parallel coroutine wave execution, `EndpointSession` beacon routing | Multi-computer parallel DAG verified in Kotlin JUnit + Rust Stream 6 tests | Physical 2-PC + Android field demo across WAN/NAT |
| **Security & Phase 0 Controls** | DPAPI host identity & peer allowlist, port `49152`/`49154`/`49155` `FRAU`/`FRAK` tokens, `SEC-3A-01..03`, `PlanPolicyValidator`, boundary `HIGH`-risk guard | Local Smart App Control blocks executing unsigned Rust/C# `.exe`/`.dll` on this dev machine; mitigated by clean CI runners | Live Android APK install & manual Stream 3/4/5 regression pass on device |
