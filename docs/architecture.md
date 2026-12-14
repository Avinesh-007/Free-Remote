# DeskPilot Architecture

## 1. Strict Architectural Invariant

DeskPilot enforces one non-negotiable separation of responsibilities:

| Layer | Location | Allowed Responsibilities | Forbidden |
| :--- | :--- | :--- | :--- |
| **Central AI Orchestrator** | Android (`com.freeremote.android.deskpilot`) | NL planning, DAG scheduling, policy allowlist, human Risk Gate approvals, multi-endpoint coordination, state sync, crash reconciliation, postcondition verification | Delegating planning authority to Windows |
| **Network Transport Bridge** | Rust (`core/experiments/iroh-poc`) | Mutual TLS 1.3 / Ed25519 QUIC sessions, DPAPI identity & allowlist gate, Stream 1–6 routing, bounded backpressured loopback IPC (`49152`, `49154`, `49155`) | Inspecting or planning AI workflows |
| **Execution Endpoint** | Windows (`apps/windows/src/FreeRemote.Windows`) | Tier 1 native APIs, Tier 2 Windows UIA + delta versions, Tier 3 cropped visual fallback, SQLite WAL durable command journal, Screen Capture, `SendInput` | Any AI planner, LLM client, or autonomous scheduler |

---

## 2. Multi-Stream QUIC & Loopback IPC Architecture

| Stream / Port | Beacon / Handshake | Wire Protocol | Direction & Role |
| :--- | :--- | :--- | :--- |
| **Stream 1** | N/A | UTF-8 Ping/Reply | Client -> Host handshake authentication check |
| **Stream 2** | N/A | UTF-8 Probe/Ack | Host -> Client reverse connectivity probe |
| **Stream 3** | `FR_STREAM3_READY` (16B) | `FRFR` (29B BE hdr + JPEG <= 2 MiB) | Windows Capture (`49152`) -> Rust -> Android live screen |
| **Stream 4** | `FR_STREAM4_READY` (16B) | `FRIN` (25B LE hdr + 2..4B payload) | Android manual/visual input -> Rust -> Windows `SendInput` (`49152`) |
| **Stream 5** | `FR_STREAM5_READY` (16B) | `FRFT` (27B LE hdr + <= 65,552B) | Bidirectional chunked verified file transfer (`49154`) |
| **Stream 6** | `FR_STREAM6_READY` (16B) | `DPCR` (24B LE hdr + UTF-8 JSON) | Bidirectional structured DeskPilot commands, state deltas, reconciliation & fallback (`49155`) |

---

## 3. Stream 6 (`DPCR`) Binary Framing Layout

- Header Size: **24 bytes**, Little-Endian numeric fields
- Magic: `"DPCR"` (`0x44, 0x50, 0x43, 0x52`)
- Version: `1` (`u8`)
- `MsgType` (`u8`, `1..15`):
  1. `CAPABILITY_QUERY`
  2. `CAPABILITY_REGISTER`
  3. `COMMAND_REQUEST` (`<= 64 KiB` JSON payload cap)
  4. `COMMAND_ACK`
  5. `COMMAND_RESULT`
  6. `COMMAND_CANCEL`
  7. `STATE_SNAPSHOT_REQ`
  8. `STATE_DELTA`
  9. `VISUAL_FALLBACK_REQ`
  10. `VISUAL_FALLBACK_RESP`
  11. `RECONCILE_REQ`
  12. `RECONCILE_RESP`
  13. `HEARTBEAT_PING`
  14. `HEARTBEAT_PONG`
  15. `ERROR`
- Sequence (`u64` LE): monotonic per directional stream (`>= 1`).
- `SessionTag` (`u32` LE): isolates concurrent peer sessions on the Rust host router (`session_tag` per active QUIC session).
- `PayloadLength` (`u32` LE): bounded `<= 2 MiB`.

---

## 4. Plan -> Risk Gate -> Act -> Verify Pipeline

1. **Plan:** Android AI (`OpenAiCompatibleLlmProvider` or `DeterministicTaskPlanner`) creates a DAG of typed steps, validated by `PlanPolicyValidator` and persisted to `SqliteDeskPilotStore` before network dispatch.
2. **Risk Gate:** `HIGH` (and optionally `MEDIUM`) risk operations transition to `APPROVAL_REQUIRED`, pausing execution until explicit human confirmation in `HomeCommandCentreScreen` or `TaskCentreScreen`. Windows `DeskPilotService` independently enforces `approvedByUser == true` for `HIGH`-risk commands at the execution boundary.
3. **Act:** Command dispatches over Stream 6 (`DPCR`). Windows writes `EXECUTING` to `ExecutionJournal` (SQLite WAL, `synchronous=FULL`) *before* executing Tier 1 / Tier 2 / Tier 3 side effects.
4. **Verify:** Dependent verification steps (e.g. `fs.verify_file`) independently inspect file presence, byte size, SHA-256 checksum, and binary `%PDF-` / `%%EOF` structure before Android marks a task `COMPLETED`.

---

## 5. Multi-Endpoint Scheduling & Hybrid Recovery

- `MultiEndpointManager` manages concurrent `EndpointSession` instances keyed by cryptographic `EndpointId`.
- `DeskPilotOrchestrator` executes independent DAG branches concurrently across all online endpoints (`coroutineScope { readySteps.map { async { ... } } }`), reads collected documents back onto Android for synthesis, and writes/verifies final artifacts on the target computer.
- In **Hybrid Mode**, pausing a task halts new dispatches while keeping screen/input channels open. Resuming invokes `STATE_SNAPSHOT_REQ` + `RECONCILE_REQ`, catching manual changes or interrupted journal records (`UNKNOWN_OUTCOME`) before continuing.
