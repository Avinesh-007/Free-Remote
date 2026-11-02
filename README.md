# FreeRemote

FreeRemote is a free, open, and secure remote-access application that enables users to control their Windows 10/11 PC from an Android device over the internet, including across different networks and NATs.

---

## Key Features

- **Account-Free Operation:** No mandatory user accounts or cloud storage of user credentials.
- **Direct P2P with Relay Fallback:** Encrypted peer-to-peer transport for minimal latency, with relay fallback when direct hole-punching is constrained.
- **Secure Device Pairing & Approval:** Explicit device pairing authorization and connection prompts on the Windows host.
- **Visible Session Indicator:** Clear, persistent visual indicator on Windows while a remote session is active.
- **Full Remote Interaction:** Mouse and keyboard input simulation, multi-monitor switching, clipboard synchronization, and two-way file transfer.
- **Windows Graphics Capture:** High-performance screen capture on Windows 10/11.

---

## Technology Stack

| Component | Technology | Role |
| :--- | :--- | :--- |
| **Android Client** | Kotlin + Jetpack Compose | Mobile UI, touch gesture input handling, hardware-accelerated video decoding |
| **Windows Host** | C# + .NET 10 | Host desktop application, UI controls, session indicators, screen capture & input simulation |
| **Networking Core** | Rust (`fr-net`) | Cross-platform cryptographic identity, P2P handshake, NAT traversal, frame framing |
| **Protocol Definitions** | Rust (`fr-proto`) | **Single source of truth** for messages, input events, clipboard, and control payloads |
| **Networking Experiment** | Rust (`iroh-poc`) | Isolated sandbox testing `iroh` (QUIC transport, DERP relays, hole-punching) |
| **Coordination Server** | Node.js + TypeScript | Ephemeral rendezvous & pairing coordination (no user account state persisted) |

---

## Monorepo Layout

```text
Free Remote/
├── apps/
│   ├── android/                  # Android application (Kotlin + Jetpack Compose)
│   └── windows/                  # Windows application (C# + .NET 10)
├── core/
│   ├── crates/
│   │   ├── fr-proto/             # Single source of truth for protocol messages
│   │   └── fr-net/               # Production Rust networking core
│   └── experiments/
│       └── iroh-poc/             # Isolated iroh testbed
├── server/                       # Node.js + TypeScript coordination service
├── shared/
│   └── assets/                   # Shared non-code assets (icons, graphics)
├── docs/                         # Project documentation
│   ├── architecture.md           # Architecture design & component responsibilities
│   └── security.md               # Security model, pairing, and session guarantees
├── .gitignore                    # Monorepo git ignore rules
└── README.md                     # Root project documentation
```

---

## Development Milestones

1. **Milestone 1 (Current Target):** 
   - Establish Rust networking foundation.
   - Test basic cross-platform communication between Windows and Android.
   - Conduct screen-frame transport throughput and latency experiments.
2. **Milestone 2:**
   - Isolated `iroh` protocol evaluation against baseline UDP/QUIC.
   - Evaluate NAT traversal success rate and relay fallback behavior.
3. **Milestone 3:**
   - Windows Graphics Capture pipeline integration.
   - Hardware-accelerated frame encoding & decoding pipelines.
4. **Milestone 4:**
   - FFI integration layer (C-ABI for Windows .NET P/Invoke, JNI/UniFFI for Android).
   - Input simulation, clipboard sync, file transfer, and UI completion.
