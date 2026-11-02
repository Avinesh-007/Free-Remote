# FreeRemote System Architecture

## Overview

FreeRemote is built around a cross-platform, modular architecture where platform-specific application code (Android and Windows) delegates networking, security, and protocol serialization to a shared Rust core, with rendezvous facilitated by a lightweight coordination service.

```text
┌─────────────────────────┐                         ┌─────────────────────────┐
│     Android Client      │                         │      Windows Host       │
│ Kotlin + Jetpack Compose│                         │       C# + .NET 10      │
└────────────┬────────────┘                         └────────────┬────────────┘
             │                                                   │
             │ (Future FFI: JNI/UniFFI)         (Future FFI: P/Invoke/C-ABI)
             ▼                                                   ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                            Rust Core (`core/`)                              │
│                                                                             │
│  ┌─────────────────────────┐                   ┌─────────────────────────┐  │
│  │    fr-proto (crate)     │                   │     fr-net (crate)      │  │
│  │ Single Source of Truth  │◄──────────────────┤ E2EE, Framing, P2P NAT, │  │
│  │ Serialized Messages     │                   │ Relay Fallback Engine   │  │
│  └─────────────────────────┘                   └───────────┬─────────────┘  │
└────────────────────────────────────────────────────────────┼────────────────┘
                                                             │
                    Direct P2P Encrypted Stream              │
                ◄────────────────────────────────────────────►
                                     ▲
                                     │ (Rendezvous / Signaling)
                                     ▼
                        ┌─────────────────────────┐
                        │   Coordination Server   │
                        │   Node.js + TypeScript  │
                        │  (No persistent state)  │
                        └─────────────────────────┘
```

---

## Architectural Principles

### 1. Single Source of Truth for Protocols (`core/crates/fr-proto`)
All message schemas, frame metadata, input events (mouse delta, touch gestures, key presses), clipboard payloads, and session control packets are defined strictly within `core/crates/fr-proto`.
- No duplicate schemas are maintained between folders.
- Serialization and deserialization rules are centralized, eliminating schema drift between platforms.

### 2. Isolated Networking Experimentation (`core/experiments/iroh-poc`)
Evaluating experimental transports such as `iroh` (QUIC, hole-punching, DERP relaying) is conducted within an isolated crate.
- Production networking logic (`fr-net`) remains clean and insulated from experimental churn.
- Architectural decisions on transport are validated with concrete latency, throughput, and NAT traversal metrics before integration.

### 3. Phased FFI Integration
The Rust FFI layer (C-ABI for .NET P/Invoke and JNI/UniFFI for Android) is intentionally deferred until:
- The protocol schemas are finalized.
- Raw network communication between Windows and Android has been verified in Milestone 1.

---

## Component Responsibilities

### `apps/android` (Android Client)
- **UI Framework:** Kotlin + Jetpack Compose.
- **Display Pipeline:** `SurfaceView` / `TextureView` backed by Android `MediaCodec` for hardware-accelerated video decoding.
- **Input Capture:** Touch gestures (single tap, two-finger scroll, pinch zoom, dragging) translated to mouse coordinate deltas and clicks, alongside virtual keyboard entry.
- **Session Lifecycle:** Displaying connection requests, displaying stream status, and file transfer manager.

### `apps/windows` (Windows Host & Client)
- **UI & System Integration:** C# + .NET 10 desktop application with system tray integration.
- **Session Indicators:** Prominent, non-intrusive floating indicator alerting the local user whenever a remote session is active.
- **Approval Modals:** Prompts requiring user confirmation before accepting newly paired devices or incoming connections.
- **Screen Capture:** Windows Graphics Capture (`Windows.Graphics.Capture`) API with multi-monitor selection, high refresh rate support, and optional cursor capture toggle.
- **Input Simulation:** OS-level mouse and keyboard event simulation via Windows `SendInput` API.

### `core/crates/fr-proto` (Shared Protocol Definitions)
- Message serialization/deserialization logic.
- Input events (mouse coordinates, button states, wheel scroll, keyboard keys).
- Video frame metadata (timestamp, frame index, keyframe flag, resolution).
- Control messages (pairing handshake, approval response, monitor switch requests, ping/pong).
- File transfer protocol (chunking, checksums, transfer status).

### `core/crates/fr-net` (Production Rust Networking)
- Cryptographic identity management using Ed25519 keypairs.
- Direct peer-to-peer transport with NAT traversal (STUN/ICE/UPnP).
- Authenticated End-to-End Encryption (E2EE) using modern ciphers (e.g. ChaCha20-Poly1305 / AES-GCM).
- Stream multiplexing (control channel, video channel, input channel, file transfer channel).
- Automated relay fallback routing when direct P2P connections are blocked by symmetric NATs.

### `core/experiments/iroh-poc` (Iroh Sandbox)
- Proof-of-concept testing of `iroh` capabilities.
- Measuring connection establishment times across symmetric NATs.
- Evaluating DERP relay latency and throughput for high-framerate screen transmission.

### `server` (Backend Coordination Service)
- Ephemeral rendezvous signaling over WebSockets/HTTPS.
- Relay fallback coordinator.
- Zero credential storage: pairing codes expire quickly and exchange public keys without storing accounts or passwords on the server.

---

## Milestone 1 Strategy: Rust Cross-Platform Baseline

The immediate first technical milestone focuses on:
1. Setting up a standalone Rust networking harness between Windows and Android.
2. Validating bidirectional packet exchange over local and remote networks.
3. Conducting initial screen-frame transport tests (measuring frame drop rates, bitrate control, and throughput) before implementing GUI and OS capture layers.
