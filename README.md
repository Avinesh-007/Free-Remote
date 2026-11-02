# FreeRemote

FreeRemote is a free, open-source, and secure remote-access application that enables users to view and control their Windows 10/11 PC from an Android mobile device over authenticated peer-to-peer (P2P) QUIC connections across local networks and the internet.

---

## Current Status: Milestone 4 Complete

- **Milestone 1:** P2P iroh QUIC transport foundation & mutual TLS 1.3 authentication. *(Completed)*
- **Milestone 2:** Cross-network NAT traversal and DERP relay fallback evaluation. *(Completed)*
- **Milestone 3:** Windows Graphics Capture, JPEG screen-frame streaming, and Android live display with real-time telemetry. *(Completed & Physically Verified)*
- **Milestone 4:** Bidirectional remote input control (Direct Touch, Virtual Trackpad, Soft Keyboard, Windows owner permission gate, local Emergency Stop). *(Completed & Physically Verified)*

---

## Key Features

- **No Mandatory Cloud Accounts:** Endpoints establish direct cryptographic identity via public/private key pairs without centralized user databases.
- **Mutual TLS 1.3 QUIC Transport (`iroh`):** End-to-end encrypted peer-to-peer transport with automatic hole-punching and low-latency relay fallback.
- **Dedicated Multi-Stream Architecture:**
  - **Stream 1:** Client-initiated bidirectional ping-pong authentication handshake.
  - **Stream 2:** Host-initiated reverse connectivity probe.
  - **Stream 3:** Dedicated unidirectional screen streaming bridge (`FR_STREAM3_READY` beacon, 29-byte `FRFR` binary headers).
  - **Stream 4:** Dedicated bidirectional remote input control (`FR_STREAM4_READY` beacon, 25-byte `FRIN` binary headers).
- **Full-Duplex Local Loopback TCP IPC:** High-performance bidirectional IPC on `127.0.0.1:49152` bridging the Rust networking core to the Windows C# desktop application.
- **Direct Touch Control:** Pixel-accurate touch mapping compensating for `ContentScale.Fit` letterboxing and pillarboxing:
  - Single tap = Left click.
  - Long press (> 500ms) = Right click with native haptic vibration feedback.
  - Drag = Pointer movement, with optional "Hold Left / Drag Lock" for dragging windows and selecting text.
- **Virtual Trackpad Mode:** Responsive touch surface with relative cursor gliding, tap-to-click, two-finger right click, and dedicated thumb buttons.
- **Keyboard Integration:** Alphanumeric text entry via Android Soft Keyboard and quick navigation buttons (`Esc`, `Tab`, `Enter`, `Space`, `Backspace`, `←`, `↑`, `↓`, `→`).
- **Owner Security & Emergency Stop:**
  - Remote control is **disabled by default** on Windows.
  - Windows owner must explicitly enable the "Allow Remote Input" permission gate.
  - Persistent, always-on-top Sharing Indicator window displays session awareness and turns amber when remote control is active.
  - Local **Stop Remote Control** button and emergency hotkeys (`Escape` and `Pause`) immediately revoke remote input, releasing any held mouse buttons while leaving screen viewing intact.
- **Keystroke Privacy:** Typed characters and virtual key values are strictly excluded from host and client logging.

---

## Wire Protocols

### 1. Screen Streaming Protocol (`FRFR`)
- Header Size: **29 bytes** (Big-Endian)
- Magic: `FRFR` (ASCII)
- Layout: `Magic (4B) | Sequence (8B) | TimestampMs (8B) | Width (2B) | Height (2B) | Codec (1B: 1=JPEG) | PayloadLen (4B)`

### 2. Input Control Protocol (`FRIN`)
- Header Size: **25 bytes** (Little-Endian)
- Magic: `FRIN` (ASCII)
- Layout: `Magic (4B) | Sequence (8B) | TimestampMs (8B) | EventType (1B) | PayloadLen (4B)`
- Event Types:
  - `1`: `MouseMoveAbsolute` (Payload 4B: `normX: u16`, `normY: u16` in $0..65535$)
  - `2`: `MouseMoveRelative` (Payload 4B: `deltaX: i16`, `deltaY: i16` in $[-2000, 2000]$)
  - `3`: `MouseButton` (Payload 2B: `button: u8` [1=Left, 2=Right, 3=Middle], `state: u8` [1=Down, 2=Up, 3=Click])
  - `4`: `KeyboardChar` (Payload 2B: `utf16CodeUnit: u16`)
  - `5`: `KeyboardKey` (Payload 2B: `virtualKey: u8`, `state: u8` [1=Down, 2=Up, 3=Click])

---

## Monorepo Layout

```text
Free Remote/
├── apps/
│   ├── android/                          # Android Client Application
│   │   └── app/src/main/java/.../
│   │       ├── IrohClient.kt             # Iroh QUIC transport (Streams 1, 2, 3, 4)
│   │       ├── InputProtocol.kt          # FRIN protocol encoder & CoordinateMapper
│   │       └── MainActivity.kt           # Jetpack Compose UI (Touch, Trackpad, Keyboard)
│   └── windows/                          # Windows Host Application
│       └── src/FreeRemote.Windows/
│           ├── MainWindow.xaml / .cs     # Main control panel & permission settings
│           ├── Views/
│           │   └── SharingIndicatorWindow.xaml # Always-on-top indicator & Emergency Stop
│           ├── Input/
│           │   ├── InputProtocol.cs      # FRIN binary parser & validator
│           │   └── InputInjectionService.cs # Win32 SendInput & SetCursorPos engine
│           └── Network/
│               └── CaptureIpcClient.cs   # Full-duplex loopback TCP IPC client
├── core/
│   └── experiments/
│       └── iroh-poc/                     # Rust Networking Core & Host Daemon
│           └── src/main.rs               # Iroh host, Stream 3/4 bridge & TCP IPC server
├── docs/                                 # Architecture & design specifications
├── .gitignore                            # Monorepo git ignore rules
└── README.md                             # Project overview & documentation
```

---

## Building and Running

### Prerequisites
- **Windows Host:** Windows 10 version 2004 (Build 19041) or Windows 11; .NET 10 SDK; Rust 1.80+ (MSVC toolchain).
- **Android Client:** Android 8.0+ (API level 26+); JDK 17+; Android SDK 34.

### 1. Start the Rust Networking Host
```powershell
cd core\experiments\iroh-poc
cargo run -- host
```
The host will print its public Endpoint ID and direct addresses, bind to `127.0.0.1:49152`, and display the compact connection string for remote clients.

### 2. Start the Windows Screen Capture & Input Application
```powershell
dotnet run --project apps\windows\src\FreeRemote.Windows\FreeRemote.Windows.csproj -c Release
```
- The application automatically connects to the local Rust host IPC on `127.0.0.1:49152`.
- Click **Start Sharing** to initiate desktop screen capture.
- Enable the **Allow Remote Control** checkbox under *Remote Control Security & Permission* to authorize Android input.

### 3. Build & Install Android Application
```powershell
$env:JAVA_HOME = "C:\Program Files\Android\Android Studio\jbr"
cd apps\android
.\gradlew.bat assembleDebug
```
Install the generated APK (`apps\android\app\build\outputs\apk\debug\app-debug.apk`) onto your Android device:
```powershell
adb install -r apps\android\app\build\outputs\apk\debug\app-debug.apk
```
- Paste the connection string from the Windows host into the Android app.
- Tap **Connect & Stream**.
- Once connected, toggle between **Direct Touch** and **Trackpad** to control the PC. Tap **Soft Keyboard** to enter text.

---

## Automated Test Suites

### Rust Unit & Pipeline Integration Tests
```powershell
cargo test --manifest-path core\experiments\iroh-poc\Cargo.toml
```
- 13 passed, 0 failed (covers FRIN packet bounds, key whitelist, full-duplex TCP IPC, reconnection resilience, and end-to-end QUIC multi-stream pipeline).

### Android Unit Tests
```powershell
$env:JAVA_HOME = "C:\Program Files\Android\Android Studio\jbr"
cd apps\android
.\gradlew.bat testDebugUnitTest
```
- 16 passed, 0 failed (covers FRIN header serialization, endianness, boundary clamping, letterbox calculations, and sequence monotonicity).

---

## Known Limitations & Next Steps (Milestone 5)

1. **Single Monitor Baseline:** Input mapping and screen capture currently target the primary monitor. Multi-monitor enumeration and runtime switching will be addressed in Milestone 5.
2. **Key Whitelist:** For security, privileged system shortcuts (e.g. Windows key, Alt+Tab, Ctrl+Alt+Del) are intentionally excluded and restricted to ordinary Unicode text and basic navigation keys.
3. **Video Codec Evolution:** Screen transmission currently utilizes high-quality JPEG compression over QUIC. Hardware-accelerated H.264/H.265 encoding will be introduced in subsequent milestones for high-framerate streaming.
