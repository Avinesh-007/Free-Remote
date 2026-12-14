# DeskPilot Security Model & Trust Boundaries

## 1. Identity, Pairing & Transport Security

- **Persistent Windows Host Identity (`identity.rs`):** Ed25519 keypair persisted inside Windows DPAPI (`CryptProtectData` scoped to current Windows user) at `%LOCALAPPDATA%\FreeRemote\host_identity.dpapi` (`FRID` magic envelope). Corrupted files are quarantined rather than silently reused without logging secrets.
- **Mutual QUIC TLS 1.3 + Explicit Peer Allowlist (`pairing.rs`):** Every incoming QUIC connection presents an authenticated peer `EndpointId`. `authorize_peer_connection` checks the DPAPI-protected allowlist (`authorized_peers.dpapi`) *before* opening Streams 1–6 and closes unauthorized peers with error `403`. Peers are managed via `peers list|approve|revoke` and `--strict-pairing`.
- **Loopback IPC Authentication (`win_security.rs`, `LoopbackIpcAuth.cs`):** All three local bridges (`127.0.0.1:49152`, `49154`, `49155`) require a 32-byte CSPRNG session token written under explicit owner-only NTFS ACL (`O:{sid}D:P(A;;GA;;;{sid})`, `CREATE_NEW | FILE_FLAG_OPEN_REPARSE_POINT`). Clients must complete the 36-byte `FRAU` -> `FRAK` constant-time handshake within 2 seconds before any frame, input, file, or DeskPilot command packet is accepted or replaces active handlers.

## 2. Relay Infrastructure & Network Trust Boundaries

DeskPilot inherits `iroh`'s QUIC transport with NAT traversal (direct UDP hole-punching) and home DERP relay fallback:
- **End-to-End Encrypted Payloads:** QUIC TLS 1.3 keys negotiate end-to-end between Android's Ed25519 keypair and the Windows host's Ed25519 keypair. Relays cannot read screen frames, `DPCR` arguments, document contents, or transferred files.
- **Metadata Observable by Relay Infrastructure (Honest Boundary):** When NAT forces relay fallback, relay operators can observe both peers' public `EndpointId`s, connection start/stop timing, source IP addresses, and ciphertext packet sizes/timing. Relays can also drop traffic (DoS). Users requiring strict traffic-analysis immunity must connect directly over LAN/VPN where relay hops are avoided.

## 3. Execution-Boundary Safeguards on Windows

- **No Arbitrary Shell Execution:** `Tier1NativeExecutor` exposes fixed, allowlisted native operations (`fs.*`, `doc.*`, `sys.info`, `clipboard.*`, `app.launch_allowlisted`) and rejects non-allowlisted executables (`powershell.exe`, `cmd.exe`, etc.) on both Android (`PlanPolicyValidator`) and Windows (`DeskPilotService`).
- **Path Containment & Reparse-Point Protection:** File reads/writes/searches are restricted strictly to configured permitted directories (defaulting to `%USERPROFILE%\Documents`, `Desktop`, `Downloads`), validated through `FileTransferProtocol.SanitizeFileName`, `ValidateDestinationContainment`, and ancestor reparse-point checks. Standard NTFS TOCTOU race limitations between path validation and file promotion remain documented; atomic sibling temp files with `FileMode.CreateNew` minimize exposure windows.
- **Remote Input & Clipboard Gating:** `InputInjectionService` starts with `IsRemoteControlAllowed = false`. UIA writes (`uia.invoke`, `uia.set_value`, `uia.select_item`), `visual.click`, `visual.type_text`, and `clipboard.set` fail closed (`PERMISSION_DENIED`) unless enabled by the Windows owner. Local **Esc** / **Pause** or UI **Emergency Stop** immediately revokes input and cancels in-flight DeskPilot tasks.

## 4. Android Credential & Data Protection

- **External LLM API Keys:** Encrypted at rest using `AndroidKeyStore` (`AES/GCM/NoPadding`, 256-bit key alias `deskpilot_llm_secret_key_v1`) in `AndroidKeystoreSecretStore.kt`. Zero hardcoded API keys exist in source code or build files.
- **Privacy Logging Hygiene:** Passwords, raw API keys, session IPC tokens, private Ed25519 bytes, keystroke payloads, and full document bodies are excluded from diagnostic logs.

## 5. Windows Smart App Control & Authenticode Integrity

- **Why Unsigned CI Artifacts Fail Under Enforced SAC:** Unsigned GitHub Actions build artifacts carry no Authenticode signature (`Status = NotSigned`) and have no Microsoft Intelligent Security Graph reputation, causing Windows Smart App Control (`VerifiedAndReputablePolicyState = 1`) to block execution (`os error 4551`).
- **Complete Dependency Signing Requirement:** Inspecting the Release build tree shows `Microsoft.Data.Sqlite.dll`, `Microsoft.Windows.SDK.NET.dll`, and `WinRT.Runtime.dll` are Microsoft-signed (`CN=Microsoft Corporation`), whereas `iroh-poc.exe`, `FreeRemote.Windows.exe`, `FreeRemote.Windows.dll`, `e_sqlite3.dll` (all bundled architectures), `SQLitePCLRaw.*.dll`, and `.ps1` scripts are unsigned (`NotSigned`). All unsigned binaries and scripts must receive RSA-SHA256 Authenticode signatures with RFC 3161 timestamps from a Microsoft-trusted root (Azure Trusted Signing PublicTrust or a Public CA in the Microsoft Trusted Root Program). Self-signed certificates remain untrusted under Smart App Control.
- **Release Integrity Verification:** `scripts/release/Sign-DeskPilotRelease.ps1` preserves Microsoft vendor signatures untouched, signs inner unsigned `.dll`s before `.exe` apphosts, enforces `signtool verify /pa` for production builds, and writes `manifest.sha256` with SHA-256 checksums and per-binary Authenticode signers.
