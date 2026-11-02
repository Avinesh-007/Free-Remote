# FreeRemote Security & Privacy Model

FreeRemote is designed with a "security-by-default, zero-knowledge" philosophy. Because remote access tools have high privilege, the system enforces strict safeguards at every layer.

---

## Core Security Pillars

### 1. No Mandatory User Accounts
- Users are not required to create accounts, supply email addresses, or store passwords on central servers.
- Devices are identified solely by cryptographic public keys generated locally on the device (Ed25519).

### 2. Cryptographic Device Pairing
- **One-Time Pairing Exchange:** When an Android device connects to a Windows host for the first time, a short-lived numeric pairing code or QR code is used to perform a mutual cryptographic handshake.
- **Key Exchange:** Both peers establish an authenticated session using Diffie-Hellman (X25519) combined with their static Ed25519 identity keys.
- **Known Device Registry:** Paired devices are stored locally in an authorized-peers store on the host machine.

### 3. Explicit Host Approval for Connections
- When an incoming connection request is received from a new or known device, the Windows host can require interactive user approval.
- The approval dialog displays the connecting device's name, fingerprint, and timestamp.
- No remote party can initiate a session silently without host awareness.

### 4. Visible Remote-Session Indicator
- Whenever a remote session is active, FreeRemote displays a persistent, visible on-screen indicator on the Windows desktop.
- The indicator provides immediate one-click disconnection capabilities for the local user.
- Prevents stealth or unauthorized background access.

### 5. End-to-End Encryption (E2EE)
- All network channels (video frames, input simulation, clipboard sync, file transfer) are encrypted end-to-end using authenticated encryption (AEAD: ChaCha20-Poly1305).
- Intermediate coordination servers or relay nodes never possess the session encryption keys and cannot decrypt or tamper with session payloads.

### 6. Fine-Grained Permissions
- Local host users can configure granular permissions:
  - Allow / Disallow remote mouse & keyboard control (View-only mode).
  - Allow / Disallow clipboard synchronization.
  - Allow / Disallow file transfer.
