# FreeRemote - iroh Networking Proof of Concept (Milestone 1)

This isolated crate tests peer-to-peer authenticated QUIC communication using `iroh` (`v1.4.1`), prepared for cross-device and cross-network evaluation.

---

## Capabilities & Architecture

- **Mutual Ed25519 Cryptographic Authentication:** Every peer generates an Ed25519 keypair and is identified solely by its public `EndpointId`. Connection certificates are verified during the TLS 1.3 handshake before any stream data is processed.
- **Zero Secret Exposure:** Private keys and secrets are never logged or exposed across the wire.
- **Relay & WAN Discovery:** On startup, the host queries its home relay (`endpoint.online()`) to populate global reachability coordinates (DERP relay URL and reflexive public IP) alongside local LAN interfaces.
- **Transport Diagnostics (Direct P2P vs. Relay):** Inspects active QUIC paths (`conn.paths()`) to report in real time whether traffic is traveling over:
  - `[DIRECT P2P (UDP/IP)]`: Direct socket-to-socket UDP communication (optimal low-latency path).
  - `[RELAY FALLBACK (DERP)]`: Encrypted relay routing when direct NAT traversal is obstructed by symmetric firewalls.
- **Duplex Bidirectional Streams:**
  - Client initiates Stream 1, sends a ping payload, and receives an authenticated reply.
  - Host initiates Stream 2, sends a reverse probe payload, and receives a verified acknowledgment.
- **Robust Multi-Format Address Input:**
  - **Compact Hex:** Shell-safe string with no quotes or spaces. Ideal for terminal execution and chat sharing.
  - **Raw JSON:** Full serialized `EndpointAddr` structure.
  - **File:** Path to a text file containing either format.

---

## Local Verification Commands

### Mode 1: Automated Local Demo
```powershell
cd core/experiments/iroh-poc
cargo run -- demo
```

### Mode 2: Multi-Process Local Test (Two Windows)
**Window 1 (Host):**
```powershell
cd core/experiments/iroh-poc
cargo run -- host --once
```

**Window 2 (Client):**
```powershell
cd core/experiments/iroh-poc
cargo run -- client "<paste-hex-connection-string>"
```

---

## Cross-Device Instructions (Two Computers over Different Networks)

Follow these steps to test peer-to-peer connectivity between two separate physical computers (e.g., Computer A on Home Wi-Fi, Computer B on Mobile Hotspot / Cellular / Office Network):

### Step 1: On Computer A (Host PC / Windows)
1. Open PowerShell or terminal in `core/experiments/iroh-poc`.
2. Start the host server:
   ```powershell
   cargo run --release -- host
   ```
   *(Running in continuous mode keeps the host listening indefinitely until you press `Ctrl+C`)*
3. When initialized, the host will display its public `Endpoint ID` and a **Compact Hex Connection String**:
   ```text
   CONNECTION STRING FOR REMOTE CLIENT:
   (Option A: Compact Hex - recommended for command line / chat)
   7b226964223a22...
   ```
4. Copy the long hex string.

### Step 2: On Computer B (Client / Second PC or Laptop)
1. Open terminal in `core/experiments/iroh-poc` on the second computer.
2. Run the client with the host's connection string as an argument:
   ```powershell
   cargo run --release -- client "<PASTED_HEX_STRING>"
   ```

### Step 3: Observe Transport Path Logs on Both Devices
Look for the `[CLIENT:NET]` and `[HOST:NET]` log outputs:
- If UDP hole-punching succeeds, you will see:
  ```text
  Active Selected Path: [DIRECT P2P (UDP/IP)] Remote: <public-or-local-ip> (RTT: ~XXms)
  ```
- If direct hole-punching is blocked by a restrictive NAT or carrier firewall, you will see automatic fallback:
  ```text
  Active Selected Path: [RELAY FALLBACK (DERP)] Remote: <relay-url> (RTT: ~XXms)
  ```
Both modes maintain full end-to-end encryption.
