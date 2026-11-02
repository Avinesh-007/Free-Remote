use anyhow::{anyhow, Context, Result};
use iroh::{endpoint::presets, Endpoint, EndpointAddr, EndpointId};
use std::env;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, Mutex};
use tokio::time::timeout;

const ALPN: &[u8] = b"freeremote/poc/1";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const IO_TIMEOUT: Duration = Duration::from_secs(15);
const RELAY_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(5);

// Milestone 4: Remote Input Protocol (FRIN) Definitions & Constants
pub const FRIN_MAGIC: &[u8; 4] = b"FRIN";
pub const FRIN_HEADER_SIZE: usize = 25;
pub const MAX_INPUT_PACKET_SIZE: usize = 64;
pub const STREAM4_BEACON: &[u8; 16] = b"FR_STREAM4_READY";

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputEventType {
    MouseMoveAbsolute = 1,
    MouseMoveRelative = 2,
    MouseButton = 3,
    KeyboardChar = 4,
    KeyboardKey = 5,
}

impl TryFrom<u8> for InputEventType {
    type Error = &'static str;
    fn try_from(val: u8) -> Result<Self, Self::Error> {
        match val {
            1 => Ok(InputEventType::MouseMoveAbsolute),
            2 => Ok(InputEventType::MouseMoveRelative),
            3 => Ok(InputEventType::MouseButton),
            4 => Ok(InputEventType::KeyboardChar),
            5 => Ok(InputEventType::KeyboardKey),
            _ => Err("Invalid EventType"),
        }
    }
}

pub const VK_BACK: u8 = 0x08;
pub const VK_TAB: u8 = 0x09;
pub const VK_RETURN: u8 = 0x0D;
pub const VK_ESCAPE: u8 = 0x1B;
pub const VK_SPACE: u8 = 0x20;
pub const VK_LEFT: u8 = 0x25;
pub const VK_UP: u8 = 0x26;
pub const VK_RIGHT: u8 = 0x27;
pub const VK_DOWN: u8 = 0x28;

pub fn is_allowed_virtual_key(vk: u8) -> bool {
    matches!(vk, VK_BACK | VK_TAB | VK_RETURN | VK_ESCAPE | VK_SPACE | 0x25..=0x28)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrinPacket {
    pub sequence: u64,
    pub timestamp_ms: u64,
    pub event_type: InputEventType,
    pub payload_len: u32,
    pub raw_bytes: Vec<u8>,
}

/// Parses and validates a 25-byte FRIN header + payload according to Milestone 4 specs.
/// Validates magic, sequence monotonicity, payload length, and value bounds.
pub fn parse_and_validate_frin(
    data: &[u8],
    last_sequence: &mut Option<u64>,
) -> Result<FrinPacket, String> {
    if data.len() < FRIN_HEADER_SIZE {
        return Err(format!(
            "Packet length {} too short for FRIN header (min 25 bytes)",
            data.len()
        ));
    }

    if data.len() > MAX_INPUT_PACKET_SIZE {
        return Err(format!(
            "Packet length {} exceeds maximum allowed ({} bytes)",
            data.len(),
            MAX_INPUT_PACKET_SIZE
        ));
    }

    if &data[0..4] != FRIN_MAGIC {
        return Err(format!("Invalid FRIN magic: {:?}", &data[0..4]));
    }

    let sequence = u64::from_le_bytes(data[4..12].try_into().unwrap());
    let timestamp_ms = u64::from_le_bytes(data[12..20].try_into().unwrap());
    let event_type_raw = data[20];
    let payload_len = u32::from_le_bytes(data[21..25].try_into().unwrap());

    if data.len() != FRIN_HEADER_SIZE + payload_len as usize {
        return Err(format!(
            "Mismatched packet size: buffer is {} bytes, header indicates {} bytes",
            data.len(),
            FRIN_HEADER_SIZE + payload_len as usize
        ));
    }

    let event_type = InputEventType::try_from(event_type_raw)
        .map_err(|_| format!("Unknown EventType: {}", event_type_raw))?;

    let expected_payload_len: u32 = match event_type {
        InputEventType::MouseMoveAbsolute => 4,
        InputEventType::MouseMoveRelative => 4,
        InputEventType::MouseButton => 2,
        InputEventType::KeyboardChar => 2,
        InputEventType::KeyboardKey => 2,
    };

    if payload_len != expected_payload_len {
        return Err(format!(
            "Invalid payload length for {:?}: expected {}, got {}",
            event_type, expected_payload_len, payload_len
        ));
    }

    // Sequence must be strictly monotonically increasing
    if let Some(prev) = *last_sequence {
        if sequence <= prev {
            return Err(format!(
                "Out-of-order or duplicate sequence: got {}, last seen {}",
                sequence, prev
            ));
        }
    }

    let payload = &data[FRIN_HEADER_SIZE..];

    // Event-specific boundary and whitelist validation
    match event_type {
        InputEventType::MouseMoveAbsolute => {
            let _norm_x = u16::from_le_bytes(payload[0..2].try_into().unwrap());
            let _norm_y = u16::from_le_bytes(payload[2..4].try_into().unwrap());
            // norm_x and norm_y are naturally <= 65535 by definition of u16
        }
        InputEventType::MouseMoveRelative => {
            let delta_x = i16::from_le_bytes(payload[0..2].try_into().unwrap());
            let delta_y = i16::from_le_bytes(payload[2..4].try_into().unwrap());
            if !(-2000..=2000).contains(&delta_x) || !(-2000..=2000).contains(&delta_y) {
                return Err(format!(
                    "Relative movement out of bounds: ({}, {}) not in [-2000, 2000]",
                    delta_x, delta_y
                ));
            }
        }
        InputEventType::MouseButton => {
            let button = payload[0];
            let state = payload[1];
            if !(1..=3).contains(&button) {
                return Err(format!("Invalid mouse button: {}", button));
            }
            if !(1..=3).contains(&state) {
                return Err(format!("Invalid mouse button state: {}", state));
            }
        }
        InputEventType::KeyboardChar => {
            // 2-byte utf-16 code unit. Privacy: Do not log or inspect char content
        }
        InputEventType::KeyboardKey => {
            let vk = payload[0];
            let state = payload[1];
            if !is_allowed_virtual_key(vk) {
                return Err(format!("Disallowed virtual key: 0x{:02X}", vk));
            }
            if !(1..=3).contains(&state) {
                return Err(format!("Invalid key state: {}", state));
            }
        }
    }

    *last_sequence = Some(sequence);

    Ok(FrinPacket {
        sequence,
        timestamp_ms,
        event_type,
        payload_len,
        raw_bytes: data.to_vec(),
    })
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = env::args().collect();
    let mode = args.get(1).map(|s| s.as_str()).unwrap_or("demo");

    match mode {
        "demo" => {
            println!("============================================================");
            println!("  FreeRemote Milestone 1: iroh P2P Networking POC (Demo)    ");
            println!("============================================================");
            run_demo().await?;
        }
        "host" => {
            let once = args.iter().any(|arg| arg == "--once");
            println!("============================================================");
            println!("  FreeRemote Milestone 1: iroh Host Peer                    ");
            if once {
                println!("  Mode: Single-session (terminates after client session)    ");
            } else {
                println!("  Mode: Continuous server (stays open for remote clients)   ");
            }
            println!("============================================================");
            run_host(once).await?;
        }
        "client" => {
            let addr_input = args
                .get(2)
                .ok_or_else(|| anyhow!("Usage: cargo run -- client '<endpoint-addr-hex-or-json>'"))?;
            println!("============================================================");
            println!("  FreeRemote Milestone 1: iroh Client Peer                  ");
            println!("============================================================");
            run_client(addr_input).await?;
        }
        other => {
            eprintln!("Unknown command mode: {other}");
            eprintln!("Valid options: 'demo', 'host [--once]', 'client <addr>'");
            std::process::exit(1);
        }
    }

    Ok(())
}

/// Helper to encode bytes as a shell-safe hex string (no quotes, no spaces).
fn bytes_to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Helper to decode a hex string back to bytes.
fn hex_to_bytes(s: &str) -> Result<Vec<u8>> {
    if s.len() % 2 != 0 {
        return Err(anyhow!("Invalid hex string length"));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| anyhow!("Hex decode error: {e}")))
        .collect()
}

/// Parses an EndpointAddr from either raw JSON, hex-encoded JSON, or a file path.
fn parse_endpoint_addr(input: &str) -> Result<EndpointAddr> {
    let trimmed = input.trim();

    if std::path::Path::new(trimmed).is_file() {
        let content = std::fs::read_to_string(trimmed)
            .with_context(|| format!("Failed to read address file: {trimmed}"))?;
        return parse_endpoint_addr(&content);
    }

    if trimmed.starts_with('{') {
        return serde_json::from_str(trimmed)
            .context("Failed to parse EndpointAddr from JSON string");
    }

    if let Ok(bytes) = hex_to_bytes(trimmed) {
        if let Ok(json_str) = String::from_utf8(bytes) {
            if let Ok(addr) = serde_json::from_str::<EndpointAddr>(&json_str) {
                return Ok(addr);
            }
        }
    }

    serde_json::from_str(trimmed)
        .context("Invalid connection string: input is neither valid JSON, hex-encoded JSON, nor an existing file")
}

/// Logs connection path transport details (Direct P2P UDP vs. Relay fallback)
fn log_transport_path(conn: &iroh::endpoint::Connection, prefix: &str) {
    let mut selected_logged = false;
    let paths = conn.paths();
    for path in &paths {
        let rtt = path.rtt();
        let rtt_ms = rtt.as_secs_f64() * 1000.0;
        let is_selected = path.is_selected();
        let is_ip = path.is_ip();
        let is_relay = path.is_relay();

        let transport_type = if is_ip {
            "DIRECT P2P (UDP/IP)"
        } else if is_relay {
            "RELAY FALLBACK (DERP)"
        } else {
            "UNKNOWN TRANSPORT"
        };

        if is_selected {
            println!("{prefix} Active Selected Path: [{transport_type}] Remote: {} (RTT: {:.2}ms)", path.remote_addr(), rtt_ms);
            selected_logged = true;
        } else {
            println!("{prefix} Candidate Path: [{transport_type}] Remote: {} (RTT: {:.2}ms)", path.remote_addr(), rtt_ms);
        }
    }

    if !selected_logged {
        println!("{prefix} Path status: initial handshake established; path probing active.");
    }
}

/// Automated in-memory dual peer demo
async fn run_demo() -> Result<()> {
    println!("[DEMO:INIT] Initializing Host and Client endpoints...");

    let host_endpoint = Endpoint::builder(presets::N0)
        .alpns(vec![ALPN.to_vec()])
        .bind()
        .await
        .context("Failed to bind host endpoint")?;

    let host_id: EndpointId = host_endpoint.id();
    let host_addr: EndpointAddr = host_endpoint.addr();
    println!("[HOST:READY] Host Public ID: {host_id}");
    println!("[HOST:READY] Direct Addrs count: {}", host_addr.addrs.len());

    let host_addr_serialized = serde_json::to_string(&host_addr)
        .context("Failed to serialize host EndpointAddr")?;

    let client_endpoint = Endpoint::builder(presets::N0)
        .alpns(vec![ALPN.to_vec()])
        .bind()
        .await
        .context("Failed to bind client endpoint")?;

    let client_id: EndpointId = client_endpoint.id();
    println!("[CLIENT:READY] Client Public ID: {client_id}");

    let host_task = tokio::spawn(async move {
        println!("[HOST:LISTEN] Waiting for incoming authenticated peer connection...");
        let incoming = timeout(CONNECT_TIMEOUT, host_endpoint.accept())
            .await
            .context("Host timed out waiting for connection")?
            .ok_or_else(|| anyhow!("Host endpoint closed unexpectedly"))?;

        let host_conn = timeout(CONNECT_TIMEOUT, incoming)
            .await
            .context("Host handshake timed out")?
            .context("QUIC handshake failed on host")?;

        let connected_client_id: EndpointId = host_conn.remote_id();
        println!("[HOST:AUTH] Authenticated peer connection from EndpointId: {connected_client_id}");
        log_transport_path(&host_conn, "[HOST:NET]");

        // Stream 1: Receive from client, send reply
        let (mut host_send1, mut host_recv1) = timeout(IO_TIMEOUT, host_conn.accept_bi())
            .await
            .context("Host timed out waiting for stream 1")?
            .context("Host failed to accept stream 1")?;

        let client_msg_raw = timeout(IO_TIMEOUT, host_recv1.read_to_end(4096))
            .await
            .context("Host timed out reading stream 1")?
            .context("Host failed reading stream 1")?;
        let client_msg = String::from_utf8(client_msg_raw)?;
        println!("[HOST:RECV] Received from client: \"{client_msg}\"");

        let host_reply = format!(
            "FreeRemote::Pong: Host verified client ({connected_client_id})"
        );
        host_send1.write_all(host_reply.as_bytes()).await?;
        host_send1.finish()?;
        println!("[HOST:SEND] Sent reply on stream 1: \"{host_reply}\"");

        // Stream 2: Host initiates reverse stream to client
        let (mut host_send2, mut host_recv2) = timeout(IO_TIMEOUT, host_conn.open_bi())
            .await
            .context("Host timed out opening stream 2")?
            .context("Host failed opening stream 2")?;

        let host_ping = "FreeRemote::HostPing: Probing reverse channel connectivity";
        host_send2.write_all(host_ping.as_bytes()).await?;
        host_send2.finish()?;
        println!("[HOST:SEND] Sent on reverse stream: \"{host_ping}\"");

        let client_ack_raw = timeout(IO_TIMEOUT, host_recv2.read_to_end(4096))
            .await
            .context("Host timed out reading reverse ack")?
            .context("Host failed reading reverse ack")?;
        let client_ack = String::from_utf8(client_ack_raw)?;
        println!("[HOST:RECV] Received reverse stream ack: \"{client_ack}\"");

        // Log final transport state
        log_transport_path(&host_conn, "[HOST:NET]");

        println!("[HOST:SHUTDOWN] Closing connection gracefully...");
        host_conn.close(0u32.into(), b"POC session complete");
        host_endpoint.close().await;
        println!("[HOST:DONE] Host session terminated cleanly.");

        Ok::<(), anyhow::Error>(())
    });

    let client_task = tokio::spawn(async move {
        let target_addr: EndpointAddr = serde_json::from_str(&host_addr_serialized)?;
        println!("[CLIENT:DIAL] Connecting to target peer ID: {}...", target_addr.id);

        let client_conn = timeout(CONNECT_TIMEOUT, client_endpoint.connect(target_addr.clone(), ALPN))
            .await
            .context("Client connection timed out")?
            .context("Client connection failed")?;

        let verified_host_id: EndpointId = client_conn.remote_id();
        println!("[CLIENT:AUTH] Connected and authenticated host EndpointId: {verified_host_id}");
        if verified_host_id != target_addr.id {
            return Err(anyhow!("Host EndpointId mismatch"));
        }
        log_transport_path(&client_conn, "[CLIENT:NET]");

        // Stream 1
        let (mut client_send1, mut client_recv1) = timeout(IO_TIMEOUT, client_conn.open_bi())
            .await
            .context("Client timed out opening stream 1")?
            .context("Client failed opening stream 1")?;

        let client_msg = "FreeRemote::Ping: Hello from Client Peer!";
        client_send1.write_all(client_msg.as_bytes()).await?;
        client_send1.finish()?;
        println!("[CLIENT:SEND] Sent message on stream 1: \"{client_msg}\"");

        let host_reply_raw = timeout(IO_TIMEOUT, client_recv1.read_to_end(4096))
            .await
            .context("Client timed out reading stream 1")?
            .context("Client failed reading stream 1")?;
        let host_reply = String::from_utf8(host_reply_raw)?;
        println!("[CLIENT:RECV] Received reply on stream 1: \"{host_reply}\"");

        // Stream 2
        let (mut client_send2, mut client_recv2) = timeout(IO_TIMEOUT, client_conn.accept_bi())
            .await
            .context("Client timed out waiting for reverse stream")?
            .context("Client failed accepting reverse stream")?;

        let host_msg_raw = timeout(IO_TIMEOUT, client_recv2.read_to_end(4096))
            .await
            .context("Client timed out reading reverse stream")?
            .context("Client failed reading reverse stream")?;
        let host_msg = String::from_utf8(host_msg_raw)?;
        println!("[CLIENT:RECV] Received on reverse stream: \"{host_msg}\"");

        let client_ack = "FreeRemote::HostAck: Reverse channel verified by Client!";
        client_send2.write_all(client_ack.as_bytes()).await?;
        client_send2.finish()?;
        println!("[CLIENT:SEND] Sent reverse ack: \"{client_ack}\"");

        log_transport_path(&client_conn, "[CLIENT:NET]");

        let _ = timeout(IO_TIMEOUT, client_conn.closed()).await;
        client_endpoint.close().await;
        println!("[CLIENT:DONE] Client session completed cleanly.");

        Ok::<(), anyhow::Error>(())
    });

    let (host_res, client_res) = tokio::join!(host_task, client_task);
    host_res??;
    client_res??;

    println!("============================================================");
    println!("  [SUCCESS] All bidirectional messages exchanged & verified! ");
    println!("============================================================");

    Ok(())
}

/// Standalone Host peer process: remains open and ready for remote incoming connections
async fn run_host(single_session: bool) -> Result<()> {
    println!("[HOST:INIT] Initializing Host endpoint...");
    let host_endpoint = Endpoint::builder(presets::N0)
        .alpns(vec![ALPN.to_vec()])
        .bind()
        .await
        .context("Failed to bind host endpoint")?;

    let host_id: EndpointId = host_endpoint.id();

    // 1. Start local loopback IPC listener on 127.0.0.1:49152 immediately on host startup
    let active_stream_tx: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>> = Arc::new(Mutex::new(None));
    let active_ipc_input_tx: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>> = Arc::new(Mutex::new(None));
    let ipc_tx_clone = active_stream_tx.clone();
    let ipc_input_tx_clone = active_ipc_input_tx.clone();
    tokio::spawn(async move {
        run_ipc_server(ipc_tx_clone, ipc_input_tx_clone).await;
    });

    // Check online status / relay discovery
    println!("[HOST:INIT] Contacting home relay for WAN reachability coordinates...");
    if timeout(RELAY_DISCOVERY_TIMEOUT, host_endpoint.online()).await.is_ok() {
        println!("[HOST:ONLINE] Relay coordinates successfully obtained.");
    } else {
        println!("[HOST:NOTICE] Relay discovery did not complete within {}s (proceeding with direct local IPs).", RELAY_DISCOVERY_TIMEOUT.as_secs());
    }

    let host_addr: EndpointAddr = host_endpoint.addr();
    let json_addr = serde_json::to_string(&host_addr)
        .context("Failed to serialize EndpointAddr to JSON")?;
    let hex_addr = bytes_to_hex(json_addr.as_bytes());

    println!("============================================================");
    println!("  FreeRemote Host Online & Ready for Remote Connection      ");
    println!("============================================================");
    println!("[HOST:ID] Public Endpoint ID: {host_id}");
    println!("[HOST:ADDRS] Direct socket addresses: {}", host_addr.addrs.len());
    println!("------------------------------------------------------------");
    println!("  CONNECTION STRING FOR REMOTE CLIENT:");
    println!("  (Option A: Compact Hex - recommended for command line / chat)");
    println!("{hex_addr}");
    println!();
    println!("  (Option B: Full JSON)");
    println!("{json_addr}");
    println!("------------------------------------------------------------");
    println!("[HOST:LISTEN] Waiting for incoming client connection... (Press Ctrl+C to stop)");

    loop {
        // Wait indefinitely for an incoming connection
        let incoming = match host_endpoint.accept().await {
            Some(inc) => inc,
            None => {
                println!("[HOST:INFO] Host endpoint shut down.");
                break;
            }
        };

        println!("[HOST:CONNECTING] Incoming connection detected. Negotiating QUIC TLS 1.3 handshake...");
        let conn_result = timeout(CONNECT_TIMEOUT, incoming).await;
        let host_conn = match conn_result {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => {
                eprintln!("[HOST:ERROR] QUIC handshake failed: {e}");
                continue;
            }
            Err(_) => {
                eprintln!("[HOST:ERROR] Handshake timed out after {}s", CONNECT_TIMEOUT.as_secs());
                continue;
            }
        };

        let client_peer_id: EndpointId = host_conn.remote_id();
        println!("============================================================");
        println!("[HOST:AUTH] Peer Authenticated! Client EndpointId: {client_peer_id}");
        println!("============================================================");
        log_transport_path(&host_conn, "[HOST:NET]");

        // Handle the session
        let session_stream_tx = active_stream_tx.clone();
        let session_ipc_input_tx = active_ipc_input_tx.clone();
        if let Err(e) = handle_host_session(
            &host_conn,
            client_peer_id,
            session_stream_tx,
            session_ipc_input_tx,
        ).await {
            eprintln!("[HOST:ERROR] Session encountered error: {e}");
        }

        if single_session {
            println!("[HOST:DONE] Single-session completed. Shutting down.");
            break;
        } else {
            println!("\n[HOST:LISTEN] Session ended. Waiting for next incoming client connection...");
        }
    }

    host_endpoint.close().await;
    Ok(())
}

/// Continuous local full-duplex TCP IPC listener on 127.0.0.1:49152
/// for Windows Screen Capture app (reads frames) and Input Injection (writes FRIN packets).
async fn run_ipc_server(
    active_stream_tx: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>,
    active_ipc_input_tx: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>,
) {
    run_ipc_server_on("127.0.0.1:49152", active_stream_tx, active_ipc_input_tx, None).await;
}

/// Generalized loopback IPC listener supporting custom bind address and port notification for testing.
async fn run_ipc_server_on(
    bind_addr: &str,
    active_stream_tx: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>,
    active_ipc_input_tx: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>,
    port_tx: Option<oneshot::Sender<u16>>,
) {
    let listener = match tokio::net::TcpListener::bind(bind_addr).await {
        Ok(l) => {
            if let Ok(local) = l.local_addr() {
                println!("[HOST:IPC] Local loopback IPC server listening on {} (Ready for Windows app)", local);
                if let Some(tx) = port_tx {
                    let _ = tx.send(local.port());
                }
            }
            l
        }
        Err(e) => {
            eprintln!("[HOST:IPC:FATAL] Failed to bind local TCP listener on {bind_addr}: {e}");
            return;
        }
    };

    static CONNECTION_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let active_conn_id: Arc<Mutex<u64>> = Arc::new(Mutex::new(0));
    let active_abort: Arc<Mutex<Option<tokio::sync::broadcast::Sender<()>>>> = Arc::new(Mutex::new(None));

    loop {
        let (socket, peer_addr) = match listener.accept().await {
            Ok(res) => res,
            Err(e) => {
                eprintln!("[HOST:IPC] Error accepting TCP connection: {e}");
                tokio::time::sleep(Duration::from_millis(500)).await;
                continue;
            }
        };

        let conn_id = CONNECTION_COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        println!("[HOST:IPC] Windows Screen Capture application connected from {peer_addr} (conn #{conn_id}).");

        // Safe replacement: if an existing client task is running, cancel it
        let (abort_tx, mut abort_rx_reader) = tokio::sync::broadcast::channel::<()>(1);
        let mut abort_rx_writer = abort_tx.subscribe();
        {
            let mut lock = active_abort.lock().await;
            if let Some(prev_abort) = lock.take() {
                let _ = prev_abort.send(());
            }
            *lock = Some(abort_tx.clone());

            let mut id_lock = active_conn_id.lock().await;
            *id_lock = conn_id;
        }

        // Split socket into read and write halves for full-duplex operation
        let (mut read_half, mut write_half) = socket.into_split();

        // Setup input channel for forwarding input packets from Android to this Windows client
        let (ipc_input_tx, mut ipc_input_rx) = mpsc::channel::<Vec<u8>>(128);
        {
            let mut lock = active_ipc_input_tx.lock().await;
            *lock = Some(ipc_input_tx);
        }

        let stream_tx_clone = active_stream_tx.clone();
        let active_ipc_input_tx_clone = active_ipc_input_tx.clone();
        let active_conn_id_clone = active_conn_id.clone();
        let abort_tx_clone = abort_tx.clone();

        // 1. Writer task: sends input packets (Rust -> Windows)
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = abort_rx_writer.recv() => {
                        break;
                    }
                    packet_opt = ipc_input_rx.recv() => {
                        match packet_opt {
                            Some(packet) => {
                                if let Err(e) = write_half.write_all(&packet).await {
                                    eprintln!("[HOST:IPC] Error writing input packet to Windows TCP: {e}");
                                    let _ = abort_tx_clone.send(());
                                    break;
                                }
                                if let Err(e) = write_half.flush().await {
                                    eprintln!("[HOST:IPC] Error flushing input packet to Windows TCP: {e}");
                                    let _ = abort_tx_clone.send(());
                                    break;
                                }
                            }
                            None => {
                                break;
                            }
                        }
                    }
                }
            }
        });

        // 2. Reader task: receives screen frames (Windows -> Rust)
        tokio::spawn(async move {
            let mut header_buf = [0u8; 29];

            loop {
                tokio::select! {
                    _ = abort_rx_reader.recv() => {
                        println!("[HOST:IPC] Replaced by newer Windows capture client connection.");
                        break;
                    }
                    read_res = read_half.read_exact(&mut header_buf) => {
                        if let Err(e) = read_res {
                            println!("[HOST:IPC] Windows Screen Capture client disconnected ({e}).");
                            let _ = abort_tx.send(());
                            break;
                        }

                        // Validate Magic "FRFR"
                        if &header_buf[0..4] != b"FRFR" {
                            eprintln!("[HOST:IPC:ERROR] Invalid frame header magic: {:?}", &header_buf[0..4]);
                            let _ = abort_tx.send(());
                            break;
                        }

                        let payload_len = u32::from_be_bytes(header_buf[25..29].try_into().unwrap()) as usize;
                        if payload_len > 2 * 1024 * 1024 {
                            eprintln!("[HOST:IPC:ERROR] Frame payload {payload_len} bytes exceeds 2MB limit, dropping.");
                            let _ = abort_tx.send(());
                            break;
                        }

                        let mut packet = vec![0u8; 29 + payload_len];
                        packet[0..29].copy_from_slice(&header_buf);

                        if let Err(e) = read_half.read_exact(&mut packet[29..]).await {
                            eprintln!("[HOST:IPC:ERROR] Incomplete payload from Windows capture client: {e}");
                            let _ = abort_tx.send(());
                            break;
                        }

                        // Forward frame if there is an active Android Stream 3 receiver
                        let tx_opt = {
                            let lock = stream_tx_clone.lock().await;
                            lock.clone()
                        };

                        if let Some(tx) = tx_opt {
                            match tx.try_send(packet) {
                                Ok(_) => {},
                                Err(mpsc::error::TrySendError::Full(_)) => {
                                    // Bounded channel full: drop frame to keep stream real-time
                                }
                                Err(mpsc::error::TrySendError::Closed(_)) => {
                                    // Receiver closed
                                }
                            }
                        }
                    }
                }
            }

            // Cleanup active input tx if this connection is disconnected
            {
                let mut id_lock = active_conn_id_clone.lock().await;
                if *id_lock == conn_id {
                    *id_lock = 0;
                    let mut lock = active_ipc_input_tx_clone.lock().await;
                    *lock = None;
                }
            }
        });
    }
}

async fn handle_host_session(
    conn: &iroh::endpoint::Connection,
    client_id: EndpointId,
    active_stream_tx: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>,
    active_ipc_input_tx: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>,
) -> Result<()> {
    // 1. Stream 1: Accept client stream
    println!("[HOST:STREAM1] Awaiting client-initiated bidirectional stream...");
    let (mut host_send1, mut host_recv1) = timeout(IO_TIMEOUT, conn.accept_bi())
        .await
        .context("Timed out waiting for client to open stream 1")?
        .context("Failed to accept stream 1")?;

    let client_msg_bytes = timeout(IO_TIMEOUT, host_recv1.read_to_end(4096))
        .await
        .context("Timed out reading client message")?
        .context("Failed to read from stream 1")?;

    let client_msg = String::from_utf8(client_msg_bytes)
        .context("Client message was not valid UTF-8")?;
    println!("[HOST:RECV] Received from Client: \"{client_msg}\"");

    let host_reply = format!(
        "FreeRemote::HostEcho: Received your payload! Verified Client ID: [{client_id}]"
    );
    host_send1.write_all(host_reply.as_bytes()).await?;
    host_send1.finish()?;
    println!("[HOST:SEND] Reply sent on stream 1: \"{host_reply}\"");

    // Check transport path after first stream
    log_transport_path(conn, "[HOST:NET]");

    // 2. Stream 2: Open reverse stream to client
    println!("[HOST:STREAM2] Opening reverse bidirectional stream to Client...");
    let (mut host_send2, mut host_recv2) = timeout(IO_TIMEOUT, conn.open_bi())
        .await
        .context("Timed out opening reverse stream 2")?
        .context("Failed to open reverse stream 2")?;

    let host_prompt = "FreeRemote::HostPing: Probing duplex reverse connectivity from Host";
    host_send2.write_all(host_prompt.as_bytes()).await?;
    host_send2.finish()?;
    println!("[HOST:SEND] Sent on reverse stream 2: \"{host_prompt}\"");

    let ack_bytes = timeout(IO_TIMEOUT, host_recv2.read_to_end(4096))
        .await
        .context("Timed out reading reverse ack from client")?
        .context("Failed to read reverse ack")?;

    let ack_msg = String::from_utf8(ack_bytes)
        .context("Reverse ack was not valid UTF-8")?;
    println!("[HOST:RECV] Reverse ack from Client: \"{ack_msg}\"");

    // Final transport status
    log_transport_path(conn, "[HOST:NET]");

    // 3. Stream 3: Screen frame streaming bridge
    println!("============================================================");
    println!("  Stream 1 & 2 Handshake Complete! Entering Screen Stream   ");
    println!("============================================================");
    println!("[HOST:STREAM3] Opening dedicated Iroh Stream 3 to Client...");
    let (mut stream3_send, mut _stream3_recv) = timeout(IO_TIMEOUT, conn.open_bi())
        .await
        .context("Timed out opening screen stream 3")?
        .context("Failed to open screen stream 3")?;

    // Send the exact 16-byte ready beacon to unblock Android acceptBi immediately
    const STREAM3_BEACON: &[u8; 16] = b"FR_STREAM3_READY";
    println!("[HOST:STREAM3] Transmitting 16-byte ready beacon ('FR_STREAM3_READY')...");
    stream3_send.write_all(STREAM3_BEACON)
        .await
        .context("Failed to write Stream 3 ready beacon to client")?;
    stream3_send.flush()
        .await
        .context("Failed to flush Stream 3 ready beacon to client")?;

    // 4. Stream 4: Dedicated bidirectional remote input control stream
    println!("[HOST:STREAM4] Opening dedicated Iroh Stream 4 for remote input...");
    let (mut stream4_send, stream4_recv) = timeout(IO_TIMEOUT, conn.open_bi())
        .await
        .context("Timed out opening input stream 4")?
        .context("Failed to open input stream 4")?;

    println!("[HOST:STREAM4] Transmitting 16-byte ready beacon ('FR_STREAM4_READY')...");
    stream4_send.write_all(STREAM4_BEACON)
        .await
        .context("Failed to write Stream 4 ready beacon to client")?;
    stream4_send.flush()
        .await
        .context("Failed to flush Stream 4 ready beacon to client")?;
    println!("[HOST:STREAM4] Stream 4 ready beacon sent. Android input channel established.");

    println!("[HOST:SESSION] Authenticated persistent session active with Client [{client_id}]. Connection remains open indefinitely.");
    println!("[HOST:STREAM3] Dedicated Stream 3 live & ready! Waiting for desktop screen frames from Windows app...");
    println!("[HOST:STREAM4] Dedicated Stream 4 live & ready! Listening for remote input commands from Client...");

    // Spawn input reader task for Stream 4
    let active_ipc_input_tx_clone = active_ipc_input_tx.clone();
    let input_reader_task = tokio::spawn(async move {
        run_stream4_input_reader(stream4_recv, active_ipc_input_tx_clone, client_id).await;
    });

    // Create a bounded channel with capacity 2 (drops lagging frames to keep latency minimal)
    let (frame_tx, mut frame_rx) = mpsc::channel::<Vec<u8>>(2);
    {
        let mut lock = active_stream_tx.lock().await;
        *lock = Some(frame_tx);
    }

    let mut total_frames_forwarded = 0u64;
    let mut total_bytes_forwarded = 0u64;
    let start_time = std::time::Instant::now();
    let mut last_metric_time = std::time::Instant::now();
    let mut frames_this_second = 0u64;
    let mut bytes_this_second = 0u64;

    loop {
        tokio::select! {
            frame_opt = frame_rx.recv() => {
                match frame_opt {
                    Some(packet) => {
                        let packet_len = packet.len();
                        if let Err(e) = stream3_send.write_all(&packet).await {
                            eprintln!("[HOST:NET] Error writing frame to Iroh Stream 3: {e}");
                            break;
                        }

                        total_frames_forwarded += 1;
                        total_bytes_forwarded += packet_len as u64;
                        frames_this_second += 1;
                        bytes_this_second += packet_len as u64;

                        if last_metric_time.elapsed() >= Duration::from_secs(1) {
                            let elapsed = last_metric_time.elapsed().as_secs_f64();
                            let fps = frames_this_second as f64 / elapsed;
                            let kbps = (bytes_this_second as f64 * 8.0) / 1024.0 / elapsed;
                            let frame_kb = packet_len as f64 / 1024.0;
                            println!(
                                "[HOST:SCREEN] Forwarding: Frame #{total_frames_forwarded} ({frame_kb:.1} KB) | Measured: {fps:.1} FPS, {kbps:.1} Kbps"
                            );
                            frames_this_second = 0;
                            bytes_this_second = 0;
                            last_metric_time = std::time::Instant::now();
                        }
                    }
                    None => {
                        println!("[HOST:STREAM3] Frame channel closed.");
                        break;
                    }
                }
            }
            _ = conn.closed() => {
                println!("[HOST:NET] Remote peer closed connection.");
                break;
            }
        }
    }

    // Deregister frame_tx
    {
        let mut lock = active_stream_tx.lock().await;
        *lock = None;
    }

    // Terminate input reader task and finish stream sends
    input_reader_task.abort();
    let _ = stream4_send.finish();
    let _ = stream3_send.finish();

    let elapsed_sec = start_time.elapsed().as_secs_f64().max(0.001);
    let avg_fps = total_frames_forwarded as f64 / elapsed_sec;
    let avg_bandwidth = (total_bytes_forwarded as f64 * 8.0) / 1024.0 / elapsed_sec;
    println!("------------------------------------------------------------");
    println!("  Screen Sharing Session Summary:                           ");
    println!("  Total Frames Forwarded: {total_frames_forwarded}");
    println!("  Total Data Transferred: {:.2} MB", total_bytes_forwarded as f64 / 1024.0 / 1024.0);
    println!("  Average Measured FPS:   {avg_fps:.1} FPS");
    println!("  Average Bandwidth:      {avg_bandwidth:.1} Kbps");
    println!("------------------------------------------------------------");

    println!("[HOST:SESSION] Session disconnected by peer / owner.");
    conn.close(0u32.into(), b"Screen sharing session complete");
    println!("[HOST:SUCCESS] Session completed cleanly.");
    Ok(())
}

/// Reads and validates FRIN input packets from Iroh Stream 4 and forwards them to Windows IPC
async fn run_stream4_input_reader(
    mut stream4_recv: iroh::endpoint::RecvStream,
    active_ipc_input_tx: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>,
    client_id: EndpointId,
) {
    let mut header_buf = [0u8; FRIN_HEADER_SIZE];
    let mut last_sequence: Option<u64> = None;
    let mut total_packets_forwarded = 0u64;

    println!("[HOST:STREAM4] Input reader task started for client [{client_id}].");

    loop {
        // 1. Read exactly 25-byte FRIN header
        if let Err(e) = stream4_recv.read_exact(&mut header_buf).await {
            println!("[HOST:STREAM4] Client [{client_id}] finished or closed input stream ({e}).");
            break;
        }

        // 2. Validate Magic
        if &header_buf[0..4] != FRIN_MAGIC {
            eprintln!(
                "[HOST:INPUT:WARN] Invalid magic on Stream 4: {:?}, closing input stream.",
                &header_buf[0..4]
            );
            break;
        }

        let payload_len = u32::from_le_bytes(header_buf[21..25].try_into().unwrap()) as usize;
        if payload_len > MAX_INPUT_PACKET_SIZE - FRIN_HEADER_SIZE {
            eprintln!(
                "[HOST:INPUT:WARN] Payload len {payload_len} exceeds max allowed ({} bytes), closing input stream.",
                MAX_INPUT_PACKET_SIZE - FRIN_HEADER_SIZE
            );
            break;
        }

        // 3. Read payload
        let mut full_packet = vec![0u8; FRIN_HEADER_SIZE + payload_len];
        full_packet[..FRIN_HEADER_SIZE].copy_from_slice(&header_buf);

        if payload_len > 0 {
            if let Err(e) = stream4_recv.read_exact(&mut full_packet[FRIN_HEADER_SIZE..]).await {
                eprintln!("[HOST:INPUT:WARN] Incomplete input payload: {e}");
                break;
            }
        }

        // 4. Validate packet layout and bounds
        let parsed = match parse_and_validate_frin(&full_packet, &mut last_sequence) {
            Ok(p) => p,
            Err(err) => {
                eprintln!("[HOST:INPUT:WARN] Validation failed: {err}");
                // Drop this invalid packet, continue reading subsequent input
                continue;
            }
        };

        // 5. Safe logging (strictly no keystroke or sensitive char content)
        match parsed.event_type {
            InputEventType::MouseMoveAbsolute => {
                let norm_x = u16::from_le_bytes(full_packet[25..27].try_into().unwrap());
                let norm_y = u16::from_le_bytes(full_packet[27..29].try_into().unwrap());
                println!(
                    "[HOST:INPUT] MouseMoveAbsolute: ({norm_x}, {norm_y}) (seq #{})",
                    parsed.sequence
                );
            }
            InputEventType::MouseMoveRelative => {
                let delta_x = i16::from_le_bytes(full_packet[25..27].try_into().unwrap());
                let delta_y = i16::from_le_bytes(full_packet[27..29].try_into().unwrap());
                println!(
                    "[HOST:INPUT] MouseMoveRelative: ({delta_x}, {delta_y}) (seq #{})",
                    parsed.sequence
                );
            }
            InputEventType::MouseButton => {
                let button = full_packet[25];
                let state = full_packet[26];
                println!(
                    "[HOST:INPUT] MouseButton: btn={button}, state={state} (seq #{})",
                    parsed.sequence
                );
            }
            InputEventType::KeyboardChar => {
                // Privacy: Do NOT log character content
                println!(
                    "[HOST:INPUT] KeyboardChar: [REDACTED_CHAR] (seq #{})",
                    parsed.sequence
                );
            }
            InputEventType::KeyboardKey => {
                // Privacy: Do NOT log virtual key code
                let state = full_packet[26];
                println!(
                    "[HOST:INPUT] KeyboardKey: [REDACTED_KEY] state={state} (seq #{})",
                    parsed.sequence
                );
            }
        }

        // 6. Forward to Windows IPC
        let tx_opt = {
            let lock = active_ipc_input_tx.lock().await;
            lock.clone()
        };

        if let Some(tx) = tx_opt {
            match tx.try_send(full_packet) {
                Ok(_) => {
                    total_packets_forwarded += 1;
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    eprintln!(
                        "[HOST:INPUT:WARN] Windows IPC input buffer full, dropping packet #{}",
                        parsed.sequence
                    );
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    // Windows IPC channel closed
                }
            }
        } else {
            // Windows IPC not connected, packet safely dropped
        }
    }

    println!(
        "[HOST:STREAM4] Input stream ended for client [{client_id}]. Total packets forwarded: {total_packets_forwarded}"
    );
}

/// Standalone Client peer process
async fn run_client(addr_input: &str) -> Result<()> {
    println!("[CLIENT:INIT] Parsing target host address...");
    let target_addr = parse_endpoint_addr(addr_input)
        .context("Could not parse target address. Ensure you passed a valid Hex string or JSON from Host.")?;

    let target_id = target_addr.id;
    println!("[CLIENT:PARSED] Target Endpoint ID: {target_id}");
    println!("[CLIENT:PARSED] Direct socket addresses available: {}", target_addr.addrs.len());

    println!("[CLIENT:INIT] Binding local client endpoint...");
    let client_endpoint = Endpoint::builder(presets::N0)
        .alpns(vec![ALPN.to_vec()])
        .bind()
        .await
        .context("Failed to bind client endpoint")?;

    let client_id: EndpointId = client_endpoint.id();
    println!("[CLIENT:READY] Client Public ID: {client_id}");

    println!("[CLIENT:DIAL] Connecting to target peer {target_id} (Timeout: {}s)...", CONNECT_TIMEOUT.as_secs());
    let client_conn = timeout(CONNECT_TIMEOUT, client_endpoint.connect(target_addr.clone(), ALPN))
        .await
        .context("Connection attempt timed out. Check network reachability and host status.")?
        .context("Connection to host failed")?;

    // Verify mutual cryptographic authentication
    let verified_id = client_conn.remote_id();
    println!("============================================================");
    println!("[CLIENT:AUTH] Mutual authentication successful. Verified Host ID: {verified_id}");
    println!("============================================================");
    if verified_id != target_id {
        return Err(anyhow!(
            "CRITICAL SECURITY ALERT: Host Endpoint ID mismatch! Expected: {target_id}, Got: {verified_id}"
        ));
    }

    log_transport_path(&client_conn, "[CLIENT:NET]");

    // Stream 1: Client sends request, awaits reply
    println!("[CLIENT:STREAM1] Opening bidirectional stream 1 to host...");
    let (mut client_send1, mut client_recv1) = timeout(IO_TIMEOUT, client_conn.open_bi())
        .await
        .context("Timed out opening stream 1")?
        .context("Failed to open stream 1")?;

    let ping_msg = format!("FreeRemote::ClientPing: Hello from remote Client [{client_id}]");
    client_send1.write_all(ping_msg.as_bytes()).await?;
    client_send1.finish()?;
    println!("[CLIENT:SEND] Sent ping on stream 1: \"{ping_msg}\"");

    let reply_raw = timeout(IO_TIMEOUT, client_recv1.read_to_end(4096))
        .await
        .context("Timed out reading reply on stream 1")?
        .context("Failed to read reply on stream 1")?;

    let reply = String::from_utf8(reply_raw)?;
    println!("[CLIENT:RECV] Received reply on stream 1: \"{reply}\"");

    // Check transport path after first stream
    log_transport_path(&client_conn, "[CLIENT:NET]");

    // Stream 2: Client accepts reverse stream from host
    println!("[CLIENT:STREAM2] Awaiting reverse stream from host...");
    let (mut client_send2, mut client_recv2) = timeout(IO_TIMEOUT, client_conn.accept_bi())
        .await
        .context("Timed out waiting for reverse stream from host")?
        .context("Failed to accept reverse stream")?;

    let host_msg_raw = timeout(IO_TIMEOUT, client_recv2.read_to_end(4096))
        .await
        .context("Timed out reading reverse stream from host")?
        .context("Failed to read reverse stream")?;

    let host_msg = String::from_utf8(host_msg_raw)?;
    println!("[CLIENT:RECV] Received reverse stream probe: \"{host_msg}\"");

    let ack_msg = format!("FreeRemote::ClientAck: Reverse channel confirmed by Client [{client_id}]");
    client_send2.write_all(ack_msg.as_bytes()).await?;
    client_send2.finish()?;
    println!("[CLIENT:SEND] Sent reverse ack: \"{ack_msg}\"");

    // Final transport status
    log_transport_path(&client_conn, "[CLIENT:NET]");

    // Stream 3: Screen frame receiver (if screen sharing is active)
    println!("[CLIENT:STREAM3] Checking for incoming screen stream from host (waiting up to 10s)...");
    if let Ok(Ok((_s3_send, mut s3_recv))) = timeout(Duration::from_secs(10), client_conn.accept_bi()).await {
        println!("[CLIENT:STREAM3] Screen stream accepted! Reading ready beacon...");
        let mut beacon3 = [0u8; 16];
        if s3_recv.read_exact(&mut beacon3).await.is_ok() && &beacon3 == b"FR_STREAM3_READY" {
            println!("[CLIENT:STREAM3] Validated Stream 3 beacon: FR_STREAM3_READY");
        }

        let mut header = [0u8; 29];
        let mut frames_rcvd = 0;
        while let Ok(_) = s3_recv.read_exact(&mut header).await {
            if &header[0..4] != b"FRFR" { break; }
            let seq = u64::from_be_bytes(header[4..12].try_into().unwrap());
            let width = u16::from_be_bytes(header[20..22].try_into().unwrap());
            let height = u16::from_be_bytes(header[22..24].try_into().unwrap());
            let payload_len = u32::from_be_bytes(header[25..29].try_into().unwrap()) as usize;
            let mut payload = vec![0u8; payload_len];
            if s3_recv.read_exact(&mut payload).await.is_err() { break; }
            frames_rcvd += 1;
            println!("[CLIENT:FRAME] Received Frame #{seq} ({width}x{height}, {:.1} KB)", payload_len as f64 / 1024.0);
        }
        println!("[CLIENT:STREAM3] Screen stream ended. Total frames received: {frames_rcvd}");
    }

    // Stream 4: Input stream receiver / probe
    println!("[CLIENT:STREAM4] Checking for incoming input stream from host (waiting up to 5s)...");
    if let Ok(Ok((mut _s4_send, mut s4_recv))) = timeout(Duration::from_secs(5), client_conn.accept_bi()).await {
        println!("[CLIENT:STREAM4] Input stream accepted! Reading ready beacon...");
        let mut beacon4 = [0u8; 16];
        if let Ok(_) = s4_recv.read_exact(&mut beacon4).await {
            if &beacon4 == STREAM4_BEACON {
                println!("[CLIENT:STREAM4] Stream 4 ready beacon verified ('FR_STREAM4_READY')!");
            }
        }
    }

    // Await host graceful close
    println!("[CLIENT:WAIT] Awaiting host graceful close frame...");
    let _ = timeout(IO_TIMEOUT, client_conn.closed()).await;

    client_endpoint.close().await;
    println!("============================================================");
    println!("  [CLIENT:SUCCESS] Cross-device exchange completed cleanly!  ");
    println!("============================================================");

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_test_packet(
        seq: u64,
        timestamp_ms: u64,
        event_type: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(FRIN_HEADER_SIZE + payload.len());
        buf.extend_from_slice(FRIN_MAGIC);
        buf.extend_from_slice(&seq.to_le_bytes());
        buf.extend_from_slice(&timestamp_ms.to_le_bytes());
        buf.push(event_type);
        buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        buf.extend_from_slice(payload);
        buf
    }

    #[test]
    fn test_valid_mouse_move_absolute() {
        let mut last_seq = None;
        let payload = [0x50, 0x40, 0x20, 0x10]; // norm_x, norm_y
        let packet = build_test_packet(1, 1000, 1, &payload);
        let res = parse_and_validate_frin(&packet, &mut last_seq);
        assert!(res.is_ok());
        let parsed = res.unwrap();
        assert_eq!(parsed.sequence, 1);
        assert_eq!(parsed.event_type, InputEventType::MouseMoveAbsolute);
        assert_eq!(parsed.payload_len, 4);
    }

    #[test]
    fn test_valid_mouse_move_relative() {
        let mut last_seq = None;
        let delta_x: i16 = -50;
        let delta_y: i16 = 120;
        let mut payload = Vec::new();
        payload.extend_from_slice(&delta_x.to_le_bytes());
        payload.extend_from_slice(&delta_y.to_le_bytes());
        let packet = build_test_packet(1, 1000, 2, &payload);
        let res = parse_and_validate_frin(&packet, &mut last_seq);
        assert!(res.is_ok());
    }

    #[test]
    fn test_mouse_move_relative_out_of_bounds() {
        let mut last_seq = None;
        let delta_x: i16 = 2001; // exceeds +2000
        let delta_y: i16 = 0;
        let mut payload = Vec::new();
        payload.extend_from_slice(&delta_x.to_le_bytes());
        payload.extend_from_slice(&delta_y.to_le_bytes());
        let packet = build_test_packet(1, 1000, 2, &payload);
        let res = parse_and_validate_frin(&packet, &mut last_seq);
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("out of bounds"));

        // Negative out of bounds
        let delta_x: i16 = -2001;
        let mut payload_neg = Vec::new();
        payload_neg.extend_from_slice(&delta_x.to_le_bytes());
        payload_neg.extend_from_slice(&delta_y.to_le_bytes());
        let packet_neg = build_test_packet(2, 1000, 2, &payload_neg);
        let res_neg = parse_and_validate_frin(&packet_neg, &mut last_seq);
        assert!(res_neg.is_err());
    }

    #[test]
    fn test_mouse_button_valid_and_invalid() {
        let mut last_seq = None;
        // Left down: button=1, state=1
        let packet = build_test_packet(1, 1000, 3, &[1, 1]);
        assert!(parse_and_validate_frin(&packet, &mut last_seq).is_ok());

        // Middle click: button=3, state=3
        let packet2 = build_test_packet(2, 1001, 3, &[3, 3]);
        assert!(parse_and_validate_frin(&packet2, &mut last_seq).is_ok());

        // Invalid button 4
        let packet3 = build_test_packet(3, 1002, 3, &[4, 1]);
        assert!(parse_and_validate_frin(&packet3, &mut last_seq).is_err());

        // Invalid state 0
        let packet4 = build_test_packet(4, 1003, 3, &[1, 0]);
        assert!(parse_and_validate_frin(&packet4, &mut last_seq).is_err());
    }

    #[test]
    fn test_keyboard_char_valid() {
        let mut last_seq = None;
        let utf16_char: u16 = 'A' as u16;
        let packet = build_test_packet(1, 1000, 4, &utf16_char.to_le_bytes());
        let res = parse_and_validate_frin(&packet, &mut last_seq);
        assert!(res.is_ok());
        assert_eq!(res.unwrap().event_type, InputEventType::KeyboardChar);
    }

    #[test]
    fn test_keyboard_key_whitelist() {
        let mut last_seq = None;
        // Return key (0x0D), state=Down (1) -> Allowed
        let packet = build_test_packet(1, 1000, 5, &[VK_RETURN, 1]);
        assert!(parse_and_validate_frin(&packet, &mut last_seq).is_ok());

        // Escape key (0x1B), state=Click (3) -> Allowed
        let packet2 = build_test_packet(2, 1001, 5, &[VK_ESCAPE, 3]);
        assert!(parse_and_validate_frin(&packet2, &mut last_seq).is_ok());

        // Arrow Left (0x25), state=Up (2) -> Allowed
        let packet3 = build_test_packet(3, 1002, 5, &[VK_LEFT, 2]);
        assert!(parse_and_validate_frin(&packet3, &mut last_seq).is_ok());

        // Disallowed key: Win key (0x5B) -> Rejected
        let packet4 = build_test_packet(4, 1003, 5, &[0x5B, 1]);
        let res = parse_and_validate_frin(&packet4, &mut last_seq);
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("Disallowed virtual key"));

        // Disallowed key: 'A' (0x41) as VK (should use KeyboardChar instead) -> Rejected
        let packet5 = build_test_packet(5, 1004, 5, &[0x41, 1]);
        assert!(parse_and_validate_frin(&packet5, &mut last_seq).is_err());
    }

    #[test]
    fn test_sequence_monotonicity() {
        let mut last_seq = None;
        let packet1 = build_test_packet(10, 1000, 3, &[1, 1]);
        assert!(parse_and_validate_frin(&packet1, &mut last_seq).is_ok());

        // Replay of same sequence (10) -> Rejected
        let packet2 = build_test_packet(10, 1001, 3, &[1, 2]);
        assert!(parse_and_validate_frin(&packet2, &mut last_seq).is_err());

        // Lower sequence (9) -> Rejected
        let packet3 = build_test_packet(9, 1002, 3, &[1, 1]);
        assert!(parse_and_validate_frin(&packet3, &mut last_seq).is_err());

        // Strictly higher sequence (11) -> Accepted
        let packet4 = build_test_packet(11, 1003, 3, &[1, 2]);
        assert!(parse_and_validate_frin(&packet4, &mut last_seq).is_ok());
    }

    #[test]
    fn test_invalid_magic() {
        let mut last_seq = None;
        let mut packet = build_test_packet(1, 1000, 3, &[1, 1]);
        packet[0..4].copy_from_slice(b"FRFR"); // Wrong magic
        let res = parse_and_validate_frin(&packet, &mut last_seq);
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("Invalid FRIN magic"));
    }

    #[test]
    fn test_max_packet_size_exceeded() {
        let mut last_seq = None;
        let large_payload = vec![0u8; 40]; // 25 + 40 = 65 > 64 max
        let packet = build_test_packet(1, 1000, 1, &large_payload);
        let res = parse_and_validate_frin(&packet, &mut last_seq);
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("exceeds maximum allowed"));
    }

    #[test]
    fn test_payload_length_mismatch() {
        let mut last_seq = None;
        // MouseMoveAbsolute requires 4 bytes, pass 2 bytes
        let packet = build_test_packet(1, 1000, 1, &[0x01, 0x02]);
        let res = parse_and_validate_frin(&packet, &mut last_seq);
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("Invalid payload length"));
    }

    #[test]
    fn test_stream4_ready_beacon_constant() {
        assert_eq!(STREAM4_BEACON, b"FR_STREAM4_READY");
        assert_eq!(STREAM4_BEACON.len(), 16);
    }

    #[tokio::test]
    async fn test_ipc_server_full_duplex_and_reconnect() {
        let active_stream_tx = Arc::new(Mutex::new(None));
        let active_ipc_input_tx = Arc::new(Mutex::new(None));
        let (port_tx, port_rx) = oneshot::channel::<u16>();

        let stream_tx_clone = active_stream_tx.clone();
        let ipc_input_tx_clone = active_ipc_input_tx.clone();
        let server_handle = tokio::spawn(async move {
            run_ipc_server_on("127.0.0.1:0", stream_tx_clone, ipc_input_tx_clone, Some(port_tx)).await;
        });

        let port = port_rx.await.expect("Failed to get ephemeral port");
        let server_addr = format!("127.0.0.1:{}", port);

        // 1. First Windows client connects
        let mut client1 = tokio::net::TcpStream::connect(&server_addr)
            .await
            .expect("Client 1 connect failed");

        // Wait a moment for server to register connection
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Verify active_ipc_input_tx is now populated
        {
            let lock = active_ipc_input_tx.lock().await;
            assert!(lock.is_some(), "active_ipc_input_tx must be Some after client connects");
        }

        // 2. Set up screen frame channel on Host to receive frames from client
        let (frame_tx, mut frame_rx) = mpsc::channel::<Vec<u8>>(2);
        {
            let mut lock = active_stream_tx.lock().await;
            *lock = Some(frame_tx);
        }

        // 3. Client sends fragmented FRFR frame (partial writes)
        let mut frame_header = [0u8; 29];
        frame_header[0..4].copy_from_slice(b"FRFR");
        frame_header[4..12].copy_from_slice(&1u64.to_be_bytes()); // sequence = 1
        frame_header[25..29].copy_from_slice(&4u32.to_be_bytes()); // payload_len = 4
        let frame_payload = vec![0xAA, 0xBB, 0xCC, 0xDD];

        // Write first 10 bytes
        client1.write_all(&frame_header[0..10]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        // Write remaining 19 bytes of header
        client1.write_all(&frame_header[10..29]).await.unwrap();
        // Write payload
        client1.write_all(&frame_payload).await.unwrap();
        client1.flush().await.unwrap();

        // Host receives the complete frame
        let received_frame = frame_rx.recv().await.expect("Host should receive frame");
        assert_eq!(received_frame.len(), 29 + 4);
        assert_eq!(&received_frame[0..4], b"FRFR");
        assert_eq!(&received_frame[29..33], &frame_payload[..]);

        // 4. Host sends FRIN input packet to Client 1 (Full-duplex test)
        let mut last_seq = None;
        let input_packet = build_test_packet(1, 1000, 3, &[1, 1]); // Mouse left down
        let validated = parse_and_validate_frin(&input_packet, &mut last_seq).unwrap();
        {
            let lock = active_ipc_input_tx.lock().await;
            let tx = lock.as_ref().unwrap();
            tx.send(validated.raw_bytes.clone()).await.unwrap();
        }

        // Client 1 reads the FRIN input packet
        let mut client_header_buf = [0u8; 25];
        client1.read_exact(&mut client_header_buf).await.unwrap();
        assert_eq!(&client_header_buf[0..4], b"FRIN");
        let payload_len = u32::from_le_bytes(client_header_buf[21..25].try_into().unwrap()) as usize;
        assert_eq!(payload_len, 2);
        let mut client_payload = vec![0u8; payload_len];
        client1.read_exact(&mut client_payload).await.unwrap();
        assert_eq!(client_payload, vec![1, 1]);

        // 5. Client 1 disconnects
        drop(client1);
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Verify active_ipc_input_tx is cleared
        {
            let lock = active_ipc_input_tx.lock().await;
            assert!(lock.is_none(), "active_ipc_input_tx must be None after client disconnects");
        }

        // 6. Client 2 reconnects
        let mut client2 = tokio::net::TcpStream::connect(&server_addr)
            .await
            .expect("Client 2 reconnect failed");
        tokio::time::sleep(Duration::from_millis(50)).await;

        {
            let lock = active_ipc_input_tx.lock().await;
            assert!(lock.is_some(), "active_ipc_input_tx must be Some after client 2 connects");
        }

        // Host sends another FRIN packet to Client 2
        let input_packet2 = build_test_packet(2, 1001, 3, &[1, 2]); // Mouse left up
        let validated2 = parse_and_validate_frin(&input_packet2, &mut last_seq).unwrap();
        {
            let lock = active_ipc_input_tx.lock().await;
            let tx = lock.as_ref().unwrap();
            tx.send(validated2.raw_bytes.clone()).await.unwrap();
        }

        let mut client2_header_buf = [0u8; 25];
        client2.read_exact(&mut client2_header_buf).await.unwrap();
        assert_eq!(&client2_header_buf[0..4], b"FRIN");
        let payload_len2 = u32::from_le_bytes(client2_header_buf[21..25].try_into().unwrap()) as usize;
        assert_eq!(payload_len2, 2);
        let mut client2_payload = vec![0u8; payload_len2];
        client2.read_exact(&mut client2_payload).await.unwrap();
        assert_eq!(client2_payload, vec![1, 2]);

        server_handle.abort();
    }

    #[tokio::test]
    async fn test_end_to_end_iroh_stream3_stream4_pipeline() {
        // 1. Setup IPC server on dynamic port
        let active_stream_tx = Arc::new(Mutex::new(None));
        let active_ipc_input_tx = Arc::new(Mutex::new(None));
        let (port_tx, port_rx) = oneshot::channel::<u16>();

        let stream_tx_clone = active_stream_tx.clone();
        let ipc_input_tx_clone = active_ipc_input_tx.clone();
        let server_handle = tokio::spawn(async move {
            run_ipc_server_on("127.0.0.1:0", stream_tx_clone, ipc_input_tx_clone, Some(port_tx)).await;
        });

        let ipc_port = port_rx.await.expect("Failed to get ephemeral port");
        let ipc_addr = format!("127.0.0.1:{}", ipc_port);

        // 2. Setup Host and Client Iroh Endpoints
        let host_endpoint = Endpoint::builder(presets::N0)
            .alpns(vec![ALPN.to_vec()])
            .bind()
            .await
            .unwrap();
        let host_addr = host_endpoint.addr();

        let client_endpoint = Endpoint::builder(presets::N0)
            .alpns(vec![ALPN.to_vec()])
            .bind()
            .await
            .unwrap();

        let session_stream_tx = active_stream_tx.clone();
        let session_ipc_input_tx = active_ipc_input_tx.clone();

        // Host task
        let host_task = tokio::spawn(async move {
            let incoming = host_endpoint.accept().await.unwrap();
            let host_conn = incoming.await.unwrap();
            let client_peer_id = host_conn.remote_id();

            let res = handle_host_session(
                &host_conn,
                client_peer_id,
                session_stream_tx,
                session_ipc_input_tx,
            ).await;
            host_endpoint.close().await;
            res
        });

        // Client task
        let client_task = tokio::spawn(async move {
            let client_conn = client_endpoint.connect(host_addr, ALPN).await.unwrap();

            // Stream 1: Ping
            let (mut s1_send, mut s1_recv) = client_conn.open_bi().await.unwrap();
            s1_send.write_all(b"Hello Host").await.unwrap();
            s1_send.finish().unwrap();
            let s1_reply = s1_recv.read_to_end(4096).await.unwrap();
            assert!(String::from_utf8_lossy(&s1_reply).contains("FreeRemote::HostEcho"));

            // Stream 2: Reverse probe
            let (mut s2_send, mut s2_recv) = client_conn.accept_bi().await.unwrap();
            let _s2_msg = s2_recv.read_to_end(4096).await.unwrap();
            s2_send.write_all(b"Reverse ack").await.unwrap();
            s2_send.finish().unwrap();

            // Stream 3: Screen stream
            let (_s3_send, mut s3_recv) = client_conn.accept_bi().await.unwrap();
            let mut beacon3 = [0u8; 16];
            s3_recv.read_exact(&mut beacon3).await.unwrap();
            assert_eq!(&beacon3, b"FR_STREAM3_READY");

            // Stream 4: Input stream
            let (mut s4_send, mut s4_recv) = client_conn.accept_bi().await.unwrap();
            let mut beacon4 = [0u8; 16];
            s4_recv.read_exact(&mut beacon4).await.unwrap();
            assert_eq!(&beacon4, STREAM4_BEACON);

            // Connect Mock Windows TCP Client to IPC server
            let mut win_client = tokio::net::TcpStream::connect(&ipc_addr).await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;

            // Windows client sends FRFR screen frame
            let mut frame = vec![0u8; 29 + 8];
            frame[0..4].copy_from_slice(b"FRFR");
            frame[4..12].copy_from_slice(&1u64.to_be_bytes()); // seq 1
            frame[25..29].copy_from_slice(&8u32.to_be_bytes()); // len 8
            frame[29..37].copy_from_slice(b"12345678");
            win_client.write_all(&frame).await.unwrap();
            win_client.flush().await.unwrap();

            // Client receives screen frame on Stream 3
            let mut received_frame_hdr = [0u8; 29];
            s3_recv.read_exact(&mut received_frame_hdr).await.unwrap();
            assert_eq!(&received_frame_hdr[0..4], b"FRFR");
            let p_len = u32::from_be_bytes(received_frame_hdr[25..29].try_into().unwrap()) as usize;
            assert_eq!(p_len, 8);
            let mut received_frame_p = vec![0u8; p_len];
            s3_recv.read_exact(&mut received_frame_p).await.unwrap();
            assert_eq!(&received_frame_p, b"12345678");

            // Client sends FRIN MouseMoveAbsolute over Stream 4
            let norm_x: u16 = 32000;
            let norm_y: u16 = 24000;
            let mut p_buf = Vec::new();
            p_buf.extend_from_slice(&norm_x.to_le_bytes());
            p_buf.extend_from_slice(&norm_y.to_le_bytes());
            let frin_packet = build_test_packet(1, 1000, 1, &p_buf);
            s4_send.write_all(&frin_packet).await.unwrap();
            s4_send.flush().await.unwrap();

            // Windows client receives forwarded FRIN packet from TCP IPC
            let mut win_input_hdr = [0u8; 25];
            win_client.read_exact(&mut win_input_hdr).await.unwrap();
            assert_eq!(&win_input_hdr[0..4], b"FRIN");
            let win_seq = u64::from_le_bytes(win_input_hdr[4..12].try_into().unwrap());
            assert_eq!(win_seq, 1);
            let win_p_len = u32::from_le_bytes(win_input_hdr[21..25].try_into().unwrap()) as usize;
            assert_eq!(win_p_len, 4);
            let mut win_input_payload = vec![0u8; win_p_len];
            win_client.read_exact(&mut win_input_payload).await.unwrap();
            assert_eq!(&win_input_payload, &p_buf[..]);

            // Client sends out-of-order sequence FRIN packet (seq 1 again) -> Host must reject & drop
            let bad_seq_packet = build_test_packet(1, 1005, 3, &[1, 1]);
            s4_send.write_all(&bad_seq_packet).await.unwrap();
            s4_send.flush().await.unwrap();

            // Client sends valid next sequence (seq 2) -> Host forwards
            let valid_packet2 = build_test_packet(2, 1010, 3, &[1, 1]);
            s4_send.write_all(&valid_packet2).await.unwrap();
            s4_send.flush().await.unwrap();

            // Windows client should receive seq 2 next (seq 1 replay was dropped!)
            let mut win_input_hdr2 = [0u8; 25];
            win_client.read_exact(&mut win_input_hdr2).await.unwrap();
            assert_eq!(&win_input_hdr2[0..4], b"FRIN");
            let win_seq2 = u64::from_le_bytes(win_input_hdr2[4..12].try_into().unwrap());
            assert_eq!(win_seq2, 2);

            // Close client connection cleanly
            drop(s4_send);
            client_conn.close(0u32.into(), b"Client test complete");
            client_endpoint.close().await;
        });

        let (host_res, client_res) = tokio::join!(host_task, client_task);
        assert!(host_res.is_ok());
        assert!(client_res.is_ok());

        server_handle.abort();
    }
}
