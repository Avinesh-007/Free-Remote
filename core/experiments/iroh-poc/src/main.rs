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
    let ipc_tx_clone = active_stream_tx.clone();
    tokio::spawn(async move {
        run_ipc_server(ipc_tx_clone).await;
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
        if let Err(e) = handle_host_session(&host_conn, client_peer_id, session_stream_tx).await {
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

/// Continuous local TCP IPC listener on 127.0.0.1:49152 for Windows Screen Capture app
async fn run_ipc_server(active_stream_tx: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>) {
    let listener = match tokio::net::TcpListener::bind("127.0.0.1:49152").await {
        Ok(l) => {
            println!("[HOST:IPC] Local loopback IPC server listening on 127.0.0.1:49152 (Ready for Windows app)");
            l
        }
        Err(e) => {
            eprintln!("[HOST:IPC:FATAL] Failed to bind local TCP listener on 127.0.0.1:49152: {e}");
            return;
        }
    };

    let active_abort: Arc<Mutex<Option<oneshot::Sender<()>>>> = Arc::new(Mutex::new(None));

    loop {
        let (mut socket, peer_addr) = match listener.accept().await {
            Ok(res) => res,
            Err(e) => {
                eprintln!("[HOST:IPC] Error accepting TCP connection: {e}");
                tokio::time::sleep(Duration::from_millis(500)).await;
                continue;
            }
        };

        println!("[HOST:IPC] Windows Screen Capture application connected from {peer_addr}.");

        // Safe replacement: if an existing client task is running, cancel it
        let (abort_tx, mut abort_rx) = oneshot::channel::<()>();
        {
            let mut lock = active_abort.lock().await;
            if let Some(prev_abort) = lock.take() {
                let _ = prev_abort.send(());
            }
            *lock = Some(abort_tx);
        }

        let stream_tx_clone = active_stream_tx.clone();
        tokio::spawn(async move {
            let mut header_buf = [0u8; 29];

            loop {
                tokio::select! {
                    _ = &mut abort_rx => {
                        println!("[HOST:IPC] Replaced by newer Windows capture client connection.");
                        break;
                    }
                    read_res = socket.read_exact(&mut header_buf) => {
                        if let Err(e) = read_res {
                            println!("[HOST:IPC] Windows Screen Capture client disconnected ({e}).");
                            break;
                        }

                        // Validate Magic "FRFR"
                        if &header_buf[0..4] != b"FRFR" {
                            eprintln!("[HOST:IPC:ERROR] Invalid frame header magic: {:?}", &header_buf[0..4]);
                            break;
                        }

                        let payload_len = u32::from_be_bytes(header_buf[25..29].try_into().unwrap()) as usize;
                        if payload_len > 2 * 1024 * 1024 {
                            eprintln!("[HOST:IPC:ERROR] Frame payload {payload_len} bytes exceeds 2MB limit, dropping.");
                            break;
                        }

                        let mut packet = vec![0u8; 29 + payload_len];
                        packet[0..29].copy_from_slice(&header_buf);

                        if let Err(e) = socket.read_exact(&mut packet[29..]).await {
                            eprintln!("[HOST:IPC:ERROR] Incomplete payload from Windows capture client: {e}");
                            break;
                        }

                        // Forward frame if there is an active Android Stream 3 receiver
                        let tx_opt = {
                            let lock = stream_tx_clone.lock().await;
                            lock.clone()
                        };

                        if let Some(tx) = tx_opt {
                            // try_send drops oldest/overflow frame if receiver is busy to strictly avoid latency buildup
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
        });
    }
}

async fn handle_host_session(
    conn: &iroh::endpoint::Connection,
    client_id: EndpointId,
    active_stream_tx: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>,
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

    println!("[HOST:SESSION] Authenticated persistent session active with Client [{client_id}]. Connection remains open indefinitely.");
    println!("[HOST:STREAM3] Dedicated Stream 3 live & ready! Waiting for desktop screen frames from Windows app...");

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
        println!("[CLIENT:STREAM3] Screen stream accepted! Reading frames...");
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

    // Await host graceful close
    println!("[CLIENT:WAIT] Awaiting host graceful close frame...");
    let _ = timeout(IO_TIMEOUT, client_conn.closed()).await;

    client_endpoint.close().await;
    println!("============================================================");
    println!("  [CLIENT:SUCCESS] Cross-device exchange completed cleanly!  ");
    println!("============================================================");

    Ok(())
}
