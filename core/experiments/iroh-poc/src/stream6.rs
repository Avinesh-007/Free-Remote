use anyhow::{anyhow, Result};
use iroh::EndpointId;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, Mutex, Notify};
use tokio::time::Duration;

pub const STREAM6_BEACON: &[u8; 16] = b"FR_STREAM6_READY";
pub const DPCR_MAGIC: &[u8; 4] = b"DPCR";
pub const DPCR_VERSION: u8 = 1;
pub const DPCR_HEADER_SIZE: usize = 24;
pub const DPCR_MAX_PAYLOAD_SIZE: usize = 2 * 1024 * 1024; // 2 MiB (accommodates cropped visual fallback JSON)
pub const DPCR_MAX_PACKET_SIZE: usize = DPCR_HEADER_SIZE + DPCR_MAX_PAYLOAD_SIZE;
pub const DPCR_IPC_PORT: u16 = 49155;
pub const DPCR_IPC_ADDR: &str = "127.0.0.1:49155";
pub const DPCR_TOKEN_FILE: &str = "ipc_deskpilot.token";

pub const MSG_CAPABILITY_QUERY: u8 = 1;
pub const MSG_CAPABILITY_REGISTER: u8 = 2;
pub const MSG_COMMAND_REQUEST: u8 = 3;
pub const MSG_COMMAND_ACK: u8 = 4;
pub const MSG_COMMAND_RESULT: u8 = 5;
pub const MSG_COMMAND_CANCEL: u8 = 6;
pub const MSG_STATE_SNAPSHOT_REQ: u8 = 7;
pub const MSG_STATE_DELTA: u8 = 8;
pub const MSG_VISUAL_FALLBACK_REQ: u8 = 9;
pub const MSG_VISUAL_FALLBACK_RESP: u8 = 10;
pub const MSG_RECONCILE_REQ: u8 = 11;
pub const MSG_RECONCILE_RESP: u8 = 12;
pub const MSG_HEARTBEAT_PING: u8 = 13;
pub const MSG_HEARTBEAT_PONG: u8 = 14;
pub const MSG_ERROR: u8 = 15;

pub const MAX_STREAM6_QUEUE_PACKETS: usize = 128;
pub const MAX_STREAM6_QUEUE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DpcrHeader {
    pub version: u8,
    pub msg_type: u8,
    pub flags: u8,
    pub reserved: u8,
    pub sequence: u64,
    pub session_tag: u32,
    pub payload_len: u32,
}

pub fn parse_dpcr_header(header: &[u8]) -> Result<DpcrHeader> {
    if header.len() < DPCR_HEADER_SIZE {
        return Err(anyhow!(
            "DPCR header too short ({} < {DPCR_HEADER_SIZE})",
            header.len()
        ));
    }
    if &header[0..4] != DPCR_MAGIC {
        return Err(anyhow!("Invalid DPCR magic: {:?}", &header[0..4]));
    }
    let version = header[4];
    if version != DPCR_VERSION {
        return Err(anyhow!("Unsupported DPCR version: {version}"));
    }
    let msg_type = header[5];
    if !(MSG_CAPABILITY_QUERY..=MSG_ERROR).contains(&msg_type) {
        return Err(anyhow!("Unknown DPCR message type: {msg_type}"));
    }
    let flags = header[6];
    if flags != 0 {
        return Err(anyhow!("Unsupported DPCR flags: {flags}"));
    }
    let reserved = header[7];
    if reserved != 0 {
        return Err(anyhow!("Non-zero DPCR reserved byte: {reserved}"));
    }
    let sequence = u64::from_le_bytes(header[8..16].try_into().unwrap());
    let session_tag = u32::from_le_bytes(header[16..20].try_into().unwrap());
    let payload_len = u32::from_le_bytes(header[20..24].try_into().unwrap());
    if payload_len as usize > DPCR_MAX_PAYLOAD_SIZE {
        return Err(anyhow!(
            "DPCR payload length {payload_len} exceeds limit {DPCR_MAX_PAYLOAD_SIZE}"
        ));
    }

    Ok(DpcrHeader {
        version,
        msg_type,
        flags,
        reserved,
        sequence,
        session_tag,
        payload_len,
    })
}

pub fn validate_dpcr_packet(packet: &[u8]) -> Result<DpcrHeader> {
    let hdr = parse_dpcr_header(packet)?;
    let expected_len = DPCR_HEADER_SIZE + hdr.payload_len as usize;
    if packet.len() != expected_len {
        return Err(anyhow!(
            "DPCR packet length mismatch: got {}, expected {}",
            packet.len(),
            expected_len
        ));
    }
    let payload = &packet[DPCR_HEADER_SIZE..expected_len];
    let payload_str = std::str::from_utf8(payload)
        .map_err(|e| anyhow!("DPCR payload is not valid UTF-8: {e}"))?;
    let val: serde_json::Value = serde_json::from_str(payload_str)
        .map_err(|e| anyhow!("DPCR payload is not valid JSON: {e}"))?;
    if !val.is_object() {
        return Err(anyhow!("DPCR JSON payload must be a JSON object"));
    }

    // Strict bounded command-request size check
    if hdr.msg_type == MSG_COMMAND_REQUEST && payload.len() > 65_536 {
        return Err(anyhow!(
            "DPCR COMMAND_REQUEST payload exceeds 64 KiB cap ({})",
            payload.len()
        ));
    }

    Ok(hdr)
}

pub fn build_dpcr_packet(
    msg_type: u8,
    sequence: u64,
    session_tag: u32,
    json_payload: &str,
) -> Result<Vec<u8>> {
    let payload = json_payload.as_bytes();
    if payload.len() > DPCR_MAX_PAYLOAD_SIZE {
        return Err(anyhow!("Payload exceeds max DPCR size"));
    }
    let mut buf = Vec::with_capacity(DPCR_HEADER_SIZE + payload.len());
    buf.extend_from_slice(DPCR_MAGIC);
    buf.push(DPCR_VERSION);
    buf.push(msg_type);
    buf.push(0); // flags
    buf.push(0); // reserved
    buf.extend_from_slice(&sequence.to_le_bytes());
    buf.extend_from_slice(&session_tag.to_le_bytes());
    buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    buf.extend_from_slice(payload);
    validate_dpcr_packet(&buf)?;
    Ok(buf)
}

pub fn rewrite_dpcr_session_tag(packet: &mut [u8], session_tag: u32) -> Result<()> {
    if packet.len() < DPCR_HEADER_SIZE {
        return Err(anyhow!("Packet shorter than DPCR header"));
    }
    packet[16..20].copy_from_slice(&session_tag.to_le_bytes());
    Ok(())
}

/// Bounded backpressured queue from Stream 6 QUIC peers -> local Windows DeskPilot IPC service.
pub struct IpcDeskPilotBridge {
    state: Mutex<DeskPilotQueueState>,
    space_notify: Notify,
    data_notify: Notify,
    outbound_peers: Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>,
    next_session_tag: std::sync::atomic::AtomicU32,
}

struct DeskPilotQueueState {
    queue: VecDeque<Vec<u8>>,
    total_bytes: usize,
    client_connected: bool,
}

impl IpcDeskPilotBridge {
    pub fn new() -> Arc<Self> {
        let seed = crate::generate_secure_token()
            .ok()
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) | 1)
            .unwrap_or(1);
        Arc::new(Self {
            state: Mutex::new(DeskPilotQueueState {
                queue: VecDeque::with_capacity(64),
                total_bytes: 0,
                client_connected: false,
            }),
            space_notify: Notify::new(),
            data_notify: Notify::new(),
            outbound_peers: Mutex::new(HashMap::new()),
            next_session_tag: std::sync::atomic::AtomicU32::new(seed),
        })
    }

    pub fn allocate_session_tag(&self) -> u32 {
        let tag = self
            .next_session_tag
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if tag == 0 {
            1
        } else {
            tag
        }
    }

    pub async fn register_peer_sender(&self, session_tag: u32, tx: mpsc::Sender<Vec<u8>>) {
        let mut peers = self.outbound_peers.lock().await;
        peers.insert(session_tag, tx);
    }

    pub async fn unregister_peer_sender(&self, session_tag: u32) {
        let mut peers = self.outbound_peers.lock().await;
        peers.remove(&session_tag);
    }

    pub async fn route_to_peer(&self, packet: Vec<u8>) {
        let hdr = match parse_dpcr_header(&packet) {
            Ok(h) => h,
            Err(_) => return,
        };
        let peers = self.outbound_peers.lock().await;
        if hdr.session_tag != 0 {
            if let Some(tx) = peers.get(&hdr.session_tag) {
                let _ = tx.try_send(packet);
                return;
            }
        }
        // Fallback: deliver to connected peer if session_tag == 0 (broadcast telemetry)
        for tx in peers.values() {
            let _ = tx.try_send(packet.clone());
        }
    }

    pub async fn set_client_connected(&self, connected: bool) {
        let mut s = self.state.lock().await;
        s.client_connected = connected;
        if connected {
            self.data_notify.notify_waiters();
        }
    }

    pub async fn enqueue_from_peer(&self, packet: Vec<u8>) -> Result<()> {
        let packet_len = packet.len();
        if packet_len > MAX_STREAM6_QUEUE_BYTES {
            return Err(anyhow!("DPCR packet exceeds queue byte limit"));
        }

        let wait_result = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                {
                    let mut s = self.state.lock().await;
                    if s.queue.len() < MAX_STREAM6_QUEUE_PACKETS
                        && s.total_bytes + packet_len <= MAX_STREAM6_QUEUE_BYTES
                    {
                        s.total_bytes += packet_len;
                        s.queue.push_back(packet);
                        self.data_notify.notify_one();
                        return Ok(());
                    }
                }
                self.space_notify.notified().await;
            }
        })
        .await;

        match wait_result {
            Ok(res) => res,
            Err(_) => Err(anyhow!(
                "Timed out enqueueing DPCR packet (Windows service offline)"
            )),
        }
    }

    pub async fn pop_for_windows(&self) -> Vec<u8> {
        loop {
            {
                let mut s = self.state.lock().await;
                if s.client_connected {
                    if let Some(pkt) = s.queue.pop_front() {
                        s.total_bytes = s.total_bytes.saturating_sub(pkt.len());
                        self.space_notify.notify_waiters();
                        return pkt;
                    }
                }
            }
            self.data_notify.notified().await;
        }
    }

    pub async fn requeue_front(&self, packet: Vec<u8>) {
        let mut s = self.state.lock().await;
        s.total_bytes += packet.len();
        s.queue.push_front(packet);
        self.data_notify.notify_one();
    }
}

pub async fn run_stream6_peer_reader(
    mut recv: iroh::endpoint::RecvStream,
    bridge: Arc<IpcDeskPilotBridge>,
    session_tag: u32,
    client_id: EndpointId,
) {
    let mut hdr_buf = [0u8; DPCR_HEADER_SIZE];
    let mut last_seq: u64 = 0;

    loop {
        if let Err(e) = recv.read_exact(&mut hdr_buf).await {
            println!(
                "[HOST:STREAM6] Peer [{client_id}] session #{session_tag} stream ended ({e})."
            );
            break;
        }

        let hdr = match parse_dpcr_header(&hdr_buf) {
            Ok(h) => h,
            Err(e) => {
                eprintln!("[HOST:STREAM6:WARN] Invalid DPCR header from [{client_id}]: {e}");
                break;
            }
        };

        if hdr.sequence == 0 || (last_seq != 0 && hdr.sequence <= last_seq) {
            eprintln!(
                "[HOST:STREAM6:WARN] Non-monotonic DPCR sequence {} (last {last_seq}) from [{client_id}]; closing stream.",
                hdr.sequence
            );
            break;
        }
        last_seq = hdr.sequence;

        let total_len = DPCR_HEADER_SIZE + hdr.payload_len as usize;
        let mut packet = vec![0u8; total_len];
        packet[..DPCR_HEADER_SIZE].copy_from_slice(&hdr_buf);
        if hdr.payload_len > 0 {
            if let Err(e) = recv.read_exact(&mut packet[DPCR_HEADER_SIZE..]).await {
                eprintln!("[HOST:STREAM6:WARN] Truncated DPCR payload from [{client_id}]: {e}");
                break;
            }
        }

        if let Err(e) = validate_dpcr_packet(&packet) {
            eprintln!(
                "[HOST:STREAM6:WARN] Rejected malformed DPCR payload from [{client_id}]: {e}"
            );
            continue;
        }

        // Tag with host-assigned session_tag so responses return cleanly to this peer session
        let extracted_cid =
            serde_json::from_slice::<serde_json::Value>(&packet[DPCR_HEADER_SIZE..])
                .ok()
                .and_then(|v| {
                    v.get("cid")
                        .or_else(|| v.get("commandId"))
                        .and_then(|s| s.as_str())
                        .map(|s| s.to_string())
                })
                .unwrap_or_default();
        let _ = rewrite_dpcr_session_tag(&mut packet, session_tag);
        if let Err(e) = bridge.enqueue_from_peer(packet).await {
            eprintln!("[HOST:STREAM6:WARN] Failed delivering DPCR command to Windows IPC: {e}");
            let err_json = serde_json::json!({
                "cid": extracted_cid,
                "status": "FAILED",
                "code": "WINDOWS_ENDPOINT_UNAVAILABLE",
                "message": "Windows DeskPilot execution service is not connected over local IPC"
            })
            .to_string();
            if let Ok(err_pkt) = build_dpcr_packet(MSG_ERROR, hdr.sequence, session_tag, &err_json)
            {
                bridge.route_to_peer(err_pkt).await;
            }
        }
    }
}

pub async fn run_stream6_peer_writer(
    mut send: iroh::endpoint::SendStream,
    mut rx: mpsc::Receiver<Vec<u8>>,
    client_id: EndpointId,
    session_tag: u32,
) {
    while let Some(pkt) = rx.recv().await {
        if let Err(e) = send.write_all(&pkt).await {
            eprintln!(
                "[HOST:STREAM6:WARN] Error writing DPCR packet to [{client_id}] #{session_tag}: {e}"
            );
            break;
        }
        if let Err(e) = send.flush().await {
            eprintln!(
                "[HOST:STREAM6:WARN] Error flushing DPCR packet to [{client_id}] #{session_tag}: {e}"
            );
            break;
        }
    }
    let _ = send.finish();
}

pub async fn run_deskpilot_ipc_server(
    listen_addr: &str,
    token: Arc<[u8; 32]>,
    bridge: Arc<IpcDeskPilotBridge>,
) {
    run_deskpilot_ipc_server_on(listen_addr, token, bridge, None).await;
}

pub async fn run_deskpilot_ipc_server_on(
    listen_addr: &str,
    token: Arc<[u8; 32]>,
    bridge: Arc<IpcDeskPilotBridge>,
    port_tx: Option<tokio::sync::oneshot::Sender<u16>>,
) {
    let listener = match TcpListener::bind(listen_addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[HOST:IPC_DESKPILOT:ERROR] Failed to bind {listen_addr}: {e}");
            return;
        }
    };
    if let (Ok(local_addr), Some(tx)) = (listener.local_addr(), port_tx) {
        let _ = tx.send(local_addr.port());
    }
    println!("[HOST:IPC_DESKPILOT] Authenticated DeskPilot IPC listening on {listen_addr}");

    let active_abort: Arc<Mutex<Option<tokio::sync::broadcast::Sender<()>>>> =
        Arc::new(Mutex::new(None));
    let active_conn_id: Arc<Mutex<u64>> = Arc::new(Mutex::new(0));
    let conn_counter = std::sync::atomic::AtomicU64::new(1);

    loop {
        let (socket, peer_addr) = match listener.accept().await {
            Ok(res) => res,
            Err(e) => {
                eprintln!("[HOST:IPC_DESKPILOT] Accept error: {e}");
                tokio::time::sleep(Duration::from_millis(300)).await;
                continue;
            }
        };

        let (mut read_half, mut write_half) = socket.into_split();
        if !crate::authenticate_ipc_client(
            &mut read_half,
            &mut write_half,
            &token,
            Duration::from_secs(2),
            peer_addr,
            "HOST:IPC_DESKPILOT",
        )
        .await
        {
            continue;
        }

        let conn_id = conn_counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let (abort_tx, mut abort_rx_reader) = tokio::sync::broadcast::channel::<()>(1);
        let mut abort_rx_writer = abort_tx.subscribe();
        {
            let mut lock = active_abort.lock().await;
            if let Some(prev) = lock.take() {
                let _ = prev.send(());
            }
            *lock = Some(abort_tx.clone());
            let mut id_lock = active_conn_id.lock().await;
            *id_lock = conn_id;
        }

        bridge.set_client_connected(true).await;

        let bridge_writer = bridge.clone();
        let abort_tx_w = abort_tx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = abort_rx_writer.recv() => break,
                    pkt = bridge_writer.pop_for_windows() => {
                        if let Err(e) = write_half.write_all(&pkt).await {
                            eprintln!("[HOST:IPC_DESKPILOT] TCP write error: {e}");
                            bridge_writer.requeue_front(pkt).await;
                            let _ = abort_tx_w.send(());
                            break;
                        }
                        if let Err(e) = write_half.flush().await {
                            eprintln!("[HOST:IPC_DESKPILOT] TCP flush error: {e}");
                            let _ = abort_tx_w.send(());
                            break;
                        }
                    }
                }
            }
        });

        let bridge_reader = bridge.clone();
        let abort_tx_r = abort_tx.clone();
        let active_conn_id_r = active_conn_id.clone();
        tokio::spawn(async move {
            let mut hdr_buf = [0u8; DPCR_HEADER_SIZE];
            loop {
                tokio::select! {
                    _ = abort_rx_reader.recv() => break,
                    res = read_half.read_exact(&mut hdr_buf) => {
                        if let Err(e) = res {
                            eprintln!("[HOST:IPC_DESKPILOT] Windows DeskPilot IPC disconnected ({e}).");
                            let _ = abort_tx_r.send(());
                            break;
                        }
                        let hdr = match parse_dpcr_header(&hdr_buf) {
                            Ok(h) => h,
                            Err(e) => {
                                eprintln!("[HOST:IPC_DESKPILOT:ERROR] Invalid DPCR header from Windows: {e}");
                                let _ = abort_tx_r.send(());
                                break;
                            }
                        };
                        let total_len = DPCR_HEADER_SIZE + hdr.payload_len as usize;
                        let mut packet = vec![0u8; total_len];
                        packet[..DPCR_HEADER_SIZE].copy_from_slice(&hdr_buf);
                        if hdr.payload_len > 0 {
                            if let Err(e) = read_half.read_exact(&mut packet[DPCR_HEADER_SIZE..]).await {
                                eprintln!("[HOST:IPC_DESKPILOT:ERROR] Incomplete DPCR payload from Windows: {e}");
                                let _ = abort_tx_r.send(());
                                break;
                            }
                        }
                        if let Err(e) = validate_dpcr_packet(&packet) {
                            eprintln!("[HOST:IPC_DESKPILOT:WARN] Rejecting malformed outgoing DPCR packet: {e}");
                            continue;
                        }
                        bridge_reader.route_to_peer(packet).await;
                    }
                }
            }
            let id_lock = active_conn_id_r.lock().await;
            if *id_lock == conn_id {
                bridge_reader.set_client_connected(false).await;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dpcr_roundtrip_and_bounds() {
        let payload =
            r#"{"taskId":"t1","commandId":"c1","op":"fs.list","args":{"path":"C:/Docs"}}"#;
        let pkt = build_dpcr_packet(MSG_COMMAND_REQUEST, 42, 7, payload).unwrap();
        assert!(pkt.len() < 120); // Well inside low-bandwidth target (100-250 bytes)
        let hdr = validate_dpcr_packet(&pkt).unwrap();
        assert_eq!(hdr.version, DPCR_VERSION);
        assert_eq!(hdr.msg_type, MSG_COMMAND_REQUEST);
        assert_eq!(hdr.sequence, 42);
        assert_eq!(hdr.session_tag, 7);
        assert_eq!(hdr.payload_len as usize, payload.len());
    }

    #[test]
    fn test_dpcr_rejects_malformed_headers_and_oversized_command() {
        let mut bad_magic = build_dpcr_packet(MSG_HEARTBEAT_PING, 1, 0, "{}").unwrap();
        bad_magic[0] = b'X';
        assert!(validate_dpcr_packet(&bad_magic).is_err());

        let mut bad_ver = build_dpcr_packet(MSG_HEARTBEAT_PING, 1, 0, "{}").unwrap();
        bad_ver[4] = 99;
        assert!(validate_dpcr_packet(&bad_ver).is_err());

        let mut bad_type = build_dpcr_packet(MSG_HEARTBEAT_PING, 1, 0, "{}").unwrap();
        bad_type[5] = 0;
        assert!(validate_dpcr_packet(&bad_type).is_err());

        let mut bad_json = build_dpcr_packet(MSG_COMMAND_REQUEST, 1, 0, "{}").unwrap();
        bad_json[DPCR_HEADER_SIZE] = b'[';
        assert!(validate_dpcr_packet(&bad_json).is_err());

        let oversized_cmd = format!(r#"{{"pad":"{}"}}"#, "a".repeat(70_000));
        assert!(build_dpcr_packet(MSG_COMMAND_REQUEST, 1, 0, &oversized_cmd).is_err());
    }

    #[tokio::test]
    async fn test_stream6_ipc_auth_and_session_routing() {
        let token = Arc::new([0x5Au8; 32]);
        let bridge = IpcDeskPilotBridge::new();
        let (port_tx, port_rx) = tokio::sync::oneshot::channel();
        let bridge_srv = bridge.clone();
        let tok_srv = token.clone();
        let srv = tokio::spawn(async move {
            run_deskpilot_ipc_server_on("127.0.0.1:0", tok_srv, bridge_srv, Some(port_tx)).await;
        });
        let port = port_rx.await.unwrap();

        // Register two concurrent logical peers (session_tag 101 and 102)
        let (tx1, mut rx1) = mpsc::channel(8);
        let (tx2, mut rx2) = mpsc::channel(8);
        bridge.register_peer_sender(101, tx1).await;
        bridge.register_peer_sender(102, tx2).await;

        // 1. Unauthorized client cannot hijack
        let mut bad_sock = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let mut bad_hs = Vec::with_capacity(36);
        bad_hs.extend_from_slice(b"FRAU");
        bad_hs.extend_from_slice(&[0x11u8; 32]);
        bad_sock.write_all(&bad_hs).await.unwrap();
        let mut bad_reply = [0u8; 4];
        assert!(bad_sock.read_exact(&mut bad_reply).await.is_err());

        // 2. Authenticated client receives enqueued request and routes response back by session_tag
        let mut ok_sock = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let mut ok_hs = Vec::with_capacity(36);
        ok_hs.extend_from_slice(b"FRAU");
        ok_hs.extend_from_slice(&*token);
        ok_sock.write_all(&ok_hs).await.unwrap();
        let mut ack = [0u8; 4];
        ok_sock.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, b"FRAK");

        let req = build_dpcr_packet(MSG_COMMAND_REQUEST, 1, 102, r#"{"op":"sys.info"}"#).unwrap();
        bridge.enqueue_from_peer(req).await.unwrap();

        let mut recv_hdr = [0u8; DPCR_HEADER_SIZE];
        ok_sock.read_exact(&mut recv_hdr).await.unwrap();
        let parsed = parse_dpcr_header(&recv_hdr).unwrap();
        assert_eq!(parsed.session_tag, 102);
        let mut body = vec![0u8; parsed.payload_len as usize];
        ok_sock.read_exact(&mut body).await.unwrap();

        let resp =
            build_dpcr_packet(MSG_COMMAND_RESULT, 1, 102, r#"{"status":"SUCCEEDED"}"#).unwrap();
        ok_sock.write_all(&resp).await.unwrap();
        ok_sock.flush().await.unwrap();

        let routed = tokio::time::timeout(Duration::from_secs(2), rx2.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(parse_dpcr_header(&routed).unwrap().session_tag, 102);
        assert!(rx1.try_recv().is_err()); // Session 101 remains strictly isolated

        srv.abort();
    }
}
