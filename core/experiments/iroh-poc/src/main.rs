mod identity;
mod pairing;
mod stream6;
mod win_security;

use anyhow::{anyhow, Context, Result};
use iroh::{endpoint::presets, Endpoint, EndpointAddr, EndpointId};
use std::collections::VecDeque;
use std::env;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, Mutex, Notify};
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
    matches!(
        vk,
        VK_BACK | VK_TAB | VK_RETURN | VK_ESCAPE | VK_SPACE | 0x25..=0x28
    )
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

// Milestone 5: File Transfer Protocol (FRFT) & IPC Definitions & Constants
pub const STREAM5_BEACON: &[u8; 16] = b"FR_STREAM5_READY";
pub const FRFT_MAGIC: &[u8; 4] = b"FRFT";
pub const FRFT_HEADER_SIZE: usize = 27;
pub const FRFT_CHUNK_METADATA_SIZE: usize = 16;
pub const MAX_FRFT_CHUNK_DATA: usize = 65_536;
pub const MAX_FRFT_DATA_PAYLOAD: usize = 65_552;
pub const MAX_FRFT_PACKET_SIZE: usize = 65_579;
pub const MAX_FILE_SIZE: u64 = 2_147_483_648; // 2 GB
pub const MAX_FILE_NAME_BYTES: usize = 255;

pub const IPC_FILE_TRANSFER_PORT: u16 = 49154;
pub const IPC_AUTH_MAGIC: &[u8; 4] = b"FRAU";
pub const IPC_AUTH_ACK: &[u8; 4] = b"FRAK";
pub const IPC_AUTH_TIMEOUT: Duration = Duration::from_secs(2);
pub const IPC_TOKEN_LEN: usize = 32;
pub const IPC_AUTH_PACKET_LEN: usize = 36; // 4-byte magic + 32-byte token

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrftPacketType {
    Offer = 1,
    Response = 2,
    Data = 3,
    Eof = 4,
    Ack = 5,
    Cancel = 6,
}

impl TryFrom<u8> for FrftPacketType {
    type Error = &'static str;
    fn try_from(val: u8) -> Result<Self, Self::Error> {
        match val {
            1 => Ok(FrftPacketType::Offer),
            2 => Ok(FrftPacketType::Response),
            3 => Ok(FrftPacketType::Data),
            4 => Ok(FrftPacketType::Eof),
            5 => Ok(FrftPacketType::Ack),
            6 => Ok(FrftPacketType::Cancel),
            _ => Err("Invalid FrftPacketType"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrftHeader {
    pub transfer_id: u64,
    pub packet_type: FrftPacketType,
    pub payload_length: u32,
    pub reserved: u16,
    pub timestamp_ms: u64,
}

/// Constant-time 32-byte equality comparison to prevent timing attacks.
pub fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[cfg(windows)]
#[link(name = "bcrypt")]
extern "system" {
    fn BCryptGenRandom(
        h_algorithm: *mut std::ffi::c_void,
        pb_buffer: *mut u8,
        cb_buffer: u32,
        dw_flags: u32,
    ) -> i32;
}

/// Generates a cryptographically secure 32-byte random token using OS CSPRNG.
pub fn generate_secure_token() -> Result<[u8; 32], String> {
    let mut token = [0u8; 32];
    #[cfg(windows)]
    {
        const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x00000002;
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                token.as_mut_ptr(),
                token.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status != 0 {
            return Err(format!(
                "BCryptGenRandom failed with status: 0x{:08X}",
                status
            ));
        }
    }
    #[cfg(not(windows))]
    {
        use std::fs::File;
        use std::io::Read;
        let mut f = File::open("/dev/urandom")
            .map_err(|e| format!("Failed to open /dev/urandom for secure token: {e}"))?;
        f.read_exact(&mut token)
            .map_err(|e| format!("Failed to read 32 bytes from /dev/urandom: {e}"))?;
    }
    Ok(token)
}

/// Resolves the canonical path to the File Transfer IPC token file: %LOCALAPPDATA%\FreeRemote\ipc_file_transfer.token
pub fn get_ipc_token_path() -> PathBuf {
    win_security::get_app_data_dir().join("ipc_file_transfer.token")
}

/// Resolves the canonical path to the Capture/Input IPC token file: %LOCALAPPDATA%\FreeRemote\ipc_capture_input.token
pub fn get_capture_ipc_token_path() -> PathBuf {
    win_security::get_app_data_dir().join("ipc_capture_input.token")
}

/// Atomically and securely creates a token file with restrictive permissions from creation.
pub fn create_secure_token_file(token_path: &Path, token: &[u8; 32]) -> Result<(), String> {
    win_security::write_private_file(token_path, token)
}

/// Authenticates an incoming local TCP IPC client using the 36-byte FRAU handshake -> 4-byte FRAK ACK.
async fn authenticate_ipc_client(
    read_half: &mut tokio::net::tcp::OwnedReadHalf,
    write_half: &mut tokio::net::tcp::OwnedWriteHalf,
    token: &[u8; 32],
    auth_timeout: Duration,
    peer_addr: std::net::SocketAddr,
    tag: &str,
) -> bool {
    let mut auth_buf = [0u8; IPC_AUTH_PACKET_LEN];
    let auth_res = timeout(auth_timeout, read_half.read_exact(&mut auth_buf)).await;

    match auth_res {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => {
            eprintln!("[{tag}:AUTH] Error reading handshake from {peer_addr}: {e}");
            return false;
        }
        Err(_) => {
            eprintln!(
                "[{tag}:AUTH] Handshake timed out after {}s for {peer_addr}",
                auth_timeout.as_secs_f32()
            );
            return false;
        }
    }

    if &auth_buf[0..4] != IPC_AUTH_MAGIC {
        eprintln!(
            "[{tag}:AUTH] Invalid handshake magic from {peer_addr}: {:?}",
            &auth_buf[0..4]
        );
        return false;
    }

    let received_token: &[u8; 32] = auth_buf[4..36].try_into().unwrap();
    if !constant_time_eq_32(received_token, token) {
        eprintln!("[{tag}:AUTH] Token mismatch from {peer_addr}! Connection rejected.");
        return false;
    }

    if let Err(e) = write_half.write_all(IPC_AUTH_ACK).await {
        eprintln!("[{tag}:AUTH] Error sending FRAK to {peer_addr}: {e}");
        return false;
    }
    if let Err(e) = write_half.flush().await {
        eprintln!("[{tag}:AUTH] Error flushing FRAK to {peer_addr}: {e}");
        return false;
    }
    true
}

/// RAII Guard that removes the token file when dropped (ensuring cleanup on shutdown).
pub struct TokenFileGuard {
    pub path: PathBuf,
}

impl TokenFileGuard {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

impl Drop for TokenFileGuard {
    fn drop(&mut self) {
        if self.path.exists() {
            let _ = std::fs::remove_file(&self.path);
            println!(
                "[HOST:IPC_FILE] Cleaned up IPC token file: {}",
                self.path.display()
            );
        }
    }
}

/// Parses a 27-byte FRFT header.
pub fn parse_frft_header(data: &[u8]) -> Result<FrftHeader, String> {
    if data.len() < FRFT_HEADER_SIZE {
        return Err(format!(
            "Buffer length {} too short for FRFT header (min 27 bytes)",
            data.len()
        ));
    }
    if &data[0..4] != FRFT_MAGIC {
        return Err(format!("Invalid FRFT magic: {:?}", &data[0..4]));
    }
    let transfer_id = u64::from_le_bytes(data[4..12].try_into().unwrap());
    if transfer_id == 0 {
        return Err("Transfer ID must be non-zero".to_string());
    }
    let packet_type_raw = data[12];
    let packet_type = FrftPacketType::try_from(packet_type_raw)
        .map_err(|_| format!("Unknown packet type: {}", packet_type_raw))?;
    let payload_length = u32::from_le_bytes(data[13..17].try_into().unwrap());
    if payload_length as usize > MAX_FRFT_DATA_PAYLOAD {
        return Err(format!(
            "Payload length {} exceeds maximum allowed ({})",
            payload_length, MAX_FRFT_DATA_PAYLOAD
        ));
    }
    let reserved = u16::from_le_bytes(data[17..19].try_into().unwrap());
    if reserved != 0 {
        return Err(format!("Reserved field must be 0, got {}", reserved));
    }
    let timestamp_ms = u64::from_le_bytes(data[19..27].try_into().unwrap());

    Ok(FrftHeader {
        transfer_id,
        packet_type,
        payload_length,
        reserved,
        timestamp_ms,
    })
}

/// Validates an entire FRFT packet (header + payload) against Stage 1 protocol rules and bounds.
pub fn validate_frft_packet(data: &[u8]) -> Result<FrftHeader, String> {
    if data.len() < FRFT_HEADER_SIZE {
        return Err(format!(
            "Packet length {} too short for FRFT header (27 bytes)",
            data.len()
        ));
    }
    if data.len() > MAX_FRFT_PACKET_SIZE {
        return Err(format!(
            "Packet length {} exceeds maximum allowed ({} bytes)",
            data.len(),
            MAX_FRFT_PACKET_SIZE
        ));
    }

    let header = parse_frft_header(&data[0..FRFT_HEADER_SIZE])?;
    let expected_len = FRFT_HEADER_SIZE + header.payload_length as usize;
    if data.len() != expected_len {
        return Err(format!(
            "Packet length mismatch: buffer is {} bytes, header indicates {} bytes",
            data.len(),
            expected_len
        ));
    }

    let payload = &data[FRFT_HEADER_SIZE..];
    match header.packet_type {
        FrftPacketType::Offer => {
            // Payload: FileSize(8) + Direction(1) + Sha256(32) + FileNameLength(2) + FileName(N)
            if payload.len() < 44 || payload.len() > 43 + MAX_FILE_NAME_BYTES {
                return Err(format!("Invalid Offer payload length: {}", payload.len()));
            }
            let file_size = u64::from_le_bytes(payload[0..8].try_into().unwrap());
            if file_size > MAX_FILE_SIZE {
                return Err(format!("FileSize {} exceeds max allowed 2GB", file_size));
            }
            let direction = payload[8];
            if direction != 1 && direction != 2 {
                return Err(format!("Invalid TransferDirection: {}", direction));
            }
            let name_len = u16::from_le_bytes(payload[41..43].try_into().unwrap()) as usize;
            if name_len == 0 || name_len > MAX_FILE_NAME_BYTES {
                return Err(format!("Invalid FileNameLength: {}", name_len));
            }
            if payload.len() != 43 + name_len {
                return Err(format!(
                    "Offer payload length {} does not match 43 + name_len ({})",
                    payload.len(),
                    43 + name_len
                ));
            }
            let file_name_bytes = &payload[43..43 + name_len];
            std::str::from_utf8(file_name_bytes)
                .map_err(|e| format!("Invalid UTF-8 in FileName: {}", e))?;
        }
        FrftPacketType::Response => {
            if payload.len() != 1 {
                return Err(format!(
                    "Invalid Response payload length: {}",
                    payload.len()
                ));
            }
            let status = payload[0];
            if !(1..=6).contains(&status) {
                return Err(format!("Invalid ResponseStatus: {}", status));
            }
        }
        FrftPacketType::Data => {
            // Payload: ChunkIndex(4) + ChunkOffset(8) + ChunkLength(4) + Data(N)
            if payload.len() < FRFT_CHUNK_METADATA_SIZE {
                return Err(format!(
                    "Data payload length {} shorter than chunk metadata (16 bytes)",
                    payload.len()
                ));
            }
            let _chunk_index = u32::from_le_bytes(payload[0..4].try_into().unwrap());
            let chunk_offset = u64::from_le_bytes(payload[4..12].try_into().unwrap());
            let chunk_len = u32::from_le_bytes(payload[12..16].try_into().unwrap()) as usize;
            if chunk_len == 0 || chunk_len > MAX_FRFT_CHUNK_DATA {
                return Err(format!("Invalid ChunkLength: {}", chunk_len));
            }
            if payload.len() != FRFT_CHUNK_METADATA_SIZE + chunk_len {
                return Err(format!(
                    "Data payload length mismatch: expected {}, got {}",
                    FRFT_CHUNK_METADATA_SIZE + chunk_len,
                    payload.len()
                ));
            }
            let end_offset = chunk_offset
                .checked_add(chunk_len as u64)
                .ok_or_else(|| "Chunk offset + chunk length causes integer overflow".to_string())?;
            if end_offset > MAX_FILE_SIZE {
                return Err(format!(
                    "Chunk range [{}, {}) exceeds maximum file size ({} bytes)",
                    chunk_offset, end_offset, MAX_FILE_SIZE
                ));
            }
        }
        FrftPacketType::Eof => {
            // Stage 1 Parity: TotalChunks(4) + FinalSha256(32) = 36 bytes
            if payload.len() != 36 {
                return Err(format!(
                    "Invalid Eof payload length: expected 36 bytes, got {}",
                    payload.len()
                ));
            }
        }
        FrftPacketType::Ack => {
            if payload.len() != 1 {
                return Err(format!("Invalid Ack payload length: {}", payload.len()));
            }
            let status = payload[0];
            if !(1..=3).contains(&status) {
                return Err(format!("Invalid AckStatus: {}", status));
            }
        }
        FrftPacketType::Cancel => {
            if payload.len() != 1 {
                return Err(format!("Invalid Cancel payload length: {}", payload.len()));
            }
            let reason = payload[0];
            if !(1..=4).contains(&reason) {
                return Err(format!("Invalid CancelReason: {}", reason));
            }
        }
    }

    Ok(header)
}

/// Helper to construct a valid 28-byte FRFT Cancel packet (27-byte header + 1-byte CancelReason).
/// Reason codes: 1 = UserCancelled, 2 = Timeout, 3 = StorageError, 4 = ProtocolError.
pub fn build_frft_cancel_packet(transfer_id: u64, reason: u8) -> Vec<u8> {
    let mut buf = Vec::with_capacity(FRFT_HEADER_SIZE + 1);
    buf.extend_from_slice(FRFT_MAGIC);
    buf.extend_from_slice(&transfer_id.to_le_bytes());
    buf.push(FrftPacketType::Cancel as u8); // 6
    buf.extend_from_slice(&1u32.to_le_bytes()); // Payload length = 1
    buf.extend_from_slice(&0u16.to_le_bytes()); // Reserved = 0
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    buf.extend_from_slice(&now_ms.to_le_bytes()); // TimestampMs
    buf.push(reason);
    buf
}

pub const DEFAULT_IPC_BRIDGE_CAPACITY: usize = 64; // Max 64 packets in buffer (~4.19 MB max)
pub const DEFAULT_IPC_DISCONNECT_TIMEOUT: Duration = Duration::from_secs(10); // 10s wait for reconnect

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeError {
    Timeout(u64),
    Closed,
}

impl std::fmt::Display for BridgeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BridgeError::Timeout(tid) => write!(f, "IPC Bridge timed out for transfer #{tid}"),
            BridgeError::Closed => write!(f, "IPC Bridge closed"),
        }
    }
}

impl std::error::Error for BridgeError {}

/// Persistent bounded bridge between Stream 5 (remote peer) and Windows IPC client.
/// Buffers packets across disconnects/reconnects, applies backpressure to Stream 5 when full,
/// enforces bounded memory, preserves strict FIFO packet ordering, and terminates transfers
/// explicitly upon prolonged disconnect/timeout.
pub struct IpcFileBridge {
    inner: Arc<Mutex<IpcFileBridgeInner>>,
    has_packet: Arc<Notify>,
    has_space: Arc<Notify>,
    active_stream5_tx: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>,
    capacity: usize,
    disconnect_timeout: Duration,
}

struct IpcFileBridgeInner {
    queue: VecDeque<Vec<u8>>,
    is_client_connected: bool,
    active_transfer_id: Option<u64>,
    watchdog_token: u64,
}

impl IpcFileBridge {
    pub fn new(active_stream5_tx: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>) -> Self {
        Self::with_capacity(
            active_stream5_tx,
            DEFAULT_IPC_BRIDGE_CAPACITY,
            DEFAULT_IPC_DISCONNECT_TIMEOUT,
        )
    }

    pub fn with_capacity(
        active_stream5_tx: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>,
        capacity: usize,
        disconnect_timeout: Duration,
    ) -> Self {
        Self {
            inner: Arc::new(Mutex::new(IpcFileBridgeInner {
                queue: VecDeque::with_capacity(capacity),
                is_client_connected: false,
                active_transfer_id: None,
                watchdog_token: 0,
            })),
            has_packet: Arc::new(Notify::new()),
            has_space: Arc::new(Notify::new()),
            active_stream5_tx,
            capacity,
            disconnect_timeout,
        }
    }

    pub async fn set_client_connected(&self, connected: bool) {
        let (should_spawn, token, tid) = {
            let mut inner = self.inner.lock().await;
            inner.is_client_connected = connected;
            inner.watchdog_token = inner.watchdog_token.wrapping_add(1);
            let token = inner.watchdog_token;
            let tid = inner.active_transfer_id;
            let has_packets = !inner.queue.is_empty();

            if connected {
                println!(
                    "[HOST:IPC_BRIDGE] Windows IPC client connected. Ready to drain bridge buffer (current buffered: {}).",
                    inner.queue.len()
                );
                self.has_packet.notify_waiters();
                (false, token, tid)
            } else {
                println!(
                    "[HOST:IPC_BRIDGE] Windows IPC client disconnected. Bounded bridge preserving {} buffered packets.",
                    inner.queue.len()
                );
                (has_packets || tid.is_some(), token, tid)
            }
        };

        if should_spawn {
            self.spawn_watchdog(token, tid);
        }
    }

    fn spawn_watchdog(&self, expected_token: u64, fallback_tid: Option<u64>) {
        let inner_clone = self.inner.clone();
        let s5_tx_clone = self.active_stream5_tx.clone();
        let timeout_dur = self.disconnect_timeout;
        let has_space_clone = self.has_space.clone();

        tokio::spawn(async move {
            tokio::time::sleep(timeout_dur).await;

            let cancel_packet_opt = {
                let mut inner = inner_clone.lock().await;
                if inner.watchdog_token == expected_token && !inner.is_client_connected {
                    let tid = inner.active_transfer_id.or(fallback_tid);
                    if let Some(t) = tid {
                        eprintln!(
                            "[HOST:IPC_BRIDGE:TIMEOUT] Windows IPC client failed to reconnect within {}s for transfer #{t}. Explicitly cancelling.",
                            timeout_dur.as_secs_f32()
                        );
                        inner.queue.clear();
                        inner.active_transfer_id = None;
                        has_space_clone.notify_waiters();
                        Some((t, build_frft_cancel_packet(t, 2))) // 2 = Timeout
                    } else if !inner.queue.is_empty() {
                        eprintln!(
                            "[HOST:IPC_BRIDGE:TIMEOUT] Windows IPC client failed to reconnect within {}s. Clearing {} buffered packets.",
                            timeout_dur.as_secs_f32(),
                            inner.queue.len()
                        );
                        inner.queue.clear();
                        has_space_clone.notify_waiters();
                        None
                    } else {
                        None
                    }
                } else {
                    None
                }
            };

            if let Some((tid, cancel_pkt)) = cancel_packet_opt {
                let tx_opt = {
                    let lock = s5_tx_clone.lock().await;
                    lock.clone()
                };
                if let Some(tx) = tx_opt {
                    if let Err(e) = tx.send(cancel_pkt).await {
                        eprintln!(
                            "[HOST:IPC_BRIDGE:WARN] Failed to send FRFT_CANCEL to Stream 5: {e}"
                        );
                    } else {
                        println!("[HOST:IPC_BRIDGE] Explicit FRFT_CANCEL(Timeout) dispatched to Stream 5 for transfer #{tid}.");
                    }
                }
            }
        });
    }

    pub async fn push_from_stream5(&self, packet: Vec<u8>) -> Result<(), BridgeError> {
        let transfer_id = if packet.len() >= 12 && &packet[0..4] == FRFT_MAGIC {
            u64::from_le_bytes(packet[4..12].try_into().unwrap())
        } else {
            0
        };

        let start_time = Instant::now();
        let mut pending_packet = Some(packet);

        loop {
            let (is_full, need_watchdog, w_token) = {
                let mut inner = self.inner.lock().await;
                if inner.queue.len() < self.capacity {
                    let first_packet = inner.queue.is_empty();
                    let pkt = pending_packet.take().expect("packet already taken");
                    inner.queue.push_back(pkt);
                    if transfer_id != 0 {
                        inner.active_transfer_id = Some(transfer_id);
                    }
                    self.has_packet.notify_one();

                    let need_watchdog = first_packet && !inner.is_client_connected;
                    if need_watchdog {
                        inner.watchdog_token = inner.watchdog_token.wrapping_add(1);
                    }
                    let w_token = inner.watchdog_token;
                    (false, need_watchdog, w_token)
                } else {
                    (true, false, 0)
                }
            };

            if !is_full {
                if need_watchdog {
                    self.spawn_watchdog(w_token, Some(transfer_id));
                }
                return Ok(());
            }

            // Buffer full: enforce bounded memory and wait for space (backpressure)
            let elapsed = start_time.elapsed();
            if elapsed >= self.disconnect_timeout {
                eprintln!(
                    "[HOST:IPC_BRIDGE:BACKPRESSURE] Buffer capacity ({}) exceeded and timeout ({}s) reached for transfer #{transfer_id}. Explicitly cancelling.",
                    self.capacity,
                    self.disconnect_timeout.as_secs_f32()
                );
                let cancel_pkt = build_frft_cancel_packet(transfer_id, 2);
                {
                    let mut inner = self.inner.lock().await;
                    inner.queue.clear();
                    inner.active_transfer_id = None;
                    self.has_space.notify_waiters();
                }
                let tx_opt = {
                    let lock = self.active_stream5_tx.lock().await;
                    lock.clone()
                };
                if let Some(tx) = tx_opt {
                    let _ = tx.send(cancel_pkt).await;
                }
                return Err(BridgeError::Timeout(transfer_id));
            }

            let remaining = self.disconnect_timeout - elapsed;
            let notified = self.has_space.notified();
            if timeout(remaining, notified).await.is_err() {
                eprintln!(
                    "[HOST:IPC_BRIDGE:BACKPRESSURE] Timed out waiting for space in bridge buffer for transfer #{transfer_id}."
                );
                let cancel_pkt = build_frft_cancel_packet(transfer_id, 2);
                {
                    let mut inner = self.inner.lock().await;
                    inner.queue.clear();
                    inner.active_transfer_id = None;
                    self.has_space.notify_waiters();
                }
                let tx_opt = {
                    let lock = self.active_stream5_tx.lock().await;
                    lock.clone()
                };
                if let Some(tx) = tx_opt {
                    let _ = tx.send(cancel_pkt).await;
                }
                return Err(BridgeError::Timeout(transfer_id));
            }
        }
    }

    pub async fn pop_for_client(&self) -> Result<Vec<u8>, BridgeError> {
        loop {
            {
                let mut inner = self.inner.lock().await;
                if let Some(pkt) = inner.queue.pop_front() {
                    if pkt.len() >= 13 {
                        let ptype = pkt[12];
                        if ptype == FrftPacketType::Ack as u8
                            || ptype == FrftPacketType::Cancel as u8
                        {
                            inner.active_transfer_id = None;
                        }
                    }
                    self.has_space.notify_one();
                    return Ok(pkt);
                }
            }

            self.has_packet.notified().await;
        }
    }

    pub async fn requeue_unwritten(&self, packet: Vec<u8>) {
        let mut inner = self.inner.lock().await;
        inner.queue.push_front(packet);
        println!(
            "[HOST:IPC_BRIDGE] Requeued unwritten packet to front of buffer (queue length: {}).",
            inner.queue.len()
        );
    }

    pub async fn push_for_client(&self, packet: Vec<u8>) {
        let mut inner = self.inner.lock().await;
        inner.queue.push_back(packet);
        self.has_packet.notify_one();
    }

    pub async fn len(&self) -> usize {
        let inner = self.inner.lock().await;
        inner.queue.len()
    }

    pub async fn is_empty(&self) -> bool {
        let inner = self.inner.lock().await;
        inner.queue.is_empty()
    }

    pub async fn is_client_connected(&self) -> bool {
        let inner = self.inner.lock().await;
        inner.is_client_connected
    }

    pub async fn active_transfer_id(&self) -> Option<u64> {
        let inner = self.inner.lock().await;
        inner.active_transfer_id
    }

    pub async fn clear(&self) {
        let mut inner = self.inner.lock().await;
        inner.queue.clear();
        inner.active_transfer_id = None;
        self.has_space.notify_waiters();
    }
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
            let strict_pairing = args.iter().any(|arg| arg == "--strict-pairing");
            println!("============================================================");
            println!("  FreeRemote / DeskPilot Phase 0: iroh Host Peer            ");
            if once {
                println!("  Mode: Single-session (terminates after client session)    ");
            } else {
                println!("  Mode: Continuous server (stays open for remote clients)   ");
            }
            if strict_pairing {
                println!("  Pairing: Strict allowlist only (no stdin prompt)          ");
            } else {
                println!("  Pairing: Allowlist + interactive first-time owner approval");
            }
            println!("============================================================");
            run_host(once, strict_pairing).await?;
        }
        "client" => {
            let addr_input = args.get(2).ok_or_else(|| {
                anyhow!("Usage: cargo run -- client '<endpoint-addr-hex-or-json>'")
            })?;
            println!("============================================================");
            println!("  FreeRemote Milestone 1: iroh Client Peer                  ");
            println!("============================================================");
            run_client(addr_input).await?;
        }
        "peers" => {
            run_peers_command(&args[2..])?;
        }
        other => {
            eprintln!("Unknown command mode: {other}");
            eprintln!("Valid options: 'demo', 'host [--once] [--strict-pairing]', 'client <addr>', 'peers <list|approve|revoke>'");
            std::process::exit(1);
        }
    }

    Ok(())
}

fn run_peers_command(args: &[String]) -> Result<()> {
    let subcmd = args.first().map(|s| s.as_str()).unwrap_or("list");
    let store_path = pairing::get_authorized_peers_path();

    match subcmd {
        "list" => {
            let store = pairing::PeerAllowlistStore::load_from_path(&store_path)
                .map_err(|e| anyhow!("Failed to load authorized peers: {e}"))?;
            let peers = store.list();
            if peers.is_empty() {
                println!("No authorized peers paired.");
            } else {
                println!("Authorized peers ({}):", peers.len());
                for p in peers {
                    println!(
                        "  - {} (label: \"{}\", approved_at: {})",
                        p.endpoint_id, p.label, p.approved_at_unix
                    );
                }
            }
        }
        "approve" => {
            let id_str = args
                .get(1)
                .ok_or_else(|| anyhow!("Usage: peers approve <endpoint-id> [label]"))?;
            let peer_id = EndpointId::from_str(id_str.trim())
                .map_err(|e| anyhow!("Invalid EndpointId '{id_str}': {e}"))?;
            let label = if args.len() > 2 {
                args[2..].join(" ")
            } else {
                "Paired Android Device".to_string()
            };
            let mut store = pairing::PeerAllowlistStore::load_from_path(&store_path)
                .map_err(|e| anyhow!("Failed to load authorized peers: {e}"))?;
            store
                .approve(peer_id, label)
                .map_err(|e| anyhow!("Failed to persist peer approval: {e}"))?;
            println!("Approved peer EndpointId: {peer_id}");
        }
        "revoke" => {
            let id_str = args
                .get(1)
                .ok_or_else(|| anyhow!("Usage: peers revoke <endpoint-id>"))?;
            let peer_id = EndpointId::from_str(id_str.trim())
                .map_err(|e| anyhow!("Invalid EndpointId '{id_str}': {e}"))?;
            let mut store = pairing::PeerAllowlistStore::load_from_path(&store_path)
                .map_err(|e| anyhow!("Failed to load authorized peers: {e}"))?;
            let removed = store
                .revoke(&peer_id)
                .map_err(|e| anyhow!("Failed to revoke peer: {e}"))?;
            if removed {
                println!("Revoked peer EndpointId: {peer_id}");
            } else {
                println!("Peer EndpointId not found in allowlist: {peer_id}");
            }
        }
        other => {
            return Err(anyhow!(
                "Unknown peers subcommand '{other}'. Use 'list', 'approve <endpoint-id> [label]', or 'revoke <endpoint-id>'."
            ));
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
            println!(
                "{prefix} Active Selected Path: [{transport_type}] Remote: {} (RTT: {:.2}ms)",
                path.remote_addr(),
                rtt_ms
            );
            selected_logged = true;
        } else {
            println!(
                "{prefix} Candidate Path: [{transport_type}] Remote: {} (RTT: {:.2}ms)",
                path.remote_addr(),
                rtt_ms
            );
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

    let host_addr_serialized =
        serde_json::to_string(&host_addr).context("Failed to serialize host EndpointAddr")?;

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
        println!(
            "[HOST:AUTH] Authenticated peer connection from EndpointId: {connected_client_id}"
        );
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

        let host_reply = format!("FreeRemote::Pong: Host verified client ({connected_client_id})");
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
        println!(
            "[CLIENT:DIAL] Connecting to target peer ID: {}...",
            target_addr.id
        );

        let client_conn = timeout(
            CONNECT_TIMEOUT,
            client_endpoint.connect(target_addr.clone(), ALPN),
        )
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
async fn run_host(single_session: bool, strict_pairing: bool) -> Result<()> {
    println!("[HOST:INIT] Loading persistent host cryptographic identity...");
    let identity_path = identity::get_host_identity_path();
    let (host_secret_key, identity_outcome) =
        identity::load_or_create_host_identity(&identity_path)
            .map_err(|e| anyhow!("Failed to load or create persistent host identity: {e}"))?;
    match &identity_outcome {
        identity::IdentityLoadOutcome::LoadedExisting => {
            println!(
                "[HOST:IDENTITY] Loaded persistent Ed25519 identity from {}",
                identity_path.display()
            );
        }
        identity::IdentityLoadOutcome::CreatedNew => {
            println!(
                "[HOST:IDENTITY] Generated and DPAPI-protected new Ed25519 identity at {}",
                identity_path.display()
            );
        }
        identity::IdentityLoadOutcome::RecoveredFromCorruption {
            quarantine_path,
            reason,
        } => {
            eprintln!(
                "[HOST:IDENTITY:WARN] Corrupted host identity recovered ({reason}); quarantined to {:?} and generated new identity.",
                quarantine_path
            );
        }
    }

    let peers_path = pairing::get_authorized_peers_path();
    let initial_peers = pairing::PeerAllowlistStore::load_from_path(&peers_path)
        .map_err(|e| anyhow!("Failed to load authorized peers allowlist: {e}"))?;
    println!(
        "[HOST:PAIRING] Authorized peers allowlist loaded ({} paired device(s)) from {}",
        initial_peers.list().len(),
        peers_path.display()
    );

    println!("[HOST:INIT] Initializing Host endpoint...");
    let host_endpoint = Endpoint::builder(presets::N0)
        .secret_key(host_secret_key)
        .alpns(vec![ALPN.to_vec()])
        .bind()
        .await
        .context("Failed to bind host endpoint")?;

    let host_id: EndpointId = host_endpoint.id();

    // 1. Start authenticated local loopback IPC listener on 127.0.0.1:49152 for Capture/Input
    let capture_token = Arc::new(
        generate_secure_token()
            .map_err(|e| anyhow!("Failed to generate capture IPC token: {e}"))?,
    );
    let capture_token_path = get_capture_ipc_token_path();
    create_secure_token_file(&capture_token_path, &capture_token)
        .map_err(|e| anyhow!("Failed to securely create capture token file: {e}"))?;
    println!(
        "[HOST:IPC] Generated 32-byte capture/input session token at {}",
        capture_token_path.display()
    );
    let _capture_token_guard = TokenFileGuard::new(capture_token_path.clone());

    let active_stream_tx: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>> = Arc::new(Mutex::new(None));
    let active_ipc_input_tx: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>> = Arc::new(Mutex::new(None));
    let ipc_tx_clone = active_stream_tx.clone();
    let ipc_input_tx_clone = active_ipc_input_tx.clone();
    let capture_token_clone = capture_token.clone();
    tokio::spawn(async move {
        run_ipc_server(capture_token_clone, ipc_tx_clone, ipc_input_tx_clone).await;
    });

    // 2. Start authenticated local loopback IPC listener on 127.0.0.1:49154 for File Transfer
    let token = Arc::new(
        generate_secure_token().map_err(|e| anyhow!("Failed to generate secure token: {e}"))?,
    );
    let token_path = get_ipc_token_path();
    create_secure_token_file(&token_path, &token)
        .map_err(|e| anyhow!("Failed to securely create token file: {e}"))?;
    println!(
        "[HOST:IPC_FILE] Generated 32-byte file transfer session token at {}",
        token_path.display()
    );
    let _token_guard = TokenFileGuard::new(token_path.clone());

    let active_stream5_tx: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>> = Arc::new(Mutex::new(None));
    let bridge = Arc::new(IpcFileBridge::new(active_stream5_tx.clone()));
    let active_ipc_file_tx: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>> = Arc::new(Mutex::new(None));
    let ipc_file_tx_clone = active_stream5_tx.clone();
    let bridge_server_clone = bridge.clone();
    let ipc_file_rx_clone = active_ipc_file_tx.clone();
    let token_clone = token.clone();
    tokio::spawn(async move {
        run_file_transfer_ipc_server(
            token_clone,
            ipc_file_tx_clone,
            bridge_server_clone,
            ipc_file_rx_clone,
        )
        .await;
    });

    // 3. Start authenticated local loopback IPC listener on 127.0.0.1:49155 for DeskPilot Stream 6
    let deskpilot_token = Arc::new(
        generate_secure_token()
            .map_err(|e| anyhow!("Failed to generate DeskPilot IPC token: {e}"))?,
    );
    let deskpilot_token_path = win_security::get_app_data_dir().join(stream6::DPCR_TOKEN_FILE);
    create_secure_token_file(&deskpilot_token_path, &deskpilot_token)
        .map_err(|e| anyhow!("Failed to securely create DeskPilot token file: {e}"))?;
    println!(
        "[HOST:IPC_DESKPILOT] Generated 32-byte DeskPilot session token at {}",
        deskpilot_token_path.display()
    );
    let _deskpilot_token_guard = TokenFileGuard::new(deskpilot_token_path.clone());
    let deskpilot_bridge = stream6::IpcDeskPilotBridge::new();
    let dp_bridge_srv = deskpilot_bridge.clone();
    let dp_token_srv = deskpilot_token.clone();
    tokio::spawn(async move {
        stream6::run_deskpilot_ipc_server(stream6::DPCR_IPC_ADDR, dp_token_srv, dp_bridge_srv)
            .await;
    });

    // Check online status / relay discovery
    println!("[HOST:INIT] Contacting home relay for WAN reachability coordinates...");
    if timeout(RELAY_DISCOVERY_TIMEOUT, host_endpoint.online())
        .await
        .is_ok()
    {
        println!("[HOST:ONLINE] Relay coordinates successfully obtained.");
    } else {
        println!("[HOST:NOTICE] Relay discovery did not complete within {}s (proceeding with direct local IPs).", RELAY_DISCOVERY_TIMEOUT.as_secs());
    }

    let host_addr: EndpointAddr = host_endpoint.addr();
    let json_addr =
        serde_json::to_string(&host_addr).context("Failed to serialize EndpointAddr to JSON")?;
    let hex_addr = bytes_to_hex(json_addr.as_bytes());

    println!("============================================================");
    println!("  FreeRemote Host Online & Ready for Remote Connection      ");
    println!("============================================================");
    println!("[HOST:ID] Persistent Endpoint ID: {host_id}");
    println!(
        "[HOST:ADDRS] Direct socket addresses: {}",
        host_addr.addrs.len()
    );
    println!("------------------------------------------------------------");
    println!("  CONNECTION STRING FOR REMOTE CLIENT:");
    println!("  (Option A: Compact Hex - recommended for command line / chat)");
    println!("{hex_addr}");
    println!();
    println!("  (Option B: Full JSON)");
    println!("{json_addr}");
    println!("------------------------------------------------------------");
    println!("[HOST:LISTEN] Waiting for incoming client connection... (Press Ctrl+C to stop)");

    let host_status_path = win_security::get_app_data_dir().join("host_status.json");
    let active_peers: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let write_host_status = {
        let host_id_str = host_id.to_string();
        let hex_clone = hex_addr.clone();
        let status_path = host_status_path.clone();
        let peers_path_clone = peers_path.clone();
        let active_peers_clone = active_peers.clone();
        move |online: bool| {
            let active_list = active_peers_clone.clone();
            let p_path = peers_path_clone.clone();
            let s_path = status_path.clone();
            let h_id = host_id_str.clone();
            let hx = hex_clone.clone();
            tokio::spawn(async move {
                let paired_count = pairing::PeerAllowlistStore::load_from_path(&p_path)
                    .map(|s| s.list().len())
                    .unwrap_or(0);
                let active = active_list.lock().await.clone();
                let payload = serde_json::json!({
                    "online": online,
                    "hostEndpointId": h_id,
                    "connectionStringHex": hx,
                    "pairedPeersCount": paired_count,
                    "activePeers": active,
                    "strictPairing": strict_pairing,
                    "updatedUnixMs": SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64,
                });
                let _ = std::fs::write(&s_path, payload.to_string());
            });
        }
    };
    write_host_status(true);

    let mut ctrl_c = std::pin::pin!(tokio::signal::ctrl_c());

    loop {
        // Wait indefinitely for an incoming connection or Ctrl+C
        let incoming = tokio::select! {
            inc_opt = host_endpoint.accept() => {
                match inc_opt {
                    Some(inc) => inc,
                    None => {
                        println!("[HOST:INFO] Host endpoint shut down.");
                        break;
                    }
                }
            }
            _ = &mut ctrl_c => {
                println!("\n[HOST:SHUTDOWN] Ctrl+C received, shutting down host gracefully...");
                break;
            }
        };

        println!(
            "[HOST:CONNECTING] Incoming connection detected. Negotiating QUIC TLS 1.3 handshake..."
        );
        let conn_result = timeout(CONNECT_TIMEOUT, incoming).await;
        let host_conn = match conn_result {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => {
                eprintln!("[HOST:ERROR] QUIC handshake failed: {e}");
                continue;
            }
            Err(_) => {
                eprintln!(
                    "[HOST:ERROR] Handshake timed out after {}s",
                    CONNECT_TIMEOUT.as_secs()
                );
                continue;
            }
        };

        let client_peer_id: EndpointId = host_conn.remote_id();
        println!("============================================================");
        println!("[HOST:AUTH] TLS Peer Identity Verified: {client_peer_id}");

        // Enforce explicit pairing allowlist BEFORE opening Streams 1..5
        let auth_decision = pairing::authorize_peer_connection(
            &peers_path,
            client_peer_id,
            !strict_pairing,
            |pid| pairing::prompt_owner_pairing_approval(pid, Duration::from_secs(12)),
        )
        .await;

        match auth_decision {
            Ok(pairing::PeerAuthDecision::AlreadyAuthorized) => {
                println!("[HOST:PAIRING] Peer is in authorized allowlist. Access granted.");
            }
            Ok(pairing::PeerAuthDecision::NewlyPaired) => {
                println!("[HOST:PAIRING] Owner approved new device [{client_peer_id}]. Persisted to allowlist.");
            }
            Ok(pairing::PeerAuthDecision::Rejected) => {
                eprintln!("[HOST:PAIRING:DENY] Unauthorized peer [{client_peer_id}] rejected before opening streams.");
                host_conn.close(403u32.into(), b"Peer not authorized");
                continue;
            }
            Err(e) => {
                eprintln!("[HOST:PAIRING:ERROR] Failed authorization check ({e}); failing closed.");
                host_conn.close(403u32.into(), b"Authorization store error");
                continue;
            }
        }

        println!("============================================================");
        log_transport_path(&host_conn, "[HOST:NET]");

        {
            let mut ap = active_peers.lock().await;
            let pid_str = client_peer_id.to_string();
            if !ap.contains(&pid_str) {
                ap.push(pid_str);
            }
        }
        write_host_status(true);

        let session_stream_tx = active_stream_tx.clone();
        let session_ipc_input_tx = active_ipc_input_tx.clone();
        let session_stream5_tx = active_stream5_tx.clone();
        let session_bridge = bridge.clone();
        let session_dp_bridge = deskpilot_bridge.clone();
        let active_peers_session = active_peers.clone();
        let peers_path_session = peers_path.clone();
        let status_path_session = host_status_path.clone();
        let host_id_session = host_id.to_string();
        let hex_session = hex_addr.clone();

        if single_session {
            if let Err(e) = handle_host_session_with_stream6(
                &host_conn,
                client_peer_id,
                session_stream_tx,
                session_ipc_input_tx,
                session_stream5_tx,
                session_bridge,
                Some(session_dp_bridge),
            )
            .await
            {
                eprintln!("[HOST:ERROR] Session encountered error: {e}");
            }
            {
                let mut ap = active_peers_session.lock().await;
                ap.retain(|p| p != &client_peer_id.to_string());
            }
            write_host_status(true);
            println!("[HOST:DONE] Single-session completed. Shutting down.");
            break;
        } else {
            // Bounded concurrent authorized sessions (up to 4 simultaneous sessions with isolated Stream 6 tags)
            static SESSION_SEM: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> =
                std::sync::OnceLock::new();
            let sem = SESSION_SEM
                .get_or_init(|| Arc::new(tokio::sync::Semaphore::new(4)))
                .clone();

            match sem.try_acquire_owned() {
                Ok(permit) => {
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Err(e) = handle_host_session_with_stream6(
                            &host_conn,
                            client_peer_id,
                            session_stream_tx,
                            session_ipc_input_tx,
                            session_stream5_tx,
                            session_bridge,
                            Some(session_dp_bridge),
                        )
                        .await
                        {
                            eprintln!("[HOST:ERROR] Session [{client_peer_id}] error: {e}");
                        }
                        {
                            let mut ap = active_peers_session.lock().await;
                            ap.retain(|p| p != &client_peer_id.to_string());
                        }
                        let active = active_peers_session.lock().await.clone();
                        let paired_count =
                            pairing::PeerAllowlistStore::load_from_path(&peers_path_session)
                                .map(|s| s.list().len())
                                .unwrap_or(0);
                        let payload = serde_json::json!({
                            "online": true,
                            "hostEndpointId": host_id_session,
                            "connectionStringHex": hex_session,
                            "pairedPeersCount": paired_count,
                            "activePeers": active,
                            "strictPairing": strict_pairing,
                            "updatedUnixMs": SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64,
                        });
                        let _ = std::fs::write(&status_path_session, payload.to_string());
                    });
                }
                Err(_) => {
                    eprintln!(
                        "[HOST:LIMIT] Maximum concurrent authorized sessions (4) active; rejecting [{client_peer_id}]."
                    );
                    host_conn.close(429u32.into(), b"Session limit reached");
                }
            }
        }
    }

    let _ = std::fs::write(
        &host_status_path,
        serde_json::json!({
            "online": false,
            "hostEndpointId": host_id.to_string(),
            "connectionStringHex": "",
            "pairedPeersCount": pairing::PeerAllowlistStore::load_from_path(&peers_path).map(|s| s.list().len()).unwrap_or(0),
            "activePeers": Vec::<String>::new(),
            "strictPairing": strict_pairing,
            "updatedUnixMs": SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64,
        })
        .to_string(),
    );
    host_endpoint.close().await;
    Ok(())
}

/// Continuous authenticated local full-duplex TCP IPC listener on 127.0.0.1:49152
/// for Windows Screen Capture app (reads frames) and Input Injection (writes FRIN packets).
async fn run_ipc_server(
    token: Arc<[u8; 32]>,
    active_stream_tx: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>,
    active_ipc_input_tx: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>,
) {
    run_ipc_server_on(
        "127.0.0.1:49152",
        token,
        active_stream_tx,
        active_ipc_input_tx,
        None,
    )
    .await;
}

/// Generalized loopback IPC listener supporting custom bind address and port notification for testing.
async fn run_ipc_server_on(
    bind_addr: &str,
    token: Arc<[u8; 32]>,
    active_stream_tx: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>,
    active_ipc_input_tx: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>,
    port_tx: Option<oneshot::Sender<u16>>,
) {
    run_ipc_server_custom(
        bind_addr,
        token,
        active_stream_tx,
        active_ipc_input_tx,
        port_tx,
        IPC_AUTH_TIMEOUT,
    )
    .await;
}

/// Configurable capture/input IPC listener requiring FRAU/FRAK authentication before hijacking or forwarding.
async fn run_ipc_server_custom(
    bind_addr: &str,
    token: Arc<[u8; 32]>,
    active_stream_tx: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>,
    active_ipc_input_tx: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>,
    port_tx: Option<oneshot::Sender<u16>>,
    auth_timeout: Duration,
) {
    let listener = match tokio::net::TcpListener::bind(bind_addr).await {
        Ok(l) => {
            if let Ok(local) = l.local_addr() {
                println!(
                    "[HOST:IPC] Authenticated loopback IPC server listening on {} (Ready for Windows app)",
                    local
                );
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
    let active_abort: Arc<Mutex<Option<tokio::sync::broadcast::Sender<()>>>> =
        Arc::new(Mutex::new(None));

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
        let token_clone = token.clone();
        let active_abort_clone = active_abort.clone();
        let active_conn_id_outer = active_conn_id.clone();
        let active_stream_tx_outer = active_stream_tx.clone();
        let active_ipc_input_tx_outer = active_ipc_input_tx.clone();

        tokio::spawn(async move {
            let (mut read_half, mut write_half) = socket.into_split();
            if !authenticate_ipc_client(
                &mut read_half,
                &mut write_half,
                &token_clone,
                auth_timeout,
                peer_addr,
                "HOST:IPC",
            )
            .await
            {
                return;
            }

            println!(
                "[HOST:IPC] Windows Screen Capture client #{conn_id} authenticated from {peer_addr}."
            );

            // Safe replacement ONLY AFTER successful authentication (prevents hijack by unauth processes)
            let (abort_tx, mut abort_rx_reader) = tokio::sync::broadcast::channel::<()>(1);
            let mut abort_rx_writer = abort_tx.subscribe();
            {
                let mut lock = active_abort_clone.lock().await;
                if let Some(prev_abort) = lock.take() {
                    let _ = prev_abort.send(());
                }
                *lock = Some(abort_tx.clone());

                let mut id_lock = active_conn_id_outer.lock().await;
                *id_lock = conn_id;
            }

            // Setup input channel for forwarding input packets from Android to this Windows client
            let (ipc_input_tx, mut ipc_input_rx) = mpsc::channel::<Vec<u8>>(128);
            {
                let mut lock = active_ipc_input_tx_outer.lock().await;
                *lock = Some(ipc_input_tx);
            }

            let stream_tx_clone = active_stream_tx_outer.clone();
            let active_ipc_input_tx_clone = active_ipc_input_tx_outer.clone();
            let active_conn_id_clone = active_conn_id_outer.clone();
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
            let mut header_buf = [0u8; 29];

            loop {
                tokio::select! {
                    _ = abort_rx_reader.recv() => {
                        println!("[HOST:IPC] Replaced by newer authenticated Windows capture client connection.");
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

/// Continuous authenticated local full-duplex TCP IPC listener on 127.0.0.1:49154
/// for Windows File Transfer protocol bridge.
pub async fn run_file_transfer_ipc_server(
    token: Arc<[u8; 32]>,
    active_stream5_tx: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>,
    bridge: Arc<IpcFileBridge>,
    active_ipc_file_tx: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>,
) {
    run_file_transfer_ipc_server_with_bridge_on(
        "127.0.0.1:49154",
        token,
        active_stream5_tx,
        bridge,
        active_ipc_file_tx,
        None,
    )
    .await;
}

/// Generalized file transfer IPC listener supporting custom bind address and port notification for testing.
/// Preserves legacy 5-argument signature by creating an internal IpcFileBridge.
pub async fn run_file_transfer_ipc_server_on(
    bind_addr: &str,
    token: Arc<[u8; 32]>,
    active_stream5_tx: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>,
    active_ipc_file_tx: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>,
    port_tx: Option<oneshot::Sender<u16>>,
) {
    let bridge = Arc::new(IpcFileBridge::new(active_stream5_tx.clone()));
    run_file_transfer_ipc_server_with_bridge_custom(
        bind_addr,
        token,
        active_stream5_tx,
        bridge,
        active_ipc_file_tx,
        port_tx,
        IPC_AUTH_TIMEOUT,
    )
    .await;
}

/// Generalized file transfer IPC listener with caller-provided IpcFileBridge.
pub async fn run_file_transfer_ipc_server_with_bridge_on(
    bind_addr: &str,
    token: Arc<[u8; 32]>,
    active_stream5_tx: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>,
    bridge: Arc<IpcFileBridge>,
    active_ipc_file_tx: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>,
    port_tx: Option<oneshot::Sender<u16>>,
) {
    run_file_transfer_ipc_server_with_bridge_custom(
        bind_addr,
        token,
        active_stream5_tx,
        bridge,
        active_ipc_file_tx,
        port_tx,
        IPC_AUTH_TIMEOUT,
    )
    .await;
}

/// Fully configurable file transfer IPC listener with custom authentication timeout.
pub async fn run_file_transfer_ipc_server_custom(
    bind_addr: &str,
    token: Arc<[u8; 32]>,
    active_stream5_tx: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>,
    active_ipc_file_tx: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>,
    port_tx: Option<oneshot::Sender<u16>>,
    auth_timeout: Duration,
) {
    let bridge = Arc::new(IpcFileBridge::new(active_stream5_tx.clone()));
    run_file_transfer_ipc_server_with_bridge_custom(
        bind_addr,
        token,
        active_stream5_tx,
        bridge,
        active_ipc_file_tx,
        port_tx,
        auth_timeout,
    )
    .await;
}

/// Fully configurable file transfer IPC listener with custom IpcFileBridge and authentication timeout.
pub async fn run_file_transfer_ipc_server_with_bridge_custom(
    bind_addr: &str,
    token: Arc<[u8; 32]>,
    active_stream5_tx: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>,
    bridge: Arc<IpcFileBridge>,
    active_ipc_file_tx: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>,
    port_tx: Option<oneshot::Sender<u16>>,
    auth_timeout: Duration,
) {
    let listener = match tokio::net::TcpListener::bind(bind_addr).await {
        Ok(l) => {
            if let Ok(local) = l.local_addr() {
                println!(
                    "[HOST:IPC_FILE] Local loopback file transfer IPC server listening on {} (Ready for Windows app)",
                    local
                );
                if let Some(tx) = port_tx {
                    let _ = tx.send(local.port());
                }
            }
            l
        }
        Err(e) => {
            eprintln!(
                "[HOST:IPC_FILE:FATAL] Failed to bind local TCP listener on {bind_addr}: {e}"
            );
            return;
        }
    };

    static CONNECTION_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let active_conn_id: Arc<Mutex<u64>> = Arc::new(Mutex::new(0));
    let active_abort: Arc<Mutex<Option<tokio::sync::broadcast::Sender<()>>>> =
        Arc::new(Mutex::new(None));

    loop {
        let (socket, peer_addr) = match listener.accept().await {
            Ok(res) => res,
            Err(e) => {
                eprintln!("[HOST:IPC_FILE] Error accepting TCP connection: {e}");
                tokio::time::sleep(Duration::from_millis(500)).await;
                continue;
            }
        };

        let conn_id = CONNECTION_COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        println!(
            "[HOST:IPC_FILE] Windows application connected from {peer_addr} (conn #{conn_id}). Authenticating..."
        );

        let (mut read_half, mut write_half) = socket.into_split();
        if !authenticate_ipc_client(
            &mut read_half,
            &mut write_half,
            &token,
            auth_timeout,
            peer_addr,
            "HOST:IPC_FILE",
        )
        .await
        {
            continue;
        }
        println!("[HOST:IPC_FILE:AUTH] Client #{conn_id} authenticated successfully with FRAK.");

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

        // Notify bridge that Windows IPC client is authenticated and connected
        bridge.set_client_connected(true).await;

        // Setup channel for forwarding file packets from legacy active_ipc_file_tx to bridge
        let (ipc_file_tx, mut ipc_file_rx) = mpsc::channel::<Vec<u8>>(64);
        {
            let mut lock = active_ipc_file_tx.lock().await;
            *lock = Some(ipc_file_tx);
        }

        let bridge_fwd = bridge.clone();
        tokio::spawn(async move {
            while let Some(pkt) = ipc_file_rx.recv().await {
                bridge_fwd.push_for_client(pkt).await;
            }
        });

        let stream5_tx_clone = active_stream5_tx.clone();
        let active_ipc_file_tx_clone = active_ipc_file_tx.clone();
        let active_conn_id_clone = active_conn_id.clone();
        let abort_tx_clone = abort_tx.clone();
        let bridge_writer = bridge.clone();

        // 1. Writer task: sends packets (Rust -> Windows TCP)
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = abort_rx_writer.recv() => {
                        break;
                    }
                    packet_res = bridge_writer.pop_for_client() => {
                        match packet_res {
                            Ok(packet) => {
                                if let Err(e) = write_half.write_all(&packet).await {
                                    eprintln!("[HOST:IPC_FILE] Error writing packet to Windows TCP: {e}");
                                    bridge_writer.requeue_unwritten(packet).await;
                                    let _ = abort_tx_clone.send(());
                                    break;
                                }
                                if let Err(e) = write_half.flush().await {
                                    eprintln!("[HOST:IPC_FILE] Error flushing packet to Windows TCP: {e}");
                                    let _ = abort_tx_clone.send(());
                                    break;
                                }
                            }
                            Err(_) => {
                                break;
                            }
                        }
                    }
                }
            }
        });

        // 2. Reader task: receives packets (Windows TCP -> Rust -> Stream 5)
        let bridge_reader = bridge.clone();
        tokio::spawn(async move {
            let mut header_buf = [0u8; FRFT_HEADER_SIZE];

            loop {
                tokio::select! {
                    _ = abort_rx_reader.recv() => {
                        println!("[HOST:IPC_FILE] Replaced by newer Windows file transfer client connection.");
                        break;
                    }
                    read_res = read_half.read_exact(&mut header_buf) => {
                        if let Err(e) = read_res {
                            println!("[HOST:IPC_FILE] Windows client disconnected ({e}).");
                            let _ = abort_tx.send(());
                            break;
                        }

                        // Validate Magic "FRFT"
                        if &header_buf[0..4] != FRFT_MAGIC {
                            eprintln!(
                                "[HOST:IPC_FILE:ERROR] Invalid magic: {:?}, closing connection.",
                                &header_buf[0..4]
                            );
                            let _ = abort_tx.send(());
                            break;
                        }

                        let payload_len = u32::from_le_bytes(header_buf[13..17].try_into().unwrap()) as usize;
                        if payload_len > MAX_FRFT_DATA_PAYLOAD {
                            eprintln!(
                                "[HOST:IPC_FILE:ERROR] Payload len {payload_len} exceeds max {MAX_FRFT_DATA_PAYLOAD}, closing connection."
                            );
                            let _ = abort_tx.send(());
                            break;
                        }

                        let mut packet = vec![0u8; FRFT_HEADER_SIZE + payload_len];
                        packet[0..FRFT_HEADER_SIZE].copy_from_slice(&header_buf);

                        if payload_len > 0 {
                            if let Err(e) = read_half.read_exact(&mut packet[FRFT_HEADER_SIZE..]).await {
                                eprintln!("[HOST:IPC_FILE:ERROR] Incomplete payload from Windows client: {e}");
                                let _ = abort_tx.send(());
                                break;
                            }
                        }

                        // Validate packet structure and boundaries
                        match validate_frft_packet(&packet) {
                            Ok(hdr) => {
                                println!(
                                    "[HOST:IPC_FILE] Validated FRFT {:?} (transfer #{}) from Windows",
                                    hdr.packet_type, hdr.transfer_id
                                );
                                let tx_opt = {
                                    let lock = stream5_tx_clone.lock().await;
                                    lock.clone()
                                };

                                if let Some(tx) = tx_opt {
                                    if let Err(e) = tx.send(packet).await {
                                        eprintln!("[HOST:IPC_FILE:WARN] Stream 5 forward channel closed: {e}");
                                        let cancel_pkt = build_frft_cancel_packet(hdr.transfer_id, 2);
                                        bridge_reader.push_for_client(cancel_pkt).await;
                                    }
                                } else {
                                    println!("[HOST:IPC_FILE:WARN] Stream 5 not active, sending Cancel to Windows.");
                                    let cancel_pkt = build_frft_cancel_packet(hdr.transfer_id, 2);
                                    bridge_reader.push_for_client(cancel_pkt).await;
                                }
                            }
                            Err(err) => {
                                eprintln!("[HOST:IPC_FILE:WARN] Malformed packet from Windows client dropped: {err}");
                                // Drop malformed packet, continue reading subsequent packets
                            }
                        }
                    }
                }
            }

            // Cleanup active file tx and notify bridge if this connection is disconnected
            {
                let mut id_lock = active_conn_id_clone.lock().await;
                if *id_lock == conn_id {
                    *id_lock = 0;
                    let mut lock = active_ipc_file_tx_clone.lock().await;
                    *lock = None;
                    bridge_reader.set_client_connected(false).await;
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
    active_stream5_tx: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>,
    bridge: Arc<IpcFileBridge>,
) -> Result<()> {
    handle_host_session_with_stream6(
        conn,
        client_id,
        active_stream_tx,
        active_ipc_input_tx,
        active_stream5_tx,
        bridge,
        None,
    )
    .await
}

async fn handle_host_session_with_stream6(
    conn: &iroh::endpoint::Connection,
    client_id: EndpointId,
    active_stream_tx: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>,
    active_ipc_input_tx: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>,
    active_stream5_tx: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>,
    bridge: Arc<IpcFileBridge>,
    deskpilot_bridge: Option<Arc<stream6::IpcDeskPilotBridge>>,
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

    let client_msg =
        String::from_utf8(client_msg_bytes).context("Client message was not valid UTF-8")?;
    println!("[HOST:RECV] Received from Client: \"{client_msg}\"");

    let host_reply =
        format!("FreeRemote::HostEcho: Received your payload! Verified Client ID: [{client_id}]");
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

    let ack_msg = String::from_utf8(ack_bytes).context("Reverse ack was not valid UTF-8")?;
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
    stream3_send
        .write_all(STREAM3_BEACON)
        .await
        .context("Failed to write Stream 3 ready beacon to client")?;
    stream3_send
        .flush()
        .await
        .context("Failed to flush Stream 3 ready beacon to client")?;

    // 4. Stream 4: Dedicated bidirectional remote input control stream
    println!("[HOST:STREAM4] Opening dedicated Iroh Stream 4 for remote input...");
    let (mut stream4_send, stream4_recv) = timeout(IO_TIMEOUT, conn.open_bi())
        .await
        .context("Timed out opening input stream 4")?
        .context("Failed to open input stream 4")?;

    println!("[HOST:STREAM4] Transmitting 16-byte ready beacon ('FR_STREAM4_READY')...");
    stream4_send
        .write_all(STREAM4_BEACON)
        .await
        .context("Failed to write Stream 4 ready beacon to client")?;
    stream4_send
        .flush()
        .await
        .context("Failed to flush Stream 4 ready beacon to client")?;
    println!("[HOST:STREAM4] Stream 4 ready beacon sent. Android input channel established.");

    // 5. Stream 5: Dedicated bidirectional file transfer stream
    println!("[HOST:STREAM5] Opening dedicated Iroh Stream 5 for file transfer...");
    let (mut stream5_send, stream5_recv) = timeout(IO_TIMEOUT, conn.open_bi())
        .await
        .context("Timed out opening file transfer stream 5")?
        .context("Failed to open file transfer stream 5")?;

    println!("[HOST:STREAM5] Transmitting 16-byte ready beacon ('FR_STREAM5_READY')...");
    stream5_send
        .write_all(STREAM5_BEACON)
        .await
        .context("Failed to write Stream 5 ready beacon to client")?;
    stream5_send
        .flush()
        .await
        .context("Failed to flush Stream 5 ready beacon to client")?;
    println!(
        "[HOST:STREAM5] Stream 5 ready beacon sent. Android file transfer channel established."
    );

    // 6. Stream 6: Optional DeskPilot structured command/result orchestration stream
    let mut s6_tasks: Option<(
        u32,
        Arc<stream6::IpcDeskPilotBridge>,
        tokio::task::JoinHandle<()>,
        tokio::task::JoinHandle<()>,
    )> = None;
    if let Some(dp_bridge) = deskpilot_bridge {
        println!("[HOST:STREAM6] Opening dedicated Iroh Stream 6 for DeskPilot orchestration...");
        let (mut stream6_send, stream6_recv) = timeout(IO_TIMEOUT, conn.open_bi())
            .await
            .context("Timed out opening DeskPilot stream 6")?
            .context("Failed to open DeskPilot stream 6")?;

        stream6_send
            .write_all(stream6::STREAM6_BEACON)
            .await
            .context("Failed to write Stream 6 ready beacon")?;
        stream6_send
            .flush()
            .await
            .context("Failed to flush Stream 6 ready beacon")?;

        let session_tag = dp_bridge.allocate_session_tag();
        let (s6_tx, s6_rx) = mpsc::channel::<Vec<u8>>(64);
        dp_bridge.register_peer_sender(session_tag, s6_tx).await;

        let dp_r = dp_bridge.clone();
        let s6_reader_task = tokio::spawn(async move {
            stream6::run_stream6_peer_reader(stream6_recv, dp_r, session_tag, client_id).await;
        });
        let s6_writer_task = tokio::spawn(async move {
            stream6::run_stream6_peer_writer(stream6_send, s6_rx, client_id, session_tag).await;
        });
        println!(
            "[HOST:STREAM6] Stream 6 ready beacon sent (session_tag={session_tag}). DeskPilot control active."
        );
        s6_tasks = Some((session_tag, dp_bridge, s6_reader_task, s6_writer_task));
    }

    println!("[HOST:SESSION] Authenticated persistent session active with Client [{client_id}]. Connection remains open indefinitely.");
    println!("[HOST:STREAM3] Dedicated Stream 3 live & ready! Waiting for desktop screen frames from Windows app...");
    println!("[HOST:STREAM4] Dedicated Stream 4 live & ready! Listening for remote input commands from Client...");
    println!(
        "[HOST:STREAM5] Dedicated Stream 5 live & ready! Listening for file transfer packets..."
    );

    // Spawn input reader task for Stream 4
    let active_ipc_input_tx_clone = active_ipc_input_tx.clone();
    let input_reader_task = tokio::spawn(async move {
        run_stream4_input_reader(stream4_recv, active_ipc_input_tx_clone, client_id).await;
    });

    // Setup channel for forwarding file packets from Windows to Android on Stream 5
    let (s5_tx, s5_rx) = mpsc::channel::<Vec<u8>>(64);
    {
        let mut lock = active_stream5_tx.lock().await;
        *lock = Some(s5_tx);
    }

    let s5_writer_task = tokio::spawn(async move {
        run_stream5_writer(stream5_send, s5_rx, client_id).await;
    });

    let bridge_clone = bridge.clone();
    let s5_reader_task = tokio::spawn(async move {
        run_stream5_reader(stream5_recv, bridge_clone, client_id).await;
    });

    // Create a bounded channel with capacity 2 (drops lagging frames to keep latency minimal)
    let (frame_tx, mut frame_rx) = mpsc::channel::<Vec<u8>>(2);
    let frame_tx_ref = frame_tx.clone();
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
            _ = tokio::signal::ctrl_c() => {
                println!("\n[HOST:SHUTDOWN] Ctrl+C received during session, closing gracefully...");
                break;
            }
        }
    }

    // Deregister transmitters only if still pointing to this session
    {
        let mut lock = active_stream_tx.lock().await;
        if lock
            .as_ref()
            .is_some_and(|current| current.same_channel(&frame_tx_ref))
        {
            *lock = None;
        }
    }
    {
        let mut lock = active_stream5_tx.lock().await;
        *lock = None;
    }

    if let Some((session_tag, dp_bridge, s6_reader_task, s6_writer_task)) = s6_tasks {
        dp_bridge.unregister_peer_sender(session_tag).await;
        s6_reader_task.abort();
        s6_writer_task.abort();
    }

    // Terminate input and file transfer tasks and finish stream sends
    input_reader_task.abort();
    s5_writer_task.abort();
    s5_reader_task.abort();
    let _ = stream4_send.finish();
    let _ = stream3_send.finish();

    let elapsed_sec = start_time.elapsed().as_secs_f64().max(0.001);
    let avg_fps = total_frames_forwarded as f64 / elapsed_sec;
    let avg_bandwidth = (total_bytes_forwarded as f64 * 8.0) / 1024.0 / elapsed_sec;
    println!("------------------------------------------------------------");
    println!("  Screen Sharing Session Summary:                           ");
    println!("  Total Frames Forwarded: {total_frames_forwarded}");
    println!(
        "  Total Data Transferred: {:.2} MB",
        total_bytes_forwarded as f64 / 1024.0 / 1024.0
    );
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
            if let Err(e) = stream4_recv
                .read_exact(&mut full_packet[FRIN_HEADER_SIZE..])
                .await
            {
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

/// Reads and validates FRFT file transfer packets from Iroh Stream 5 and forwards them to Windows IPC via bounded backpressured bridge
async fn run_stream5_reader(
    mut stream5_recv: iroh::endpoint::RecvStream,
    bridge: Arc<IpcFileBridge>,
    client_id: EndpointId,
) {
    let mut header_buf = [0u8; FRFT_HEADER_SIZE];
    let mut total_packets_forwarded = 0u64;

    println!("[HOST:STREAM5] File transfer reader task started for client [{client_id}].");

    loop {
        // 1. Read exactly 27-byte FRFT header
        if let Err(e) = stream5_recv.read_exact(&mut header_buf).await {
            println!("[HOST:STREAM5] Client [{client_id}] finished or closed file transfer stream ({e}).");
            break;
        }

        // 2. Validate Magic
        if &header_buf[0..4] != FRFT_MAGIC {
            eprintln!(
                "[HOST:STREAM5:WARN] Invalid magic on Stream 5: {:?}, closing Stream 5.",
                &header_buf[0..4]
            );
            break;
        }

        let payload_len = u32::from_le_bytes(header_buf[13..17].try_into().unwrap()) as usize;
        if payload_len > MAX_FRFT_DATA_PAYLOAD {
            eprintln!(
                "[HOST:STREAM5:WARN] Payload len {payload_len} exceeds max allowed ({MAX_FRFT_DATA_PAYLOAD} bytes), closing Stream 5."
            );
            break;
        }

        // 3. Read payload
        let mut full_packet = vec![0u8; FRFT_HEADER_SIZE + payload_len];
        full_packet[..FRFT_HEADER_SIZE].copy_from_slice(&header_buf);

        if payload_len > 0 {
            if let Err(e) = stream5_recv
                .read_exact(&mut full_packet[FRFT_HEADER_SIZE..])
                .await
            {
                eprintln!("[HOST:STREAM5:WARN] Incomplete payload on Stream 5: {e}");
                break;
            }
        }

        // 4. Validate packet layout and bounds
        let parsed = match validate_frft_packet(&full_packet) {
            Ok(p) => p,
            Err(err) => {
                eprintln!("[HOST:STREAM5:WARN] Validation failed: {err}");
                // Drop malformed packet without dropping existing streams
                continue;
            }
        };

        println!(
            "[HOST:STREAM5] Validated FRFT {:?} (transfer #{}) from Client",
            parsed.packet_type, parsed.transfer_id
        );

        // 5. Forward to Windows IPC via bounded backpressured bridge
        match bridge.push_from_stream5(full_packet).await {
            Ok(()) => {
                total_packets_forwarded += 1;
            }
            Err(BridgeError::Timeout(tid)) => {
                eprintln!(
                    "[HOST:STREAM5:ERROR] Push to IPC bridge timed out for transfer #{tid}. Transfer terminated."
                );
            }
            Err(BridgeError::Closed) => {
                eprintln!("[HOST:STREAM5:WARN] IPC bridge closed.");
                break;
            }
        }
    }

    println!(
        "[HOST:STREAM5] Stream 5 reader ended for client [{client_id}]. Total packets forwarded: {total_packets_forwarded}"
    );
}

/// Forwards FRFT file transfer packets from channel to Iroh Stream 5
async fn run_stream5_writer(
    mut stream5_send: iroh::endpoint::SendStream,
    mut stream5_rx: mpsc::Receiver<Vec<u8>>,
    client_id: EndpointId,
) {
    println!("[HOST:STREAM5] Stream 5 writer task started for client [{client_id}].");

    while let Some(packet) = stream5_rx.recv().await {
        if let Err(e) = stream5_send.write_all(&packet).await {
            eprintln!("[HOST:STREAM5:WARN] Error writing packet to Stream 5: {e}");
            break;
        }
        if let Err(e) = stream5_send.flush().await {
            eprintln!("[HOST:STREAM5:WARN] Error flushing packet to Stream 5: {e}");
            break;
        }
    }

    let _ = stream5_send.finish();
    println!("[HOST:STREAM5] Stream 5 writer ended for client [{client_id}].");
}

/// Standalone Client peer process
async fn run_client(addr_input: &str) -> Result<()> {
    println!("[CLIENT:INIT] Parsing target host address...");
    let target_addr = parse_endpoint_addr(addr_input).context(
        "Could not parse target address. Ensure you passed a valid Hex string or JSON from Host.",
    )?;

    let target_id = target_addr.id;
    println!("[CLIENT:PARSED] Target Endpoint ID: {target_id}");
    println!(
        "[CLIENT:PARSED] Direct socket addresses available: {}",
        target_addr.addrs.len()
    );

    println!("[CLIENT:INIT] Binding local client endpoint...");
    let client_endpoint = Endpoint::builder(presets::N0)
        .alpns(vec![ALPN.to_vec()])
        .bind()
        .await
        .context("Failed to bind client endpoint")?;

    let client_id: EndpointId = client_endpoint.id();
    println!("[CLIENT:READY] Client Public ID: {client_id}");

    println!(
        "[CLIENT:DIAL] Connecting to target peer {target_id} (Timeout: {}s)...",
        CONNECT_TIMEOUT.as_secs()
    );
    let client_conn = timeout(
        CONNECT_TIMEOUT,
        client_endpoint.connect(target_addr.clone(), ALPN),
    )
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

    let ack_msg =
        format!("FreeRemote::ClientAck: Reverse channel confirmed by Client [{client_id}]");
    client_send2.write_all(ack_msg.as_bytes()).await?;
    client_send2.finish()?;
    println!("[CLIENT:SEND] Sent reverse ack: \"{ack_msg}\"");

    // Final transport status
    log_transport_path(&client_conn, "[CLIENT:NET]");

    // Stream 3: Screen frame receiver (if screen sharing is active)
    println!(
        "[CLIENT:STREAM3] Checking for incoming screen stream from host (waiting up to 10s)..."
    );
    if let Ok(Ok((_s3_send, mut s3_recv))) =
        timeout(Duration::from_secs(10), client_conn.accept_bi()).await
    {
        println!("[CLIENT:STREAM3] Screen stream accepted! Reading ready beacon...");
        let mut beacon3 = [0u8; 16];
        if s3_recv.read_exact(&mut beacon3).await.is_ok() && &beacon3 == b"FR_STREAM3_READY" {
            println!("[CLIENT:STREAM3] Validated Stream 3 beacon: FR_STREAM3_READY");
        }

        let mut header = [0u8; 29];
        let mut frames_rcvd = 0;
        while let Ok(_) = s3_recv.read_exact(&mut header).await {
            if &header[0..4] != b"FRFR" {
                break;
            }
            let seq = u64::from_be_bytes(header[4..12].try_into().unwrap());
            let width = u16::from_be_bytes(header[20..22].try_into().unwrap());
            let height = u16::from_be_bytes(header[22..24].try_into().unwrap());
            let payload_len = u32::from_be_bytes(header[25..29].try_into().unwrap()) as usize;
            let mut payload = vec![0u8; payload_len];
            if s3_recv.read_exact(&mut payload).await.is_err() {
                break;
            }
            frames_rcvd += 1;
            println!(
                "[CLIENT:FRAME] Received Frame #{seq} ({width}x{height}, {:.1} KB)",
                payload_len as f64 / 1024.0
            );
        }
        println!("[CLIENT:STREAM3] Screen stream ended. Total frames received: {frames_rcvd}");
    }

    // Stream 4: Input stream receiver / probe
    println!("[CLIENT:STREAM4] Checking for incoming input stream from host (waiting up to 5s)...");
    if let Ok(Ok((mut _s4_send, mut s4_recv))) =
        timeout(Duration::from_secs(5), client_conn.accept_bi()).await
    {
        println!("[CLIENT:STREAM4] Input stream accepted! Reading ready beacon...");
        let mut beacon4 = [0u8; 16];
        if let Ok(_) = s4_recv.read_exact(&mut beacon4).await {
            if &beacon4 == STREAM4_BEACON {
                println!("[CLIENT:STREAM4] Stream 4 ready beacon verified ('FR_STREAM4_READY')!");
            }
        }
    }

    // Stream 5: File transfer stream receiver / probe
    println!("[CLIENT:STREAM5] Checking for incoming file transfer stream from host (waiting up to 5s)...");
    if let Ok(Ok((mut _s5_send, mut s5_recv))) =
        timeout(Duration::from_secs(5), client_conn.accept_bi()).await
    {
        println!("[CLIENT:STREAM5] File transfer stream accepted! Reading ready beacon...");
        let mut beacon5 = [0u8; 16];
        if let Ok(_) = s5_recv.read_exact(&mut beacon5).await {
            if &beacon5 == STREAM5_BEACON {
                println!("[CLIENT:STREAM5] Stream 5 ready beacon verified ('FR_STREAM5_READY')!");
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

    fn build_test_packet(seq: u64, timestamp_ms: u64, event_type: u8, payload: &[u8]) -> Vec<u8> {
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

    async fn authenticate_test_stream(stream: &mut tokio::net::TcpStream, token: &[u8; 32]) {
        let mut hs = Vec::with_capacity(IPC_AUTH_PACKET_LEN);
        hs.extend_from_slice(IPC_AUTH_MAGIC);
        hs.extend_from_slice(&token[..]);
        stream.write_all(&hs).await.unwrap();
        stream.flush().await.unwrap();
        let mut ack = [0u8; 4];
        stream.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, IPC_AUTH_ACK);
    }

    #[tokio::test]
    async fn test_ipc_server_full_duplex_and_reconnect() {
        let token = Arc::new(generate_secure_token().unwrap());
        let active_stream_tx = Arc::new(Mutex::new(None));
        let active_ipc_input_tx = Arc::new(Mutex::new(None));
        let (port_tx, port_rx) = oneshot::channel::<u16>();

        let stream_tx_clone = active_stream_tx.clone();
        let ipc_input_tx_clone = active_ipc_input_tx.clone();
        let token_clone = token.clone();
        let server_handle = tokio::spawn(async move {
            run_ipc_server_on(
                "127.0.0.1:0",
                token_clone,
                stream_tx_clone,
                ipc_input_tx_clone,
                Some(port_tx),
            )
            .await;
        });

        let port = port_rx.await.expect("Failed to get ephemeral port");
        let server_addr = format!("127.0.0.1:{}", port);

        // 1. First Windows client connects and authenticates
        let mut client1 = tokio::net::TcpStream::connect(&server_addr)
            .await
            .expect("Client 1 connect failed");
        authenticate_test_stream(&mut client1, &token).await;

        // Wait a moment for server to register connection
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Verify active_ipc_input_tx is now populated
        {
            let lock = active_ipc_input_tx.lock().await;
            assert!(
                lock.is_some(),
                "active_ipc_input_tx must be Some after client connects"
            );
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
        let payload_len =
            u32::from_le_bytes(client_header_buf[21..25].try_into().unwrap()) as usize;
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
            assert!(
                lock.is_none(),
                "active_ipc_input_tx must be None after client disconnects"
            );
        }

        // 6. Client 2 reconnects and authenticates with same persistent token
        let mut client2 = tokio::net::TcpStream::connect(&server_addr)
            .await
            .expect("Client 2 reconnect failed");
        authenticate_test_stream(&mut client2, &token).await;
        tokio::time::sleep(Duration::from_millis(50)).await;

        {
            let lock = active_ipc_input_tx.lock().await;
            assert!(
                lock.is_some(),
                "active_ipc_input_tx must be Some after client 2 connects"
            );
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
        let payload_len2 =
            u32::from_le_bytes(client2_header_buf[21..25].try_into().unwrap()) as usize;
        assert_eq!(payload_len2, 2);
        let mut client2_payload = vec![0u8; payload_len2];
        client2.read_exact(&mut client2_payload).await.unwrap();
        assert_eq!(client2_payload, vec![1, 2]);

        server_handle.abort();
    }

    #[tokio::test]
    async fn test_end_to_end_iroh_stream3_stream4_pipeline() {
        // 1. Setup authenticated IPC server on dynamic port
        let cap_token = Arc::new(generate_secure_token().unwrap());
        let active_stream_tx = Arc::new(Mutex::new(None));
        let active_ipc_input_tx = Arc::new(Mutex::new(None));
        let (port_tx, port_rx) = oneshot::channel::<u16>();

        let stream_tx_clone = active_stream_tx.clone();
        let ipc_input_tx_clone = active_ipc_input_tx.clone();
        let cap_token_clone = cap_token.clone();
        let server_handle = tokio::spawn(async move {
            run_ipc_server_on(
                "127.0.0.1:0",
                cap_token_clone,
                stream_tx_clone,
                ipc_input_tx_clone,
                Some(port_tx),
            )
            .await;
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
        let session_stream5_tx = Arc::new(Mutex::new(None));
        let session_bridge = Arc::new(IpcFileBridge::new(session_stream5_tx.clone()));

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
                session_stream5_tx,
                session_bridge,
            )
            .await;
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

            // Stream 5: File transfer stream
            let (_s5_send, mut s5_recv) = client_conn.accept_bi().await.unwrap();
            let mut beacon5 = [0u8; 16];
            s5_recv.read_exact(&mut beacon5).await.unwrap();
            assert_eq!(&beacon5, STREAM5_BEACON);

            // Connect Mock Windows TCP Client to authenticated Capture/Input IPC server
            let mut win_client = tokio::net::TcpStream::connect(&ipc_addr).await.unwrap();
            authenticate_test_stream(&mut win_client, &cap_token).await;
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

    // Milestone 5 Test Helpers
    fn build_test_frft_packet(transfer_id: u64, packet_type: u8, payload: &[u8]) -> Vec<u8> {
        let mut buf = Vec::with_capacity(FRFT_HEADER_SIZE + payload.len());
        buf.extend_from_slice(FRFT_MAGIC);
        buf.extend_from_slice(&transfer_id.to_le_bytes());
        buf.push(packet_type);
        buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes()); // Reserved (must be 0x0000)
        buf.extend_from_slice(&1000u64.to_le_bytes()); // TimestampMs
        buf.extend_from_slice(payload);
        buf
    }

    fn build_test_offer_payload(
        file_size: u64,
        direction: u8,
        sha256: &[u8; 32],
        filename: &str,
    ) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&file_size.to_le_bytes());
        p.push(direction);
        p.extend_from_slice(sha256);
        let name_bytes = filename.as_bytes();
        p.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        p.extend_from_slice(name_bytes);
        p
    }

    fn build_test_data_payload(chunk_index: u32, chunk_offset: u64, data: &[u8]) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&chunk_index.to_le_bytes());
        p.extend_from_slice(&chunk_offset.to_le_bytes());
        p.extend_from_slice(&(data.len() as u32).to_le_bytes());
        p.extend_from_slice(data);
        p
    }

    fn build_test_eof_payload(total_chunks: u32, sha256: &[u8; 32]) -> Vec<u8> {
        let mut p = Vec::with_capacity(36);
        p.extend_from_slice(&total_chunks.to_le_bytes());
        p.extend_from_slice(sha256);
        p
    }

    #[test]
    fn test_stream5_ready_beacon_and_protocol_constants() {
        assert_eq!(STREAM5_BEACON, b"FR_STREAM5_READY");
        assert_eq!(STREAM5_BEACON.len(), 16);
        assert_eq!(FRFT_MAGIC, b"FRFT");
        assert_eq!(FRFT_HEADER_SIZE, 27);
        assert_eq!(FRFT_CHUNK_METADATA_SIZE, 16);
        assert_eq!(MAX_FRFT_CHUNK_DATA, 65_536);
        assert_eq!(MAX_FRFT_DATA_PAYLOAD, 65_552);
        assert_eq!(MAX_FRFT_PACKET_SIZE, 65_579);
        assert_eq!(MAX_FILE_SIZE, 2_147_483_648);
        assert_eq!(MAX_FILE_NAME_BYTES, 255);
        assert_eq!(IPC_FILE_TRANSFER_PORT, 49154);
        assert_eq!(IPC_AUTH_MAGIC, b"FRAU");
        assert_eq!(IPC_AUTH_ACK, b"FRAK");
        assert_eq!(IPC_AUTH_TIMEOUT, Duration::from_secs(2));
        assert_eq!(IPC_TOKEN_LEN, 32);
        assert_eq!(IPC_AUTH_PACKET_LEN, 36);
    }

    #[test]
    fn test_constant_time_eq_32() {
        let a = [42u8; 32];
        let mut b = [42u8; 32];
        assert!(constant_time_eq_32(&a, &b));

        // Mismatch at byte 0
        b[0] = 0;
        assert!(!constant_time_eq_32(&a, &b));
        b[0] = 42;

        // Mismatch at middle
        b[16] = 99;
        assert!(!constant_time_eq_32(&a, &b));
        b[16] = 42;

        // Mismatch at end
        b[31] = 1;
        assert!(!constant_time_eq_32(&a, &b));
    }

    #[test]
    fn test_validate_frft_packets() {
        let dummy_sha = [0x5A; 32];

        // 1. Valid Offer
        let offer_payload = build_test_offer_payload(1024, 1, &dummy_sha, "document.pdf");
        let offer_packet = build_test_frft_packet(101, 1, &offer_payload);
        let res = validate_frft_packet(&offer_packet);
        assert!(res.is_ok());
        let hdr = res.unwrap();
        assert_eq!(hdr.transfer_id, 101);
        assert_eq!(hdr.packet_type, FrftPacketType::Offer);

        // 2. Valid Response
        let resp_packet = build_test_frft_packet(101, 2, &[1]); // Status: Accepted
        assert!(validate_frft_packet(&resp_packet).is_ok());

        // 3. Valid Data (64 KB chunk)
        let data_bytes = vec![0xEE; MAX_FRFT_CHUNK_DATA];
        let data_payload = build_test_data_payload(0, 0, &data_bytes);
        let data_packet = build_test_frft_packet(101, 3, &data_payload);
        assert_eq!(data_packet.len(), MAX_FRFT_PACKET_SIZE);
        assert!(validate_frft_packet(&data_packet).is_ok());

        // 4. Valid Eof (36 bytes: 4 bytes total_chunks + 32 bytes final_sha256)
        let eof_payload = build_test_eof_payload(1, &dummy_sha);
        assert_eq!(eof_payload.len(), 36);
        let eof_packet = build_test_frft_packet(101, 4, &eof_payload);
        assert_eq!(eof_packet.len(), FRFT_HEADER_SIZE + 36);
        assert!(validate_frft_packet(&eof_packet).is_ok());

        // Regression test SEC-STAGE2-01: Legacy 44-byte EOF must be rejected
        let mut legacy_44_eof = vec![0u8; 44];
        legacy_44_eof[0..4].copy_from_slice(&1u32.to_le_bytes());
        legacy_44_eof[4..12].copy_from_slice(&1024u64.to_le_bytes());
        legacy_44_eof[12..44].copy_from_slice(&dummy_sha);
        let legacy_packet = build_test_frft_packet(101, 4, &legacy_44_eof);
        let legacy_res = validate_frft_packet(&legacy_packet);
        assert!(legacy_res.is_err());
        assert!(legacy_res
            .unwrap_err()
            .contains("Invalid Eof payload length"));

        // Reject other invalid EOF lengths
        assert!(validate_frft_packet(&build_test_frft_packet(101, 4, &vec![0u8; 35])).is_err());
        assert!(validate_frft_packet(&build_test_frft_packet(101, 4, &vec![0u8; 37])).is_err());

        // 5. Valid Ack
        let ack_packet = build_test_frft_packet(101, 5, &[1]); // SuccessVerified
        assert!(validate_frft_packet(&ack_packet).is_ok());

        // 6. Valid Cancel
        let cancel_packet = build_test_frft_packet(101, 6, &[1]); // UserCancelled
        assert!(validate_frft_packet(&cancel_packet).is_ok());

        // Invalid: Header too short
        assert!(validate_frft_packet(&[0u8; 26]).is_err());

        // Invalid: Bad magic
        let mut bad_magic = offer_packet.clone();
        bad_magic[0..4].copy_from_slice(b"NOPE");
        assert!(validate_frft_packet(&bad_magic).is_err());

        // Invalid: Zero Transfer ID
        let mut zero_tid = offer_packet.clone();
        zero_tid[4..12].copy_from_slice(&0u64.to_le_bytes());
        assert!(validate_frft_packet(&zero_tid).is_err());

        // Invalid: Unknown Packet Type (7)
        let mut bad_type = offer_packet.clone();
        bad_type[12] = 7;
        assert!(validate_frft_packet(&bad_type).is_err());

        // Invalid: Non-zero Reserved
        let mut bad_reserved = offer_packet.clone();
        bad_reserved[17..19].copy_from_slice(&1u16.to_le_bytes());
        assert!(validate_frft_packet(&bad_reserved).is_err());

        // Invalid: Payload length mismatch
        let mut len_mismatch = offer_packet.clone();
        len_mismatch[13..17].copy_from_slice(&10u32.to_le_bytes());
        assert!(validate_frft_packet(&len_mismatch).is_err());

        // Invalid: Offer file size > 2GB
        let huge_offer_payload =
            build_test_offer_payload(MAX_FILE_SIZE + 1, 1, &dummy_sha, "huge.iso");
        let huge_offer = build_test_frft_packet(101, 1, &huge_offer_payload);
        assert!(validate_frft_packet(&huge_offer).is_err());

        // Invalid: Offer direction 3
        let bad_dir_payload = build_test_offer_payload(1024, 3, &dummy_sha, "test.txt");
        let bad_dir = build_test_frft_packet(101, 1, &bad_dir_payload);
        assert!(validate_frft_packet(&bad_dir).is_err());

        // Invalid: Offer empty filename
        let mut empty_name_payload = Vec::new();
        empty_name_payload.extend_from_slice(&1024u64.to_le_bytes());
        empty_name_payload.push(1);
        empty_name_payload.extend_from_slice(&dummy_sha);
        empty_name_payload.extend_from_slice(&0u16.to_le_bytes()); // name_len = 0
        let empty_name_packet = build_test_frft_packet(101, 1, &empty_name_payload);
        assert!(validate_frft_packet(&empty_name_packet).is_err());

        // Regression test SEC-STAGE2-04: Offer with invalid UTF-8 filename rejected
        let mut bad_utf8_payload = build_test_offer_payload(1024, 1, &dummy_sha, "valid_name.txt");
        let p_len = bad_utf8_payload.len();
        bad_utf8_payload[p_len - 2] = 0xFF;
        bad_utf8_payload[p_len - 1] = 0xFE;
        let bad_utf8_packet = build_test_frft_packet(101, 1, &bad_utf8_payload);
        let utf8_res = validate_frft_packet(&bad_utf8_packet);
        assert!(utf8_res.is_err());
        assert!(utf8_res.unwrap_err().contains("Invalid UTF-8 in FileName"));

        // Invalid: Data chunk length 0
        let zero_chunk_payload = build_test_data_payload(0, 0, &[]);
        let zero_chunk_packet = build_test_frft_packet(101, 3, &zero_chunk_payload);
        assert!(validate_frft_packet(&zero_chunk_packet).is_err());

        // Invalid: Data chunk length > 65536
        let mut oversized_data = vec![0u8; 16 + 65537];
        oversized_data[12..16].copy_from_slice(&65537u32.to_le_bytes());
        let mut oversized_packet = vec![0u8; FRFT_HEADER_SIZE + oversized_data.len()];
        oversized_packet[0..4].copy_from_slice(FRFT_MAGIC);
        oversized_packet[4..12].copy_from_slice(&1u64.to_le_bytes());
        oversized_packet[12] = 3; // Data
        oversized_packet[13..17].copy_from_slice(&(oversized_data.len() as u32).to_le_bytes());
        oversized_packet[FRFT_HEADER_SIZE..].copy_from_slice(&oversized_data);
        assert!(validate_frft_packet(&oversized_packet).is_err());

        // Regression test SEC-STAGE2-04: Data chunk range exceeding MAX_FILE_SIZE rejected
        let chunk_offset = MAX_FILE_SIZE - 500;
        let chunk_data = vec![0xCC; 1024];
        let overflow_data_payload = build_test_data_payload(0, chunk_offset, &chunk_data);
        let overflow_data_packet = build_test_frft_packet(101, 3, &overflow_data_payload);
        let overflow_res = validate_frft_packet(&overflow_data_packet);
        assert!(overflow_res.is_err());
        assert!(overflow_res
            .unwrap_err()
            .contains("exceeds maximum file size"));

        // Regression test SEC-STAGE2-04: Data chunk offset integer overflow rejected
        let int_overflow_payload = build_test_data_payload(0, u64::MAX - 10, &chunk_data);
        let int_overflow_packet = build_test_frft_packet(101, 3, &int_overflow_payload);
        assert!(validate_frft_packet(&int_overflow_packet).is_err());

        // Invalid: Response status 0 or 7
        assert!(validate_frft_packet(&build_test_frft_packet(101, 2, &[0])).is_err());
        assert!(validate_frft_packet(&build_test_frft_packet(101, 2, &[7])).is_err());

        // Invalid: Ack status 0 or 4
        assert!(validate_frft_packet(&build_test_frft_packet(101, 5, &[0])).is_err());
        assert!(validate_frft_packet(&build_test_frft_packet(101, 5, &[4])).is_err());

        // Invalid: Cancel reason 0 or 5
        assert!(validate_frft_packet(&build_test_frft_packet(101, 6, &[0])).is_err());
        assert!(validate_frft_packet(&build_test_frft_packet(101, 6, &[5])).is_err());
    }

    #[test]
    fn test_token_generation_and_file_lifecycle() {
        let token_res = generate_secure_token();
        assert!(
            token_res.is_ok(),
            "Token generation should succeed: {:?}",
            token_res.err()
        );
        let token = token_res.unwrap();
        assert_eq!(token.len(), 32);
        assert_ne!(token, [0u8; 32], "Token must not be all zeroes");

        let temp_dir = std::env::temp_dir().join(format!("freeremote_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&temp_dir);
        let test_token_path = temp_dir.join("test_file_transfer.token");

        // Test secure creation
        let res = create_secure_token_file(&test_token_path, &token);
        assert!(
            res.is_ok(),
            "create_secure_token_file should succeed: {:?}",
            res.err()
        );
        assert!(test_token_path.exists());

        // Test safe replacement when already exists as a regular file owned by current user
        let token2 = generate_secure_token().unwrap();
        let res2 = create_secure_token_file(&test_token_path, &token2);
        assert!(
            res2.is_ok(),
            "Replacing own token file should succeed: {:?}",
            res2.err()
        );

        {
            let _guard = TokenFileGuard::new(test_token_path.clone());
            assert!(test_token_path.exists());
        }
        // Guard was dropped: file should be cleaned up
        assert!(
            !test_token_path.exists(),
            "Token file must be removed when guard is dropped"
        );
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn test_ipc_file_server_auth_success_and_reconnection() {
        let token = Arc::new(generate_secure_token().unwrap());
        let active_stream5_tx = Arc::new(Mutex::new(None));
        let active_ipc_file_tx = Arc::new(Mutex::new(None));
        let (port_tx, port_rx) = oneshot::channel::<u16>();

        let s5_tx_clone = active_stream5_tx.clone();
        let ipc_file_clone = active_ipc_file_tx.clone();
        let token_clone = token.clone();
        let server_handle = tokio::spawn(async move {
            run_file_transfer_ipc_server_on(
                "127.0.0.1:0",
                token_clone,
                s5_tx_clone,
                ipc_file_clone,
                Some(port_tx),
            )
            .await;
        });

        let port = port_rx.await.expect("Failed to get port");
        let addr = format!("127.0.0.1:{}", port);

        // 1. Client 1 connects and authenticates
        let mut client1 = tokio::net::TcpStream::connect(&addr)
            .await
            .expect("Connect client 1");
        let mut handshake1 = Vec::with_capacity(36);
        handshake1.extend_from_slice(IPC_AUTH_MAGIC);
        handshake1.extend_from_slice(&token[..]);
        client1
            .write_all(&handshake1)
            .await
            .expect("Write handshake 1");
        client1.flush().await.expect("Flush handshake 1");

        let mut ack1 = [0u8; 4];
        client1.read_exact(&mut ack1).await.expect("Read ack 1");
        assert_eq!(&ack1, IPC_AUTH_ACK);

        tokio::time::sleep(Duration::from_millis(50)).await;
        {
            let lock = active_ipc_file_tx.lock().await;
            assert!(
                lock.is_some(),
                "active_ipc_file_tx must be Some for client 1"
            );
        }

        // 2. Disconnect client 1
        drop(client1);
        tokio::time::sleep(Duration::from_millis(50)).await;
        {
            let lock = active_ipc_file_tx.lock().await;
            assert!(
                lock.is_none(),
                "active_ipc_file_tx must be None after client 1 disconnects"
            );
        }

        // 3. Client 2 reconnects using the exact same persistent token
        let mut client2 = tokio::net::TcpStream::connect(&addr)
            .await
            .expect("Connect client 2");
        let mut handshake2 = Vec::with_capacity(36);
        handshake2.extend_from_slice(IPC_AUTH_MAGIC);
        handshake2.extend_from_slice(&token[..]);
        client2
            .write_all(&handshake2)
            .await
            .expect("Write handshake 2");
        client2.flush().await.expect("Flush handshake 2");

        let mut ack2 = [0u8; 4];
        client2.read_exact(&mut ack2).await.expect("Read ack 2");
        assert_eq!(&ack2, IPC_AUTH_ACK);

        tokio::time::sleep(Duration::from_millis(50)).await;
        {
            let lock = active_ipc_file_tx.lock().await;
            assert!(
                lock.is_some(),
                "active_ipc_file_tx must be Some for client 2"
            );
        }

        drop(client2);
        server_handle.abort();
    }

    #[tokio::test]
    async fn test_ipc_file_server_auth_failure_bad_token() {
        let token = Arc::new(generate_secure_token().unwrap());
        let active_stream5_tx = Arc::new(Mutex::new(None));
        let active_ipc_file_tx = Arc::new(Mutex::new(None));
        let (port_tx, port_rx) = oneshot::channel::<u16>();

        let server_handle = tokio::spawn(async move {
            run_file_transfer_ipc_server_on(
                "127.0.0.1:0",
                token,
                active_stream5_tx,
                active_ipc_file_tx,
                Some(port_tx),
            )
            .await;
        });

        let port = port_rx.await.expect("Port");
        let mut client = tokio::net::TcpStream::connect(format!("127.0.0.1:{}", port))
            .await
            .unwrap();

        // Send wrong token
        let mut bad_handshake = Vec::new();
        bad_handshake.extend_from_slice(IPC_AUTH_MAGIC);
        bad_handshake.extend_from_slice(&[0xFFu8; 32]);
        client.write_all(&bad_handshake).await.unwrap();
        client.flush().await.unwrap();

        // Server should drop connection without sending FRAK
        let mut ack = [0u8; 4];
        let read_res = client.read_exact(&mut ack).await;
        assert!(
            read_res.is_err(),
            "Server must close connection on bad token"
        );

        server_handle.abort();
    }

    #[tokio::test]
    async fn test_ipc_file_server_auth_bad_magic() {
        let token = Arc::new(generate_secure_token().unwrap());
        let active_stream5_tx = Arc::new(Mutex::new(None));
        let active_ipc_file_tx = Arc::new(Mutex::new(None));
        let (port_tx, port_rx) = oneshot::channel::<u16>();

        let token_clone = token.clone();
        let server_handle = tokio::spawn(async move {
            run_file_transfer_ipc_server_on(
                "127.0.0.1:0",
                token_clone,
                active_stream5_tx,
                active_ipc_file_tx,
                Some(port_tx),
            )
            .await;
        });

        let port = port_rx.await.expect("Port");
        let mut client = tokio::net::TcpStream::connect(format!("127.0.0.1:{}", port))
            .await
            .unwrap();

        // Send invalid magic
        let mut bad_handshake = Vec::new();
        bad_handshake.extend_from_slice(b"XXXX");
        bad_handshake.extend_from_slice(&token[..]);
        client.write_all(&bad_handshake).await.unwrap();
        client.flush().await.unwrap();

        let mut ack = [0u8; 4];
        let read_res = client.read_exact(&mut ack).await;
        assert!(
            read_res.is_err(),
            "Server must close connection on bad magic"
        );

        server_handle.abort();
    }

    #[tokio::test]
    async fn test_ipc_file_server_auth_timeout() {
        let token = Arc::new(generate_secure_token().unwrap());
        let active_stream5_tx = Arc::new(Mutex::new(None));
        let active_ipc_file_tx = Arc::new(Mutex::new(None));
        let (port_tx, port_rx) = oneshot::channel::<u16>();

        let server_handle = tokio::spawn(async move {
            run_file_transfer_ipc_server_custom(
                "127.0.0.1:0",
                token,
                active_stream5_tx,
                active_ipc_file_tx,
                Some(port_tx),
                Duration::from_millis(200), // Short 200ms timeout for test
            )
            .await;
        });

        let port = port_rx.await.expect("Port");
        let mut client = tokio::net::TcpStream::connect(format!("127.0.0.1:{}", port))
            .await
            .unwrap();

        // Write only partial bytes (10 bytes) and wait 300ms
        client.write_all(b"FRAU123456").await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;

        let mut ack = [0u8; 4];
        let read_res = client.read_exact(&mut ack).await;
        assert!(
            read_res.is_err(),
            "Server must disconnect after auth timeout"
        );

        server_handle.abort();
    }

    #[tokio::test]
    async fn test_ipc_file_server_tcp_fragmentation_framing() {
        let token = Arc::new(generate_secure_token().unwrap());
        let active_stream5_tx = Arc::new(Mutex::new(None));
        let active_ipc_file_tx = Arc::new(Mutex::new(None));
        let (port_tx, port_rx) = oneshot::channel::<u16>();

        let s5_tx_clone = active_stream5_tx.clone();
        let ipc_file_clone = active_ipc_file_tx.clone();
        let token_clone = token.clone();
        let server_handle = tokio::spawn(async move {
            run_file_transfer_ipc_server_on(
                "127.0.0.1:0",
                token_clone,
                s5_tx_clone,
                ipc_file_clone,
                Some(port_tx),
            )
            .await;
        });

        let port = port_rx.await.expect("Port");
        let mut client = tokio::net::TcpStream::connect(format!("127.0.0.1:{}", port))
            .await
            .unwrap();

        // Authenticate
        let mut hs = Vec::new();
        hs.extend_from_slice(IPC_AUTH_MAGIC);
        hs.extend_from_slice(&token[..]);
        client.write_all(&hs).await.unwrap();
        let mut ack = [0u8; 4];
        client.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, IPC_AUTH_ACK);

        // Register Stream 5 receiver on Host side
        let (s5_tx, mut s5_rx) = mpsc::channel::<Vec<u8>>(64);
        {
            let mut lock = active_stream5_tx.lock().await;
            *lock = Some(s5_tx);
        }

        // Build valid Offer packet
        let dummy_sha = [0x77; 32];
        let offer_payload = build_test_offer_payload(4096, 1, &dummy_sha, "fragmented_test.bin");
        let packet = build_test_frft_packet(555, 1, &offer_payload);

        // Write packet in small fragmented chunks with pauses
        client.write_all(&packet[0..5]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        client.write_all(&packet[5..17]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        client.write_all(&packet[17..27]).await.unwrap(); // Header complete
        tokio::time::sleep(Duration::from_millis(10)).await;
        client.write_all(&packet[27..40]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        client.write_all(&packet[40..]).await.unwrap(); // Rest of payload
        client.flush().await.unwrap();

        // Host receives the complete reassembled and validated packet
        let received = s5_rx
            .recv()
            .await
            .expect("Host should receive reassembled packet");
        assert_eq!(received, packet);

        server_handle.abort();
    }

    #[tokio::test]
    async fn test_ipc_file_server_bidirectional_forwarding() {
        let token = Arc::new(generate_secure_token().unwrap());
        let active_stream5_tx = Arc::new(Mutex::new(None));
        let active_ipc_file_tx = Arc::new(Mutex::new(None));
        let (port_tx, port_rx) = oneshot::channel::<u16>();

        let s5_tx_clone = active_stream5_tx.clone();
        let ipc_file_clone = active_ipc_file_tx.clone();
        let token_clone = token.clone();
        let server_handle = tokio::spawn(async move {
            run_file_transfer_ipc_server_on(
                "127.0.0.1:0",
                token_clone,
                s5_tx_clone,
                ipc_file_clone,
                Some(port_tx),
            )
            .await;
        });

        let port = port_rx.await.expect("Port");
        let mut client = tokio::net::TcpStream::connect(format!("127.0.0.1:{}", port))
            .await
            .unwrap();

        // Authenticate
        let mut hs = Vec::new();
        hs.extend_from_slice(IPC_AUTH_MAGIC);
        hs.extend_from_slice(&token[..]);
        client.write_all(&hs).await.unwrap();
        let mut ack = [0u8; 4];
        client.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, IPC_AUTH_ACK);
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Register Stream 5 channel on Host side
        let (s5_tx, mut s5_rx) = mpsc::channel::<Vec<u8>>(64);
        {
            let mut lock = active_stream5_tx.lock().await;
            *lock = Some(s5_tx);
        }

        // 1. Android -> Windows direction (Host sends to client via active_ipc_file_tx)
        let cancel_packet = build_test_frft_packet(888, 6, &[1]); // UserCancelled
        {
            let lock = active_ipc_file_tx.lock().await;
            let tx = lock.as_ref().unwrap();
            tx.send(cancel_packet.clone()).await.unwrap();
        }

        let mut client_buf = vec![0u8; cancel_packet.len()];
        client.read_exact(&mut client_buf).await.unwrap();
        assert_eq!(client_buf, cancel_packet);

        // 2. Windows -> Android direction (Client sends to Host)
        let resp_packet = build_test_frft_packet(888, 2, &[1]); // Accepted
        client.write_all(&resp_packet).await.unwrap();
        client.flush().await.unwrap();

        let host_rcvd = s5_rx.recv().await.unwrap();
        assert_eq!(host_rcvd, resp_packet);

        server_handle.abort();
    }

    #[tokio::test]
    async fn test_ipc_file_server_malformed_packet_rejection() {
        let token = Arc::new(generate_secure_token().unwrap());
        let active_stream5_tx = Arc::new(Mutex::new(None));
        let active_ipc_file_tx = Arc::new(Mutex::new(None));
        let (port_tx, port_rx) = oneshot::channel::<u16>();

        let s5_tx_clone = active_stream5_tx.clone();
        let ipc_file_clone = active_ipc_file_tx.clone();
        let token_clone = token.clone();
        let server_handle = tokio::spawn(async move {
            run_file_transfer_ipc_server_on(
                "127.0.0.1:0",
                token_clone,
                s5_tx_clone,
                ipc_file_clone,
                Some(port_tx),
            )
            .await;
        });

        let port = port_rx.await.expect("Port");
        let mut client = tokio::net::TcpStream::connect(format!("127.0.0.1:{}", port))
            .await
            .unwrap();

        // Authenticate
        let mut hs = Vec::new();
        hs.extend_from_slice(IPC_AUTH_MAGIC);
        hs.extend_from_slice(&token[..]);
        client.write_all(&hs).await.unwrap();
        let mut ack = [0u8; 4];
        client.read_exact(&mut ack).await.unwrap();

        let (s5_tx, mut s5_rx) = mpsc::channel::<Vec<u8>>(64);
        {
            let mut lock = active_stream5_tx.lock().await;
            *lock = Some(s5_tx);
        }

        // 1. Send malformed packet (Response with status = 99)
        let malformed_packet = build_test_frft_packet(999, 2, &[99]);
        client.write_all(&malformed_packet).await.unwrap();
        client.flush().await.unwrap();

        // 2. Send valid packet (Response with status = 1)
        let valid_packet = build_test_frft_packet(999, 2, &[1]);
        client.write_all(&valid_packet).await.unwrap();
        client.flush().await.unwrap();

        // Host should drop the malformed packet and receive the valid one
        let received = s5_rx.recv().await.unwrap();
        assert_eq!(received, valid_packet);

        server_handle.abort();
    }

    #[tokio::test]
    async fn test_end_to_end_iroh_stream3_stream4_stream5_pipeline() {
        // 1. Setup authenticated Screen & Input IPC on port 49152 (dynamic)
        let cap_token = Arc::new(generate_secure_token().unwrap());
        let active_stream_tx = Arc::new(Mutex::new(None));
        let active_ipc_input_tx = Arc::new(Mutex::new(None));
        let (port1_tx, port1_rx) = oneshot::channel::<u16>();

        let stream_tx_clone = active_stream_tx.clone();
        let ipc_input_tx_clone = active_ipc_input_tx.clone();
        let cap_token_clone = cap_token.clone();
        let server1_handle = tokio::spawn(async move {
            run_ipc_server_on(
                "127.0.0.1:0",
                cap_token_clone,
                stream_tx_clone,
                ipc_input_tx_clone,
                Some(port1_tx),
            )
            .await;
        });
        let port1 = port1_rx.await.unwrap();
        let addr1 = format!("127.0.0.1:{}", port1);

        // 2. Setup File Transfer IPC on port 49154 (dynamic)
        let token = Arc::new(generate_secure_token().unwrap());
        let active_stream5_tx = Arc::new(Mutex::new(None));
        let bridge = Arc::new(IpcFileBridge::new(active_stream5_tx.clone()));
        let active_ipc_file_tx = Arc::new(Mutex::new(None));
        let (port2_tx, port2_rx) = oneshot::channel::<u16>();

        let s5_tx_clone = active_stream5_tx.clone();
        let bridge_clone = bridge.clone();
        let ipc_file_clone = active_ipc_file_tx.clone();
        let token_clone = token.clone();
        let server2_handle = tokio::spawn(async move {
            run_file_transfer_ipc_server_with_bridge_on(
                "127.0.0.1:0",
                token_clone,
                s5_tx_clone,
                bridge_clone,
                ipc_file_clone,
                Some(port2_tx),
            )
            .await;
        });
        let port2 = port2_rx.await.unwrap();
        let addr2 = format!("127.0.0.1:{}", port2);

        // 3. Setup Host and Client Iroh Endpoints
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
        let session_stream5_tx = active_stream5_tx.clone();
        let session_bridge = bridge.clone();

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
                session_stream5_tx,
                session_bridge,
            )
            .await;
            host_endpoint.close().await;
            res
        });

        // Client task
        let client_task = tokio::spawn(async move {
            let client_conn = client_endpoint.connect(host_addr, ALPN).await.unwrap();

            // Stream 1
            let (mut s1_send, mut s1_recv) = client_conn.open_bi().await.unwrap();
            s1_send.write_all(b"Hello Host").await.unwrap();
            s1_send.finish().unwrap();
            let _ = s1_recv.read_to_end(4096).await.unwrap();

            // Stream 2
            let (mut s2_send, mut s2_recv) = client_conn.accept_bi().await.unwrap();
            let _ = s2_recv.read_to_end(4096).await.unwrap();
            s2_send.write_all(b"Reverse ack").await.unwrap();
            s2_send.finish().unwrap();

            // Stream 3: Screen frame stream
            let (_s3_send, mut s3_recv) = client_conn.accept_bi().await.unwrap();
            let mut beacon3 = [0u8; 16];
            s3_recv.read_exact(&mut beacon3).await.unwrap();
            assert_eq!(&beacon3, b"FR_STREAM3_READY");

            // Stream 4: Input stream
            let (mut s4_send, mut s4_recv) = client_conn.accept_bi().await.unwrap();
            let mut beacon4 = [0u8; 16];
            s4_recv.read_exact(&mut beacon4).await.unwrap();
            assert_eq!(&beacon4, STREAM4_BEACON);

            // Stream 5: File transfer stream
            let (mut s5_send, mut s5_recv) = client_conn.accept_bi().await.unwrap();
            let mut beacon5 = [0u8; 16];
            s5_recv.read_exact(&mut beacon5).await.unwrap();
            assert_eq!(&beacon5, STREAM5_BEACON);

            // Connect Windows Screen/Input client to port1 and authenticate
            let mut win_screen_client = tokio::net::TcpStream::connect(&addr1).await.unwrap();
            authenticate_test_stream(&mut win_screen_client, &cap_token).await;
            tokio::time::sleep(Duration::from_millis(50)).await;

            // Connect Windows File Transfer client to port2 and authenticate
            let mut win_file_client = tokio::net::TcpStream::connect(&addr2).await.unwrap();
            let mut hs = Vec::new();
            hs.extend_from_slice(IPC_AUTH_MAGIC);
            hs.extend_from_slice(&token[..]);
            win_file_client.write_all(&hs).await.unwrap();
            let mut ack = [0u8; 4];
            win_file_client.read_exact(&mut ack).await.unwrap();
            assert_eq!(&ack, IPC_AUTH_ACK);
            tokio::time::sleep(Duration::from_millis(50)).await;

            // A. Windows sends file Offer -> Android receives on Stream 5
            let dummy_sha = [0x33; 32];
            let offer_payload = build_test_offer_payload(2048, 2, &dummy_sha, "test_file.txt");
            let offer_packet = build_test_frft_packet(12345, 1, &offer_payload);
            win_file_client.write_all(&offer_packet).await.unwrap();
            win_file_client.flush().await.unwrap();

            let mut rcvd_offer_hdr = [0u8; FRFT_HEADER_SIZE];
            s5_recv.read_exact(&mut rcvd_offer_hdr).await.unwrap();
            assert_eq!(&rcvd_offer_hdr[0..4], FRFT_MAGIC);
            let p_len = u32::from_le_bytes(rcvd_offer_hdr[13..17].try_into().unwrap()) as usize;
            let mut rcvd_offer_payload = vec![0u8; p_len];
            s5_recv.read_exact(&mut rcvd_offer_payload).await.unwrap();
            assert_eq!(rcvd_offer_payload, offer_payload);

            // B. Android sends Response on Stream 5 -> Windows receives from port2
            let resp_packet = build_test_frft_packet(12345, 2, &[1]); // Accepted
            s5_send.write_all(&resp_packet).await.unwrap();
            s5_send.flush().await.unwrap();

            let mut win_resp_hdr = [0u8; FRFT_HEADER_SIZE];
            win_file_client.read_exact(&mut win_resp_hdr).await.unwrap();
            assert_eq!(&win_resp_hdr[0..4], FRFT_MAGIC);
            let resp_plen = u32::from_le_bytes(win_resp_hdr[13..17].try_into().unwrap()) as usize;
            let mut win_resp_payload = vec![0u8; resp_plen];
            win_file_client
                .read_exact(&mut win_resp_payload)
                .await
                .unwrap();
            assert_eq!(win_resp_payload, vec![1]);

            // C. Android sends malformed packet on Stream 5 (invalid status 99)
            let malformed_resp = build_test_frft_packet(12345, 2, &[99]);
            s5_send.write_all(&malformed_resp).await.unwrap();
            s5_send.flush().await.unwrap();

            // D. Verify Streams 3 and 4 remain completely unaffected:
            // Send Screen frame from Windows
            let mut frame = vec![0u8; 29 + 4];
            frame[0..4].copy_from_slice(b"FRFR");
            frame[25..29].copy_from_slice(&4u32.to_be_bytes());
            frame[29..33].copy_from_slice(b"WXYZ");
            win_screen_client.write_all(&frame).await.unwrap();
            win_screen_client.flush().await.unwrap();

            let mut rcvd_fhdr = [0u8; 29];
            s3_recv.read_exact(&mut rcvd_fhdr).await.unwrap();
            assert_eq!(&rcvd_fhdr[0..4], b"FRFR");
            let mut rcvd_fp = vec![0u8; 4];
            s3_recv.read_exact(&mut rcvd_fp).await.unwrap();
            assert_eq!(&rcvd_fp, b"WXYZ");

            // Send Remote Input from Android on Stream 4
            let norm_x: u16 = 1000;
            let norm_y: u16 = 2000;
            let mut inp = Vec::new();
            inp.extend_from_slice(&norm_x.to_le_bytes());
            inp.extend_from_slice(&norm_y.to_le_bytes());
            let frin = build_test_packet(10, 1000, 1, &inp);
            s4_send.write_all(&frin).await.unwrap();
            s4_send.flush().await.unwrap();

            let mut win_ihdr = [0u8; 25];
            win_screen_client.read_exact(&mut win_ihdr).await.unwrap();
            assert_eq!(&win_ihdr[0..4], b"FRIN");
            let mut win_ip = vec![0u8; 4];
            win_screen_client.read_exact(&mut win_ip).await.unwrap();
            assert_eq!(&win_ip, &inp[..]);

            // Clean exit
            drop(s4_send);
            drop(s5_send);
            client_conn.close(0u32.into(), b"Test complete");
            client_endpoint.close().await;
        });

        let (host_res, client_res) = tokio::join!(host_task, client_task);
        assert!(host_res.is_ok());
        assert!(client_res.is_ok());

        server1_handle.abort();
        server2_handle.abort();
    }

    #[tokio::test]
    async fn test_ipc_bridge_packets_arriving_before_ipc_connection() {
        let token = Arc::new(generate_secure_token().unwrap());
        let active_stream5_tx = Arc::new(Mutex::new(None));
        let bridge = Arc::new(IpcFileBridge::new(active_stream5_tx.clone()));
        let active_ipc_file_tx = Arc::new(Mutex::new(None));
        let (port_tx, port_rx) = oneshot::channel::<u16>();

        let s5_tx_clone = active_stream5_tx.clone();
        let bridge_clone = bridge.clone();
        let ipc_file_clone = active_ipc_file_tx.clone();
        let token_clone = token.clone();
        let server_handle = tokio::spawn(async move {
            run_file_transfer_ipc_server_with_bridge_on(
                "127.0.0.1:0",
                token_clone,
                s5_tx_clone,
                bridge_clone,
                ipc_file_clone,
                Some(port_tx),
            )
            .await;
        });

        let port = port_rx.await.expect("Port");
        let addr = format!("127.0.0.1:{}", port);

        // Client has NOT connected yet
        assert_eq!(bridge.is_client_connected().await, false);

        // 1. Packets arrive on Stream 5 before Windows IPC client connects
        let dummy_sha = [0x42; 32];
        let offer_payload = build_test_offer_payload(1024, 1, &dummy_sha, "pre_connect.pdf");
        let offer_pkt = build_test_frft_packet(5001, 1, &offer_payload);
        let data_payload = build_test_data_payload(0, 0, b"Pre-connected packet bytes");
        let data_pkt = build_test_frft_packet(5001, 3, &data_payload);

        bridge.push_from_stream5(offer_pkt.clone()).await.unwrap();
        bridge.push_from_stream5(data_pkt.clone()).await.unwrap();

        // Verify packets are preserved in bounded buffer and not dropped!
        assert_eq!(bridge.len().await, 2);
        assert_eq!(bridge.active_transfer_id().await, Some(5001));

        // 2. Windows IPC client connects and authenticates
        let mut client = tokio::net::TcpStream::connect(&addr).await.unwrap();
        let mut hs = Vec::new();
        hs.extend_from_slice(IPC_AUTH_MAGIC);
        hs.extend_from_slice(&token[..]);
        client.write_all(&hs).await.unwrap();
        let mut ack = [0u8; 4];
        client.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, IPC_AUTH_ACK);

        // 3. Client receives the buffered packets immediately in exact FIFO order
        let mut rcvd_offer = vec![0u8; offer_pkt.len()];
        client.read_exact(&mut rcvd_offer).await.unwrap();
        assert_eq!(rcvd_offer, offer_pkt);

        let mut rcvd_data = vec![0u8; data_pkt.len()];
        client.read_exact(&mut rcvd_data).await.unwrap();
        assert_eq!(rcvd_data, data_pkt);

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(bridge.len().await, 0);

        server_handle.abort();
    }

    #[tokio::test]
    async fn test_ipc_bridge_disconnect_during_transfer() {
        let token = Arc::new(generate_secure_token().unwrap());
        let active_stream5_tx = Arc::new(Mutex::new(None));
        let bridge = Arc::new(IpcFileBridge::new(active_stream5_tx.clone()));
        let active_ipc_file_tx = Arc::new(Mutex::new(None));
        let (port_tx, port_rx) = oneshot::channel::<u16>();

        let s5_tx_clone = active_stream5_tx.clone();
        let bridge_clone = bridge.clone();
        let ipc_file_clone = active_ipc_file_tx.clone();
        let token_clone = token.clone();
        let server_handle = tokio::spawn(async move {
            run_file_transfer_ipc_server_with_bridge_on(
                "127.0.0.1:0",
                token_clone,
                s5_tx_clone,
                bridge_clone,
                ipc_file_clone,
                Some(port_tx),
            )
            .await;
        });

        let port = port_rx.await.expect("Port");
        let addr = format!("127.0.0.1:{}", port);

        // Connect client
        let mut client = tokio::net::TcpStream::connect(&addr).await.unwrap();
        let mut hs = Vec::new();
        hs.extend_from_slice(IPC_AUTH_MAGIC);
        hs.extend_from_slice(&token[..]);
        client.write_all(&hs).await.unwrap();
        let mut ack = [0u8; 4];
        client.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, IPC_AUTH_ACK);

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(bridge.is_client_connected().await, true);

        // Transfer begins: Offer packet sent and consumed
        let dummy_sha = [0x55; 32];
        let offer_payload = build_test_offer_payload(2048, 1, &dummy_sha, "disconnect_test.dat");
        let offer_pkt = build_test_frft_packet(5002, 1, &offer_payload);
        bridge.push_from_stream5(offer_pkt.clone()).await.unwrap();

        let mut rcvd_offer = vec![0u8; offer_pkt.len()];
        client.read_exact(&mut rcvd_offer).await.unwrap();
        assert_eq!(rcvd_offer, offer_pkt);

        // Client abruptly disconnects during transfer
        drop(client);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(bridge.is_client_connected().await, false);

        // While client is disconnected, Stream 5 delivers Data chunk 0 and Data chunk 1
        let chunk0_payload = build_test_data_payload(0, 0, &[0xAA; 64]);
        let chunk0_pkt = build_test_frft_packet(5002, 3, &chunk0_payload);
        let chunk1_payload = build_test_data_payload(1, 64, &[0xBB; 64]);
        let chunk1_pkt = build_test_frft_packet(5002, 3, &chunk1_payload);

        bridge.push_from_stream5(chunk0_pkt.clone()).await.unwrap();
        bridge.push_from_stream5(chunk1_pkt.clone()).await.unwrap();

        // Packets MUST NOT be dropped: safely held in bridge buffer
        assert_eq!(bridge.len().await, 2);
        assert_eq!(bridge.active_transfer_id().await, Some(5002));

        server_handle.abort();
    }

    #[tokio::test]
    async fn test_ipc_bridge_reconnect_and_recovery() {
        let token = Arc::new(generate_secure_token().unwrap());
        let active_stream5_tx = Arc::new(Mutex::new(None));
        let bridge = Arc::new(IpcFileBridge::new(active_stream5_tx.clone()));
        let active_ipc_file_tx = Arc::new(Mutex::new(None));
        let (port_tx, port_rx) = oneshot::channel::<u16>();

        let s5_tx_clone = active_stream5_tx.clone();
        let bridge_clone = bridge.clone();
        let ipc_file_clone = active_ipc_file_tx.clone();
        let token_clone = token.clone();
        let server_handle = tokio::spawn(async move {
            run_file_transfer_ipc_server_with_bridge_on(
                "127.0.0.1:0",
                token_clone,
                s5_tx_clone,
                bridge_clone,
                ipc_file_clone,
                Some(port_tx),
            )
            .await;
        });

        let port = port_rx.await.expect("Port");
        let addr = format!("127.0.0.1:{}", port);

        // 1. Initial client connection
        let mut client1 = tokio::net::TcpStream::connect(&addr).await.unwrap();
        let mut hs1 = Vec::new();
        hs1.extend_from_slice(IPC_AUTH_MAGIC);
        hs1.extend_from_slice(&token[..]);
        client1.write_all(&hs1).await.unwrap();
        let mut ack1 = [0u8; 4];
        client1.read_exact(&mut ack1).await.unwrap();

        // Stream 5 sends Offer and Chunk 0
        let dummy_sha = [0x77; 32];
        let offer_payload = build_test_offer_payload(128, 1, &dummy_sha, "reconnect_test.bin");
        let offer_pkt = build_test_frft_packet(5003, 1, &offer_payload);
        let chunk0_payload = build_test_data_payload(0, 0, &[0x11; 64]);
        let chunk0_pkt = build_test_frft_packet(5003, 3, &chunk0_payload);

        bridge.push_from_stream5(offer_pkt.clone()).await.unwrap();
        bridge.push_from_stream5(chunk0_pkt.clone()).await.unwrap();

        let mut rcvd_offer = vec![0u8; offer_pkt.len()];
        client1.read_exact(&mut rcvd_offer).await.unwrap();
        assert_eq!(rcvd_offer, offer_pkt);

        let mut rcvd_c0 = vec![0u8; chunk0_pkt.len()];
        client1.read_exact(&mut rcvd_c0).await.unwrap();
        assert_eq!(rcvd_c0, chunk0_pkt);

        // 2. Client 1 disconnects
        drop(client1);
        tokio::time::sleep(Duration::from_millis(50)).await;

        // While disconnected, Chunk 1 arrives on Stream 5
        let chunk1_payload = build_test_data_payload(1, 64, &[0x22; 64]);
        let chunk1_pkt = build_test_frft_packet(5003, 3, &chunk1_payload);
        bridge.push_from_stream5(chunk1_pkt.clone()).await.unwrap();
        assert_eq!(bridge.len().await, 1);

        // 3. Client 2 reconnects using same persistent token
        let mut client2 = tokio::net::TcpStream::connect(&addr).await.unwrap();
        let mut hs2 = Vec::new();
        hs2.extend_from_slice(IPC_AUTH_MAGIC);
        hs2.extend_from_slice(&token[..]);
        client2.write_all(&hs2).await.unwrap();
        let mut ack2 = [0u8; 4];
        client2.read_exact(&mut ack2).await.unwrap();
        assert_eq!(&ack2, IPC_AUTH_ACK);

        // Client 2 recovers buffered Chunk 1 immediately
        let mut rcvd_c1 = vec![0u8; chunk1_pkt.len()];
        client2.read_exact(&mut rcvd_c1).await.unwrap();
        assert_eq!(rcvd_c1, chunk1_pkt);

        // Transfer completes: Stream 5 sends EOF
        let eof_payload = build_test_eof_payload(2, &dummy_sha);
        let eof_pkt = build_test_frft_packet(5003, 4, &eof_payload);
        bridge.push_from_stream5(eof_pkt.clone()).await.unwrap();

        let mut rcvd_eof = vec![0u8; eof_pkt.len()];
        client2.read_exact(&mut rcvd_eof).await.unwrap();
        assert_eq!(rcvd_eof, eof_pkt);

        server_handle.abort();
    }

    #[tokio::test]
    async fn test_ipc_bridge_buffer_capacity_and_backpressure() {
        let active_stream5_tx = Arc::new(Mutex::new(None));
        // Create bridge with bounded capacity 2
        let bridge = Arc::new(IpcFileBridge::with_capacity(
            active_stream5_tx,
            2,
            Duration::from_secs(3),
        ));

        let p1 = build_test_frft_packet(5004, 3, &build_test_data_payload(0, 0, b"Chunk1"));
        let p2 = build_test_frft_packet(5004, 3, &build_test_data_payload(1, 6, b"Chunk2"));
        let p3 = build_test_frft_packet(5004, 3, &build_test_data_payload(2, 12, b"Chunk3"));

        // Push packet 1 and 2: fills buffer to capacity (2)
        bridge.push_from_stream5(p1.clone()).await.unwrap();
        assert_eq!(bridge.len().await, 1);
        bridge.push_from_stream5(p2.clone()).await.unwrap();
        assert_eq!(bridge.len().await, 2);

        // Pushing packet 3 should block due to backpressure until space is available
        let bridge_clone = bridge.clone();
        let p3_clone = p3.clone();
        let push_handle =
            tokio::spawn(async move { bridge_clone.push_from_stream5(p3_clone).await });

        // Verify that after 50ms, push_handle is still pending and queue length is strictly bounded at 2
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(bridge.len().await, 2);
        assert_eq!(push_handle.is_finished(), false);

        // Pop 1 packet to relieve backpressure
        let popped = bridge.pop_for_client().await.unwrap();
        assert_eq!(popped, p1);

        // Pushing task now unblocks and succeeds
        let res = push_handle.await.unwrap();
        assert!(res.is_ok());

        // Queue length remains bounded at 2 (p2 and p3)
        assert_eq!(bridge.len().await, 2);

        let popped2 = bridge.pop_for_client().await.unwrap();
        assert_eq!(popped2, p2);
        let popped3 = bridge.pop_for_client().await.unwrap();
        assert_eq!(popped3, p3);

        assert_eq!(bridge.len().await, 0);
    }

    #[tokio::test]
    async fn test_ipc_bridge_packet_ordering_after_reconnection() {
        let token = Arc::new(generate_secure_token().unwrap());
        let active_stream5_tx = Arc::new(Mutex::new(None));
        let bridge = Arc::new(IpcFileBridge::new(active_stream5_tx.clone()));
        let active_ipc_file_tx = Arc::new(Mutex::new(None));
        let (port_tx, port_rx) = oneshot::channel::<u16>();

        let s5_tx_clone = active_stream5_tx.clone();
        let bridge_clone = bridge.clone();
        let ipc_file_clone = active_ipc_file_tx.clone();
        let token_clone = token.clone();
        let server_handle = tokio::spawn(async move {
            run_file_transfer_ipc_server_with_bridge_on(
                "127.0.0.1:0",
                token_clone,
                s5_tx_clone,
                bridge_clone,
                ipc_file_clone,
                Some(port_tx),
            )
            .await;
        });

        let port = port_rx.await.expect("Port");
        let addr = format!("127.0.0.1:{}", port);

        // Client 1 connects
        let mut client1 = tokio::net::TcpStream::connect(&addr).await.unwrap();
        let mut hs = Vec::new();
        hs.extend_from_slice(IPC_AUTH_MAGIC);
        hs.extend_from_slice(&token[..]);
        client1.write_all(&hs).await.unwrap();
        let mut ack = [0u8; 4];
        client1.read_exact(&mut ack).await.unwrap();

        // Build chunks 0..=7
        let chunks: Vec<Vec<u8>> = (0..8)
            .map(|i| {
                let payload =
                    build_test_data_payload(i, (i * 10) as u64, format!("data_{i}").as_bytes());
                build_test_frft_packet(5005, 3, &payload)
            })
            .collect();

        // Push chunk 0, client 1 reads it
        bridge.push_from_stream5(chunks[0].clone()).await.unwrap();
        let mut rcvd0 = vec![0u8; chunks[0].len()];
        client1.read_exact(&mut rcvd0).await.unwrap();
        assert_eq!(rcvd0, chunks[0]);

        // Client 1 abruptly disconnects mid-transfer
        drop(client1);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(bridge.is_client_connected().await, false);

        // While disconnected, Stream 5 delivers chunks 1, 2, 3, 4, 5, 6, 7
        for i in 1..8 {
            bridge.push_from_stream5(chunks[i].clone()).await.unwrap();
        }
        assert_eq!(bridge.len().await, 7);

        // Client 2 reconnects
        let mut client2 = tokio::net::TcpStream::connect(&addr).await.unwrap();
        let mut hs2 = Vec::new();
        hs2.extend_from_slice(IPC_AUTH_MAGIC);
        hs2.extend_from_slice(&token[..]);
        client2.write_all(&hs2).await.unwrap();
        let mut ack2 = [0u8; 4];
        client2.read_exact(&mut ack2).await.unwrap();
        assert_eq!(&ack2, IPC_AUTH_ACK);

        // Read all remaining chunks 1..=7 and verify STRICT FIFO ordering
        for i in 1..8 {
            let mut buf = vec![0u8; chunks[i].len()];
            client2.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, chunks[i], "Chunk index mismatch for chunk {i}");
        }

        server_handle.abort();
    }

    #[tokio::test]
    async fn test_ipc_bridge_backpressure_timeout_and_cancel() {
        let (s5_tx, mut s5_rx) = mpsc::channel::<Vec<u8>>(10);
        let active_stream5_tx = Arc::new(Mutex::new(Some(s5_tx)));
        // Bridge with capacity 1 and very short timeout (150ms)
        let bridge = Arc::new(IpcFileBridge::with_capacity(
            active_stream5_tx,
            1,
            Duration::from_millis(150),
        ));

        let p1 = build_test_frft_packet(
            5006,
            1,
            &build_test_offer_payload(50, 1, &[0x99; 32], "timeout.bin"),
        );
        let p2 = build_test_frft_packet(5006, 3, &build_test_data_payload(0, 0, b"data"));

        // First packet fills capacity
        bridge.push_from_stream5(p1).await.unwrap();
        assert_eq!(bridge.len().await, 1);

        // Second packet blocks and times out after 150ms because client never connects/drains
        let res = bridge.push_from_stream5(p2).await;
        assert_eq!(res, Err(BridgeError::Timeout(5006)));

        // Stream 5 must receive explicit FRFT_CANCEL with Timeout reason (2)
        let cancel_pkt = timeout(Duration::from_secs(1), s5_rx.recv())
            .await
            .expect("Receive cancel packet")
            .expect("Channel closed");

        let hdr = validate_frft_packet(&cancel_pkt).expect("Validate cancel packet");
        assert_eq!(hdr.transfer_id, 5006);
        assert_eq!(hdr.packet_type, FrftPacketType::Cancel);
        assert_eq!(cancel_pkt[FRFT_HEADER_SIZE], 2); // 2 = Timeout

        // Bridge buffer must be cleared to prevent memory leaks
        assert_eq!(bridge.len().await, 0);
    }

    #[tokio::test]
    async fn test_ipc_capture_server_auth_rejects_bad_token_and_prevents_hijack() {
        let token = Arc::new(generate_secure_token().unwrap());
        let active_stream_tx = Arc::new(Mutex::new(None));
        let active_ipc_input_tx = Arc::new(Mutex::new(None));
        let (port_tx, port_rx) = oneshot::channel::<u16>();

        let token_clone = token.clone();
        let stream_tx_clone = active_stream_tx.clone();
        let ipc_input_tx_clone = active_ipc_input_tx.clone();
        let server_handle = tokio::spawn(async move {
            run_ipc_server_custom(
                "127.0.0.1:0",
                token_clone,
                stream_tx_clone,
                ipc_input_tx_clone,
                Some(port_tx),
                Duration::from_millis(200),
            )
            .await;
        });

        let port = port_rx.await.expect("Port");
        let addr = format!("127.0.0.1:{}", port);

        // 1. Legitimate client connects and authenticates
        let mut legit = tokio::net::TcpStream::connect(&addr).await.unwrap();
        authenticate_test_stream(&mut legit, &token).await;
        tokio::time::sleep(Duration::from_millis(30)).await;

        let (frame_tx, mut frame_rx) = mpsc::channel::<Vec<u8>>(4);
        {
            let mut lock = active_stream_tx.lock().await;
            *lock = Some(frame_tx);
        }

        // 2. Rogue local client sends wrong token -> must be rejected AND must NOT drop legit client
        let mut bad_token = *token;
        bad_token[0] ^= 0xFF;
        let mut attacker1 = tokio::net::TcpStream::connect(&addr).await.unwrap();
        let mut hs_bad = Vec::with_capacity(IPC_AUTH_PACKET_LEN);
        hs_bad.extend_from_slice(IPC_AUTH_MAGIC);
        hs_bad.extend_from_slice(&bad_token);
        attacker1.write_all(&hs_bad).await.unwrap();
        let mut ack = [0u8; 4];
        assert!(attacker1.read_exact(&mut ack).await.is_err());

        // 3. Rogue local client sends wrong magic -> must be rejected
        let mut attacker2 = tokio::net::TcpStream::connect(&addr).await.unwrap();
        let mut hs_magic = Vec::with_capacity(IPC_AUTH_PACKET_LEN);
        hs_magic.extend_from_slice(b"EVIL");
        hs_magic.extend_from_slice(&token[..]);
        attacker2.write_all(&hs_magic).await.unwrap();
        assert!(attacker2.read_exact(&mut ack).await.is_err());

        // 4. Rogue local client stalls auth -> times out after 200ms without dropping legit client
        let mut attacker3 = tokio::net::TcpStream::connect(&addr).await.unwrap();
        attacker3.write_all(b"FRAU123").await.unwrap();
        assert!(attacker3.read_exact(&mut ack).await.is_err());

        // 5. Verify legitimate client connection is STILL active and can send FRFR frames
        let mut frame = vec![0u8; 29 + 4];
        frame[0..4].copy_from_slice(b"FRFR");
        frame[4..12].copy_from_slice(&1u64.to_be_bytes());
        frame[25..29].copy_from_slice(&4u32.to_be_bytes());
        frame[29..33].copy_from_slice(&[1, 2, 3, 4]);
        legit.write_all(&frame).await.unwrap();
        legit.flush().await.unwrap();

        let received = timeout(Duration::from_secs(1), frame_rx.recv())
            .await
            .expect("Legit frame timeout")
            .expect("Legit channel closed");
        assert_eq!(received, frame);

        server_handle.abort();
    }

    #[tokio::test]
    async fn test_end_to_end_unpaired_peer_rejected_before_streams() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let temp_dir = std::env::temp_dir().join(format!("freeremote_e2e_pair_{nanos}"));
        let id_path = temp_dir.join("host_identity.dpapi");
        let peers_path = temp_dir.join("authorized_peers.dpapi");
        let _ = std::fs::remove_dir_all(&temp_dir);

        let (host_key, _) = identity::load_or_create_host_identity(&id_path).unwrap();
        let expected_host_id = host_key.public();

        let host_endpoint = Endpoint::builder(presets::N0)
            .secret_key(host_key)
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
        let client_id = client_endpoint.id();

        // 1. Unpaired client connects in strict mode -> must be closed before streams open
        let peers_path_clone = peers_path.clone();
        let host_task_reject = {
            let host_ep = host_endpoint.clone();
            tokio::spawn(async move {
                let inc = host_ep.accept().await.unwrap();
                let conn = inc.await.unwrap();
                let decision = pairing::authorize_peer_connection(
                    &peers_path_clone,
                    conn.remote_id(),
                    false,
                    |_| async { false },
                )
                .await
                .unwrap();
                assert_eq!(decision, pairing::PeerAuthDecision::Rejected);
                conn.close(403u32.into(), b"Peer not authorized");
            })
        };

        let conn1 = client_endpoint
            .connect(host_addr.clone(), ALPN)
            .await
            .unwrap();
        assert_eq!(conn1.remote_id(), expected_host_id);
        let bi_res = timeout(Duration::from_secs(2), conn1.accept_bi()).await;
        // Connection must close (Err) without ever opening Stream 3/4/5
        assert!(
            !matches!(bi_res, Ok(Ok(_))),
            "Unauthorized peer must never receive host streams"
        );
        host_task_reject.await.unwrap();

        // 2. Explicitly approve client and verify restart stability + access granted
        {
            let mut store = pairing::PeerAllowlistStore::load_from_path(&peers_path).unwrap();
            store.approve(client_id, "Test Android").unwrap();
        }
        let host_task_allow = {
            let host_ep = host_endpoint.clone();
            let peers_path_inner = peers_path.clone();
            tokio::spawn(async move {
                let inc = host_ep.accept().await.unwrap();
                let conn = inc.await.unwrap();
                let decision = pairing::authorize_peer_connection(
                    &peers_path_inner,
                    conn.remote_id(),
                    false,
                    |_| async { false },
                )
                .await
                .unwrap();
                assert_eq!(decision, pairing::PeerAuthDecision::AlreadyAuthorized);
                let (mut send, _recv) = conn.open_bi().await.unwrap();
                send.write_all(b"AUTHORIZED_OK").await.unwrap();
                send.finish().unwrap();
                let _ = timeout(Duration::from_secs(1), conn.closed()).await;
            })
        };

        let conn2 = client_endpoint.connect(host_addr, ALPN).await.unwrap();
        let (_c_send, mut c_recv) = conn2.accept_bi().await.unwrap();
        let data = c_recv.read_to_end(64).await.unwrap();
        assert_eq!(&data, b"AUTHORIZED_OK");
        conn2.close(0u32.into(), b"done");
        host_task_allow.await.unwrap();

        client_endpoint.close().await;
        host_endpoint.close().await;
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn test_full_pairing_lifecycle_with_persistent_identity_and_revocation() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let temp_dir = std::env::temp_dir().join(format!("freeremote_lifecycle_{nanos}"));
        let id_path = temp_dir.join("host_identity.dpapi");
        let peers_path = temp_dir.join("authorized_peers.dpapi");
        let _ = std::fs::remove_dir_all(&temp_dir);

        // Client with persistent identity simulating Android peer
        let client_ep = Endpoint::builder(presets::N0)
            .alpns(vec![ALPN.to_vec()])
            .bind()
            .await
            .unwrap();
        let client_id = client_ep.id();

        // Step 1: Start Host #1 with persistent identity
        let (host_key_1, outcome_1) = identity::load_or_create_host_identity(&id_path).unwrap();
        assert_eq!(outcome_1, identity::IdentityLoadOutcome::CreatedNew);
        let host_ep_1 = Endpoint::builder(presets::N0)
            .secret_key(host_key_1)
            .alpns(vec![ALPN.to_vec()])
            .bind()
            .await
            .unwrap();
        let host_id_1 = host_ep_1.id();
        let host_addr_1 = host_ep_1.addr();

        // Step 2 & 3: Unknown peer connects -> denied before any stream opens
        let peers_p1 = peers_path.clone();
        let h1_reject = {
            let ep = host_ep_1.clone();
            tokio::spawn(async move {
                let conn = ep.accept().await.unwrap().await.unwrap();
                let dec = pairing::authorize_peer_connection(
                    &peers_p1,
                    conn.remote_id(),
                    false,
                    |_| async { false },
                )
                .await
                .unwrap();
                assert_eq!(dec, pairing::PeerAuthDecision::Rejected);
                conn.close(403u32.into(), b"Peer not authorized");
            })
        };
        let c_conn_1 = client_ep.connect(host_addr_1.clone(), ALPN).await.unwrap();
        assert_eq!(c_conn_1.remote_id(), host_id_1);
        let stream_res = timeout(Duration::from_secs(2), c_conn_1.accept_bi()).await;
        assert!(!matches!(stream_res, Ok(Ok(_))));
        h1_reject.await.unwrap();

        // Step 4 & 5: Approve peer explicitly via interactive callback & verify access
        let peers_p2 = peers_path.clone();
        let h1_approve = {
            let ep = host_ep_1.clone();
            tokio::spawn(async move {
                let conn = ep.accept().await.unwrap().await.unwrap();
                let dec = pairing::authorize_peer_connection(
                    &peers_p2,
                    conn.remote_id(),
                    true,
                    |_| async { true },
                )
                .await
                .unwrap();
                assert_eq!(dec, pairing::PeerAuthDecision::NewlyPaired);
                let (mut s, _r) = conn.open_bi().await.unwrap();
                s.write_all(b"PAIRED_SESSION_1").await.unwrap();
                s.finish().unwrap();
                let _ = timeout(Duration::from_secs(1), conn.closed()).await;
            })
        };
        let c_conn_2 = client_ep.connect(host_addr_1, ALPN).await.unwrap();
        let (_cs2, mut cr2) = c_conn_2.accept_bi().await.unwrap();
        assert_eq!(cr2.read_to_end(64).await.unwrap(), b"PAIRED_SESSION_1");
        c_conn_2.close(0u32.into(), b"ok");
        h1_approve.await.unwrap();
        host_ep_1.close().await;

        // Step 6 & 7: Restart Host #2 from disk -> EndpointId unchanged & peer still authorized
        let (host_key_2, outcome_2) = identity::load_or_create_host_identity(&id_path).unwrap();
        assert_eq!(outcome_2, identity::IdentityLoadOutcome::LoadedExisting);
        let host_ep_2 = Endpoint::builder(presets::N0)
            .secret_key(host_key_2)
            .alpns(vec![ALPN.to_vec()])
            .bind()
            .await
            .unwrap();
        assert_eq!(
            host_ep_2.id(),
            host_id_1,
            "Restarted Host EndpointId must match"
        );
        let host_addr_2 = host_ep_2.addr();

        let peers_p3 = peers_path.clone();
        let h2_allow = {
            let ep = host_ep_2.clone();
            tokio::spawn(async move {
                let conn = ep.accept().await.unwrap().await.unwrap();
                let dec = pairing::authorize_peer_connection(
                    &peers_p3,
                    conn.remote_id(),
                    false,
                    |_| async { false },
                )
                .await
                .unwrap();
                assert_eq!(dec, pairing::PeerAuthDecision::AlreadyAuthorized);
                let (mut s, _r) = conn.open_bi().await.unwrap();
                s.write_all(b"RESTART_PERSISTED_OK").await.unwrap();
                s.finish().unwrap();
                let _ = timeout(Duration::from_secs(1), conn.closed()).await;
            })
        };
        let c_conn_3 = client_ep.connect(host_addr_2.clone(), ALPN).await.unwrap();
        assert_eq!(c_conn_3.remote_id(), host_id_1);
        let (_cs3, mut cr3) = c_conn_3.accept_bi().await.unwrap();
        assert_eq!(cr3.read_to_end(64).await.unwrap(), b"RESTART_PERSISTED_OK");
        c_conn_3.close(0u32.into(), b"ok");
        h2_allow.await.unwrap();

        // Step 8 & 9: Revoke peer -> next connection denied before streams open
        {
            let mut store = pairing::PeerAllowlistStore::load_from_path(&peers_path).unwrap();
            assert!(store.revoke(&client_id).unwrap());
        }
        let peers_p4 = peers_path.clone();
        let h2_revoked = {
            let ep = host_ep_2.clone();
            tokio::spawn(async move {
                let conn = ep.accept().await.unwrap().await.unwrap();
                let dec = pairing::authorize_peer_connection(
                    &peers_p4,
                    conn.remote_id(),
                    false,
                    |_| async { false },
                )
                .await
                .unwrap();
                assert_eq!(dec, pairing::PeerAuthDecision::Rejected);
                conn.close(403u32.into(), b"Peer revoked");
            })
        };
        let c_conn_4 = client_ep.connect(host_addr_2, ALPN).await.unwrap();
        let revoked_res = timeout(Duration::from_secs(2), c_conn_4.accept_bi()).await;
        assert!(!matches!(revoked_res, Ok(Ok(_))));
        h2_revoked.await.unwrap();

        client_ep.close().await;
        host_ep_2.close().await;
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn test_ipc_capture_competing_authenticated_clients_clean_handoff() {
        let token = Arc::new(generate_secure_token().unwrap());
        let active_stream_tx = Arc::new(Mutex::new(None));
        let active_ipc_input_tx = Arc::new(Mutex::new(None));
        let (port_tx, port_rx) = oneshot::channel::<u16>();

        let token_clone = token.clone();
        let stream_tx_clone = active_stream_tx.clone();
        let ipc_input_tx_clone = active_ipc_input_tx.clone();
        let server_handle = tokio::spawn(async move {
            run_ipc_server_on(
                "127.0.0.1:0",
                token_clone,
                stream_tx_clone,
                ipc_input_tx_clone,
                Some(port_tx),
            )
            .await;
        });

        let port = port_rx.await.unwrap();
        let addr = format!("127.0.0.1:{}", port);

        // Client 1 authenticates
        let mut client1 = tokio::net::TcpStream::connect(&addr).await.unwrap();
        authenticate_test_stream(&mut client1, &token).await;
        tokio::time::sleep(Duration::from_millis(30)).await;

        // Client 2 authenticates with valid token -> must cleanly replace Client 1
        let mut client2 = tokio::net::TcpStream::connect(&addr).await.unwrap();
        authenticate_test_stream(&mut client2, &token).await;
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Client 1's read half must see EOF because server aborted its writer/reader
        let mut eof_buf = [0u8; 4];
        let c1_read = timeout(Duration::from_secs(1), client1.read(&mut eof_buf)).await;
        assert!(matches!(c1_read, Ok(Ok(0)) | Ok(Err(_))));

        // Client 2 receives new FRIN input packets cleanly
        let frin = build_test_packet(1, 1000, 3, &[1, 3]);
        {
            let lock = active_ipc_input_tx.lock().await;
            lock.as_ref().unwrap().send(frin.clone()).await.unwrap();
        }
        let mut c2_buf = vec![0u8; frin.len()];
        client2.read_exact(&mut c2_buf).await.unwrap();
        assert_eq!(c2_buf, frin);

        server_handle.abort();
    }

    #[tokio::test]
    async fn test_end_to_end_iroh_stream6_pipeline() {
        let host_ep = Endpoint::builder(presets::N0)
            .alpns(vec![ALPN.to_vec()])
            .bind()
            .await
            .unwrap();
        let client_ep = Endpoint::builder(presets::N0)
            .alpns(vec![ALPN.to_vec()])
            .bind()
            .await
            .unwrap();

        let host_addr = host_ep.addr();
        let client_id = client_ep.id();
        let token = Arc::new([0x33u8; 32]);
        let bridge = stream6::IpcDeskPilotBridge::new();

        let (port_tx, port_rx) = oneshot::channel::<u16>();
        let ipc_bridge = bridge.clone();
        let ipc_token = token.clone();
        let ipc_srv = tokio::spawn(async move {
            stream6::run_deskpilot_ipc_server_on(
                "127.0.0.1:0",
                ipc_token,
                ipc_bridge,
                Some(port_tx),
            )
            .await;
        });
        let ipc_port = port_rx.await.unwrap();

        // Mock Windows DeskPilot execution endpoint authenticating over loopback IPC
        let tok_win = token.clone();
        let win_task = tokio::spawn(async move {
            let mut sock = tokio::net::TcpStream::connect(("127.0.0.1", ipc_port))
                .await
                .unwrap();
            authenticate_test_stream(&mut sock, &tok_win).await;

            let mut hdr = [0u8; stream6::DPCR_HEADER_SIZE];
            sock.read_exact(&mut hdr).await.unwrap();
            let parsed = stream6::parse_dpcr_header(&hdr).unwrap();
            assert_eq!(parsed.msg_type, stream6::MSG_COMMAND_REQUEST);
            let mut body = vec![0u8; parsed.payload_len as usize];
            sock.read_exact(&mut body).await.unwrap();

            let ack = stream6::build_dpcr_packet(
                stream6::MSG_COMMAND_RESULT,
                parsed.sequence,
                parsed.session_tag,
                r#"{"commandId":"cmd-1","status":"SUCCEEDED","stateVersion":2}"#,
            )
            .unwrap();
            sock.write_all(&ack).await.unwrap();
            sock.flush().await.unwrap();
        });

        let dp_bridge_host = bridge.clone();
        let host_task = tokio::spawn(async move {
            let incoming = host_ep.accept().await.unwrap();
            let host_conn = incoming.await.unwrap();
            let active_s3 = Arc::new(Mutex::new(None));
            let active_s4 = Arc::new(Mutex::new(None));
            let active_s5 = Arc::new(Mutex::new(None));
            let file_bridge = Arc::new(IpcFileBridge::new(active_s5.clone()));
            let _ = handle_host_session_with_stream6(
                &host_conn,
                client_id,
                active_s3,
                active_s4,
                active_s5,
                file_bridge,
                Some(dp_bridge_host),
            )
            .await;
        });

        let client_conn = client_ep.connect(host_addr, ALPN).await.unwrap();
        let (mut c_s1_send, mut c_s1_recv) = client_conn.open_bi().await.unwrap();
        c_s1_send
            .write_all(b"FreeRemote::ClientPing: s6")
            .await
            .unwrap();
        c_s1_send.finish().unwrap();
        let _ = c_s1_recv.read_to_end(4096).await.unwrap();

        let (mut c_s2_send, mut c_s2_recv) = client_conn.accept_bi().await.unwrap();
        let _ = c_s2_recv.read_to_end(4096).await.unwrap();
        c_s2_send
            .write_all(b"FreeRemote::ClientAck: s6")
            .await
            .unwrap();
        c_s2_send.finish().unwrap();

        // Accept streams 3, 4, 5, 6 and verify beacons
        let mut s6_streams = None;
        for _ in 0..4 {
            let (s, mut r) = client_conn.accept_bi().await.unwrap();
            let mut b = [0u8; 16];
            r.read_exact(&mut b).await.unwrap();
            if &b == stream6::STREAM6_BEACON {
                s6_streams = Some((s, r));
            }
        }
        let (mut s6_send, mut s6_recv) = s6_streams.expect("Stream 6 not opened by host");

        let req = stream6::build_dpcr_packet(
            stream6::MSG_COMMAND_REQUEST,
            1,
            0,
            r#"{"taskId":"t1","commandId":"cmd-1","op":"fs.list"}"#,
        )
        .unwrap();
        s6_send.write_all(&req).await.unwrap();
        s6_send.flush().await.unwrap();

        let mut res_hdr = [0u8; stream6::DPCR_HEADER_SIZE];
        timeout(Duration::from_secs(5), s6_recv.read_exact(&mut res_hdr))
            .await
            .unwrap()
            .unwrap();
        let res_parsed = stream6::parse_dpcr_header(&res_hdr).unwrap();
        assert_eq!(res_parsed.msg_type, stream6::MSG_COMMAND_RESULT);
        let mut res_body = vec![0u8; res_parsed.payload_len as usize];
        s6_recv.read_exact(&mut res_body).await.unwrap();
        assert!(String::from_utf8(res_body).unwrap().contains("SUCCEEDED"));

        client_conn.close(0u32.into(), b"done");
        let _ = win_task.await;
        let _ = host_task.await;
        ipc_srv.abort();
    }
}
