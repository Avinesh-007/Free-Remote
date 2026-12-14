//! Persistent DPAPI-protected allowlist and explicit Windows owner pairing control.

use crate::win_security::{
    dpapi_protect, dpapi_unprotect, get_app_data_dir, read_private_file, write_private_file,
    zeroize_bytes,
};
use iroh::EndpointId;
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

const PEER_STORE_VERSION: u32 = 1;
const PEER_STORE_ENTROPY: &[u8] = b"FreeRemote.AuthorizedPeers.v1";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthorizedPeer {
    pub endpoint_id: String,
    pub label: String,
    pub approved_at_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AuthorizedPeersData {
    version: u32,
    peers: Vec<AuthorizedPeer>,
}

impl Default for AuthorizedPeersData {
    fn default() -> Self {
        Self {
            version: PEER_STORE_VERSION,
            peers: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerAuthDecision {
    AlreadyAuthorized,
    NewlyPaired,
    Rejected,
}

/// Resolves canonical path: `%LOCALAPPDATA%\FreeRemote\authorized_peers.dpapi`
pub fn get_authorized_peers_path() -> PathBuf {
    get_app_data_dir().join("authorized_peers.dpapi")
}

pub struct PeerAllowlistStore {
    path: PathBuf,
    data: AuthorizedPeersData,
}

impl PeerAllowlistStore {
    /// Loads allowlist from DPAPI-protected storage. Missing file yields an empty deny-all list.
    /// Corrupted or unreadable files fail closed with `Err`.
    pub fn load_from_path(path: impl AsRef<Path>) -> Result<Self, String> {
        let path_buf = path.as_ref().to_path_buf();
        let existing = read_private_file(&path_buf)?;
        let Some(ciphertext) = existing else {
            return Ok(Self {
                path: path_buf,
                data: AuthorizedPeersData::default(),
            });
        };

        let mut plain = dpapi_unprotect(&ciphertext, PEER_STORE_ENTROPY)?;
        let parsed: Result<AuthorizedPeersData, String> = serde_json::from_slice(&plain)
            .map_err(|e| format!("Failed to parse authorized peers store: {e}"));
        zeroize_bytes(&mut plain);

        let data = parsed?;
        if data.version != PEER_STORE_VERSION {
            return Err(format!(
                "Unsupported authorized peers version: {}",
                data.version
            ));
        }

        // Validate every stored EndpointId so corrupted entries fail closed
        for peer in &data.peers {
            EndpointId::from_str(&peer.endpoint_id)
                .map_err(|e| format!("Invalid stored EndpointId '{}': {e}", peer.endpoint_id))?;
        }

        Ok(Self {
            path: path_buf,
            data,
        })
    }

    pub fn save(&self) -> Result<(), String> {
        let mut json = serde_json::to_vec_pretty(&self.data)
            .map_err(|e| format!("Failed to serialize authorized peers: {e}"))?;
        let protected_res = dpapi_protect(&json, PEER_STORE_ENTROPY);
        zeroize_bytes(&mut json);
        let protected = protected_res?;
        write_private_file(&self.path, &protected)
    }

    pub fn is_authorized(&self, peer_id: &EndpointId) -> bool {
        let target = peer_id.to_string();
        self.data.peers.iter().any(|p| p.endpoint_id == target)
    }

    pub fn approve(&mut self, peer_id: EndpointId, label: impl Into<String>) -> Result<(), String> {
        let target = peer_id.to_string();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let clean_label = label.into().trim().to_string();
        let final_label = if clean_label.is_empty() {
            "Paired Android Device".to_string()
        } else {
            clean_label
        };

        if let Some(existing) = self.data.peers.iter_mut().find(|p| p.endpoint_id == target) {
            existing.label = final_label;
            existing.approved_at_unix = now;
        } else {
            self.data.peers.push(AuthorizedPeer {
                endpoint_id: target,
                label: final_label,
                approved_at_unix: now,
            });
        }
        self.save()
    }

    pub fn revoke(&mut self, peer_id: &EndpointId) -> Result<bool, String> {
        let target = peer_id.to_string();
        let before = self.data.peers.len();
        self.data.peers.retain(|p| p.endpoint_id != target);
        let removed = self.data.peers.len() != before;
        if removed {
            self.save()?;
        }
        Ok(removed)
    }

    pub fn list(&self) -> &[AuthorizedPeer] {
        &self.data.peers
    }
}

/// Evaluates whether an incoming TLS-authenticated `peer_id` is authorized to open streams.
/// Never auto-trusts unknown peers; requires either pre-existing entry or explicit `approval_fn` -> `true`.
pub async fn authorize_peer_connection<F, Fut>(
    store_path: &Path,
    peer_id: EndpointId,
    allow_interactive_pairing: bool,
    approval_fn: F,
) -> Result<PeerAuthDecision, String>
where
    F: FnOnce(EndpointId) -> Fut,
    Fut: Future<Output = bool>,
{
    let mut store = PeerAllowlistStore::load_from_path(store_path)?;
    if store.is_authorized(&peer_id) {
        return Ok(PeerAuthDecision::AlreadyAuthorized);
    }

    if !allow_interactive_pairing {
        return Ok(PeerAuthDecision::Rejected);
    }

    if approval_fn(peer_id).await {
        store.approve(peer_id, "Paired Device")?;
        Ok(PeerAuthDecision::NewlyPaired)
    } else {
        Ok(PeerAuthDecision::Rejected)
    }
}

fn shared_stdin_line_rx(
) -> &'static tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<String>> {
    static STDIN_RX: std::sync::OnceLock<
        tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<String>>,
    > = std::sync::OnceLock::new();
    STDIN_RX.get_or_init(|| {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        std::thread::Builder::new()
            .name("freeremote-pairing-stdin".to_string())
            .spawn(move || {
                let stdin = std::io::stdin();
                loop {
                    let mut line = String::new();
                    match stdin.read_line(&mut line) {
                        Ok(0) => break, // EOF
                        Ok(_) => {
                            if tx.send(line).is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            })
            .ok();
        tokio::sync::Mutex::new(rx)
    })
}

/// Interactive terminal prompt with timeout for first-time Windows owner pairing approval.
pub async fn prompt_owner_pairing_approval(
    peer_id: EndpointId,
    timeout_duration: std::time::Duration,
) -> bool {
    use std::io::Write;
    let mut rx = shared_stdin_line_rx().lock().await;
    // Drain any stray keystrokes pressed before the pairing prompt was shown
    while rx.try_recv().is_ok() {}

    println!("------------------------------------------------------------");
    println!("[HOST:PAIRING] Unpaired device requesting connection:");
    println!("  Client EndpointId: {peer_id}");
    print!(
        "  Approve pairing and save to allowlist? [y/N] ({}s timeout): ",
        timeout_duration.as_secs()
    );
    let _ = std::io::stdout().flush();

    match tokio::time::timeout(timeout_duration, rx.recv()).await {
        Ok(Some(input)) => {
            let normalized = input.trim().to_ascii_lowercase();
            normalized == "y" || normalized == "yes"
        }
        _ => {
            println!("\n[HOST:PAIRING] Pairing declined or timed out.");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::SecretKey;

    fn temp_store_path(name: &str) -> (PathBuf, PathBuf) {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("freeremote_peers_test_{name}_{nanos}"));
        let path = dir.join("authorized_peers.dpapi");
        (dir, path)
    }

    #[tokio::test]
    async fn test_unknown_peer_rejected_without_approval_and_strict_mode() {
        let (dir, path) = temp_store_path("reject");
        let _ = std::fs::remove_dir_all(&dir);
        let unknown_peer = SecretKey::generate().public();

        // Strict mode never prompts or accepts unknown peers
        let d1 = authorize_peer_connection(&path, unknown_peer, false, |_| async { true })
            .await
            .unwrap();
        assert_eq!(d1, PeerAuthDecision::Rejected);

        // Declined owner prompt rejects and does not persist
        let d2 = authorize_peer_connection(&path, unknown_peer, true, |_| async { false })
            .await
            .unwrap();
        assert_eq!(d2, PeerAuthDecision::Rejected);

        let store = PeerAllowlistStore::load_from_path(&path).unwrap();
        assert!(!store.is_authorized(&unknown_peer));
        assert!(store.list().is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_explicit_approval_persists_and_revocation_blocks() {
        let (dir, path) = temp_store_path("approve_revoke");
        let _ = std::fs::remove_dir_all(&dir);
        let peer_id = SecretKey::generate().public();

        // First connection approved explicitly
        let d1 = authorize_peer_connection(&path, peer_id, true, |_| async { true })
            .await
            .unwrap();
        assert_eq!(d1, PeerAuthDecision::NewlyPaired);

        // Subsequent restart / strict mode succeeds automatically
        let d2 = authorize_peer_connection(&path, peer_id, false, |_| async { false })
            .await
            .unwrap();
        assert_eq!(d2, PeerAuthDecision::AlreadyAuthorized);

        // Revoke device
        let mut store = PeerAllowlistStore::load_from_path(&path).unwrap();
        assert!(store.revoke(&peer_id).unwrap());
        assert!(!store.is_authorized(&peer_id));

        // Revoked device must be rejected under strict mode
        let d3 = authorize_peer_connection(&path, peer_id, false, |_| async { false })
            .await
            .unwrap();
        assert_eq!(d3, PeerAuthDecision::Rejected);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_corrupted_peer_store_fails_closed() {
        let (dir, path) = temp_store_path("corrupt");
        let _ = std::fs::remove_dir_all(&dir);
        write_private_file(&path, b"tampered_or_corrupt_data").unwrap();

        let res = PeerAllowlistStore::load_from_path(&path);
        assert!(res.is_err(), "Corrupted allowlist must fail closed");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
