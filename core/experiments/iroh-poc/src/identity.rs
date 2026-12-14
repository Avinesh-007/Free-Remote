//! Persistent Windows host Ed25519 identity backed by OS CSPRNG + Windows DPAPI + user ACLs.

use crate::win_security::{
    dpapi_protect, dpapi_unprotect, get_app_data_dir, read_private_file, write_private_file,
    zeroize_bytes,
};
use iroh::SecretKey;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const IDENTITY_MAGIC: &[u8; 4] = b"FRID";
const IDENTITY_VERSION: u8 = 1;
const IDENTITY_PLAINTEXT_LEN: usize = 4 + 1 + 32;
const IDENTITY_ENTROPY: &[u8] = b"FreeRemote.HostIdentity.v1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityLoadOutcome {
    LoadedExisting,
    CreatedNew,
    RecoveredFromCorruption {
        quarantine_path: Option<PathBuf>,
        reason: String,
    },
}

/// Resolves canonical path: `%LOCALAPPDATA%\FreeRemote\host_identity.dpapi`
pub fn get_host_identity_path() -> PathBuf {
    get_app_data_dir().join("host_identity.dpapi")
}

fn encode_identity_plaintext(seed: &[u8; 32]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(IDENTITY_PLAINTEXT_LEN);
    buf.extend_from_slice(IDENTITY_MAGIC);
    buf.push(IDENTITY_VERSION);
    buf.extend_from_slice(seed);
    buf
}

fn decode_identity_plaintext(plaintext: &[u8]) -> Result<[u8; 32], String> {
    if plaintext.len() != IDENTITY_PLAINTEXT_LEN {
        return Err(format!(
            "Invalid identity blob length {} (expected {})",
            plaintext.len(),
            IDENTITY_PLAINTEXT_LEN
        ));
    }
    if &plaintext[0..4] != IDENTITY_MAGIC {
        return Err("Invalid identity magic header".to_string());
    }
    if plaintext[4] != IDENTITY_VERSION {
        return Err(format!("Unsupported identity version {}", plaintext[4]));
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&plaintext[5..37]);
    Ok(seed)
}

fn save_new_identity(path: &Path) -> Result<SecretKey, String> {
    let mut seed = crate::generate_secure_token()?;
    let mut plaintext = encode_identity_plaintext(&seed);
    let protected_res = dpapi_protect(&plaintext, IDENTITY_ENTROPY);
    zeroize_bytes(&mut plaintext);

    let key = SecretKey::from_bytes(&seed);
    zeroize_bytes(&mut seed);

    let protected = protected_res?;
    write_private_file(path, &protected)?;
    Ok(key)
}

fn quarantine_corrupted_file(path: &Path) -> Option<PathBuf> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "host_identity.dpapi".to_string());
    let quarantine = path.with_file_name(format!("{file_name}.corrupt.{ts}"));
    match std::fs::rename(path, &quarantine) {
        Ok(()) => Some(quarantine),
        Err(_) => {
            let _ = std::fs::remove_file(path);
            None
        }
    }
}

/// Loads the persistent host `SecretKey` from `path`, creates one if absent,
/// or safely recovers by quarantining a corrupted blob and generating a new key.
/// Security failures (symlink/reparse/ownership mismatch) fail closed with `Err`.
pub fn load_or_create_host_identity(
    path: &Path,
) -> Result<(SecretKey, IdentityLoadOutcome), String> {
    let existing = read_private_file(path)?;
    let Some(ciphertext) = existing else {
        let key = save_new_identity(path)?;
        return Ok((key, IdentityLoadOutcome::CreatedNew));
    };

    match dpapi_unprotect(&ciphertext, IDENTITY_ENTROPY).and_then(|mut plain| {
        let decoded = decode_identity_plaintext(&plain);
        zeroize_bytes(&mut plain);
        decoded
    }) {
        Ok(mut seed) => {
            let key = SecretKey::from_bytes(&seed);
            zeroize_bytes(&mut seed);
            Ok((key, IdentityLoadOutcome::LoadedExisting))
        }
        Err(reason) => {
            let quarantine_path = quarantine_corrupted_file(path);
            let key = save_new_identity(path)?;
            Ok((
                key,
                IdentityLoadOutcome::RecoveredFromCorruption {
                    quarantine_path,
                    reason,
                },
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_identity_path(name: &str) -> (PathBuf, PathBuf) {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("freeremote_id_test_{name}_{nanos}"));
        let path = dir.join("host_identity.dpapi");
        (dir, path)
    }

    #[test]
    fn test_persistent_identity_roundtrip_across_restarts() {
        let (dir, path) = temp_identity_path("persist");
        let _ = std::fs::remove_dir_all(&dir);

        let (k1, outcome1) = load_or_create_host_identity(&path).expect("create identity");
        assert_eq!(outcome1, IdentityLoadOutcome::CreatedNew);

        // On Windows, raw file bytes must be DPAPI-encrypted (not plaintext FRID header)
        let stored_bytes = std::fs::read(&path).expect("read identity file");
        assert!(!stored_bytes.is_empty());
        #[cfg(windows)]
        assert_ne!(&stored_bytes[0..4], IDENTITY_MAGIC);

        let (k2, outcome2) = load_or_create_host_identity(&path).expect("reload identity");
        assert_eq!(outcome2, IdentityLoadOutcome::LoadedExisting);
        assert_eq!(
            k1.public(),
            k2.public(),
            "EndpointId must stay stable across restarts"
        );
        assert_eq!(format!("{k1:?}"), "SecretKey(..)");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_corrupted_identity_recovery_and_stability() {
        let (dir, path) = temp_identity_path("corrupt");
        let _ = std::fs::remove_dir_all(&dir);

        let (k1, _) = load_or_create_host_identity(&path).expect("create identity");

        // Corrupt the stored identity file
        write_private_file(&path, b"corrupted_garbage_bytes_1234").expect("write corrupt bytes");

        let (k2, outcome) =
            load_or_create_host_identity(&path).expect("recover from corrupted key");
        match outcome {
            IdentityLoadOutcome::RecoveredFromCorruption {
                quarantine_path, ..
            } => {
                if let Some(qp) = quarantine_path {
                    assert!(qp.exists(), "Quarantined file should exist");
                }
            }
            other => panic!("Expected RecoveredFromCorruption, got {other:?}"),
        }

        assert_ne!(
            k1.public(),
            k2.public(),
            "Recovered identity must rotate away from corrupt file"
        );

        // Next restart must load the newly recovered identity stably
        let (k3, outcome3) =
            load_or_create_host_identity(&path).expect("reload recovered identity");
        assert_eq!(outcome3, IdentityLoadOutcome::LoadedExisting);
        assert_eq!(k2.public(), k3.public());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_invalid_plaintext_envelope_rejected() {
        assert!(decode_identity_plaintext(b"short").is_err());
        let mut bad_magic = vec![0u8; IDENTITY_PLAINTEXT_LEN];
        bad_magic[0..4].copy_from_slice(b"XXXX");
        bad_magic[4] = IDENTITY_VERSION;
        assert!(decode_identity_plaintext(&bad_magic).is_err());

        let mut bad_ver = vec![0u8; IDENTITY_PLAINTEXT_LEN];
        bad_ver[0..4].copy_from_slice(IDENTITY_MAGIC);
        bad_ver[4] = 99;
        assert!(decode_identity_plaintext(&bad_ver).is_err());
    }
}
