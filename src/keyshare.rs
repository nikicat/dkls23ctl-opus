use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};
use sl_dkls23::keygen::Keyshare;

const FORMAT_VERSION: u8 = 1;

/// On-disk representation of a per-peer key share.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredKeyshare {
    pub version: u8,
    pub key_id: String,
    pub peer_id: String,
    pub threshold: u8,
    pub parties: u8,
    pub party_id: u8,
    /// Compressed SEC1 hex-encoded public key.
    pub pubkey_hex: String,
    /// dkls23 Keyshare bytes when threshold >= 2.
    pub keyshare_b64: Option<String>,
    /// Plain ECDSA secret scalar when threshold == 1 (singleton).
    pub singleton_secret_hex: Option<String>,
    /// BIP32 root chain code (32 bytes hex).
    pub chain_code_hex: String,
    /// Sorted peer ids that participated. Defines the party-id assignment.
    pub party_order: Vec<String>,
}

impl StoredKeyshare {
    pub fn is_singleton(&self) -> bool {
        self.threshold == 1
    }

    pub fn into_keyshare(&self) -> Result<Keyshare> {
        let b64 = self
            .keyshare_b64
            .as_ref()
            .ok_or_else(|| anyhow!("key share is singleton, not a dkls23 share"))?;
        let bytes = B64.decode(b64).context("decode keyshare base64")?;
        Keyshare::from_vec(bytes).map_err(|_| anyhow!("invalid dkls23 keyshare bytes"))
    }

    pub fn from_keyshare(
        share: &Keyshare,
        key_id: String,
        peer_id: String,
        party_order: Vec<String>,
    ) -> Self {
        use k256::elliptic_curve::group::GroupEncoding;
        let pk = share.public_key();
        Self {
            version: FORMAT_VERSION,
            key_id,
            peer_id,
            threshold: share.threshold,
            parties: share.total_parties,
            party_id: share.party_id,
            pubkey_hex: hex::encode(pk.to_bytes()),
            keyshare_b64: Some(B64.encode(share.as_slice())),
            singleton_secret_hex: None,
            chain_code_hex: hex::encode(share.root_chain_code()),
            party_order,
        }
    }

    pub fn singleton(
        key_id: String,
        peer_id: String,
        secret: k256::Scalar,
        chain_code: [u8; 32],
    ) -> Self {
        use k256::elliptic_curve::group::GroupEncoding;
        let pk = k256::ProjectivePoint::GENERATOR * secret;
        Self {
            version: FORMAT_VERSION,
            key_id: key_id.clone(),
            peer_id: peer_id.clone(),
            threshold: 1,
            parties: 1,
            party_id: 0,
            pubkey_hex: hex::encode(pk.to_bytes()),
            keyshare_b64: None,
            singleton_secret_hex: Some(hex::encode(secret.to_bytes())),
            chain_code_hex: hex::encode(chain_code),
            party_order: vec![peer_id],
        }
    }

    pub fn singleton_secret(&self) -> Result<k256::Scalar> {
        use k256::elliptic_curve::PrimeField;
        let hex_s = self
            .singleton_secret_hex
            .as_ref()
            .ok_or_else(|| anyhow!("not a singleton key"))?;
        let bytes = hex::decode(hex_s).context("decode singleton secret hex")?;
        let arr: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("singleton secret must be 32 bytes"))?;
        Option::<k256::Scalar>::from(k256::Scalar::from_repr(arr.into()))
            .ok_or_else(|| anyhow!("singleton secret not in field"))
    }

    pub fn chain_code(&self) -> Result<[u8; 32]> {
        let bytes = hex::decode(&self.chain_code_hex).context("decode chain code hex")?;
        bytes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("chain code must be 32 bytes"))
    }
}

pub fn secrets_dir() -> PathBuf {
    PathBuf::from("./.secrets")
}

pub fn key_dir(key_id: &str) -> PathBuf {
    secrets_dir().join(key_id)
}

pub fn share_path(key_id: &str, peer_id: &str) -> PathBuf {
    key_dir(key_id).join(format!("{peer_id}.json"))
}

pub fn save(share: &StoredKeyshare) -> Result<PathBuf> {
    let dir = key_dir(&share.key_id);
    std::fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
    let path = share_path(&share.key_id, &share.peer_id);
    let json = serde_json::to_vec_pretty(share).context("serialize key share")?;
    std::fs::write(&path, json).with_context(|| format!("write {}", path.display()))?;
    Ok(path)
}

pub fn load(key_id: &str, peer_id: &str) -> Result<StoredKeyshare> {
    let path = share_path(key_id, peer_id);
    load_path(&path)
}

pub fn load_path(path: &Path) -> Result<StoredKeyshare> {
    let bytes = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
    let share: StoredKeyshare =
        serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
    Ok(share)
}

/// Find any existing share for the given key id, regardless of peer id.
pub fn load_any(key_id: &str) -> Result<StoredKeyshare> {
    let dir = key_dir(key_id);
    let entries = std::fs::read_dir(&dir)
        .with_context(|| format!("no key shares for key_id={} (dir {})", key_id, dir.display()))?;
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("json") {
            return load_path(&path);
        }
    }
    Err(anyhow!("no key share files found in {}", dir.display()))
}
