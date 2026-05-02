use anyhow::{anyhow, Context, Result};
use k256::ecdsa::signature::hazmat::PrehashVerifier;
use k256::ecdsa::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::cli::VerifyArgs;
use crate::keyshare;

pub fn run(args: VerifyArgs) -> Result<()> {
    let share = keyshare::load_any(&args.key_id)?;
    let pubkey_bytes = hex::decode(&share.pubkey_hex).context("decode stored pubkey")?;
    let vk = VerifyingKey::from_sec1_bytes(&pubkey_bytes).context("parse stored pubkey")?;

    let sig_bytes = hex::decode(&args.signature).context("decode signature hex")?;
    if sig_bytes.len() != 64 {
        return Err(anyhow!(
            "signature must be 64 bytes (r || s), got {}",
            sig_bytes.len()
        ));
    }
    let sig = Signature::from_slice(&sig_bytes).context("parse signature")?;

    let mut hasher = Sha256::new();
    hasher.update(args.msg.as_bytes());
    let digest = hasher.finalize();

    vk.verify_prehash(&digest, &sig)
        .map_err(|e| anyhow!("verification failed: {e}"))?;
    println!("OK");
    Ok(())
}
