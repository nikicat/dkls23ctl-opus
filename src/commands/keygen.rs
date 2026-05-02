use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};
use sl_dkls23::keygen;
use sl_dkls23::setup::keygen::SetupMessage as KeygenSetup;
use sl_dkls23::setup::{NoSigningKey, NoVerifyingKey};
use sl_mpc_mate::message::InstanceId;

use crate::cli::KeygenArgs;
use crate::discovery::Discovery;
use crate::keyshare::{self, StoredKeyshare};
use crate::singleton;
use crate::transport;

/// Build a deterministic 32-byte instance id from key_id and a tag.
/// All peers derive the same id so dkls23 message ids align across peers.
fn instance_id_for(key_id: &str, tag: &str) -> InstanceId {
    let mut h = Sha256::new();
    h.update(b"dkls23ctl-instance-id|");
    h.update(tag.as_bytes());
    h.update(b"|");
    h.update(key_id.as_bytes());
    let bytes: [u8; 32] = h.finalize().into();
    InstanceId::new(bytes)
}

pub async fn run(args: KeygenArgs) -> Result<()> {
    let t = args.threshold;
    let n = args.parties.unwrap_or(t);
    if n < t {
        return Err(anyhow!("-n ({n}) must be >= -t ({t})"));
    }
    if t == 0 {
        return Err(anyhow!("threshold must be >= 1"));
    }

    if t == 1 && n == 1 {
        return run_singleton(&args).await;
    }
    if t < 2 {
        return Err(anyhow!(
            "non-singleton keygen requires t >= 2 (dkls23 limitation)"
        ));
    }

    run_threshold(args, t, n).await
}

async fn run_singleton(args: &KeygenArgs) -> Result<()> {
    let mut rng = ChaCha20Rng::from_entropy();
    let secret = singleton::random_secret(&mut rng);
    let mut chain_code = [0u8; 32];
    rand::Rng::fill(&mut rng, &mut chain_code);

    let stored = StoredKeyshare::singleton(
        args.key_id.clone(),
        args.peer_id.clone(),
        secret,
        chain_code,
    );
    let path = keyshare::save(&stored)?;
    println!("PUBKEY {}", stored.pubkey_hex);
    println!("SHARE {}", path.display());
    Ok(())
}

async fn run_threshold(args: KeygenArgs, t: u8, n: u8) -> Result<()> {
    tracing::info!(t = t, n = n, key_id = %args.key_id, peer_id = %args.peer_id, "starting keygen");

    let discovery = Discovery::start(&args.key_id).await?;
    tracing::info!(node_id = %discovery.endpoint().id().fmt_short(), "iroh endpoint bound");

    let transport = transport::rendezvous(
        &discovery,
        &args.key_id,
        &args.peer_id,
        n as usize,
        Duration::from_secs(2),
    )
    .await?;

    let order = transport.party_ordering();
    if order.len() != n as usize {
        return Err(anyhow!(
            "expected {} parties at start of keygen, got {}: {:?}",
            n,
            order.len(),
            order
        ));
    }

    let our_idx = order
        .iter()
        .position(|p| p == &args.peer_id)
        .ok_or_else(|| anyhow!("our peer_id missing from party ordering"))?;

    let vk: Vec<NoVerifyingKey> = order
        .iter()
        .enumerate()
        .map(|(i, _)| NoVerifyingKey::new(i))
        .collect();

    let setup = KeygenSetup::new(
        instance_id_for(&args.key_id, "keygen"),
        NoSigningKey,
        our_idx,
        vk,
        &vec![0u8; n as usize],
        t as usize,
    )
    .with_ttl(Duration::from_secs(120));

    let mut rng = ChaCha20Rng::from_entropy();
    let seed: [u8; 32] = rand::Rng::gen(&mut rng);

    tracing::info!(party_idx = our_idx, "running dkls23 DKG");

    let relay = transport.relay();
    let share = keygen::run(setup, seed, relay)
        .await
        .map_err(|e| anyhow!("dkls23 keygen failed: {e:?}"))?;

    let stored = StoredKeyshare::from_keyshare(
        &share,
        args.key_id.clone(),
        args.peer_id.clone(),
        order.clone(),
    );
    let path = keyshare::save(&stored)
        .with_context(|| format!("save share for {}", args.peer_id))?;

    println!("PUBKEY {}", stored.pubkey_hex);
    println!("SHARE {}", path.display());

    transport.shutdown().await;
    discovery.shutdown().await;
    Ok(())
}
