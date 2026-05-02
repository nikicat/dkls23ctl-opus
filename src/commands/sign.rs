use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Result};
use std::str::FromStr;

use derivation_path::DerivationPath;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};
use sl_dkls23::setup::sign::SetupMessage as SignSetup;
use sl_dkls23::setup::{NoSigningKey, NoVerifyingKey};
use sl_dkls23::sign;
use sl_mpc_mate::message::InstanceId;

use crate::cli::SignArgs;
use crate::discovery::Discovery;
use crate::keyshare;
use crate::singleton;
use crate::transport;

fn instance_id_for(key_id: &str, msg: &str) -> InstanceId {
    // Tie the instance id to (key_id, msg) so concurrent sign sessions for
    // different messages don't collide on the wire, but all peers signing the
    // same message agree on the id.
    let mut h = Sha256::new();
    h.update(b"dkls23ctl-instance-id|sign|");
    h.update(key_id.as_bytes());
    h.update(b"|");
    h.update(msg.as_bytes());
    let bytes: [u8; 32] = h.finalize().into();
    InstanceId::new(bytes)
}

pub async fn run(args: SignArgs) -> Result<()> {
    let stored = keyshare::load(&args.key_id, &args.peer_id)?;
    let digest_arr = sha256_array(args.msg.as_bytes());

    if stored.is_singleton() {
        return run_singleton(stored, digest_arr);
    }
    run_threshold(args, stored, digest_arr).await
}

fn sha256_array(bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().into()
}

fn run_singleton(stored: keyshare::StoredKeyshare, digest: [u8; 32]) -> Result<()> {
    let secret = stored.singleton_secret()?;
    let sig = singleton::sign_digest(&secret, &digest)?;
    let bytes = sig.to_bytes();
    println!("SIGNATURE {}", hex::encode(bytes));
    Ok(())
}

async fn run_threshold(
    args: SignArgs,
    stored: keyshare::StoredKeyshare,
    digest: [u8; 32],
) -> Result<()> {
    let t = stored.threshold;
    tracing::info!(
        t = t,
        n = stored.parties,
        key_id = %args.key_id,
        peer_id = %args.peer_id,
        "starting threshold sign"
    );

    let discovery = Discovery::start(&args.key_id).await?;
    tracing::info!(node_id = %discovery.endpoint().id().fmt_short(), "iroh endpoint bound");

    let transport = transport::rendezvous(
        &discovery,
        &args.key_id,
        &args.peer_id,
        t as usize,
        Duration::from_secs(2),
    )
    .await?;

    let online = transport.party_ordering();
    if online.len() < t as usize {
        return Err(anyhow!(
            "not enough peers online: have {}, need {}",
            online.len(),
            t
        ));
    }

    // The signing protocol expects a contiguous list of parties. We pick a
    // deterministic subset of size t from the parties at keygen time, ordered
    // by the canonical party_order, restricted to those currently online. The
    // first online party (by sort order) becomes party-idx 0. dkls23 requires
    // the first share to have rank 0, which is always true since we use
    // uniform ranks during keygen.
    let signing_set: Vec<&String> = stored
        .party_order
        .iter()
        .filter(|p| online.iter().any(|o| o == *p))
        .take(t as usize)
        .collect();
    if !signing_set.iter().any(|p| p.as_str() == args.peer_id.as_str()) {
        // Our share isn't part of the chosen subset; abort gracefully.
        // (This shouldn't happen if the user picked a sensible subset of
        // peers, but it's possible when more than t peers come online.)
        return Err(anyhow!(
            "this peer was not selected for the signing quorum (subset = {:?})",
            signing_set
        ));
    }

    let our_subset_idx = signing_set
        .iter()
        .position(|p| p.as_str() == args.peer_id.as_str())
        .expect("checked above");

    // The signing setup needs vk[subset_idx] indexed by the original
    // keygen-time party_id of the subset member. This way every peer derives
    // the same MsgId when sender=subset_idx_X.
    let vk: Vec<NoVerifyingKey> = signing_set
        .iter()
        .map(|p| {
            let original = stored
                .party_order
                .iter()
                .position(|q| q == *p)
                .expect("signing set is a subset of party_order");
            NoVerifyingKey::new(original)
        })
        .collect();

    // Reconstruct the dkls23 Keyshare. share.party_id encodes our keygen-time
    // party_id which dkls23 reads internally for Lagrange coefficient
    // computation.
    let share = stored.into_keyshare()?;

    let setup = SignSetup::new(
        instance_id_for(&args.key_id, &args.msg),
        NoSigningKey,
        our_subset_idx,
        vk,
        Arc::new(share),
    )
    .with_chain_path(DerivationPath::from_str("m").expect("m is a valid path"))
    .with_hash(digest)
    .with_ttl(Duration::from_secs(120));

    let mut rng = ChaCha20Rng::from_entropy();
    let seed: [u8; 32] = rand::Rng::gen(&mut rng);

    tracing::info!(party_idx = our_subset_idx, "running dkls23 DSG");
    let relay = transport.relay();
    let (sig, _recid) = sign::run(setup, seed, relay)
        .await
        .map_err(|e| anyhow!("dkls23 sign failed: {e:?}"))?;

    let bytes = sig.to_bytes();
    println!("SIGNATURE {}", hex::encode(bytes));

    transport.shutdown().await;
    discovery.shutdown().await;
    Ok(())
}
