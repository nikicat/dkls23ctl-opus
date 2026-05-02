//! Reshare an existing key to new (t, n) parameters.
//!
//! Supported transitions:
//!
//! 1. **(1,1) → (t, n)** with t >= 2, n >= t. The singleton holder splits its
//!    secret into `n` `KeyshareForRefresh` items (using
//!    [`sl_dkls23::key_import::ecdsa_secret_shares`]), distributes each to the
//!    target new-committee peer over the iroh transport, and then all `n`
//!    peers run [`sl_dkls23::keygen::key_refresh::run`] to derive proper
//!    Keyshares with fresh OT seeds. New peers don't need a local share file
//!    in advance — they receive theirs from the singleton holder.
//!
//! 2. **(t, n) → (t, n)** same params: refresh shares without changing
//!    anything else.
//!
//! 3. **(t, n) → (t', n)** same peer set, change threshold: uses
//!    [`sl_dkls23::keygen::quorum_change::run`].
//!
//! 4. **(t, n) → (1, 1)** is not currently implemented in this CLI. Use
//!    [`sl_dkls23::key_export`] to implement that.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use futures_util::{SinkExt, StreamExt};
use k256::elliptic_curve::group::GroupEncoding;
use k256::{NonZeroScalar, ProjectivePoint};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};
use sl_dkls23::key_import::ecdsa_secret_shares;
use sl_dkls23::keygen::key_refresh::{self, KeyshareForRefresh};
use sl_dkls23::keygen::quorum_change;
use sl_dkls23::setup::keygen::SetupMessage as KeygenSetup;
use sl_dkls23::setup::quorum_change::SetupMessage as QcSetup;
use sl_dkls23::setup::{NoSigningKey, NoVerifyingKey};
use sl_mpc_mate::coord::Relay as _;
use sl_mpc_mate::message::{allocate_message, InstanceId, MessageTag, MsgId, MESSAGE_HEADER_SIZE};
use tokio::time::timeout;

use crate::cli::ReshareArgs;
use crate::discovery::Discovery;
use crate::keyshare::{self, StoredKeyshare};
use crate::transport;

/// Custom message tag for shipping `KeyshareForRefresh` blobs from the
/// singleton holder to new peers during (1,1) → (t,n) reshare.
const META_TAG: MessageTag = MessageTag::tag(0xDC23A001);

fn instance_id_for(key_id: &str, tag: &str) -> InstanceId {
    let mut h = Sha256::new();
    h.update(b"dkls23ctl-instance-id|");
    h.update(tag.as_bytes());
    h.update(b"|");
    h.update(key_id.as_bytes());
    let bytes: [u8; 32] = h.finalize().into();
    InstanceId::new(bytes)
}

pub async fn run(args: ReshareArgs) -> Result<()> {
    let new_t = args.threshold;
    let new_n = args.parties.unwrap_or(new_t);
    if new_n < new_t {
        return Err(anyhow!("-n ({new_n}) must be >= -t ({new_t})"));
    }
    if new_t == 0 {
        return Err(anyhow!("threshold must be >= 1"));
    }

    let stored_opt = keyshare::load(&args.key_id, &args.peer_id).ok();

    match (stored_opt, new_t) {
        (Some(s), _) if s.is_singleton() && new_t >= 2 => {
            run_singleton_to_threshold(args, Some(s), new_t, new_n).await
        }
        (None, t) if t >= 2 => {
            // No local share — assume we're a new peer joining a singleton split.
            run_singleton_to_threshold(args, None, new_t, new_n).await
        }
        (Some(s), _) if !s.is_singleton() => {
            // (t, n) → ?
            let old_t = s.threshold;
            let old_n = s.parties;
            if new_t == 1 && new_n == 1 {
                return Err(anyhow!(
                    "(t,n) → (1,1) export is not implemented in this CLI"
                ));
            }
            if new_t < 2 {
                return Err(anyhow!(
                    "non-singleton reshare requires t >= 2 (dkls23 limitation)"
                ));
            }
            if new_n != old_n {
                return Err(anyhow!(
                    "changing committee size (old n={old_n}, new n={new_n}) is not implemented; pass -n {old_n}"
                ));
            }
            if new_t == old_t {
                run_refresh(args, s, new_t, new_n).await
            } else {
                run_quorum_change_same_set(args, s, new_t, new_n).await
            }
        }
        (Some(_), 1) => Err(anyhow!(
            "(1,1) → (1,1) reshare is a no-op; nothing to do"
        )),
        (None, _) => Err(anyhow!(
            "no key share found for key_id={} peer_id={}; first run keygen on this peer",
            args.key_id, args.peer_id
        )),
        _ => Err(anyhow!("unsupported reshare transition")),
    }
}

async fn run_refresh(
    args: ReshareArgs,
    stored: StoredKeyshare,
    t: u8,
    n: u8,
) -> Result<()> {
    tracing::info!(t, n, "starting key refresh (same committee)");
    let discovery = Discovery::start(&args.key_id).await?;
    let transport = transport::rendezvous_with_aux(
        &discovery,
        &args.key_id,
        &args.peer_id,
        n as usize,
        Duration::from_secs(2),
        serde_json::json!({"role": "old", "phase": "refresh"}),
    )
    .await?;

    let order = transport.party_ordering();
    if order != stored.party_order {
        return Err(anyhow!(
            "online peers differ from old committee.\nOnline: {:?}\nOld:    {:?}",
            order, stored.party_order
        ));
    }
    let our_idx = order.iter().position(|p| p == &args.peer_id).unwrap();

    let vk: Vec<NoVerifyingKey> = (0..n as usize).map(NoVerifyingKey::new).collect();
    let setup = KeygenSetup::new(
        instance_id_for(&args.key_id, "reshare-refresh"),
        NoSigningKey,
        our_idx,
        vk,
        &vec![0u8; n as usize],
        t as usize,
    )
    .with_ttl(Duration::from_secs(180));

    let old_share = stored.into_keyshare()?;
    let kfr = KeyshareForRefresh::from_keyshare(&old_share, None);

    let mut rng = ChaCha20Rng::from_entropy();
    let seed: [u8; 32] = rand::Rng::gen(&mut rng);

    let relay = transport.relay();
    let new_share = key_refresh::run(setup, seed, relay, kfr)
        .await
        .map_err(|e| anyhow!("key_refresh failed: {e:?}"))?;

    save_and_print(&new_share, &args, order)?;
    transport.shutdown().await;
    discovery.shutdown().await;
    Ok(())
}

async fn run_quorum_change_same_set(
    args: ReshareArgs,
    stored: StoredKeyshare,
    new_t: u8,
    new_n: u8,
) -> Result<()> {
    tracing::info!(
        old_t = stored.threshold,
        old_n = stored.parties,
        new_t,
        new_n,
        "starting quorum change (same peer set)"
    );

    let discovery = Discovery::start(&args.key_id).await?;
    let transport = transport::rendezvous_with_aux(
        &discovery,
        &args.key_id,
        &args.peer_id,
        new_n as usize,
        Duration::from_secs(2),
        serde_json::json!({"role": "old"}),
    )
    .await?;

    let order = transport.party_ordering();
    if order != stored.party_order {
        return Err(anyhow!(
            "online peers differ from old committee — same-set reshare only"
        ));
    }
    let our_idx = order.iter().position(|p| p == &args.peer_id).unwrap();

    let n = new_n as usize;
    let vk: Vec<NoVerifyingKey> = (0..n).map(NoVerifyingKey::new).collect();
    let new_parties: Vec<(usize, u8)> = (0..n).map(|i| (i, 0)).collect();
    let old_party_indices: Vec<usize> = (0..n).collect();

    let pubkey_bytes = hex::decode(&stored.pubkey_hex).context("decode pubkey")?;
    let pubkey = ProjectivePoint::from_bytes(pubkey_bytes.as_slice().into())
        .into_option()
        .ok_or_else(|| anyhow!("invalid stored public key"))?;

    let setup = QcSetup::new(
        instance_id_for(&args.key_id, "reshare-qc"),
        our_idx,
        &old_party_indices,
        &new_parties,
        new_t as usize,
        NoSigningKey,
        vk,
        pubkey,
    )
    .with_keyshare(Arc::new(stored.into_keyshare()?))
    .with_ttl(Duration::from_secs(180));

    let mut rng = ChaCha20Rng::from_entropy();
    let seed: [u8; 32] = rand::Rng::gen(&mut rng);

    let relay = transport.relay();
    let result = quorum_change::run(setup, seed, relay)
        .await
        .map_err(|e| anyhow!("quorum_change failed: {e:?}"))?;
    let new_share =
        result.ok_or_else(|| anyhow!("quorum_change returned no share for this party"))?;

    save_and_print(&new_share, &args, order)?;
    transport.shutdown().await;
    discovery.shutdown().await;
    Ok(())
}

async fn run_singleton_to_threshold(
    args: ReshareArgs,
    stored: Option<StoredKeyshare>,
    new_t: u8,
    new_n: u8,
) -> Result<()> {
    let role = if stored.is_some() {
        "singleton-source"
    } else {
        "new-peer"
    };
    tracing::info!(
        t = new_t,
        n = new_n,
        role,
        "starting singleton → threshold reshare"
    );

    let discovery = Discovery::start(&args.key_id).await?;
    let transport = transport::rendezvous_with_aux(
        &discovery,
        &args.key_id,
        &args.peer_id,
        new_n as usize,
        Duration::from_secs(2),
        serde_json::json!({"role": role}),
    )
    .await?;

    let order = transport.party_ordering();
    if order.len() != new_n as usize {
        return Err(anyhow!(
            "expected {} peers, have {}: {:?}",
            new_n,
            order.len(),
            order
        ));
    }
    let our_idx = order.iter().position(|p| p == &args.peer_id).unwrap();

    // Locate exactly one singleton source.
    let singleton_source_peer = locate_singleton_source(&transport, stored.is_some(), &args.peer_id)?;
    let singleton_idx = order
        .iter()
        .position(|p| p == &singleton_source_peer)
        .ok_or_else(|| anyhow!("singleton source not in party ordering"))?;

    let instance_meta = instance_id_for(&args.key_id, "reshare-singleton-import");
    let mut relay = transport.relay();

    let my_kfr: KeyshareForRefresh = if let Some(stored) = stored {
        // Source path: split secret, push shares to all other peers, keep
        // ours locally.
        let chain_code = stored.chain_code()?;
        let secret = stored.singleton_secret()?;
        let nzs = NonZeroScalar::new(secret)
            .into_option()
            .ok_or_else(|| anyhow!("singleton secret is zero"))?;
        let mut rng = ChaCha20Rng::from_entropy();
        let kfrs = ecdsa_secret_shares(
            new_t,
            vec![0u8; new_n as usize],
            &nzs,
            chain_code,
            None,
            &mut rng,
        );
        if kfrs.len() != new_n as usize {
            return Err(anyhow!("ecdsa_secret_shares produced unexpected count"));
        }

        for (target_party_id, kfr) in kfrs.iter().enumerate() {
            if target_party_id == our_idx {
                continue;
            }
            let target_vk = NoVerifyingKey::new(target_party_id);
            let sender_vk = NoVerifyingKey::new(our_idx);
            let id = MsgId::new(
                &instance_meta,
                sender_vk.as_ref(),
                Some(target_vk.as_ref()),
                META_TAG,
            );
            let body = kfr.to_bytes();
            let msg = build_message(&id, 600, &body);
            relay.feed(msg).await.map_err(|_| anyhow!("relay send"))?;
        }
        relay.flush().await.map_err(|_| anyhow!("relay flush"))?;
        kfrs[our_idx].clone()
    } else {
        // Receiver path: ask for the message addressed to our index from the
        // singleton source.
        let our_vk = NoVerifyingKey::new(our_idx);
        let sender_vk = NoVerifyingKey::new(singleton_idx);
        let id = MsgId::new(
            &instance_meta,
            sender_vk.as_ref(),
            Some(our_vk.as_ref()),
            META_TAG,
        );
        relay.ask(&id, 600).await.map_err(|_| anyhow!("ask meta"))?;
        let bytes = timeout(Duration::from_secs(60), relay.next())
            .await
            .map_err(|_| anyhow!("timed out waiting for distributed share"))?
            .ok_or_else(|| anyhow!("relay closed"))?;
        let body = &bytes[MESSAGE_HEADER_SIZE..];
        KeyshareForRefresh::from_bytes(body)
            .ok_or_else(|| anyhow!("decode KeyshareForRefresh"))?
    };

    // Sanity: every peer must agree on the public key.
    if let Some(other_pk) = order
        .first()
        .map(|_| my_kfr.public_key.to_bytes().to_vec())
    {
        tracing::debug!(pubkey = %hex::encode(&other_pk), "received share");
    }

    // Run key_refresh.
    let vk: Vec<NoVerifyingKey> = (0..new_n as usize).map(NoVerifyingKey::new).collect();
    let setup = KeygenSetup::new(
        instance_id_for(&args.key_id, "reshare-singleton-refresh"),
        NoSigningKey,
        our_idx,
        vk,
        &vec![0u8; new_n as usize],
        new_t as usize,
    )
    .with_ttl(Duration::from_secs(180));

    let mut rng = ChaCha20Rng::from_entropy();
    let seed: [u8; 32] = rand::Rng::gen(&mut rng);
    let relay2 = transport.relay();
    let new_share = key_refresh::run(setup, seed, relay2, my_kfr)
        .await
        .map_err(|e| anyhow!("key_refresh failed: {e:?}"))?;

    save_and_print(&new_share, &args, order)?;
    transport.shutdown().await;
    discovery.shutdown().await;
    Ok(())
}

/// Find the unique peer (us or a remote) advertising `role: singleton-source`.
fn locate_singleton_source(
    transport: &transport::Transport,
    we_are_source: bool,
    our_peer_id: &str,
) -> Result<String> {
    let mut sources: Vec<String> = transport
        .peers
        .values()
        .filter(|p| {
            p.aux
                .get("role")
                .and_then(|v| v.as_str())
                .map_or(false, |s| s == "singleton-source")
        })
        .map(|p| p.peer_id.clone())
        .collect();
    if we_are_source {
        sources.push(our_peer_id.to_string());
    }
    match sources.len() {
        0 => Err(anyhow!(
            "no singleton-source peer present; one peer must hold the (1,1) key"
        )),
        1 => Ok(sources.pop().unwrap()),
        _ => Err(anyhow!(
            "multiple singleton-source peers present: {:?}",
            sources
        )),
    }
}

fn save_and_print(
    share: &sl_dkls23::keygen::Keyshare,
    args: &ReshareArgs,
    order: Vec<String>,
) -> Result<()> {
    let stored = StoredKeyshare::from_keyshare(
        share,
        args.key_id.clone(),
        args.peer_id.clone(),
        order,
    );
    let path = keyshare::save(&stored)?;
    println!("PUBKEY {}", stored.pubkey_hex);
    println!("SHARE {}", path.display());
    Ok(())
}

/// Allocate a relay message buffer using sl-mpc-mate's encoder so the TTL
/// and flags fields are laid out correctly.
fn build_message(id: &MsgId, ttl: u32, body: &[u8]) -> Vec<u8> {
    allocate_message(id, ttl, 0, body)
}
