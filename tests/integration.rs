//! Integration tests that exercise the protocol-level pieces of dkls23ctl
//! without going through the CLI binary or the network. These are fast and
//! good for catching regressions in core helpers (key share storage,
//! singleton crypto, dkls23 in-process roundtrip).
//!
//! Network-level scenarios (mDNS, multiple processes) are exercised by the
//! shell scripts in `scripts/` since they need real OS sockets.

use std::str::FromStr;
use std::sync::Arc;

use k256::elliptic_curve::group::GroupEncoding;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use sl_dkls23::keygen;
use sl_dkls23::setup::keygen::SetupMessage as KeygenSetup;
use sl_dkls23::setup::sign::SetupMessage as SignSetup;
use sl_dkls23::setup::{NoSigningKey, NoVerifyingKey};
use sl_dkls23::sign;
use sl_mpc_mate::coord::simple::SimpleMessageRelay;
use sl_mpc_mate::message::InstanceId;
use std::time::Duration;

/// Tiny helper to mint a deterministic test InstanceId.
fn instance_id(s: &str) -> InstanceId {
    use sha2::{Digest, Sha256};
    let bytes: [u8; 32] = Sha256::digest(s.as_bytes()).into();
    InstanceId::new(bytes)
}

/// Run dkls23 keygen with a [`SimpleMessageRelay`] for `(t, n)`.
async fn local_keygen(t: u8, n: u8) -> Vec<Arc<keygen::Keyshare>> {
    let coord = SimpleMessageRelay::new();
    let inst = instance_id("test-keygen");
    let vk: Vec<NoVerifyingKey> = (0..n as usize).map(NoVerifyingKey::new).collect();
    let mut tasks = tokio::task::JoinSet::new();
    for i in 0..n as usize {
        let setup = KeygenSetup::new(
            inst,
            NoSigningKey,
            i,
            vk.clone(),
            &vec![0u8; n as usize],
            t as usize,
        )
        .with_ttl(Duration::from_secs(60));
        let relay = coord.connect();
        let mut rng = ChaCha20Rng::from_entropy();
        tasks.spawn(keygen::run(setup, rand::Rng::gen(&mut rng), relay));
    }
    let mut shares = vec![];
    while let Some(r) = tasks.join_next().await {
        shares.push(Arc::new(r.unwrap().expect("keygen ok")));
    }
    shares.sort_by_key(|s| s.party_id);
    shares
}

#[tokio::test(flavor = "multi_thread")]
async fn dkls23_keygen_and_sign_roundtrip() {
    let shares = local_keygen(2, 3).await;
    let pk_first = hex::encode(shares[0].public_key().to_bytes());
    for s in &shares[1..] {
        assert_eq!(hex::encode(s.public_key().to_bytes()), pk_first);
    }

    // Now sign with a 2-party subset.
    let coord = SimpleMessageRelay::new();
    let inst = instance_id("test-sign");
    let subset = &shares[0..2];
    let vk: Vec<NoVerifyingKey> = subset
        .iter()
        .map(|s| NoVerifyingKey::new(s.party_id as usize))
        .collect();
    let hash = [42u8; 32];

    let mut tasks = tokio::task::JoinSet::new();
    for (idx, share) in subset.iter().enumerate() {
        let setup = SignSetup::new(
            inst,
            NoSigningKey,
            idx,
            vk.clone(),
            share.clone(),
        )
        .with_chain_path(derivation_path::DerivationPath::from_str("m").unwrap())
        .with_hash(hash)
        .with_ttl(Duration::from_secs(60));
        let relay = coord.connect();
        let mut rng = ChaCha20Rng::from_entropy();
        tasks.spawn(sign::run(setup, rand::Rng::gen(&mut rng), relay));
    }
    let mut sigs = vec![];
    while let Some(r) = tasks.join_next().await {
        sigs.push(r.unwrap().expect("sign ok"));
    }
    let (sig, _) = &sigs[0];

    // Verify against the recovered VerifyingKey.
    use k256::ecdsa::signature::hazmat::PrehashVerifier;
    let vk = k256::ecdsa::VerifyingKey::from_affine(shares[0].public_key().to_affine())
        .expect("vk");
    vk.verify_prehash(&hash, sig).expect("signature verifies");
}

#[test]
fn keyshare_storage_roundtrip() {
    use dkls23ctl_test_helpers::*;
    let dir = tempfile::tempdir().unwrap();
    std::env::set_current_dir(dir.path()).unwrap();

    // Manually craft a singleton and round-trip through the JSON layer to
    // catch silly serialization bugs.
    let mut rng = ChaCha20Rng::from_entropy();
    let secret = singleton_random(&mut rng);
    let chain = [7u8; 32];
    let stored = StoredKeyshare::singleton(
        "kid".into(),
        "pid".into(),
        secret,
        chain,
    );
    let path = save(&stored).unwrap();
    assert!(path.exists());
    let loaded = load("kid", "pid").unwrap();
    assert_eq!(stored.pubkey_hex, loaded.pubkey_hex);
    assert!(loaded.is_singleton());
    assert_eq!(loaded.singleton_secret().unwrap(), secret);
    assert_eq!(loaded.chain_code().unwrap(), chain);
}

// Re-export storage helpers under a synthetic module so the test can use
// them without dragging the binary's main into the test target. The test
// crate does NOT build src/main.rs; instead, we build the lib half — here we
// just rebind to keep this test self-contained.
mod dkls23ctl_test_helpers {
    pub use dkls23ctl::keyshare::{load, save, StoredKeyshare};
    pub use dkls23ctl::singleton::random_secret as singleton_random;
}
