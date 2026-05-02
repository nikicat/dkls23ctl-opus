use k256::elliptic_curve::group::GroupEncoding;
use k256::{NonZeroScalar, ProjectivePoint, Scalar};
use rand::{CryptoRng, RngCore};

/// Generate a random non-zero ECDSA scalar.
pub fn random_secret<R: RngCore + CryptoRng>(rng: &mut R) -> Scalar {
    *NonZeroScalar::random(rng)
}

/// Compute the compressed SEC1 public key bytes for a scalar.
pub fn pubkey_bytes(secret: &Scalar) -> Vec<u8> {
    (ProjectivePoint::GENERATOR * secret).to_bytes().to_vec()
}

/// Sign a 32-byte digest with a singleton secret using deterministic ECDSA.
pub fn sign_digest(secret: &Scalar, digest: &[u8; 32]) -> anyhow::Result<k256::ecdsa::Signature> {
    use k256::ecdsa::signature::hazmat::PrehashSigner;
    let nz = NonZeroScalar::new(*secret)
        .into_option()
        .ok_or_else(|| anyhow::anyhow!("secret is zero"))?;
    let signing_key = k256::ecdsa::SigningKey::from(nz);
    let sig: k256::ecdsa::Signature = signing_key.sign_prehash(digest)?;
    Ok(sig.normalize_s().unwrap_or(sig))
}
