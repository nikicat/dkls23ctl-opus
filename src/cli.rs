use clap::{Args, Parser, Subcommand};

/// Threshold ECDSA control plane over iroh.
#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Generate a new threshold key share.
    Keygen(KeygenArgs),
    /// Print the public key for a key share.
    Pubkey(PubkeyArgs),
    /// Sign a message with a threshold key.
    Sign(SignArgs),
    /// Reshare an existing key with new (t, n) parameters.
    Reshare(ReshareArgs),
    /// Verify an ECDSA signature against a key.
    Verify(VerifyArgs),
}

#[derive(Args, Debug)]
pub struct KeygenArgs {
    /// Threshold (minimum signers required).
    #[arg(short = 't', long)]
    pub threshold: u8,
    /// Total number of parties. Defaults to threshold.
    #[arg(short = 'n', long)]
    pub parties: Option<u8>,
    /// Identifier of this peer (must be unique within the key).
    #[arg(long)]
    pub peer_id: String,
    /// Identifier of the new key (shared by all peers).
    #[arg(long)]
    pub key_id: String,
}

#[derive(Args, Debug)]
pub struct PubkeyArgs {
    /// Identifier of the key to inspect.
    #[arg(long)]
    pub key_id: String,
}

#[derive(Args, Debug)]
pub struct SignArgs {
    /// Identifier of the key to sign with.
    #[arg(long)]
    pub key_id: String,
    /// Identifier of this peer (must match an existing key share).
    #[arg(long)]
    pub peer_id: String,
    /// Message to sign (will be hashed with SHA-256).
    #[arg(long)]
    pub msg: String,
}

#[derive(Args, Debug)]
pub struct ReshareArgs {
    /// Identifier of this peer.
    #[arg(long)]
    pub peer_id: String,
    /// Identifier of the existing key.
    #[arg(long)]
    pub key_id: String,
    /// New threshold.
    #[arg(short = 't', long)]
    pub threshold: u8,
    /// New total number of parties. Defaults to threshold.
    #[arg(short = 'n', long)]
    pub parties: Option<u8>,
}

#[derive(Args, Debug)]
pub struct VerifyArgs {
    /// Identifier of the key (any local key share works).
    #[arg(long)]
    pub key_id: String,
    /// Message that was signed.
    #[arg(long)]
    pub msg: String,
    /// Hex-encoded signature (64 bytes: r || s).
    #[arg(long)]
    pub signature: String,
}
