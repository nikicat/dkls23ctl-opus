use clap::Parser;

use dkls23ctl::cli::{Cli, Command};
use dkls23ctl::commands;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info,iroh=warn,swarm_discovery=warn")),
        )
        .with_target(false)
        .init();

    let cli = Cli::parse();
    match cli.command {
        Command::Keygen(args) => commands::keygen::run(args).await,
        Command::Pubkey(args) => commands::pubkey::run(args),
        Command::Sign(args) => commands::sign::run(args).await,
        Command::Reshare(args) => commands::reshare::run(args).await,
        Command::Verify(args) => commands::verify::run(args),
    }
}
