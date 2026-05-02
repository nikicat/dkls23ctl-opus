use anyhow::Result;

use crate::cli::PubkeyArgs;
use crate::keyshare;

pub fn run(args: PubkeyArgs) -> Result<()> {
    let share = keyshare::load_any(&args.key_id)?;
    println!("{}", share.pubkey_hex);
    Ok(())
}
