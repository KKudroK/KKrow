#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
mod key;

use crate::{show::StructuredCliError, workspace};
use anyhow::Result;
use clap::error::ErrorKind;
use clap::{Args, Subcommand};
use rrudrok_storage::ioc::IocStore;
use serde_json::json;
use std::path::PathBuf;

#[derive(Args)]
#[command(arg_required_else_help = true)]
pub(crate) struct IocArgs {
    /// Enter a VirusTotal API key at a hidden terminal prompt
    #[arg(long)]
    key: bool,

    #[command(subcommand)]
    command: Option<IocCommand>,
}

#[derive(Subcommand)]
enum IocCommand {
    /// Prepare the selected analysis result for a VirusTotal lookup
    Search {
        /// Analysis result directory or analysis.db file
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
}

pub(crate) fn usage_error(kind: ErrorKind) -> clap::Error {
    clap::Error::raw(
        kind,
        "Use `rrudrok ioc --key` for hidden key entry or `rrudrok ioc search [-o PATH]` to select a result.\n",
    )
}

pub(crate) fn run(args: IocArgs, json: bool, quiet: bool) -> Result<()> {
    if args.key {
        if args.command.is_some() {
            usage_error(ErrorKind::ArgumentConflict).exit();
        }
        register_key()?;
        if json {
            println!("{}", json!({"status": "ioc_key_registered"}));
        } else if !quiet {
            println!("VirusTotal API key saved to the OS credential store.");
        }
        return Ok(());
    }

    match args.command {
        Some(IocCommand::Search { out }) => {
            let selected = workspace::resolve_output(out.as_deref())?;
            let store = IocStore::open_for_search(&selected)?;
            let pending = store.pending_candidates()?;
            Err(StructuredCliError {
                code: "ioc_search_unavailable",
                message: "VirusTotal lookup is not available in this build.".into(),
                hint: Some(format!(
                    "Selected database: {} ({} network IoC candidates pending, {} already saved)",
                    store.db_path().display(),
                    pending.candidates.len(),
                    pending.already_saved
                )),
            }
            .into())
        }
        None => anyhow::bail!("Use `rrudrok ioc --key` or `rrudrok ioc search`."),
    }
}

#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
use key::register as register_key;

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
fn register_key() -> Result<()> {
    anyhow::bail!("VirusTotal API key registration requires macOS, Windows, or Linux.")
}
