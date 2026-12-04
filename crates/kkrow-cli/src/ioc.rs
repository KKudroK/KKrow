#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
mod key;

use crate::{terminal, workspace};
use anyhow::Result;
use clap::error::ErrorKind;
use clap::{Args, Subcommand};
use kkrow_storage::ioc::{run_search, IocStore, SearchSummary};
use serde_json::json;
use std::path::PathBuf;
use std::process::ExitCode;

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
    /// Look up unsaved network indicators in the selected analysis result using VirusTotal
    ///
    /// Requests start at least 15 seconds apart. Set KKROW_IOC_REQUEST_INTERVAL_MS
    /// to a nonnegative number of milliseconds to change this interval.
    Search {
        /// Analysis result directory or analysis.db file
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
}

pub(crate) fn usage_error(kind: ErrorKind) -> clap::Error {
    clap::Error::raw(
        kind,
        "Use `kkrow ioc --key` for hidden key entry or `kkrow ioc search [-o PATH]` to select a result.\n",
    )
}

pub(crate) fn run(args: IocArgs, json: bool, quiet: bool) -> Result<ExitCode> {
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
        return Ok(ExitCode::SUCCESS);
    }

    match args.command {
        Some(IocCommand::Search { out }) => {
            let selected = workspace::resolve_output(out.as_deref())?;
            let store = IocStore::open_for_search(&selected)?;
            let summary = run_search(&store, load_search_key)?;
            emit_summary(
                &workspace::clean_display_path(store.db_path()),
                &summary,
                json,
                quiet,
            )
        }
        None => anyhow::bail!("Use `kkrow ioc --key` or `kkrow ioc search`."),
    }
}

fn emit_summary(
    database: &str,
    summary: &SearchSummary,
    json: bool,
    quiet: bool,
) -> Result<ExitCode> {
    let (status, exit) = if summary.stop_reason.is_some() {
        ("stopped", ExitCode::FAILURE)
    } else {
        ("complete", ExitCode::SUCCESS)
    };
    if json {
        let mut output = serde_json::to_value(summary)?;
        output["status"] = json!(status);
        output["database"] = json!(database);
        if let Some(reason) = summary.stop_reason {
            output["message"] = json!(reason.message());
        }
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else if summary.stop_reason.is_some() || !quiet {
        let database = terminal::display_safe(database);
        let message = format!(
            "IoC search {status} for {database}\nSaved: {} | Already saved: {} | No report: {} | Failed: {} | Remaining: {}",
            summary.saved, summary.already_saved, summary.not_found, summary.failed, summary.remaining
        );
        if let Some(reason) = summary.stop_reason {
            eprintln!("{message}\n{}", reason.message());
        } else {
            println!("{message}");
        }
    }
    Ok(exit)
}

#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
use key::{load as load_search_key, register as register_key};

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
fn load_search_key() -> Result<String, kkrow_storage::ioc::SearchStopReason> {
    Err(kkrow_storage::ioc::SearchStopReason::KeyUnavailable)
}

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
fn register_key() -> Result<()> {
    anyhow::bail!("VirusTotal API key registration requires macOS, Windows, or Linux.")
}
