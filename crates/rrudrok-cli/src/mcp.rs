use anyhow::{Context, Result};
use clap::{Args, ValueEnum};
use serde::Deserialize;
use std::env;
use std::ffi::OsString;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Args)]
pub struct Chat {
    /// MCP configuration file (overrides RRUDROK_MCP_CONFIG)
    #[arg(long)]
    config: Option<PathBuf>,
    /// Start with this registered result
    #[arg(long)]
    run: Option<String>,
    /// Start with raw inputs from a case JSON file or a registered dump name
    #[arg(long, conflicts_with = "run")]
    case: Option<String>,
    /// Ask one question and exit
    #[arg(long)]
    once: Option<String>,
    /// Size of the welcome mascot
    #[arg(long, value_enum, default_value = "compact")]
    mascot: MascotSize,
}

#[derive(Clone, Copy, ValueEnum)]
enum MascotSize {
    Compact,
    Full,
}

fn default_config() -> Result<PathBuf> {
    let root = if cfg!(windows) {
        env::var_os("LOCALAPPDATA").map(PathBuf::from)
    } else {
        env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| env::var_os("HOME").map(|home| Path::new(&home).join(".config")))
    }
    .context("Cannot locate user configuration directory. Supply --config FILE.")?;
    let dir = root.join("rrudrok");
    let path = dir.join("mcp.toml");
    if !path.exists() {
        std::fs::create_dir_all(&dir)?;
        let mut temp = tempfile::NamedTempFile::new_in(&dir)?;
        temp.write_all(include_bytes!("../../../mcp/rr-agent/config.toml"))?;
        if let Err(err) = temp.persist_noclobber(&path) {
            if err.error.kind() != std::io::ErrorKind::AlreadyExists {
                return Err(err.into());
            }
        }
    }
    Ok(path)
}

#[derive(Deserialize)]
struct Art {
    ansi_halfblock_lines: Frames,
}

#[derive(Deserialize)]
struct Frames {
    idle: [String; 6],
}

fn banner(mode: &str, size: MascotSize) -> Result<()> {
    let color = mode == "always"
        || (mode == "auto"
            && std::io::stdout().is_terminal()
            && env::var_os("NO_COLOR").is_none()
            && (env::var_os("WT_SESSION").is_some()
                || matches!(env::var("COLORTERM").as_deref(), Ok("truecolor" | "24bit"))
                || env::var("TERM").unwrap_or_default().contains("direct")));
    if !color {
        println!("rrudrok  /  MCP\nLocal memory investigation\n");
        return Ok(());
    }
    let title = "\x1b[1;38;2;77;163;255mrrudrok  /  MCP\x1b[0m";
    let description = "Kubernetes memory forensics";
    let backend = "Local Ollama  ·  MCP over stdio";
    println!();
    match size {
        MascotSize::Compact => {
            let rows: [String; 4] =
                serde_json::from_str(include_str!("../assets/rrudrok_mascot_compact.json"))?;
            for (row, label) in rows.iter().zip([title, description, "", backend]) {
                println!("  {row}   {label}");
            }
        }
        MascotSize::Full => {
            let art: Art =
                serde_json::from_str(include_str!("../assets/rrudrok_mascot_a_sky_spec.json"))?;
            for (row, label) in
                art.ansi_halfblock_lines
                    .idle
                    .iter()
                    .zip(["", title, description, "", backend, ""])
            {
                println!("  {row}\x1b[0m   {label}");
            }
        }
    }
    println!();
    Ok(())
}

pub fn launch(chat: Chat, json: bool, quiet: bool, color: &str) -> Result<()> {
    anyhow::ensure!(
        !json || chat.once.is_some(),
        "Use --once QUESTION with --json in MCP mode."
    );
    anyhow::ensure!(
        chat.once.is_some() || (std::io::stdin().is_terminal() && std::io::stdout().is_terminal()),
        "Interactive chat requires a terminal. Use --once QUESTION for redirected input or output."
    );
    let config = match chat
        .config
        .or_else(|| env::var_os("RRUDROK_MCP_CONFIG").map(PathBuf::from))
    {
        Some(path) => path,
        None => default_config()?,
    };
    anyhow::ensure!(
        config.is_file(),
        "MCP configuration file not found: {}",
        config.display()
    );
    let agent = env::var_os("RRUDROK_MCP_AGENT").unwrap_or_else(|| OsString::from("rr-agent"));
    let executable = env::current_exe()?;
    let parent = executable
        .parent()
        .context("Cannot locate rrudrok executable")?;
    let search = env::var_os("PATH").unwrap_or_default();
    let agent_dir = Path::new(&agent).parent().filter(|dir| dir.is_absolute());
    let path = env::join_paths(
        std::iter::once(parent.to_owned())
            .chain(agent_dir.map(Path::to_owned))
            .chain(env::split_paths(&search)),
    )?;
    let mut command = Command::new(agent);
    command
        .env("PATH", path)
        .env("PYTHONUTF8", "1")
        .arg("--mcp")
        .arg("--config")
        .arg(config)
        .arg("--color")
        .arg(color);
    if let Some(run) = chat.run {
        command.arg("--run").arg(run);
    }
    if let Some(case) = chat.case {
        command.arg("--case").arg(case);
    }
    if json {
        command.arg("--json");
    }
    if let Some(question) = chat.once {
        command.arg("--once").arg(question);
    } else if !json && !quiet {
        banner(color, chat.mascot)?;
        std::io::stdout().flush()?;
    }
    let status = command.status().context("Cannot start rr-agent. Install mcp/rr-agent and activate its Python environment or set RRUDROK_MCP_AGENT.")?;
    if !status.success() {
        std::process::exit(status.code().unwrap_or(1));
    }
    Ok(())
}
