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

#[derive(Default, Deserialize)]
struct AgentPaths {
    agent: Option<PathBuf>,
}

#[derive(Deserialize)]
struct LauncherConfig {
    #[serde(default)]
    paths: AgentPaths,
}

fn agent_executable(config: &Path, override_path: Option<OsString>) -> Result<OsString> {
    if let Some(agent) = override_path {
        return Ok(agent);
    }
    let text = std::fs::read_to_string(config).context("Cannot read MCP configuration")?;
    let settings: LauncherConfig = toml::from_str(text.trim_start_matches('\u{feff}'))
        .context("Cannot parse MCP configuration")?;
    if let Some(path) = settings.paths.agent {
        let config = std::path::absolute(config)?;
        let directory = config
            .parent()
            .context("Cannot locate MCP configuration directory")?;
        return Ok(directory.join(path).into_os_string());
    }
    Ok(OsString::from("rr-agent"))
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
    let agent = agent_executable(&config, env::var_os("RRUDROK_MCP_AGENT"))?;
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
    let status = command.status().context("Cannot start rr-agent. Activate its Python environment or set paths.agent in the MCP configuration.")?;
    if !status.success() {
        std::process::exit(status.code().unwrap_or(1));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_agent_from_override_config_or_path() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("mcp.toml");
        std::fs::write(&config, "[paths]\nagent = 'env/rr-agent'\n").unwrap();
        assert_eq!(
            PathBuf::from(agent_executable(&config, None).unwrap()),
            dir.path().join("env/rr-agent")
        );
        let explicit = OsString::from("other-agent");
        assert_eq!(
            agent_executable(&config, Some(explicit.clone())).unwrap(),
            explicit
        );
        std::fs::write(&config, "[paths]\n").unwrap();
        assert_eq!(agent_executable(&config, None).unwrap(), "rr-agent");
    }
}
