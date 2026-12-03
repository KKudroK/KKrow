use anyhow::{Context, Result};
use clap::Args;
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

#[cfg(windows)]
fn enable_console_colors() {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, SetConsoleMode, ENABLE_VIRTUAL_TERMINAL_PROCESSING,
    };
    let output = std::io::stdout();
    let handle = output.as_raw_handle();
    let mut mode = 0;
    // SAFETY: stdout owns this handle, and mode is a writable DWORD.
    unsafe {
        if GetConsoleMode(handle, &mut mode) != 0 && mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING == 0
        {
            SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
        }
    }
}

fn banner(out: &mut impl Write) -> Result<()> {
    let rows: [String; 5] =
        serde_json::from_str(include_str!("../assets/rrudrok_mascot_compact.json"))?;
    let labels = [
        "",
        "\x1b[1;38;2;77;163;255mrrudrok  /  MCP\x1b[0m",
        "Kubernetes memory forensics",
        "",
        "Ollama  ·  MCP over stdio",
    ];
    writeln!(out)?;
    for (row, label) in rows.iter().zip(labels) {
        writeln!(out, "  {row}   {label}")?;
    }
    writeln!(out)?;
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

pub fn launch(chat: Chat, json: bool, quiet: bool) -> Result<()> {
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
        .env_remove("NO_COLOR")
        .env_remove("RRUDROK_MCP_BANNER")
        .arg("--mcp")
        .arg("--config")
        .arg(config);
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
        #[cfg(windows)]
        enable_console_colors();
        let mut rendered = Vec::new();
        banner(&mut rendered)?;
        let banner_text = String::from_utf8(rendered)?;
        let mut output = std::io::stdout().lock();
        output.write_all(banner_text.as_bytes())?;
        output.flush()?;
        command.env("RRUDROK_MCP_BANNER", banner_text);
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
    fn draws_the_five_row_sky_blue_mascot() {
        let mut output = Vec::new();
        banner(&mut output).unwrap();
        let text = String::from_utf8(output).unwrap();
        let rows: Vec<_> = text.lines().filter(|row| !row.is_empty()).collect();
        assert_eq!(rows.len(), 5);
        assert!(rows.iter().all(|row| row.starts_with("  \x1b[")));
        assert!(rows[0].contains("48;2;20;77;158m▀"));
        assert!(rows[2].contains('▀'));
        assert!(text.contains("Kubernetes memory forensics"));
    }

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
