use anyhow::{Context, Result};
use clap::Args;
use serde::Deserialize;
use std::env;
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

const MASCOT_JSON: &str = include_str!("../assets/kkrow_mascot_compact.json");

#[derive(Args)]
pub struct Chat {
    /// MCP configuration file (overrides KKROW_MCP_CONFIG)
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
    /// Launch interactive chat in debug mode with randomized mock responses (no EC2/Ollama required)
    #[arg(long)]
    debug: bool,
}

fn default_config(
    var: &impl Fn(&str) -> Option<OsString>,
    optional: bool,
) -> Result<Option<PathBuf>> {
    let root = if cfg!(windows) {
        var("LOCALAPPDATA").map(PathBuf::from)
    } else {
        var("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| var("HOME").map(|home| Path::new(&home).join(".config")))
    };
    let Some(root) = root else {
        anyhow::ensure!(
            optional,
            "Cannot locate user configuration directory. Supply --config FILE."
        );
        return Ok(None);
    };
    let dir = root.join("kkrow");
    let path = dir.join("mcp.toml");
    let legacy = root.join("rrudrok").join("mcp.toml");
    if path.is_file() {
        return Ok(Some(path));
    }
    if legacy.is_file() {
        return Ok(Some(legacy));
    }
    if optional {
        return Ok(None);
    }
    std::fs::create_dir_all(&dir)?;
    let mut temp = tempfile::NamedTempFile::new_in(&dir)?;
    temp.write_all(include_bytes!("../../../mcp/kk-agent/config.toml"))?;
    if let Err(err) = temp.persist_noclobber(&path) {
        if err.error.kind() != std::io::ErrorKind::AlreadyExists || !path.is_file() {
            return Err(err.into());
        }
    }
    Ok(Some(path))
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

fn banner() -> Result<String> {
    let rows: [String; 5] = serde_json::from_str(MASCOT_JSON)?;
    let labels = [
        "",
        "\x1b[1;38;2;77;163;255mkkrow  /  MCP\x1b[0m",
        "Kubernetes memory forensics",
        "",
        "Ollama  ·  MCP over stdio",
    ];
    let mut out = String::from("\n");
    for (row, label) in rows.iter().zip(labels) {
        writeln!(out, "  {row}   {label}")?;
    }
    out.push('\n');
    Ok(out)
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

fn configured_agent(
    config: Option<&Path>,
    override_path: Option<OsString>,
) -> Result<Option<OsString>> {
    if override_path.is_some() {
        return Ok(override_path);
    }
    let config = config.context("Cannot locate MCP configuration. Supply --config FILE.")?;
    let text = std::fs::read_to_string(config).context("Cannot read MCP configuration")?;
    let settings: LauncherConfig = toml::from_str(text.trim_start_matches('\u{feff}'))
        .context("Cannot parse MCP configuration")?;
    let Some(path) = settings.paths.agent else {
        return Ok(None);
    };
    let config = std::path::absolute(config)?;
    let directory = config
        .parent()
        .context("Cannot locate MCP configuration directory")?;
    Ok(Some(directory.join(path).into_os_string()))
}

fn start_agent<T>(
    chat: Chat,
    json: bool,
    quiet: bool,
    var: impl Fn(&str) -> Option<OsString>,
    mut start: impl FnMut(Command) -> std::io::Result<T>,
) -> Result<T> {
    let agent_override = var("KKROW_MCP_AGENT").or_else(|| var("RRUDROK_MCP_AGENT"));
    let config_optional = chat.debug && chat.config.is_none() && agent_override.is_some();
    let config = match chat.config.clone().or_else(|| {
        var("KKROW_MCP_CONFIG")
            .or_else(|| var("RRUDROK_MCP_CONFIG"))
            .map(PathBuf::from)
    }) {
        Some(path) if path.is_file() => Some(path),
        Some(_) if config_optional => None,
        Some(path) => anyhow::bail!("MCP configuration file not found: {}", path.display()),
        None => default_config(&var, config_optional)?,
    };
    let configured = configured_agent(config.as_deref(), agent_override)?;
    let search = var("PATH").unwrap_or_default();
    let command =
        |program: &OsStr| agent_command(&chat, config.as_deref(), program, &search, json, quiet);
    let hint = "Activate its Python environment or set paths.agent in the MCP configuration.";
    if let Some(program) = configured {
        return start(command(&program)?)
            .with_context(|| format!("Cannot start configured agent {program:?}. {hint}"));
    }
    match start(command(OsStr::new("kk-agent"))?) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            start(command(OsStr::new("rr-agent"))?).with_context(|| {
                format!("Cannot find kk-agent or start its rr-agent fallback. {hint}")
            })
        }
        result => result.with_context(|| format!("Cannot start kk-agent. {hint}")),
    }
}

fn agent_command(
    chat: &Chat,
    config: Option<&Path>,
    agent: &OsStr,
    search: &OsStr,
    json: bool,
    quiet: bool,
) -> Result<Command> {
    let executable = env::current_exe()?;
    let parent = executable
        .parent()
        .context("Cannot locate kkrow executable")?;
    let agent_dir = Path::new(agent).parent().filter(|dir| dir.is_absolute());
    let path = env::join_paths(
        std::iter::once(parent.to_owned())
            .chain(agent_dir.map(Path::to_owned))
            .chain(env::split_paths(search)),
    )?;
    let mut command = Command::new(agent);
    command
        .env("PATH", path)
        .env("PYTHONUTF8", "1")
        .env_remove("NO_COLOR")
        .env_remove("KKROW_MCP_BANNER")
        .env_remove("RRUDROK_MCP_BANNER")
        .env_remove("KKROW_MASCOT_JSON")
        .env_remove("KKROW_CLI_VERSION")
        .env_remove("KKROW_TUI")
        .arg("--mcp");
    if let Some(config) = config {
        command.arg("--config").arg(config);
    }
    if chat.debug {
        command.arg("--debug");
    }
    if let Some(run) = &chat.run {
        command.arg("--run").arg(run);
    }
    if let Some(case) = &chat.case {
        command.arg("--case").arg(case);
    }
    if json {
        command.arg("--json");
    }
    if let Some(question) = &chat.once {
        command.arg("--once").arg(question);
    } else if !json && !quiet {
        #[cfg(windows)]
        enable_console_colors();
        let banner_text = banner()?;
        command
            .env("KKROW_MCP_BANNER", &banner_text)
            .env("RRUDROK_MCP_BANNER", banner_text)
            .env("KKROW_MASCOT_JSON", MASCOT_JSON)
            .env("KKROW_CLI_VERSION", env!("CARGO_PKG_VERSION"))
            .env("KKROW_TUI", "1");
    }
    Ok(command)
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
    let mut child = start_agent(
        chat,
        json,
        quiet,
        |key| env::var_os(key),
        |mut cmd| cmd.spawn(),
    )?;
    let status = child.wait().context("Cannot wait for the MCP agent")?;
    if !status.success() {
        std::process::exit(status.code().unwrap_or(1));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    fn try_start<T>(
        args: &[&str],
        vars: &[(&str, &str)],
        start: impl FnMut(Command) -> std::io::Result<T>,
    ) -> Result<T> {
        let cli = crate::Cli::try_parse_from(std::iter::once("kkrow").chain(args.iter().copied()))?;
        let crate::Commands::Mcp(chat) = cli.command else {
            panic!("Expected the mcp subcommand");
        };
        start_agent(
            chat,
            cli.json,
            cli.quiet,
            |key| {
                vars.iter()
                    .find(|(name, _)| *name == key)
                    .map(|(_, value)| OsString::from(value))
            },
            start,
        )
    }

    fn command(args: &[&str], vars: &[(&str, &str)]) -> Result<Command> {
        try_start(args, vars, Ok)
    }

    #[test]
    fn draws_the_five_row_sky_blue_mascot() {
        let text = banner().unwrap();
        let rows: Vec<_> = text.lines().filter(|row| !row.is_empty()).collect();
        assert_eq!(rows.len(), 5);
        assert!(rows.iter().all(|row| row.starts_with("  \x1b[")));
        assert!(rows[0].contains("48;2;20;77;158m▀"));
        assert!(rows[2].contains('▀'));
        let mascot: [String; 5] = serde_json::from_str(MASCOT_JSON).unwrap();
        for (row, original) in rows.iter().zip(mascot) {
            assert!(row.starts_with(&format!("  {original}   ")));
        }
        assert!(rows[1].contains("kkrow  /  MCP"));
        assert!(text.contains("Kubernetes memory forensics"));
    }

    #[test]
    fn resolves_agent_from_override_config_or_path() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("mcp.toml");
        let file = config.to_str().unwrap();
        let args = ["mcp", "--config", file];
        std::fs::write(&config, "[paths]\nagent = 'env/kk-agent'\n").unwrap();
        assert_eq!(
            command(&args, &[]).unwrap().get_program(),
            dir.path().join("env/kk-agent").as_os_str()
        );
        assert_eq!(
            command(&args, &[("KKROW_MCP_AGENT", "other-agent")])
                .unwrap()
                .get_program(),
            "other-agent"
        );
        std::fs::write(&config, "[paths]\n").unwrap();
        assert_eq!(command(&args, &[]).unwrap().get_program(), "kk-agent");
    }

    #[test]
    fn falls_back_only_for_a_missing_default_agent() {
        use std::io::ErrorKind::{NotFound, PermissionDenied};
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("mcp.toml");
        let args = [
            "mcp",
            "--config",
            config.to_str().unwrap(),
            "--once",
            "hello",
            "--json",
        ];
        for (settings, vars, failure, fallback) in [
            ("", &[][..], NotFound, true),
            ("", &[][..], PermissionDenied, false),
            ("", &[("KKROW_MCP_AGENT", "kk-agent")][..], NotFound, false),
            ("[paths]\nagent = 'kk-agent'", &[][..], NotFound, false),
        ] {
            std::fs::write(&config, settings).unwrap();
            let mut attempts = Vec::new();
            let result = try_start(&args, vars, |cmd| {
                attempts.push(cmd);
                if attempts.len() == 1 {
                    Err(failure.into())
                } else {
                    Ok(())
                }
            });
            assert_eq!(result.is_ok(), fallback);
            assert_eq!(attempts.len(), if fallback { 2 } else { 1 });
            if fallback {
                assert_eq!(attempts[0].get_program(), "kk-agent");
                assert_eq!(attempts[1].get_program(), "rr-agent");
                assert!(attempts[0].get_args().eq(attempts[1].get_args()));
                assert!(attempts[0].get_envs().eq(attempts[1].get_envs()));
            }
        }
    }

    #[test]
    fn both_mcp_spellings_forward_debug_and_resolve_agent_overrides_without_config() {
        let vars = [
            ("RRUDROK_MCP_AGENT", "legacy-agent"),
            ("KKROW_MCP_AGENT", "new-agent"),
        ];
        for (spelling, vars, expected) in [
            ("mcp", &vars[..1], "legacy-agent"),
            ("--mcp", &vars[..], "new-agent"),
        ] {
            let cmd = command(&[spelling, "--debug"], vars).unwrap();
            assert_eq!(cmd.get_program(), expected);
            assert_eq!(cmd.get_args().collect::<Vec<_>>(), ["--mcp", "--debug"]);
        }
    }

    #[test]
    fn default_config_creates_from_template_and_reuses_current_or_legacy_settings() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_str().unwrap();
        let vars = [("LOCALAPPDATA", root), ("XDG_CONFIG_HOME", root)];
        let current = dir.path().join("kkrow").join("mcp.toml");
        let legacy = dir.path().join("rrudrok").join("mcp.toml");
        let cmd = command(&["mcp"], &vars).unwrap();
        assert_eq!(cmd.get_args().last(), Some(current.as_os_str()));
        assert_eq!(
            std::fs::read(&current).unwrap(),
            include_bytes!("../../../mcp/kk-agent/config.toml")
        );

        std::fs::write(&current, "[paths]\nagent = 'current-agent'\n").unwrap();
        std::fs::create_dir(legacy.parent().unwrap()).unwrap();
        std::fs::write(&legacy, "[paths]\nagent = 'legacy-agent'\n").unwrap();
        let check_default = |path: &Path, agent: &str| {
            let cmd = command(&["mcp", "--debug"], &vars).unwrap();
            assert_eq!(cmd.get_program(), path.with_file_name(agent).as_os_str());
            assert_eq!(cmd.get_args().nth(2), Some(path.as_os_str()));
        };
        check_default(&current, "current-agent");
        std::fs::remove_file(&current).unwrap();
        check_default(&legacy, "legacy-agent");
        assert!(!current.exists());
    }

    #[test]
    fn config_flag_overrides_new_then_legacy_environment_settings() {
        let dir = tempfile::tempdir().unwrap();
        let legacy = dir.path().join("legacy.toml");
        let new = dir.path().join("new.toml");
        let explicit = dir.path().join("explicit.toml");
        for path in [&legacy, &new, &explicit] {
            std::fs::write(path, "").unwrap();
        }
        let mut vars = vec![("RRUDROK_MCP_CONFIG", legacy.to_str().unwrap())];
        let config_arg = |args: &[&str], vars: &[(&str, &str)]| {
            command(args, vars)
                .unwrap()
                .get_args()
                .nth(2)
                .map(PathBuf::from)
                .unwrap()
        };
        assert_eq!(config_arg(&["mcp"], &vars), legacy);
        vars.push(("KKROW_MCP_CONFIG", new.to_str().unwrap()));
        assert_eq!(config_arg(&["mcp"], &vars), new);
        assert_eq!(
            config_arg(&["mcp", "--config", explicit.to_str().unwrap()], &vars),
            explicit
        );
    }

    #[test]
    fn debug_with_agent_override_only_skips_a_missing_implicit_config() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing.toml");
        let file = path.to_str().unwrap();
        let vars = [("KKROW_MCP_CONFIG", file), ("KKROW_MCP_AGENT", "agent")];
        let cmd = command(&["mcp", "--debug"], &vars).unwrap();
        assert_eq!(cmd.get_args().collect::<Vec<_>>(), ["--mcp", "--debug"]);
        for (args, vars) in [
            (&["mcp", "--debug", "--config", file][..], &vars[..]),
            (&["mcp"][..], &vars[..]),
            (&["mcp", "--debug"][..], &vars[..1]),
        ] {
            let error = command(args, vars).unwrap_err().to_string();
            assert!(error.contains("MCP configuration file not found"));
            assert!(error.contains(file));
        }
        std::fs::write(&path, "").unwrap();
        let cmd = command(&["mcp", "--debug"], &vars).unwrap();
        assert_eq!(cmd.get_args().nth(2), Some(path.as_os_str()));
    }

    #[test]
    fn only_interactive_chat_passes_the_full_screen_environment() {
        let vars = [("KKROW_MCP_AGENT", "agent")];
        let banner_text = banner().unwrap();
        let expected = [
            ("KKROW_MCP_BANNER", banner_text.as_str()),
            ("RRUDROK_MCP_BANNER", banner_text.as_str()),
            ("KKROW_MASCOT_JSON", MASCOT_JSON),
            ("KKROW_CLI_VERSION", env!("CARGO_PKG_VERSION")),
            ("KKROW_TUI", "1"),
        ];
        for (flags, interactive) in [
            (&[][..], true),
            (&["--quiet"][..], false),
            (&["--once", "hello"][..], false),
            (&["--once", "hello", "--json"][..], false),
        ] {
            let args = [&["mcp", "--debug"][..], flags].concat();
            let cmd = command(&args, &vars).unwrap();
            let env: std::collections::HashMap<_, _> = cmd.get_envs().collect();
            for (key, value) in expected {
                assert_eq!(
                    env[OsStr::new(key)],
                    interactive.then(|| OsStr::new(value)),
                    "{key}"
                );
            }
        }
    }
}
