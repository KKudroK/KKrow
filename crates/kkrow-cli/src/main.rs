//! Command-line entrypoint for `kkrow` (`init`, `use`, `analyze`, `show`, `ioc`, `mcp`).

mod agent_json;
mod analysis_progress;
mod ioc;
mod mcp;
mod progress_view;
mod render;
mod show;
mod terminal;
mod workspace;

use anyhow::Result;
use clap::error::ContextKind;
use clap::{Args, CommandFactory, Parser, Subcommand};
use kkrow_core::capture::DumpCase;
use kkrow_core::elf_core::{load_pod_manifest_detailed, MissingPodCore};
use kkrow_storage::{
    analyze_and_write_cluster_with_progress, analyze_single_node_with_progress, NodeInputSpec,
};
use render::{render_cluster_analyze, render_single_analyze, Colorizer};
use serde_json::json;
use show::{handle_show, ShowCmd, StructuredCliError};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

#[derive(Parser)]
#[command(
    name = "kkrow",
    bin_name = "kkrow",
    version,
    about = "Kubernetes memory forensics",
    after_help = "Start:   kkrow init case.json\nAnalyze: kkrow analyze --case case.json -o result\nBrowse:  kkrow use result && kkrow show summary\nChat:    kkrow mcp"
)]
struct Cli {
    #[arg(long, global = true, help = "Emit machine-readable JSON")]
    json: bool,

    #[arg(long, global = true, help = "Suppress informational output")]
    quiet: bool,

    // Existing analyzer clients pass --color never to request plain output.
    #[arg(long, global = true, hide = true, value_parser = ["auto", "always", "never"])]
    color: Option<String>,

    #[arg(
        long,
        global = true,
        value_parser = clap::value_parser!(u16).range(40..=500),
        help = "Display width (default: terminal width)"
    )]
    width: Option<u16>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Analyze a memory dump or open a saved result with Ollama and MCP
    #[command(long_flag = "mcp")]
    Mcp(mcp::Chat),
    /// Create an editable input bundle (existing files are preserved)
    Init {
        #[arg(default_value = "case.json")]
        path: PathBuf,
    },
    /// Select a Schema v13 result for subsequent `show` and `ioc search` commands
    Use { path: PathBuf },
    /// Analyze one node or multiple nodes into a standalone Schema v13 analysis.db
    Analyze(Box<AnalyzeCmd>),
    /// Read saved Schema v13 memory evidence, reconstructed code, and provenance activities
    Show(Box<ShowCmd>),
    /// Register a VirusTotal key or select an analysis result for IoC lookup
    Ioc(ioc::IocArgs),
}

#[derive(Args)]
struct AnalyzeCmd {
    #[arg(
        long = "case",
        conflicts_with_all = [
            "kernel_dumps",
            "isf",
            "pod_manifests",
            "pod_core_dirs",
            "container_core_manifests",
            "daemon_cores"
        ],
        help = "JSON bundle with explicit node-to-input mapping; paths relative to this file"
    )]
    case_file: Option<PathBuf>,

    #[arg(
        long,
        help = "Validate input structure and node attribution without running analysis"
    )]
    check_inputs: bool,

    #[arg(
        long = "kernel-dump",
        required_unless_present = "case_file",
        help = "KernelDump directory (repeatable for multi-node)"
    )]
    kernel_dumps: Vec<PathBuf>,

    #[arg(
        long = "isf",
        required_unless_present = "case_file",
        help = "ISF JSON/XZ symbol file or symbols directory"
    )]
    isf: Vec<PathBuf>,

    #[arg(
        long = "pod-manifest",
        help = "PodDump manifest.json path (repeatable)"
    )]
    pod_manifests: Vec<PathBuf>,

    #[arg(
        long = "pod-core-dir",
        help = "Directory searched for PodDump ELF core files (repeatable)"
    )]
    pod_core_dirs: Vec<PathBuf>,

    #[arg(
        long = "container-core-manifest",
        help = "Manifest for Core files captured from a container outside PodDump (repeatable)"
    )]
    container_core_manifests: Vec<PathBuf>,

    #[arg(
        long = "daemon-core",
        help = "Host containerd/shim/kubelet ELF core dump path(s) (repeatable)"
    )]
    daemon_cores: Vec<PathBuf>,

    #[arg(
        long = "out",
        short = 'o',
        default_value = "result",
        help = "New output analysis directory"
    )]
    out: PathBuf,

    #[arg(
        long = "verify-hashes",
        help = "Compute and verify SHA-256 hashes of inputs"
    )]
    verify_hashes: bool,

    #[arg(
        long = "skip-aead-core-scan",
        help = "Skip broad Pod Core ciphertext search while retaining targeted AEAD checks"
    )]
    skip_aead_core_scan: bool,

    #[arg(long = "timeout", help = "Soft analysis timeout budget in seconds")]
    timeout: Option<u64>,

    #[arg(
        long = "control-socket-path",
        help = "Additional exact control-socket pathname candidate (repeatable)"
    )]
    control_socket_paths: Vec<String>,
}

fn ancestor_match(a: &Path, b: &Path) -> bool {
    let Ok(ac) = std::fs::canonicalize(a) else {
        return false;
    };
    let Ok(bc) = std::fs::canonicalize(b) else {
        return false;
    };
    let ap = ac.parent().and_then(Path::parent);
    let bp = bc.parent();
    ap.is_some() && ap == bp
}

fn distribute_manifests_to_nodes(
    cmd: &AnalyzeCmd,
) -> Result<(Vec<NodeInputSpec>, Vec<MissingPodCore>)> {
    let mut specs: Vec<NodeInputSpec> = cmd
        .kernel_dumps
        .iter()
        .map(|kd| NodeInputSpec {
            kernel_dump_dir: kd.clone(),
            isf_candidates: cmd.isf.clone(),
            pod_core_dirs: cmd.pod_core_dirs.clone(),
            verify_hashes: cmd.verify_hashes,
            ..Default::default()
        })
        .collect();
    if specs.len() == 1 {
        specs[0].pod_manifest_paths = cmd.pod_manifests.clone();
        specs[0].container_core_manifests = cmd.container_core_manifests.clone();
        specs[0].daemon_core_paths = cmd.daemon_cores.clone();
    } else {
        let meta = cmd
            .kernel_dumps
            .iter()
            .map(|p| {
                DumpCase::open(p, false).map(|c| {
                    (
                        c.source_node_name().to_owned(),
                        c.source_boot_id().to_owned(),
                    )
                })
            })
            .collect::<Result<Vec<_>>>()?;
        for path in &cmd.pod_manifests {
            let pod = load_pod_manifest_detailed(path, &cmd.pod_core_dirs, false)?;
            let candidates = meta
                .iter()
                .enumerate()
                .filter(|(_, (name, boot))| {
                    let known_boot = pod.boot_id.as_deref().filter(|s| !s.is_empty());
                    let known_node = pod.node.as_deref().filter(|s| !s.is_empty());
                    (known_boot.is_some() || known_node.is_some())
                        && known_boot.is_none_or(|s| s.eq_ignore_ascii_case(boot))
                        && known_node.is_none_or(|s| s.eq_ignore_ascii_case(name))
                })
                .map(|(i, _)| i)
                .collect::<Vec<_>>();
            anyhow::ensure!(
                candidates.len() == 1,
                "Cannot uniquely assign PodDump {}; use --case with explicit node inputs",
                path.display()
            );
            specs[candidates[0]].pod_manifest_paths.push(path.clone());
        }
        for path in &cmd.container_core_manifests {
            let (manifest, _) = kkrow_core::elf_core::load_container_core_manifest(path, false)?;
            let candidates = meta
                .iter()
                .enumerate()
                .filter(|(_, (name, boot))| {
                    manifest.node.eq_ignore_ascii_case(name)
                        && manifest.boot_id.eq_ignore_ascii_case(boot)
                })
                .map(|(i, _)| i)
                .collect::<Vec<_>>();
            anyhow::ensure!(
                candidates.len() == 1,
                "Cannot uniquely assign container Core {}; use --case",
                path.display()
            );
            specs[candidates[0]]
                .container_core_manifests
                .push(path.clone());
        }
        for path in &cmd.daemon_cores {
            let matches = cmd
                .kernel_dumps
                .iter()
                .enumerate()
                .filter(|(_, kd)| ancestor_match(path, kd))
                .map(|(i, _)| i)
                .collect::<Vec<_>>();
            anyhow::ensure!(
                matches.len() == 1,
                "Cannot uniquely assign daemon core {}; use --case",
                path.display()
            );
            specs[matches[0]].daemon_core_paths.push(path.clone());
        }
    }
    let missing_cores = workspace::validate_specs(&specs)?;
    Ok((specs, missing_cores))
}

fn handle_analyze(cmd: &AnalyzeCmd, json_out: bool, quiet: bool, col: Colorizer) -> Result<()> {
    let t0 = Instant::now();
    let mut progress = analysis_progress::AnalysisProgress::new(
        !quiet && !json_out && !cmd.check_inputs,
        t0,
        col.enabled(),
    );
    let stage = progress
        .reporter
        .start("input", "validate inputs / node and boot identity");
    let (case, mut specs, missing_cores) = if let Some(path) = &cmd.case_file {
        let (case, specs, missing_cores) = workspace::load_case(path, cmd.verify_hashes)?;
        (Some(case), specs, missing_cores)
    } else {
        let (specs, missing_cores) = distribute_manifests_to_nodes(cmd)?;
        (None, specs, missing_cores)
    };
    for spec in &mut specs {
        spec.skip_aead_core_scan = cmd.skip_aead_core_scan;
        spec.control_socket_options
            .endpoint_rules
            .extend(cmd.control_socket_paths.iter().cloned());
    }
    if !cmd.check_inputs {
        progress.configure(&specs, cmd.verify_hashes)?;
    }
    stage.finish("complete");
    if cmd.check_inputs {
        if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "status": "input_structure_valid",
                    "cluster": case.as_ref().map(|c| &c.cluster),
                    "nodes": specs.len(),
                    "payload_hash_verified": false,
                    "declared_complete_pod_cores_available": missing_cores.is_empty(),
                    "missing_pod_cores": missing_cores,
                    "pod_manifests": specs.iter().map(|s| s.pod_manifest_paths.len()).sum::<usize>(),
                }))?
            );
        } else if !quiet {
            println!(
                "INPUTS  {} nodes  {} PodDump manifests  structure valid{}",
                specs.len(),
                specs
                    .iter()
                    .map(|s| s.pod_manifest_paths.len())
                    .sum::<usize>(),
                if missing_cores.is_empty() {
                    ""
                } else {
                    "  incomplete PodDump payloads"
                },
            );
            for core in &missing_cores {
                println!(
                    "  Missing Core {} for target {} in {}",
                    kkrow_core::elf_image::safe_text(&core.file_name),
                    core.target_id,
                    kkrow_core::elf_image::safe_text(&core.manifest_path.to_string_lossy())
                );
            }
        }
        return Ok(());
    }
    anyhow::ensure!(
        !cmd.out.exists(),
        "Output already exists: {}; choose a new -o directory",
        cmd.out.display()
    );
    let scope = workspace::case_scope(case.as_ref(), &specs)?;
    let outcome = (|| -> Result<()> {
        if specs.len() == 1 {
            let sum =
                analyze_single_node_with_progress(&specs[0], &cmd.out, None, &progress.reporter)?;
            let finalizing = progress
                .reporter
                .start("finalize", "save case / timing records");
            std::fs::write(cmd.out.join("case_scope.json"), &scope)?;
            finalizing.finish("complete");
            progress.save(&cmd.out, cmd.verify_hashes, "finished")?;
            progress.finish();
            let elapsed_ms = t0.elapsed().as_millis();
            if let Some(budget) = cmd.timeout {
                if t0.elapsed().as_secs() > budget && !quiet && !json_out {
                    eprintln!(
                        "warning: analysis exceeded soft --timeout {}s (took {}ms)",
                        budget, elapsed_ms
                    );
                }
            }
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "mode": "single_node",
                        "schema_version": 13,
                        "run_id": sum.run_id,
                        "status": sum.overall_status,
                        "node_name": sum.node_name,
                        "boot_id": sum.boot_id,
                        "kernel_release": sum.kernel_release,
                        "capture_policy": sum.capture_policy,
                        "post_analysis_hash_verified": sum.post_analysis_hash_verified,
                        "available_payload_hash_verified": cmd.verify_hashes,
                        "record_count": sum.record_count,
                        "warning_count": sum.warning_count,
                        "error_count": sum.error_count,
                        "output_dir": sum.out_dir,
                        "elapsed_ms": elapsed_ms,
                    }))?
                );
            } else if !quiet {
                render_single_analyze(&sum, elapsed_ms, col);
            }
        } else {
            let sum =
                analyze_and_write_cluster_with_progress(&specs, &cmd.out, &progress.reporter)?;
            let finalizing = progress
                .reporter
                .start("finalize", "save case / timing records");
            std::fs::write(cmd.out.join("case_scope.json"), &scope)?;
            finalizing.finish("complete");
            progress.save(&cmd.out, cmd.verify_hashes, "finished")?;
            progress.finish();
            let elapsed_ms = t0.elapsed().as_millis();
            if json_out {
                let mut val = serde_json::to_value(&sum)?;
                if let Some(obj) = val.as_object_mut() {
                    obj.insert("schema_version".to_string(), json!(13));
                    obj.insert("elapsed_ms".to_string(), json!(elapsed_ms));
                }
                println!("{}", serde_json::to_string_pretty(&val)?);
            } else if !quiet {
                render_cluster_analyze(&sum, elapsed_ms, col);
            }
        }
        Ok(())
    })();
    let saved = progress.save(
        &cmd.out,
        cmd.verify_hashes,
        if outcome.is_ok() {
            "finished"
        } else {
            "failed"
        },
    );
    progress.finish();
    outcome?;
    saved?;
    Ok(())
}

fn run(cli: Cli) -> Result<ExitCode> {
    terminal::configure(cli.width);
    let col = Colorizer::from_mode(cli.color.as_deref().unwrap_or("auto"));

    match cli.command {
        Commands::Mcp(chat) => {
            anyhow::ensure!(cli.color.is_none(), "--color is not supported in MCP mode.");
            mcp::launch(chat, cli.json, cli.quiet)
        }
        Commands::Init { path } => {
            workspace::init_case(&path)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "status": "created",
                        "path": path,
                    }))?
                );
            } else if !cli.quiet {
                println!("Created {}", path.display());
            }
            Ok(())
        }
        Commands::Use { path } => {
            let selected = workspace::select_output(&path)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "status": "selected",
                        "out": selected,
                    }))?
                );
            } else if !cli.quiet {
                println!("Selected {}", workspace::clean_display_path(&selected));
            }
            Ok(())
        }
        Commands::Analyze(cmd) => handle_analyze(&cmd, cli.json, cli.quiet, col),
        Commands::Show(cmd) => handle_show(&cmd, cli.json, col),
        Commands::Ioc(args) => return ioc::run(args, cli.json, cli.quiet),
    }?;
    Ok(ExitCode::SUCCESS)
}

fn entry() -> ExitCode {
    let cli = Cli::try_parse().unwrap_or_else(|error| {
        if error.use_stderr() {
            // Clap may quote a key pasted into an IoC command. The usage also
            // identifies `help ioc`, while invalid option values may have no usage.
            let ioc_usage = error.get(ContextKind::Usage).is_some_and(|usage| {
                let usage = usage.to_string();
                let mut words = usage.split_whitespace();
                matches!(
                    (words.next(), words.next(), words.next()),
                    (
                        Some("Usage:"),
                        Some("kkrow" | "rrudrok" | "kkrow.exe" | "rrudrok.exe"),
                        Some("ioc")
                    )
                )
            });
            if ioc_usage
                || Cli::command()
                    .ignore_errors(true)
                    .try_get_matches()
                    .is_ok_and(|matches| matches.subcommand_name() == Some("ioc"))
            {
                ioc::usage_error(error.kind()).exit();
            }
        }
        error.exit();
    });
    let json_out = cli.json;
    match run(cli) {
        Ok(code) => code,
        Err(err) => {
            if let Some(se) = err.downcast_ref::<StructuredCliError>() {
                render::emit_error(json_out, se.code, &se.message, se.hint.as_deref());
            } else {
                render::emit_error(json_out, "query_error", &format!("{err:#}"), None);
            }
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    // Match Linux's 8 MiB stack size on platforms (like Windows) with a 1 MiB default main stack.
    let handle = std::thread::Builder::new()
        .name("kkrow-main".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(entry);
    match handle {
        Ok(h) => h
            .join()
            .unwrap_or_else(|payload| std::panic::resume_unwind(payload)),
        Err(_) => entry(),
    }
}
