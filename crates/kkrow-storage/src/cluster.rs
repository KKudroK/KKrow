//! Single-pass Schema v13 single-node and multi-node cluster orchestration,
//! plus 4-tier horizontal correlation across nodes (`peer_relations`).

use anyhow::{bail, ensure, Context, Result};
use chrono::Utc;
use kkrow_core::capture::DumpCase;
use kkrow_core::elf_core::{
    load_container_core_manifest, load_pod_manifest_detailed, PodManifestLoaded, PodTarget,
};
use kkrow_core::isf::Isf;
use kkrow_core::progress::Reporter;
use rayon::prelude::*;
use rusqlite::{params, Connection, OpenFlags};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Condvar, Mutex};

use crate::blob_store::{deterministic_capture_id, init_v13_database, BlobWriter, SCHEMA_VERSION};
use crate::net::{
    format_capture_timestamp, is_loopback_or_unspecified, normalize_ip, normalize_tcp_state,
    slugify_node,
};
use crate::writer::{
    finalize_v13_database, ingest_node_into_v13, new_run_id, resolve_isf_for_kernel,
    seal_v13_journal, write_single_node_v13, SingleNodeWriteSummary, WriteParams,
};

/// Explicit analysis input specification for one cluster node.
#[derive(Debug, Clone, Default)]
pub struct NodeInputSpec {
    pub kernel_dump_dir: PathBuf,
    pub isf_candidates: Vec<PathBuf>,
    pub pod_manifest_paths: Vec<PathBuf>,
    pub pod_core_dirs: Vec<PathBuf>,
    pub container_core_manifests: Vec<PathBuf>,
    pub daemon_core_paths: Vec<PathBuf>,
    pub snapshot_pod_ips: BTreeMap<String, IpAddr>,
    pub verify_hashes: bool,
    pub skip_aead_core_scan: bool,
    pub isolation_options: kkrow_core::isolation::IsolationOptions,
    pub control_socket_options: kkrow_core::control_socket::ControlSocketOptions,
}

/// Summary returned after multi-node analysis + 4-tier horizontal correlation.
#[derive(Debug, Clone, Serialize)]
pub struct ClusterWriteSummary {
    pub out_dir: PathBuf,
    pub run_id: String,
    pub overall_status: String,
    pub node_count: usize,
    pub total_pods: usize,
    pub unique_pods: usize,
    pub pod_observations: usize,
    pub relation_count: usize,
    pub cross_node_relation_count: usize,
    pub intra_node_relation_count: usize,
    pub no_cross_link_nodes: Vec<String>,
    pub nodes: Vec<NodeRunSummary>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeRunSummary {
    pub node_id: String,
    pub node_name: String,
    pub boot_id: String,
    pub kernel_release: String,
    pub capture_policy: String,
    pub overall_status: String,
    pub sub_output_dir: String,
    pub cross_node_link_count: usize,
    pub isolation_status: String,
}

#[derive(Debug, Clone, Default)]
pub struct NodeNetworkEvidence {
    pub node_id: String,
    pub node_name: String,
    pub capture_started_utc: Option<String>,
    pub capture_started_ns: Option<i64>,
    pub host_netns: BTreeSet<i64>,
    pub pods: Vec<PodRow>,
    pub sockets: Vec<SocketRow>,
    pub timewaits: Vec<TimewaitRow>,
    pub conntracks: Vec<ConntrackRow>,
}

#[derive(Debug, Clone, Default)]
pub struct PodRow {
    pub pod_uid: String,
    pub pod_name: Option<String>,
    pub pod_ip: Option<String>,
    pub netns_inum: Option<i64>,
    pub ram_artifacts: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct SocketRow {
    pub protocol: String,
    pub state: String,
    pub src_ip: String,
    pub src_port: i64,
    pub dst_ip: String,
    pub dst_port: i64,
    pub first_owner_pid: Option<i64>,
    pub first_owner_pkey: Option<String>,
    pub first_owner_pod_uid: Option<String>,
    pub netns_inum: Option<i64>,
    pub snd_nxt: Option<i64>,
    pub rcv_nxt: Option<i64>,
    pub snd_una: Option<i64>,
    pub copied_seq: Option<i64>,
    pub payload_preview: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct TimewaitRow {
    pub src_ip: String,
    pub src_port: i64,
    pub dst_ip: String,
    pub dst_port: i64,
    pub netns_inum: Option<i64>,
    pub tw_snd_nxt: Option<i64>,
    pub tw_rcv_nxt: Option<i64>,
}

#[derive(Debug, Clone, Default)]
pub struct ConntrackRow {
    pub protocol: String,
    pub netns_inum: Option<i64>,
    pub zone_id: Option<i64>,
    pub orig_src_ip: String,
    pub orig_src_port: i64,
    pub orig_dst_ip: String,
    pub orig_dst_port: i64,
    pub reply_src_ip: String,
    pub reply_src_port: i64,
    pub reply_dst_ip: String,
    pub reply_dst_port: i64,
    pub status_bits: i64,
}

#[derive(Debug, Clone, Default)]
pub struct CorrelatedRelation {
    pub relation_id: String,
    pub relation_kind: String,
    pub tier: String,
    pub src_node_id: String,
    pub src_node: String,
    pub src_pod_uid: String,
    pub src_pod_name: Option<String>,
    pub src_process_key: Option<String>,
    pub src_pid: Option<i64>,
    pub src_endpoint: String,
    pub dst_node_id: String,
    pub dst_node: String,
    pub dst_pod_uid: String,
    pub dst_pod_name: Option<String>,
    pub dst_process_key: Option<String>,
    pub dst_pid: Option<i64>,
    pub dst_endpoint: String,
    pub service_vip: Option<String>,
    pub protocol: String,
    pub observed_clock_domain: Option<String>,
    pub observed_at: Option<String>,
    pub confidence: String,
    pub basis_json: String,
    pub flow_category: String,
}

struct AnalyzedNode {
    node_id: String,
    isf_path: PathBuf,
    manifests: Vec<PodManifestLoaded>,
    pod_targets: Vec<PodTarget>,
    pod_core_dirs: Vec<PathBuf>,
    kernel_report: kkrow_kernel::KernelAnalysisReport,
    runtime_results: Vec<kkrow_runtime::TargetAnalysisResult>,
    verify_hashes: bool,
    skip_aead_core_scan: bool,
    snapshot_pod_ips: BTreeMap<String, IpAddr>,
    started_at: String,
    finished_at: String,
}

fn analyze_node_in_memory(
    node_id: String,
    spec: &NodeInputSpec,
    preloaded_isf: Option<(PathBuf, Arc<Isf>)>,
    progress: &Reporter,
) -> Result<AnalyzedNode> {
    let started_at = Utc::now().to_rfc3339();
    let stage = progress.start(
        "input",
        if spec.verify_hashes {
            "KernelDump / SHA-256 verification"
        } else {
            "open KernelDump (no payload hash check)"
        },
    );
    let case = Arc::new(
        DumpCase::open(&spec.kernel_dump_dir, spec.verify_hashes).with_context(|| {
            format!(
                "Failed to open kernel dump {}",
                spec.kernel_dump_dir.display()
            )
        })?,
    );
    stage.finish("complete");
    let progress = progress.for_node(case.source_node_name());
    let stage = progress.start("input", "select / load ISF");
    let (isf_path, isf) = match preloaded_isf {
        Some((p, cached)) => (p, cached),
        None => {
            let p = resolve_isf_for_kernel(&case, &spec.isf_candidates)?;
            let loaded = Arc::new(
                Isf::load(&p).with_context(|| format!("Failed to load ISF {}", p.display()))?,
            );
            (p, loaded)
        }
    };
    stage.finish("complete");

    let mut manifests: Vec<PodManifestLoaded> = Vec::new();
    let mut pod_targets: Vec<PodTarget> = Vec::new();
    for mp in &spec.pod_manifest_paths {
        let stage = progress.start("input", &format!("PodDump manifest: {}", mp.display()));
        let loaded = load_pod_manifest_detailed(mp, &spec.pod_core_dirs, spec.verify_hashes)?;
        stage.finish("complete");
        pod_targets.extend(loaded.targets.iter().cloned());
        manifests.push(loaded);
    }
    for mp in &spec.container_core_manifests {
        let stage = progress.start(
            "input",
            &format!("external container Core: {}", mp.display()),
        );
        let (_, targets) = load_container_core_manifest(mp, spec.verify_hashes)?;
        pod_targets.extend(targets);
        stage.finish("complete");
    }
    let target_pids: HashSet<i64> = pod_targets.iter().map(|t| t.host_pid).collect();

    let kernel_stage = progress.start("kernel", "kernel analysis");
    let kernel_report = kkrow_kernel::analyze_kernel_with_isolation_options_and_progress(
        Arc::clone(&case),
        isf,
        &target_pids,
        &spec.daemon_core_paths,
        &kkrow_core::control_socket::CaptureScope {
            capture_id: deterministic_capture_id(
                case.source_node_name(),
                case.source_boot_id(),
                &case.manifest_sha256,
                case.image_size,
            ),
            node_name: case.source_node_name().into(),
            boot_id: case.source_boot_id().into(),
        },
        &spec.control_socket_options,
        &spec.isolation_options,
        &progress,
    )?;
    kernel_stage.finish("complete");

    let mut pod_names: HashMap<&str, HashSet<&str>> = HashMap::new();
    for hint in &kernel_report.slab.pod_hints {
        if let Some(name) = hint.pod_name.as_deref() {
            pod_names.entry(&hint.pod_uid).or_default().insert(name);
        }
    }

    let mut runtime_results: Vec<kkrow_runtime::TargetAnalysisResult> = pod_targets
        .par_iter()
        .map(|target| {
            let mut target_progress = progress.for_target(target);
            if target.pod_name.is_none() {
                if let Some(names) = target.pod_uid.as_deref().and_then(|uid| pod_names.get(uid)) {
                    if names.len() == 1 {
                        target_progress =
                            target_progress.with_pod_name(names.iter().next().unwrap());
                    }
                }
            }
            kkrow_runtime::analyze_target_with_progress(target, &target_progress)
        })
        .collect();

    let daemon_stage = progress.start("runtime", "host daemon Go runtime extraction");
    let daemon_runtime_results = analyze_host_daemons(spec, &case, &kernel_report, &progress);
    runtime_results.extend(daemon_runtime_results);
    daemon_stage.finish("complete");

    let finished_at = Utc::now().to_rfc3339();
    Ok(AnalyzedNode {
        node_id,
        isf_path,
        manifests,
        pod_targets,
        pod_core_dirs: spec.pod_core_dirs.clone(),
        kernel_report,
        runtime_results,
        verify_hashes: spec.verify_hashes,
        skip_aead_core_scan: spec.skip_aead_core_scan,
        snapshot_pod_ips: spec.snapshot_pod_ips.clone(),
        started_at,
        finished_at,
    })
}

/// Analyze a single node: kernel, parallel PodDump targets, then standalone v13 `analysis.db`.
pub fn analyze_single_node(
    spec: &NodeInputSpec,
    out_dir: &Path,
    run_id: Option<&str>,
) -> Result<SingleNodeWriteSummary> {
    analyze_single_node_with_progress(spec, out_dir, run_id, &Reporter::default())
}

pub fn analyze_single_node_with_progress(
    spec: &NodeInputSpec,
    out_dir: &Path,
    run_id: Option<&str>,
    progress: &Reporter,
) -> Result<SingleNodeWriteSummary> {
    let rid = run_id.map(str::to_string).unwrap_or_else(new_run_id);
    let analyzed = analyze_node_in_memory("node".to_string(), spec, None, progress)?;
    let wp = WriteParams {
        out_dir,
        run_id: &rid,
        kernel_report: &analyzed.kernel_report,
        isf_path: &analyzed.isf_path,
        pod_manifests: &analyzed.manifests,
        pod_targets: &analyzed.pod_targets,
        pod_core_dirs: &analyzed.pod_core_dirs,
        runtime_results: &analyzed.runtime_results,
        verify_hashes: analyzed.verify_hashes,
        started_at: &analyzed.started_at,
        finished_at: &analyzed.finished_at,
    };
    write_single_node_v13(
        &wp,
        progress,
        analyzed.skip_aead_core_scan,
        &analyzed.snapshot_pod_ips,
    )
}

/// Analyze >= 2 nodes in parallel and write ONE unified Schema v13 `out_dir/analysis.db`
/// in a single pass, followed by 4-tier horizontal correlation and cluster finalization.
pub fn analyze_and_write_cluster(
    node_specs: &[NodeInputSpec],
    out_dir: &Path,
) -> Result<ClusterWriteSummary> {
    analyze_and_write_cluster_with_progress(node_specs, out_dir, &Reporter::default())
}

pub fn analyze_and_write_cluster_with_progress(
    node_specs: &[NodeInputSpec],
    out_dir: &Path,
    progress: &Reporter,
) -> Result<ClusterWriteSummary> {
    ensure!(
        !node_specs.is_empty(),
        "analyze_and_write_cluster requires at least one node"
    );
    fs::create_dir_all(out_dir)?;

    let started_at = Utc::now().to_rfc3339();
    let cluster_run_id = new_run_id();

    // Assign deterministic unique node_id slugs before spawning parallel workers.
    let mut used_slugs: HashSet<String> = HashSet::new();
    let mut node_plans: Vec<(String, &NodeInputSpec)> = Vec::with_capacity(node_specs.len());
    let stage = progress.start("input", "prepare node inputs");
    for (idx, spec) in node_specs.iter().enumerate() {
        let raw_name = DumpCase::open(&spec.kernel_dump_dir, false)
            .ok()
            .map(|c| c.source_node_name().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                spec.kernel_dump_dir
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("node_{}", idx + 1))
            });
        let base_slug = slugify_node(&raw_name);
        let mut slug = base_slug.clone();
        let mut suffix = 2usize;
        while !used_slugs.insert(slug.clone()) {
            slug = format!("{base_slug}_{suffix}");
            suffix += 1;
        }
        node_plans.push((slug, spec));
    }
    stage.finish("complete");

    // Preload distinct resolved ISFs once across nodes sharing the same kernel.
    let mut isf_cache: HashMap<PathBuf, Arc<Isf>> = HashMap::new();
    let mut preloaded_isfs: Vec<Option<(PathBuf, Arc<Isf>)>> = Vec::with_capacity(node_plans.len());
    for (slug, spec) in &node_plans {
        let np = progress.for_node(slug);
        let stage = np.start("input", "resolve / parse shared ISF");
        let cached = if let Ok(c) = DumpCase::open(&spec.kernel_dump_dir, false) {
            if let Ok(p) = resolve_isf_for_kernel(&c, &spec.isf_candidates) {
                let canon = p.canonicalize().unwrap_or_else(|_| p.clone());
                if let Some(arc) = isf_cache.get(&canon) {
                    Some((p, Arc::clone(arc)))
                } else {
                    let loaded = Arc::new(
                        Isf::load(&p)
                            .with_context(|| format!("Failed to load ISF {}", p.display()))?,
                    );
                    isf_cache.insert(canon, Arc::clone(&loaded));
                    Some((p, loaded))
                }
            } else {
                None
            }
        } else {
            None
        };
        preloaded_isfs.push(cached);
        stage.finish("complete");
    }

    // Later batches can fail. Publish only the sealed catalog, on the same filesystem.
    let staging = tempfile::Builder::new()
        .prefix(".kkrow-")
        .tempdir_in(out_dir)?;
    let db_path = staging.path().join("analysis.db");
    let mut conn = init_v13_database(&db_path)?;
    let mut blobs = BlobWriter::new();

    conn.execute(
        "INSERT INTO analysis_runs(
            run_id, schema_version, tool_version, mode, started_at, finished_at,
            overall_status, view_state
         ) VALUES (?1, ?2, ?3, 'cluster', ?4, ?4, 'running', 'building')",
        params![
            cluster_run_id,
            SCHEMA_VERSION,
            env!("CARGO_PKG_VERSION"),
            started_at,
        ],
    )?;

    let mut node_summaries: Vec<NodeRunSummary> = Vec::with_capacity(node_plans.len());
    let mut overall_partial = false;
    let explicit_cap = std::env::var("KKROW_NODE_BATCH_SIZE")
        .or_else(|_| std::env::var("RRUDROK_NODE_BATCH_SIZE"))
        .ok()
        .map(|v| v.parse::<std::num::NonZeroUsize>())
        .transpose()
        .context("KKROW_NODE_BATCH_SIZE must be a positive integer")?
        .map(|n| n.get());

    struct PipelineState {
        next_idx: usize,
        permits: usize,
        aborted: bool,
    }
    struct Permit<'a>(&'a (Mutex<PipelineState>, Condvar));
    impl Drop for Permit<'_> {
        fn drop(&mut self) {
            let mut guard = self.0 .0.lock().unwrap_or_else(|e| e.into_inner());
            guard.permits += 1;
            self.0 .1.notify_one();
        }
    }

    let max_in_flight = pipeline_concurrency(available_memory(), node_plans.len(), explicit_cap);
    let sync = (
        Mutex::new(PipelineState {
            next_idx: 0,
            permits: max_in_flight,
            aborted: false,
        }),
        Condvar::new(),
    );
    let summary = std::thread::scope(|scope| -> Result<ClusterWriteSummary> {
        let (ready_tx, ready_rx) = mpsc::channel::<(usize, Result<AnalyzedNode>, Permit<'_>)>();
        let (drop_tx, drop_rx) = mpsc::channel::<(AnalyzedNode, Permit<'_>)>();

        // Free each committed node on a single background thread so large heap teardowns
        // overlap with the next node's SQLite ingestion or finalization, while keeping the
        // node's memory permit held until teardown completes.
        scope.spawn(move || {
            for (node, permit) in drop_rx {
                drop(node);
                drop(permit);
            }
        });

        for _ in 0..max_in_flight {
            let tx = ready_tx.clone();
            let plans = &node_plans;
            let isfs = &preloaded_isfs;
            let sync = &sync;
            scope.spawn(move || loop {
                let (idx, permit) = {
                    let mut guard = sync.0.lock().unwrap_or_else(|e| e.into_inner());
                    loop {
                        if guard.aborted || guard.next_idx >= plans.len() {
                            return;
                        }
                        if guard.permits > 0 {
                            guard.permits -= 1;
                            let idx = guard.next_idx;
                            guard.next_idx += 1;
                            break (idx, Permit(sync));
                        }
                        guard = sync.1.wait(guard).unwrap_or_else(|e| e.into_inner());
                    }
                };
                let (slug, spec) = &plans[idx];
                let res = analyze_node_in_memory(
                    slug.clone(),
                    spec,
                    isfs[idx].clone(),
                    &progress.for_node(slug),
                );
                if res.is_err() {
                    let mut guard = sync.0.lock().unwrap_or_else(|e| e.into_inner());
                    guard.aborted = true;
                    sync.1.notify_all();
                }
                if tx.send((idx, res, permit)).is_err() {
                    return;
                }
            });
        }
        drop(ready_tx);

        let mut pending: BTreeMap<usize, (AnalyzedNode, Permit<'_>)> = BTreeMap::new();
        let mut next_commit = 0usize;
        let mut ingest_res: Result<()> = Ok(());
        while next_commit < node_plans.len() {
            if let Some((node, permit)) = pending.remove(&next_commit) {
                let wp = WriteParams {
                    out_dir,
                    run_id: &cluster_run_id,
                    kernel_report: &node.kernel_report,
                    isf_path: &node.isf_path,
                    pod_manifests: &node.manifests,
                    pod_targets: &node.pod_targets,
                    pod_core_dirs: &node.pod_core_dirs,
                    runtime_results: &node.runtime_results,
                    verify_hashes: node.verify_hashes,
                    started_at: &node.started_at,
                    finished_at: &node.finished_at,
                };
                let commit_step = (|| -> Result<crate::writer::NodeIngestOutcome> {
                    let tx = conn.transaction()?;
                    let outcome = ingest_node_into_v13(
                        &tx,
                        &mut blobs,
                        &wp,
                        &node.node_id,
                        node.skip_aead_core_scan,
                        &node.snapshot_pod_ips,
                        &progress.for_node(&node.node_id),
                    )?;
                    tx.commit()?;
                    Ok(outcome)
                })();
                match commit_step {
                    Ok(outcome) => {
                        let _ = drop_tx.send((node, permit));
                        if outcome.overall_status != "complete" {
                            overall_partial = true;
                        }
                        node_summaries.push(NodeRunSummary {
                            node_id: outcome.node_id,
                            node_name: outcome.node_name,
                            boot_id: outcome.boot_id,
                            kernel_release: outcome.kernel_release,
                            capture_policy: outcome.capture_policy,
                            overall_status: outcome.overall_status,
                            sub_output_dir: String::new(),
                            cross_node_link_count: 0,
                            isolation_status: outcome.isolation_status,
                        });
                        next_commit += 1;
                        continue;
                    }
                    Err(err) => {
                        drop(node);
                        drop(permit);
                        ingest_res = Err(err);
                        break;
                    }
                }
            }
            match ready_rx.recv() {
                Ok((idx, Ok(node), permit)) => {
                    pending.insert(idx, (node, permit));
                }
                Ok((_idx, Err(err), permit)) => {
                    drop(permit);
                    ingest_res = Err(err);
                    break;
                }
                Err(_) => break,
            }
        }
        if ingest_res.is_err() {
            let mut guard = sync.0.lock().unwrap_or_else(|e| e.into_inner());
            guard.aborted = true;
            sync.1.notify_all();
        }
        drop(pending);
        drop(ready_rx);
        drop(drop_tx);
        ingest_res?;

        correlate_and_finalize_cluster(
            &mut conn,
            &mut blobs,
            out_dir,
            &cluster_run_id,
            if overall_partial {
                "partial"
            } else {
                "complete"
            },
            node_summaries,
            progress,
        )
    })?;
    drop(conn);
    fs::rename(&db_path, out_dir.join("analysis.db"))
        .context("Failed to publish completed analysis.db")?;
    Ok(summary)
}

// The four-node SSD runs peaked around 7 GiB. Leave room for SQLite, the OS and
// other applications; these are admission estimates, not per-input upper bounds.
fn node_batch_size(available: Option<u64>, remaining: usize) -> usize {
    const GIB: u64 = 1 << 30;
    available.map_or(remaining, |bytes| {
        remaining.min((bytes.saturating_sub(2 * GIB) / (2 * GIB)).max(1) as usize)
    })
}

/// Cap default pipelined in-flight nodes so overlapping analysis, SQLite ingestion, and
/// asynchronous teardown stay within physical RAM without triggering OS swap/compression.
fn pipeline_concurrency(
    available: Option<u64>,
    remaining: usize,
    explicit_cap: Option<usize>,
) -> usize {
    const GIB: u64 = 1 << 30;
    if remaining == 0 {
        return 0;
    }
    if let Some(cap) = explicit_cap {
        return node_batch_size(available, remaining.min(cap)).max(1);
    }
    let mem_cap = node_batch_size(available, remaining);
    let soft_cap = match available {
        Some(bytes) if bytes >= 24 * GIB => 3,
        _ => 2,
    };
    mem_cap.min(soft_cap).max(1)
}

#[cfg(windows)]
fn available_memory() -> Option<u64> {
    use windows_sys::Win32::System::ProcessStatus::{GetPerformanceInfo, PERFORMANCE_INFORMATION};
    let mut info = PERFORMANCE_INFORMATION::default();
    let size = std::mem::size_of::<PERFORMANCE_INFORMATION>() as u32;
    // SAFETY: the writable struct has the layout and byte length required by Windows.
    if unsafe { GetPerformanceInfo(&mut info, size) } == 0 {
        return None;
    }
    let pages = info
        .PhysicalAvailable
        .min(info.CommitLimit.saturating_sub(info.CommitTotal));
    Some(pages as u64 * info.PageSize as u64)
}

#[cfg(target_os = "linux")]
fn available_memory() -> Option<u64> {
    let info = fs::read_to_string("/proc/meminfo").ok()?;
    let value = info.lines().find_map(|s| s.strip_prefix("MemAvailable:"))?;
    let host = value.split_whitespace().next()?.parse::<u64>().ok()? * 1024;
    let limit = fs::read_to_string("/sys/fs/cgroup/memory.max")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok());
    let used = fs::read_to_string("/sys/fs/cgroup/memory.current")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok());
    Some(
        limit
            .zip(used)
            .map_or(host, |(max, used)| host.min(max.saturating_sub(used))),
    )
}

#[cfg(not(any(target_os = "linux", windows)))]
fn available_memory() -> Option<u64> {
    None
}

/// Merge existing standalone Schema v13 node directories into one unified cluster `out_dir/analysis.db`
/// and run 4-tier horizontal correlation + cluster finalization.
pub fn correlate_existing_node_dirs(
    out_dir: &Path,
    node_dirs: &[(String, PathBuf)],
) -> Result<ClusterWriteSummary> {
    ensure!(
        !node_dirs.is_empty(),
        "correlate_existing_node_dirs requires at least one node directory"
    );
    fs::create_dir_all(out_dir)?;
    let started_at = Utc::now().to_rfc3339();
    let cluster_run_id = new_run_id();
    let db_path = out_dir.join("analysis.db");
    let mut conn = init_v13_database(&db_path)?;
    let mut blobs = BlobWriter::new();

    conn.execute(
        "INSERT INTO analysis_runs(
            run_id, schema_version, tool_version, mode, started_at, finished_at,
            overall_status, view_state
         ) VALUES (?1, ?2, ?3, 'cluster', ?4, ?4, 'running', 'building')",
        params![
            cluster_run_id,
            SCHEMA_VERSION,
            env!("CARGO_PKG_VERSION"),
            started_at,
        ],
    )?;

    let mut node_summaries = Vec::with_capacity(node_dirs.len());
    let mut overall_partial = false;
    for (slug, dir) in node_dirs {
        let src_path = dir.join("analysis.db");
        let src = Connection::open_with_flags(&src_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .with_context(|| format!("Failed to open {}", src_path.display()))?;
        let uv: i64 = src
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap_or(0);
        if uv != SCHEMA_VERSION {
            bail!(
                "Node catalog {} has schema v{uv}; Schema v{SCHEMA_VERSION} is required (re-run kkrow analyze)",
                src_path.display()
            );
        }
        drop(src);

        let escaped = src_path.to_string_lossy().replace('\'', "''");
        conn.execute_batch(&format!("ATTACH DATABASE '{escaped}' AS src_node;"))?;
        let copy_res = (|| -> Result<NodeRunSummary> {
            let tx = conn.transaction()?;
            let summary = copy_v13_node_into_cluster(&tx, slug, &cluster_run_id)?;
            tx.commit()?;
            Ok(summary)
        })();
        let _ = conn.execute_batch("DETACH DATABASE src_node;");
        let summary = copy_res?;
        if summary.overall_status != "complete" {
            overall_partial = true;
        }
        node_summaries.push(summary);
    }

    correlate_and_finalize_cluster(
        &mut conn,
        &mut blobs,
        out_dir,
        &cluster_run_id,
        if overall_partial {
            "partial"
        } else {
            "complete"
        },
        node_summaries,
        &Reporter::default(),
    )
}

fn copy_v13_node_into_cluster(
    dst: &Connection,
    new_node_id: &str,
    cluster_run_id: &str,
) -> Result<NodeRunSummary> {
    let (node_name, boot_id, kernel_release, capture_policy, overall_status, iso_status): (
            String,
            String,
            String,
            String,
            String,
            String,
        ) = dst.query_row(
            "SELECT node_name, boot_id, kernel_release, capture_policy, overall_status, isolation_status
             FROM src_node.capture_nodes LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )?;

    dst.execute(
        "INSERT OR IGNORE INTO content_blobs(sha256, encoding, raw_length, data)
             SELECT sha256, encoding, raw_length, data FROM src_node.content_blobs",
        [],
    )?;
    dst.execute(
        "INSERT INTO capture_nodes(
                node_id, run_id, node_name, boot_id, capture_id, kernel_release,
                capture_policy, policy_status, policy_note, ram_bytes_total, selected_bytes,
                excluded_bytes, kaslr_slide_be, root_pgt_phys_be, capture_started_at,
                capture_ended_at, capture_started_ns, capture_ended_ns, isolation_status,
                overall_status, isf_path
             ) SELECT ?1, ?2, node_name, boot_id, capture_id, kernel_release,
                capture_policy, policy_status, policy_note, ram_bytes_total, selected_bytes,
                excluded_bytes, kaslr_slide_be, root_pgt_phys_be, capture_started_at,
                capture_ended_at, capture_started_ns, capture_ended_ns, isolation_status,
                overall_status, isf_path
             FROM src_node.capture_nodes LIMIT 1",
        params![new_node_id, cluster_run_id],
    )?;
    dst.execute(
            "INSERT INTO inputs(
                node_id, input_id, run_id, input_kind, file_path, sha256, size_bytes,
                captured_started_at, captured_ended_at, capture_started_ns, capture_ended_ns,
                clock_domain, capture_status, address_space, target_id, inventory_status, inventory_detail
             ) SELECT ?1, input_id, ?2, input_kind, file_path, sha256, size_bytes,
                captured_started_at, captured_ended_at, capture_started_ns, capture_ended_ns,
                clock_domain, capture_status, address_space, target_id, inventory_status, inventory_detail
             FROM src_node.inputs",
            params![new_node_id, cluster_run_id],
        )?;

    let exec_columns = if crate::reader::has_process_exec_layer(dst, "src_node")? {
        "exec_layer, exec_backing_path"
    } else {
        "NULL, NULL"
    };
    // Node-scoped tables whose columns map 1:1 with node_id rewritten to ?1
    let copy_node_sqls: &[&str] = &[
            "INSERT INTO diagnostics(node_id, stage, severity, code, target_id, message, detail_json)
             SELECT ?1, stage, severity, code, target_id, message, detail_json FROM src_node.diagnostics",
            "INSERT INTO coverage(node_id, subsystem, scope_kind, item_count, capped, limit_value, omitted_count, status, note)
             SELECT ?1, subsystem, scope_kind, item_count, capped, limit_value, omitted_count, status, note FROM src_node.coverage",
            "INSERT INTO memory_regions(node_id, input_id, region_index, start_addr_be, byte_length, file_offset, file_length, flags, status, kind, path)
             SELECT ?1, input_id, region_index, start_addr_be, byte_length, file_offset, file_length, flags, status, kind, path FROM src_node.memory_regions",
            "INSERT INTO memory_gaps(node_id, input_id, gap_index, manifest_input_id, start_addr_be, byte_length, status, reason, errno)
             SELECT ?1, input_id, gap_index, manifest_input_id, start_addr_be, byte_length, status, reason, errno FROM src_node.memory_gaps",
            "INSERT INTO memory_extents(node_id, input_id, region_index, extent_offset, byte_length, status, source_file_offset, content_sha256)
             SELECT ?1, input_id, region_index, extent_offset, byte_length, status, source_file_offset, content_sha256 FROM src_node.memory_extents",
            "INSERT INTO elf_notes(node_id, input_id, note_index, note_name, note_type, kind, file_offset, descriptor_length, decode_state, content_sha256, decoded_json)
             SELECT ?1, input_id, note_index, note_name, note_type, kind, file_offset, descriptor_length, decode_state, content_sha256, decoded_json FROM src_node.elf_notes",
            "INSERT INTO elf_threads(node_id, input_id, thread_index, tid, pid, ppid, pgrp, sid, current_signal, si_signo, si_code, si_errno, sigpend, sighold, utime_us, stime_us, fault_addr_be, sig_sender_pid, sig_sender_uid, rip_be, rsp_be, rbp_be, rax_be, orig_rax, regs_json)
             SELECT ?1, input_id, thread_index, tid, pid, ppid, pgrp, sid, current_signal, si_signo, si_code, si_errno, sigpend, sighold, utime_us, stime_us, fault_addr_be, sig_sender_pid, sig_sender_uid, rip_be, rsp_be, rbp_be, rax_be, orig_rax, regs_json FROM src_node.elf_threads",
            "INSERT INTO elf_file_mappings(node_id, input_id, mapping_index, start_va_be, end_va_be, page_offset, perms, dev, inode, path, source)
             SELECT ?1, input_id, mapping_index, start_va_be, end_va_be, page_offset, perms, dev, inode, path, source FROM src_node.elf_file_mappings",
            "INSERT INTO kernel_type_layouts(node_id, type_name, size_bytes, fields_json)
             SELECT ?1, type_name, size_bytes, fields_json FROM src_node.kernel_type_layouts",
            "INSERT INTO kernel_structures(node_id, type_name, addr_be, size_bytes, status, available_bytes, fragment_count, owner_kind, owner_key, spans_json, content_sha256, decoded_sha256)
             SELECT ?1, type_name, addr_be, size_bytes, status, available_bytes, fragment_count, owner_kind, owner_key, spans_json, content_sha256, decoded_sha256 FROM src_node.kernel_structures",
            "INSERT INTO kernel_field_reads(node_id, type_name, addr_be, field_ordinal, field_name, field_type, byte_offset, bit_offset, bit_length, status, decoded_value, raw_hex, pointer_target_be)
             SELECT ?1, type_name, addr_be, field_ordinal, field_name, field_type, byte_offset, bit_offset, bit_length, status, decoded_value, raw_hex, pointer_target_be FROM src_node.kernel_field_reads",
            &format!("INSERT INTO processes(node_id, process_key, lifecycle, target_id, host_pid, host_tgid, ns_pid, ppid, parent_process_key, parent_comm, tracer_pid, comm, exe_path, exe_inode_addr_be, exe_unlinked, spoofed_comm, starttime_ticks, start_boottime_ns, task_addr_be, mm_addr_be, mm_pgd_phys_be, cred_addr_be, real_cred_addr_be, cred_differs, uid, euid, suid, gid, egid, cap_effective, cap_permitted, cap_bounding, loginuid, sessionid, task_state, exit_state, exit_code, exit_status, term_signal, task_flags, utime_ns, stime_ns, sum_exec_runtime_ns, cgroup_path, pod_uid, pod_name, pod_namespace, container_id, container_name, uts_nodename, netns_inum, mntns_inum, userns_inum, pidns_inum, ipcns_inum, utsns_inum, cgroupns_inum, runtime_family, runtime_version, match_status, attribution_skew_state, attribution_skew_ns, is_shim_exec_child, delta_ticks_after_sandbox, argv_json, environ_json, host_mounts_json, exec_layer, exec_backing_path)
             SELECT ?1, process_key, lifecycle, target_id, host_pid, host_tgid, ns_pid, ppid, parent_process_key, parent_comm, tracer_pid, comm, exe_path, exe_inode_addr_be, exe_unlinked, spoofed_comm, starttime_ticks, start_boottime_ns, task_addr_be, mm_addr_be, mm_pgd_phys_be, cred_addr_be, real_cred_addr_be, cred_differs, uid, euid, suid, gid, egid, cap_effective, cap_permitted, cap_bounding, loginuid, sessionid, task_state, exit_state, exit_code, exit_status, term_signal, task_flags, utime_ns, stime_ns, sum_exec_runtime_ns, cgroup_path, pod_uid, pod_name, pod_namespace, container_id, container_name, uts_nodename, netns_inum, mntns_inum, userns_inum, pidns_inum, ipcns_inum, utsns_inum, cgroupns_inum, runtime_family, runtime_version, match_status, attribution_skew_state, attribution_skew_ns, is_shim_exec_child, delta_ticks_after_sandbox, argv_json, environ_json, host_mounts_json, {exec_columns} FROM src_node.processes"),
            "INSERT INTO process_candidates(node_id, target_id, candidate_key, host_pid, core_starttime_ticks, kernel_process_key, kernel_starttime_ticks, task_addr_be, candidate_status, basis)
             SELECT ?1, target_id, candidate_key, host_pid, core_starttime_ticks, kernel_process_key, kernel_starttime_ticks, task_addr_be, candidate_status, basis FROM src_node.process_candidates",
            "INSERT INTO threads(node_id, process_key, tid, task_addr_be, comm, state, on_cpu, syscall_nr, syscall_name, syscall_ret, arg0, arg1, arg2, arg3, arg4, arg5, rip_be, rsp_be, rbp_be, path_arg, argv_args_json, sockaddr_arg, frames_json)
             SELECT ?1, process_key, tid, task_addr_be, comm, state, on_cpu, syscall_nr, syscall_name, syscall_ret, arg0, arg1, arg2, arg3, arg4, arg5, rip_be, rsp_be, rbp_be, path_arg, argv_args_json, sockaddr_arg, frames_json FROM src_node.threads",
            "INSERT INTO vmas(node_id, process_key, start_va_be, end_va_be, perms, flags, file_offset, path, inode_addr_be, inode_number, unlinked, is_anonymous, is_exec, is_writable)
             SELECT ?1, process_key, start_va_be, end_va_be, perms, flags, file_offset, path, inode_addr_be, inode_number, unlinked, is_anonymous, is_exec, is_writable FROM src_node.vmas",
            "INSERT INTO code_anomalies(node_id, process_key, vma_start_va_be, page_va_be, phys_addr_be, anomaly_kind, backing_path, byte_length, diff_bytes, content_sha256, detail_json)
             SELECT ?1, process_key, vma_start_va_be, page_va_be, phys_addr_be, anomaly_kind, backing_path, byte_length, diff_bytes, content_sha256, detail_json FROM src_node.code_anomalies",
            "INSERT INTO namespaces(node_id, ns_kind, ns_inum, ns_addr_be, is_host_init, process_count, owner_userns_inum, detail_json)
             SELECT ?1, ns_kind, ns_inum, ns_addr_be, is_host_init, process_count, owner_userns_inum, detail_json FROM src_node.namespaces",
            "INSERT INTO open_files(node_id, process_key, fd, file_addr_be, kind, path, inode_addr_be, inode_number, sk_addr_be, pipe_inode_addr_be, f_pos, f_flags, f_mode, f_cred_uid, close_on_exec, filesystem_magic, unlinked, superblock_addr_be, mapping_addr_be)
             SELECT ?1, process_key, fd, file_addr_be, kind, path, inode_addr_be, inode_number, sk_addr_be, pipe_inode_addr_be, f_pos, f_flags, f_mode, f_cred_uid, close_on_exec, filesystem_magic, unlinked, superblock_addr_be, mapping_addr_be FROM src_node.open_files",
            "INSERT INTO files(node_id, file_id, path, fs_type, inode_addr_be, inode_number, size_bytes, cached_pages, cached_bytes, unlinked, status, sha256, issues_json)
             SELECT ?1, file_id, path, fs_type, inode_addr_be, inode_number, size_bytes, cached_pages, cached_bytes, unlinked, status, sha256, issues_json FROM src_node.files",
            "INSERT INTO file_extents(node_id, file_id, file_offset, phys_addr_be, source_file_offset, byte_length, content_sha256, read_error)
             SELECT ?1, file_id, file_offset, phys_addr_be, source_file_offset, byte_length, content_sha256, read_error FROM src_node.file_extents",
            "INSERT INTO pipes(node_id, pipe_inode_addr_be, inode_number, ring_size, head, tail, readers, writers, files, unread_bytes, unread_sha256, residual_bytes, residual_sha256, preview_text)
             SELECT ?1, pipe_inode_addr_be, inode_number, ring_size, head, tail, readers, writers, files, unread_bytes, unread_sha256, residual_bytes, residual_sha256, preview_text FROM src_node.pipes",
            "INSERT INTO sockets(node_id, sock_addr_be, file_addr_be, inode_number, netns_inum, family, protocol, state, src_ip, src_port, dst_ip, dst_port, unix_path, peer_sk_addr_be, snd_nxt, rcv_nxt, snd_una, copied_seq, bytes_sent, bytes_received, segs_in, segs_out, lsndtime, rcv_tstamp, sk_err, sk_err_soft, sk_shutdown, is_timewait, has_ktls)
             SELECT ?1, sock_addr_be, file_addr_be, inode_number, netns_inum, family, protocol, state, src_ip, src_port, dst_ip, dst_port, unix_path, peer_sk_addr_be, snd_nxt, rcv_nxt, snd_una, copied_seq, bytes_sent, bytes_received, segs_in, segs_out, lsndtime, rcv_tstamp, sk_err, sk_err_soft, sk_shutdown, is_timewait, has_ktls FROM src_node.sockets",
            "INSERT INTO socket_owners(node_id, sock_addr_be, process_key, fd, host_pid, pod_uid)
             SELECT ?1, sock_addr_be, process_key, fd, host_pid, pod_uid FROM src_node.socket_owners",
            "INSERT INTO socket_filters(node_id, sock_addr_be, filter_index, prog_addr_be, filter_kind, insn_count, summary, content_sha256)
             SELECT ?1, sock_addr_be, filter_index, prog_addr_be, filter_kind, insn_count, summary, content_sha256 FROM src_node.socket_filters",
            "INSERT INTO data_buffers(node_id, buffer_kind, direction, temporal_state, process_key, tid, fd, sock_addr_be, peer_sk_addr_be, pipe_inode_addr_be, skb_addr_be, buffer_va_be, phys_addr_be, source_file_offset, tcp_seq, consumed_bytes, byte_length, content_sha256, preview_text, parsed_json)
             SELECT ?1, buffer_kind, direction, temporal_state, process_key, tid, fd, sock_addr_be, peer_sk_addr_be, pipe_inode_addr_be, skb_addr_be, buffer_va_be, phys_addr_be, source_file_offset, tcp_seq, consumed_bytes, byte_length, content_sha256, preview_text, parsed_json FROM src_node.data_buffers",
            "INSERT INTO conntrack(node_id, ct_addr_be, netns_inum, zone_id, protocol, orig_src_ip, orig_src_port, orig_dst_ip, orig_dst_port, reply_src_ip, reply_src_port, reply_dst_ip, reply_dst_port, status_bits, translated)
             SELECT ?1, ct_addr_be, netns_inum, zone_id, protocol, orig_src_ip, orig_src_port, orig_dst_ip, orig_dst_port, reply_src_ip, reply_src_port, reply_dst_ip, reply_dst_port, status_bits, translated FROM src_node.conntrack",
            "INSERT INTO neighbors(node_id, neigh_addr_be, netns_inum, family, ip_addr, mac_addr, dev_name, state)
             SELECT ?1, neigh_addr_be, netns_inum, family, ip_addr, mac_addr, dev_name, state FROM src_node.neighbors",
            "INSERT OR REPLACE INTO host_accesses(access_id, node_id, process_key, host_pid, host_tid, pod_uid, pod_name, pod_namespace, container_id, access_kind, severity, status, resource_path, host_path, devname, mount_flags_json, superblock_flags_json, basis, detail_json)
             SELECT ?1 || ':' || access_id, ?1, process_key, host_pid, host_tid, pod_uid, pod_name, pod_namespace, container_id, access_kind, severity, status, resource_path, host_path, devname, mount_flags_json, superblock_flags_json, basis, detail_json FROM src_node.host_accesses",
            "INSERT INTO kernel_log(node_id, seq, timestamp_ns, level, facility, message)
             SELECT ?1, seq, timestamp_ns, level, facility, message FROM src_node.kernel_log",
            "INSERT INTO carved_artifacts(node_id, artifact_kind, phys_addr_be, source_file_offset, byte_length, pod_uid, process_key, content_sha256, preview_text, detail_json)
             SELECT ?1, artifact_kind, phys_addr_be, source_file_offset, byte_length, pod_uid, process_key, content_sha256, preview_text, detail_json FROM src_node.carved_artifacts",
            "INSERT INTO code_units(node_id, target_id, unit_id, input_id, module_path, name, kind, dialect, start_addr_be, end_addr_be, source_file, source_line, status, cfg_closed, detail_sha256)
             SELECT ?1, target_id, unit_id, input_id, module_path, name, kind, dialect, start_addr_be, end_addr_be, source_file, source_line, status, cfg_closed, detail_sha256 FROM src_node.code_units",
            "INSERT INTO code_edges(node_id, target_id, caller_unit_id, call_index, pc_be, callee_unit_id, callee_name, callee_addr_be, edge_kind, target_status, tail)
             SELECT ?1, target_id, caller_unit_id, call_index, pc_be, callee_unit_id, callee_name, callee_addr_be, edge_kind, target_status, tail FROM src_node.code_edges",
            "INSERT INTO goroutines(node_id, target_id, goid, g_addr_be, tid, atomicstatus, status_label, waitreason, top_func_name, top_pc_be, stack_lo_be, stack_hi_be, frame_count, frames_json)
             SELECT ?1, target_id, goid, g_addr_be, tid, atomicstatus, status_label, waitreason, top_func_name, top_pc_be, stack_lo_be, stack_hi_be, frame_count, frames_json FROM src_node.goroutines",
            "INSERT INTO runtime_objects(node_id, target_id, object_id, input_id, addr_be, type_name, object_kind, category, is_boilerplate, status, summary_text, fields_json)
             SELECT ?1, target_id, object_id, input_id, addr_be, type_name, object_kind, category, is_boilerplate, status, summary_text, fields_json FROM src_node.runtime_objects",
            "INSERT INTO runtime_roots(node_id, target_id, root_id, input_id, kind, root_name, goroutine_addr_be, frame_index, slot_addr_be, value_addr_be, func_name, raw_pc_be, status, target_object_id, basis)
             SELECT ?1, target_id, root_id, input_id, kind, root_name, goroutine_addr_be, frame_index, slot_addr_be, value_addr_be, func_name, raw_pc_be, status, target_object_id, basis FROM src_node.runtime_roots",
            "INSERT INTO runtime_links(node_id, target_id, link_id, source_id, dst_id, relationship, member_name, element_index, status, basis)
             SELECT ?1, target_id, link_id, source_id, dst_id, relationship, member_name, element_index, status, basis FROM src_node.runtime_links",
            "INSERT INTO resource_bindings(node_id, target_id, process_key, runtime_family, object_id, handle_type, binding_kind, fd, resource_kind, resource_key, sock_addr_be, file_path, local_endpoint, remote_endpoint, basis)
             SELECT ?1, target_id, process_key, runtime_family, object_id, handle_type, binding_kind, fd, resource_kind, resource_key, sock_addr_be, file_path, local_endpoint, remote_endpoint, basis FROM src_node.resource_bindings",
            "INSERT INTO pods(node_id, pod_uid, pod_name, pod_namespace, pod_ip, state, netns_inum, mntns_inum, pause_pid, confidence, containers_json, sources_json, basis_json)
             SELECT ?1, pod_uid, pod_name, pod_namespace, pod_ip, state, netns_inum, mntns_inum, pause_pid, confidence, containers_json, sources_json, basis_json FROM src_node.pods",
            "INSERT OR IGNORE INTO secrets(secret_id, secret_kind, key_or_label, sha256_prefix, raw_value, jwt_namespace, jwt_service_account, jwt_pod_name, jwt_pod_uid, jwt_issuer, jwt_exp, jwt_nbf, origin_node_id, origin_pod_uid, origin_pod_name, findings_json, basis_json)
             SELECT secret_id, secret_kind, key_or_label, sha256_prefix, raw_value, jwt_namespace, jwt_service_account, jwt_pod_name, jwt_pod_uid, jwt_issuer, jwt_exp, jwt_nbf, CASE WHEN origin_node_id IS NOT NULL THEN ?1 ELSE NULL END, origin_pod_uid, origin_pod_name, findings_json, basis_json FROM src_node.secrets",
            "INSERT INTO secret_sightings(secret_id, node_id, pod_uid, pod_name, pod_namespace, process_key, host_pid, comm, location_kind, address_or_path, is_origin_pod, claim_time_state, context_preview, findings_json)
             SELECT secret_id, ?1, pod_uid, pod_name, pod_namespace, process_key, host_pid, comm, location_kind, address_or_path, is_origin_pod, claim_time_state, context_preview, findings_json FROM src_node.secret_sightings",
            "INSERT OR REPLACE INTO sessions(session_id, node_id, process_key, target_id, pod_uid, pod_name, pod_namespace, host_pid, comm, source_kind, protocol, direction, temporal_state, fd, sock_addr_be, local_endpoint, remote_endpoint, method, host_header, path_or_uri, status_code, tls_sni, tls_cipher, decrypted, byte_length, content_sha256, preview_text, detail_json)
             SELECT ?1 || ':' || session_id, ?1, process_key, target_id, pod_uid, pod_name, pod_namespace, host_pid, comm, source_kind, protocol, direction, temporal_state, fd, sock_addr_be, local_endpoint, remote_endpoint, method, host_header, path_or_uri, status_code, tls_sni, tls_cipher, decrypted, byte_length, content_sha256, preview_text, detail_json FROM src_node.sessions",
            "INSERT OR REPLACE INTO peer_relations(relation_id, relation_kind, tier, flow_category, src_node_id, src_pod_uid, src_pod_name, src_process_key, src_pid, src_endpoint, dst_node_id, dst_pod_uid, dst_pod_name, dst_process_key, dst_pid, dst_endpoint, service_vip, protocol, state, observed_at, observed_clock_domain, confidence, basis_json)
             SELECT ?1 || ':' || relation_id, relation_kind, tier, flow_category, ?1, src_pod_uid, src_pod_name, src_process_key, src_pid, src_endpoint, ?1, dst_pod_uid, dst_pod_name, dst_process_key, dst_pid, dst_endpoint, service_vip, protocol, state, observed_at, observed_clock_domain, confidence, basis_json FROM src_node.peer_relations",
            "INSERT OR REPLACE INTO drift_files(drift_id, node_id, pod_uid, pod_name, pod_namespace, process_key, host_pid, drift_kind, backing_source, file_id, path, fs_type, size_bytes, recovered_bytes, unlinked, sha256, content_sha256, decrypted_sha256, decrypt_basis, preview_text, basis_json)
             SELECT ?1 || ':' || drift_id, ?1, pod_uid, pod_name, pod_namespace, process_key, host_pid, drift_kind, backing_source, file_id, path, fs_type, size_bytes, recovered_bytes, unlinked, sha256, content_sha256, decrypted_sha256, decrypt_basis, preview_text, basis_json FROM src_node.drift_files",
        ];
    for sql in copy_node_sqls {
        dst.execute(sql, [new_node_id])?;
    }

    Ok(NodeRunSummary {
        node_id: new_node_id.to_string(),
        node_name,
        boot_id,
        kernel_release,
        capture_policy,
        overall_status,
        sub_output_dir: String::new(),
        cross_node_link_count: 0,
        isolation_status: iso_status,
    })
}

fn correlate_and_finalize_cluster(
    conn: &mut Connection,
    blobs: &mut BlobWriter,
    out_dir: &Path,
    cluster_run_id: &str,
    overall_status: &str,
    mut node_summaries: Vec<NodeRunSummary>,
    progress: &Reporter,
) -> Result<ClusterWriteSummary> {
    let stage = progress.start("cluster", "4-tier cross-node correlation / finalization");
    let evidences = load_cluster_network_evidence_v13(conn)?;
    let cross_relations = correlate_nodes(&evidences);

    let mut cross_links_by_node_id: HashMap<String, usize> = HashMap::new();
    let tx = conn.transaction()?;
    {
        let mut ins_rel = tx.prepare_cached(
            "INSERT OR REPLACE INTO peer_relations(
                relation_id, relation_kind, tier, flow_category,
                src_node_id, src_pod_uid, src_pod_name, src_process_key, src_pid, src_endpoint,
                dst_node_id, dst_pod_uid, dst_pod_name, dst_process_key, dst_pid, dst_endpoint,
                service_vip, protocol, state, observed_at, observed_clock_domain, confidence, basis_json
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                ?17, ?18, ?19, ?20, ?21, ?22, ?23
             )",
        )?;
        for rel in &cross_relations {
            if rel.src_node_id != rel.dst_node_id {
                *cross_links_by_node_id
                    .entry(rel.src_node_id.clone())
                    .or_default() += 1;
                *cross_links_by_node_id
                    .entry(rel.dst_node_id.clone())
                    .or_default() += 1;
            }
            ins_rel.execute(params![
                rel.relation_id,
                rel.relation_kind,
                rel.tier,
                rel.flow_category,
                rel.src_node_id,
                rel.src_pod_uid,
                rel.src_pod_name,
                rel.src_process_key,
                rel.src_pid,
                rel.src_endpoint,
                rel.dst_node_id,
                rel.dst_pod_uid,
                rel.dst_pod_name,
                rel.dst_process_key,
                rel.dst_pid,
                rel.dst_endpoint,
                rel.service_vip,
                rel.protocol,
                Option::<String>::None,
                rel.observed_at,
                rel.observed_clock_domain,
                rel.confidence,
                rel.basis_json,
            ])?;
        }
    }

    let finished_at = Utc::now().to_rfc3339();
    finalize_v13_database(
        &tx,
        blobs,
        cluster_run_id,
        &finished_at,
        overall_status,
        progress,
    )?;

    let (pod_observations, unique_pods) = crate::pod_inventory::pod_counts(&tx)?;
    let total_relations: i64 =
        tx.query_row("SELECT count(*) FROM peer_relations", [], |r| r.get(0))?;
    let cross_count: i64 = tx.query_row(
        "SELECT count(*) FROM peer_relations WHERE src_node_id != dst_node_id",
        [],
        |r| r.get(0),
    )?;
    let intra_count = (total_relations - cross_count).max(0);
    tx.commit()?;
    seal_v13_journal(conn, cluster_run_id)?;

    let mut no_cross_link_nodes = Vec::new();
    for ns in &mut node_summaries {
        let cnt = cross_links_by_node_id
            .get(&ns.node_id)
            .copied()
            .unwrap_or(0);
        ns.cross_node_link_count = cnt;
        if cnt == 0 {
            no_cross_link_nodes.push(ns.node_name.clone());
        }
    }
    stage.finish("complete");

    Ok(ClusterWriteSummary {
        out_dir: out_dir.to_path_buf(),
        run_id: cluster_run_id.to_string(),
        overall_status: overall_status.to_string(),
        node_count: node_summaries.len(),
        total_pods: pod_observations as usize,
        unique_pods: unique_pods as usize,
        pod_observations: pod_observations as usize,
        relation_count: total_relations.max(0) as usize,
        cross_node_relation_count: cross_count.max(0) as usize,
        intra_node_relation_count: intra_count as usize,
        no_cross_link_nodes,
        nodes: node_summaries,
    })
}

fn extract_ram_tokens(text: &str, out: &mut Vec<String>, seen: &mut HashSet<String>) {
    if text.trim().is_empty() || out.len() >= 96 {
        return;
    }
    for tok in text.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\'' | ',' | ';' | '{' | '}' | '[' | ']' | '<' | '>'
            )
    }) {
        if out.len() >= 96 {
            break;
        }
        let t = tok.trim();
        if t.len() < 8 || t.len() > 200 {
            continue;
        }
        let lower = t.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "http/1.1"
                | "http/1.0"
                | "http/2.0"
                | "localhost"
                | "application/json"
                | "text/plain"
                | "user-agent"
                | "content-type"
                | "content-length"
                | "connection"
                | "keep-alive"
                | "accept-encoding"
        ) {
            continue;
        }
        let is_high_signal = lower.starts_with("http://")
            || lower.starts_with("https://")
            || (t.starts_with('/')
                && t.len() >= 6
                && !t.starts_with("/usr/")
                && !t.starts_with("/lib"))
            || t.contains("://")
            || (t.len() >= 10
                && (t.contains('/') || t.contains('=') || t.contains(':'))
                && t.chars().all(|c| c.is_ascii_graphic()));
        if is_high_signal && seen.insert(t.to_string()) {
            out.push(t.to_string());
        }
    }
}

fn load_cluster_network_evidence_v13(db: &Connection) -> Result<Vec<NodeNetworkEvidence>> {
    let nodes: Vec<(String, String, Option<String>, Option<i64>)> = {
        let mut s = db.prepare(
            "SELECT node_id, node_name, capture_started_at, capture_started_ns FROM capture_nodes ORDER BY node_id",
        )?;
        let rows = s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
        rows.collect::<rusqlite::Result<_>>()?
    };

    let mut out = Vec::with_capacity(nodes.len());
    for (node_id, node_name, cap_start, cap_start_ns) in nodes {
        let mut pkey_to_uid: HashMap<String, String> = HashMap::new();
        let mut tid_to_uid: HashMap<String, String> = HashMap::new();
        {
            let mut s = db.prepare(
                "SELECT process_key, target_id, pod_uid FROM processes WHERE node_id = ?1 AND pod_uid IS NOT NULL",
            )?;
            let mut rows = s.query([&node_id])?;
            while let Some(r) = rows.next()? {
                let pk: String = r.get(0)?;
                let tid: Option<String> = r.get(1)?;
                let uid: String = r.get(2)?;
                pkey_to_uid.insert(pk, uid.clone());
                if let Some(t) = tid {
                    tid_to_uid.insert(t, uid);
                }
            }
        }

        let mut artifacts_by_uid: HashMap<String, (Vec<String>, HashSet<String>)> = HashMap::new();
        let mut add_pod_text = |uid: &str, txt: &str| {
            let entry = artifacts_by_uid
                .entry(uid.to_string())
                .or_insert_with(|| (Vec::new(), HashSet::new()));
            extract_ram_tokens(txt, &mut entry.0, &mut entry.1);
        };

        {
            let mut s = db.prepare(
                "SELECT process_key, preview_text FROM data_buffers
                 WHERE node_id = ?1 AND process_key IS NOT NULL AND preview_text IS NOT NULL",
            )?;
            let mut rows = s.query([&node_id])?;
            while let Some(r) = rows.next()? {
                let pk: String = r.get(0)?;
                let txt: String = r.get(1)?;
                if let Some(uid) = pkey_to_uid.get(&pk) {
                    add_pod_text(uid, &txt);
                }
            }
        }
        {
            let mut s = db.prepare(
                "SELECT target_id, fields_json FROM runtime_objects
                 WHERE node_id = ?1 AND is_boilerplate = 0 AND fields_json IS NOT NULL
                 LIMIT 600",
            )?;
            let mut rows = s.query([&node_id])?;
            while let Some(r) = rows.next()? {
                let tid: String = r.get(0)?;
                let txt: String = r.get(1)?;
                if let Some(uid) = tid_to_uid.get(&tid) {
                    add_pod_text(uid, &txt);
                }
            }
        }

        // Duplicate FDs in the same live process agree. Multiple processes or incomplete
        // attribution leave the owner unassigned for the cluster relation.
        let mut first_owner: HashMap<Vec<u8>, (String, i64, Option<String>)> = HashMap::new();
        {
            let mut s = db.prepare(
                "SELECT o.sock_addr_be, MIN(p.process_key), MIN(p.host_pid), MIN(p.pod_uid)
                 FROM socket_owners o
                 LEFT JOIN processes p ON p.node_id = o.node_id AND p.process_key = o.process_key
                       AND p.lifecycle = 'live' AND p.host_pid = o.host_pid
                 WHERE o.node_id = ?1 GROUP BY o.sock_addr_be
                 HAVING COUNT(DISTINCT p.process_key) = 1 AND COUNT(p.process_key) = COUNT(*)
                     AND SUM(o.pod_uid IS NOT NULL AND o.pod_uid IS NOT p.pod_uid) = 0",
            )?;
            let mut rows = s.query([&node_id])?;
            while let Some(r) = rows.next()? {
                let sb: Vec<u8> = r.get(0)?;
                first_owner.insert(sb, (r.get(1)?, r.get(2)?, r.get(3)?));
            }
        }
        let mut sock_preview: HashMap<Vec<u8>, String> = HashMap::new();
        {
            let mut s = db.prepare(
                "SELECT sock_addr_be, preview_text FROM data_buffers
                 WHERE node_id = ?1 AND sock_addr_be IS NOT NULL AND preview_text IS NOT NULL",
            )?;
            let mut rows = s.query([&node_id])?;
            while let Some(r) = rows.next()? {
                let sb: Vec<u8> = r.get(0)?;
                let prev: String = r.get(1)?;
                sock_preview.entry(sb).or_insert(prev);
            }
        }

        let mut sockets = Vec::new();
        let mut timewaits = Vec::new();
        {
            let mut s = db.prepare(
                "SELECT sock_addr_be, protocol, state, src_ip, COALESCE(src_port, 0),
                        dst_ip, COALESCE(dst_port, 0), netns_inum,
                        snd_nxt, rcv_nxt, snd_una, copied_seq, is_timewait
                 FROM sockets
                 WHERE node_id = ?1 AND src_ip IS NOT NULL AND dst_ip IS NOT NULL
                   AND dst_port IS NOT NULL AND dst_port > 0",
            )?;
            let mut rows = s.query([&node_id])?;
            while let Some(r) = rows.next()? {
                let sb: Vec<u8> = r.get(0)?;
                let proto: String = r.get(1)?;
                let state: String = r.get(2)?;
                let Some(sip) = normalize_ip(r.get::<_, Option<String>>(3)?.as_deref()) else {
                    continue;
                };
                let sp: i64 = r.get(4)?;
                let Some(dip) = normalize_ip(r.get::<_, Option<String>>(5)?.as_deref()) else {
                    continue;
                };
                let dp: i64 = r.get(6)?;
                let netns: Option<i64> = r.get(7)?;
                let snd_nxt: Option<i64> = r.get(8)?;
                let rcv_nxt: Option<i64> = r.get(9)?;
                let snd_una: Option<i64> = r.get(10)?;
                let copied_seq: Option<i64> = r.get(11)?;
                let is_tw = r.get::<_, i64>(12)? != 0;

                if is_tw {
                    timewaits.push(TimewaitRow {
                        src_ip: sip,
                        src_port: sp,
                        dst_ip: dip,
                        dst_port: dp,
                        netns_inum: netns,
                        tw_snd_nxt: snd_nxt,
                        tw_rcv_nxt: rcv_nxt,
                    });
                } else {
                    let owner = first_owner.get(&sb);
                    let prev = sock_preview.get(&sb).cloned();
                    if let (Some((pk, _, _)), Some(ref ptxt)) = (owner, &prev) {
                        if let Some(uid) = pkey_to_uid.get(pk) {
                            add_pod_text(uid, ptxt);
                        }
                    }
                    sockets.push(SocketRow {
                        protocol: proto,
                        state,
                        src_ip: sip,
                        src_port: sp,
                        dst_ip: dip,
                        dst_port: dp,
                        first_owner_pid: owner.map(|o| o.1),
                        first_owner_pkey: owner.map(|o| o.0.clone()),
                        first_owner_pod_uid: owner.and_then(|o| o.2.clone()),
                        netns_inum: netns,
                        snd_nxt,
                        rcv_nxt,
                        snd_una,
                        copied_seq,
                        payload_preview: prev,
                    });
                }
            }
        }

        let mut pods = Vec::new();
        {
            let mut s = db.prepare(
                "SELECT pod_uid, pod_name, pod_ip, netns_inum FROM pods WHERE node_id = ?1",
            )?;
            let mut rows = s.query([&node_id])?;
            while let Some(r) = rows.next()? {
                let uid: String = r.get(0)?;
                let ram_artifacts = artifacts_by_uid
                    .remove(&uid)
                    .map(|(v, _)| v)
                    .unwrap_or_default();
                pods.push(PodRow {
                    pod_uid: uid,
                    pod_name: r.get(1)?,
                    pod_ip: normalize_ip(r.get::<_, Option<String>>(2)?.as_deref()),
                    netns_inum: r.get(3)?,
                    ram_artifacts,
                });
            }
        }

        let mut conntracks = Vec::new();
        {
            let mut s = db.prepare(
                "SELECT protocol, orig_src_ip, orig_src_port, orig_dst_ip, orig_dst_port,
                        reply_src_ip, reply_src_port, reply_dst_ip, reply_dst_port, status_bits, netns_inum, zone_id
                 FROM conntrack WHERE node_id = ?1",
            )?;
            let mut rows = s.query([&node_id])?;
            while let Some(r) = rows.next()? {
                let Some(os) = normalize_ip(r.get::<_, Option<String>>(1)?.as_deref()) else {
                    continue;
                };
                let Some(od) = normalize_ip(r.get::<_, Option<String>>(3)?.as_deref()) else {
                    continue;
                };
                let Some(rs) = normalize_ip(r.get::<_, Option<String>>(5)?.as_deref()) else {
                    continue;
                };
                let Some(rd) = normalize_ip(r.get::<_, Option<String>>(7)?.as_deref()) else {
                    continue;
                };
                conntracks.push(ConntrackRow {
                    protocol: r.get(0)?,
                    netns_inum: r.get(10)?,
                    zone_id: r.get(11)?,
                    orig_src_ip: os,
                    orig_src_port: r.get(2)?,
                    orig_dst_ip: od,
                    orig_dst_port: r.get(4)?,
                    reply_src_ip: rs,
                    reply_src_port: r.get(6)?,
                    reply_dst_ip: rd,
                    reply_dst_port: r.get(8)?,
                    status_bits: r.get(9)?,
                });
            }
        }

        let host_netns = {
            let mut stmt = db.prepare(
                "SELECT ns_inum FROM namespaces WHERE node_id = ?1 AND ns_kind = 'net' AND is_host_init = 1
                 UNION SELECT netns_inum FROM processes
                 WHERE node_id = ?1 AND host_pid = 1 AND lifecycle = 'live' AND netns_inum IS NOT NULL",
            )?;
            let rows = stmt.query_map([&node_id], |row| row.get(0))?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        out.push(NodeNetworkEvidence {
            node_id,
            node_name,
            capture_started_utc: cap_start,
            capture_started_ns: cap_start_ns,
            host_netns,
            pods,
            sockets,
            timewaits,
            conntracks,
        });
    }
    Ok(out)
}

fn tcp_seq_wrap_delta(a: i64, b: i64) -> u32 {
    let ua = (a as u64) as u32;
    let ub = (b as u64) as u32;
    ua.abs_diff(ub)
        .min(ub.wrapping_sub(ua))
        .min(ua.wrapping_sub(ub))
}

fn check_tcp_seq_pair(
    src_sock: Option<&SocketRow>,
    src_tw: Option<&TimewaitRow>,
    dst_sock: Option<&SocketRow>,
    dst_tw: Option<&TimewaitRow>,
) -> Value {
    let src_snd = src_sock
        .and_then(|s| s.snd_nxt)
        .or_else(|| src_tw.and_then(|t| t.tw_snd_nxt));
    let src_rcv = src_sock
        .and_then(|s| s.rcv_nxt)
        .or_else(|| src_tw.and_then(|t| t.tw_rcv_nxt));
    let dst_rcv = dst_sock
        .and_then(|s| s.rcv_nxt)
        .or_else(|| dst_tw.and_then(|t| t.tw_rcv_nxt));
    let dst_snd = dst_sock
        .and_then(|s| s.snd_nxt)
        .or_else(|| dst_tw.and_then(|t| t.tw_snd_nxt));

    let fwd_delta = match (src_snd, dst_rcv) {
        (Some(a), Some(b)) if a > 0 && b > 0 => Some(tcp_seq_wrap_delta(a, b)),
        _ => None,
    };
    let rev_delta = match (dst_snd, src_rcv) {
        (Some(a), Some(b)) if a > 0 && b > 0 => Some(tcp_seq_wrap_delta(a, b)),
        _ => None,
    };
    let matched = matches!(fwd_delta, Some(d) if d <= 16 * 1024 * 1024)
        || matches!(rev_delta, Some(d) if d <= 16 * 1024 * 1024);
    json!({
        "available": fwd_delta.is_some() || rev_delta.is_some(),
        "matched": matched,
        "src_snd_nxt": src_snd,
        "dst_rcv_nxt": dst_rcv,
        "fwd_delta_bytes": fwd_delta,
        "dst_snd_nxt": dst_snd,
        "src_rcv_nxt": src_rcv,
        "rev_delta_bytes": rev_delta,
    })
}

fn collect_peer_ram_matches(
    src_pod: &PodRow,
    src_sock: Option<&SocketRow>,
    dst_pod: &PodRow,
    dst_sock: Option<&SocketRow>,
) -> Vec<String> {
    let mut src_toks = Vec::new();
    let mut src_seen = HashSet::new();
    for a in &src_pod.ram_artifacts {
        if src_seen.insert(a.clone()) {
            src_toks.push(a.clone());
        }
    }
    if let Some(prev) = src_sock.and_then(|s| s.payload_preview.as_deref()) {
        extract_ram_tokens(prev, &mut src_toks, &mut src_seen);
    }

    let mut dst_seen: HashSet<String> = dst_pod.ram_artifacts.iter().cloned().collect();
    if let Some(prev) = dst_sock.and_then(|s| s.payload_preview.as_deref()) {
        let mut dummy = Vec::new();
        extract_ram_tokens(prev, &mut dummy, &mut dst_seen);
    }

    let mut shared = Vec::new();
    for t in &src_toks {
        if dst_seen.contains(t) && shared.len() < 12 {
            shared.push(t.clone());
        }
    }
    shared
}

fn classify_flow_category(src_pid: Option<i64>, dst_pid: Option<i64>) -> String {
    if src_pid.is_none() && dst_pid.is_none() {
        "unattributed".to_string()
    } else {
        "workload".to_string()
    }
}

type SocketKey = (String, String, String, i64, String, i64);

fn unique_socket<'a, T>(
    sockets: &HashMap<SocketKey, Option<&'a T>>,
    direct: SocketKey,
    alternate: SocketKey,
) -> Option<&'a T> {
    let first = sockets.get(&direct);
    let second = if direct == alternate {
        None
    } else {
        sockets.get(&alternate)
    };
    match (first, second) {
        (Some(Some(socket)), None) | (None, Some(Some(socket))) => Some(*socket),
        _ => None,
    }
}

fn compatible_netns(socket: Option<i64>, pod: &PodRow) -> bool {
    socket
        .zip(pod.netns_inum)
        .is_none_or(|(observed, expected)| observed == expected)
}

fn compatible_socket(socket: &SocketRow, pod: &PodRow) -> bool {
    compatible_netns(socket.netns_inum, pod)
        && socket
            .first_owner_pod_uid
            .as_deref()
            .is_none_or(|uid| uid == pod.pod_uid)
}

fn socket_owner(socket: Option<&SocketRow>, pod: &PodRow) -> (Option<String>, Option<i64>) {
    let Some(socket) = socket.filter(|s| s.first_owner_pod_uid.as_deref() == Some(&pod.pod_uid))
    else {
        return (None, None);
    };
    (socket.first_owner_pkey.clone(), socket.first_owner_pid)
}

fn capture_clock(node: &NodeNetworkEvidence) -> (Option<String>, Option<String>) {
    let boot_ns = node
        .capture_started_ns
        .filter(|&ns| ns >= 0)
        .map(|ns| ns.to_string());
    let recorded = node
        .capture_started_utc
        .as_deref()
        .map(str::trim)
        .filter(|value| {
            chrono::DateTime::parse_from_rfc3339(value).is_ok() || value.parse::<u64>().is_ok()
        });
    let (domain, time) = format_capture_timestamp(recorded.or(boot_ns.as_deref()));
    (
        domain.map(str::to_string),
        (!time.is_empty()).then_some(time),
    )
}

fn conntrack_service_tuple(row: &ConntrackRow) -> Option<(String, String, i64, String, i64)> {
    (row.orig_dst_ip != row.reply_src_ip || row.orig_dst_port != row.reply_src_port).then(|| {
        (
            row.protocol.to_ascii_uppercase(),
            row.orig_src_ip.clone(),
            row.orig_src_port,
            row.orig_dst_ip.clone(),
            row.orig_dst_port,
        )
    })
}

/// Core 4-tier horizontal correlation algorithm across cluster nodes.
pub fn correlate_nodes(nodes: &[NodeNetworkEvidence]) -> Vec<CorrelatedRelation> {
    let mut ip_counts: HashMap<String, usize> = HashMap::new();
    let mut netns_counts_by_node: HashMap<(String, i64), usize> = HashMap::new();
    let node_key = |n: &NodeNetworkEvidence| -> String {
        if n.node_id.is_empty() {
            n.node_name.clone()
        } else {
            n.node_id.clone()
        }
    };
    for n in nodes {
        let nk = node_key(n);
        for &inum in &n.host_netns {
            *netns_counts_by_node.entry((nk.clone(), inum)).or_insert(0) += 1;
        }
        for p in &n.pods {
            if let Some(ref ip) = p.pod_ip {
                if !is_loopback_or_unspecified(Some(ip)) {
                    *ip_counts.entry(ip.clone()).or_insert(0) += 1;
                }
            }
            if let Some(ni) = p.netns_inum {
                *netns_counts_by_node.entry((nk.clone(), ni)).or_insert(0) += 1;
            }
        }
    }
    let mut node_host_ips: HashSet<String> = HashSet::new();
    for n in nodes {
        let nk = node_key(n);
        for p in &n.pods {
            if let (Some(ref ip), Some(ni)) = (&p.pod_ip, p.netns_inum) {
                if !is_loopback_or_unspecified(Some(ip))
                    && netns_counts_by_node
                        .get(&(nk.clone(), ni))
                        .copied()
                        .unwrap_or(0)
                        > 1
                {
                    node_host_ips.insert(ip.clone());
                }
            }
        }
    }
    let mut ip_to_pod: HashMap<String, (&NodeNetworkEvidence, &PodRow)> = HashMap::new();
    let mut netns_to_pod: HashMap<(String, i64), (&NodeNetworkEvidence, &PodRow)> = HashMap::new();
    for n in nodes {
        let nk = node_key(n);
        for p in &n.pods {
            // Residual namespace observations count against uniqueness but cannot own endpoints.
            if p.pod_uid.starts_with("orphan-netns-") || p.pod_uid.starts_with("orphan-uts-") {
                continue;
            }
            if let Some(ref ip) = p.pod_ip {
                if !is_loopback_or_unspecified(Some(ip))
                    && ip_counts.get(ip).copied().unwrap_or(0) == 1
                    && !node_host_ips.contains(ip)
                {
                    ip_to_pod.insert(ip.clone(), (n, p));
                }
            }
            if let Some(ni) = p.netns_inum {
                let key = (nk.clone(), ni);
                if netns_counts_by_node.get(&key) == Some(&1) {
                    netns_to_pod.insert(key, (n, p));
                }
            }
        }
    }

    // A declared address that failed the uniqueness check cannot be reintroduced by a socket.
    let can_infer_ip =
        |ip: &str| !is_loopback_or_unspecified(Some(ip)) && !ip_counts.contains_key(ip);
    let mut netns_ip_counts: HashMap<String, usize> = HashMap::new();
    for n in nodes {
        let nk = node_key(n);
        for tw in &n.timewaits {
            if can_infer_ip(&tw.src_ip) {
                if let Some(ni) = tw.netns_inum {
                    if netns_to_pod.contains_key(&(nk.clone(), ni)) {
                        *netns_ip_counts.entry(tw.src_ip.clone()).or_insert(0) += 1;
                    }
                }
            }
        }
        for sk in &n.sockets {
            if can_infer_ip(&sk.src_ip) {
                if let Some(ni) = sk.netns_inum {
                    if netns_to_pod.contains_key(&(nk.clone(), ni)) {
                        *netns_ip_counts.entry(sk.src_ip.clone()).or_insert(0) += 1;
                    }
                }
            }
        }
    }
    for n in nodes {
        let nk = node_key(n);
        for tw in &n.timewaits {
            if can_infer_ip(&tw.src_ip)
                && netns_ip_counts.get(&tw.src_ip).copied().unwrap_or(0) == 1
            {
                if let Some(ni) = tw.netns_inum {
                    if let Some(&(pn, pp)) = netns_to_pod.get(&(nk.clone(), ni)) {
                        ip_to_pod.insert(tw.src_ip.clone(), (pn, pp));
                    }
                }
            }
        }
        for sk in &n.sockets {
            if can_infer_ip(&sk.src_ip)
                && netns_ip_counts.get(&sk.src_ip).copied().unwrap_or(0) == 1
            {
                if let Some(ni) = sk.netns_inum {
                    if let Some(&(pn, pp)) = netns_to_pod.get(&(nk.clone(), ni)) {
                        ip_to_pod.insert(sk.src_ip.clone(), (pn, pp));
                    }
                }
            }
        }
    }

    let mut sock_map: HashMap<SocketKey, Option<&SocketRow>> = HashMap::new();
    let mut tw_map: HashMap<SocketKey, Option<&TimewaitRow>> = HashMap::new();
    for n in nodes {
        let nk = node_key(n);
        for sk in &n.sockets {
            sock_map
                .entry((
                    nk.clone(),
                    sk.protocol.to_ascii_uppercase(),
                    sk.src_ip.clone(),
                    sk.src_port,
                    sk.dst_ip.clone(),
                    sk.dst_port,
                ))
                .and_modify(|entry| *entry = None)
                .or_insert(Some(sk));
        }
        for tw in &n.timewaits {
            tw_map
                .entry((
                    nk.clone(),
                    "TCP".to_string(),
                    tw.src_ip.clone(),
                    tw.src_port,
                    tw.dst_ip.clone(),
                    tw.dst_port,
                ))
                .and_modify(|entry| *entry = None)
                .or_insert(Some(tw));
        }
    }

    let mut relations: Vec<CorrelatedRelation> = Vec::new();
    let mut seen_edges = HashSet::new();
    let mut rel_seq = 0usize;

    // Index observations by the post-DNAT backend and transport tuple before choosing evidence.
    let mut conntrack_flows: BTreeMap<_, Vec<_>> = BTreeMap::new();
    let mut service_backends = BTreeMap::<_, BTreeSet<_>>::new();
    for ct_node in nodes {
        for ct in &ct_node.conntracks {
            if is_loopback_or_unspecified(Some(&ct.orig_src_ip))
                || is_loopback_or_unspecified(Some(&ct.reply_src_ip))
            {
                continue;
            }
            if let Some(service) = conntrack_service_tuple(ct) {
                service_backends
                    .entry(service)
                    .or_default()
                    .insert((ct.reply_src_ip.as_str(), ct.reply_src_port));
            }
            let Some((src_node, src_pod)) = ip_to_pod.get(&ct.orig_src_ip).copied() else {
                continue;
            };
            let Some((dst_node, dst_pod)) = ip_to_pod.get(&ct.reply_src_ip).copied() else {
                continue;
            };
            if src_pod.pod_uid == dst_pod.pod_uid {
                continue;
            }
            conntrack_flows
                .entry((
                    ct.protocol.to_ascii_uppercase(),
                    src_pod.pod_uid.clone(),
                    dst_pod.pod_uid.clone(),
                    format!("{}:{}", ct.orig_src_ip, ct.orig_src_port),
                    format!("{}:{}", ct.reply_src_ip, ct.reply_src_port),
                ))
                .or_default()
                .push((ct_node, ct, src_node, src_pod, dst_node, dst_pod));
        }
    }

    // Tier 1 & Tier 3: merge the native and translated views of the same flow.
    for (key, mut observations) in conntrack_flows {
        let (protocol, _, _, src_ep, dst_ep) = key.clone();
        seen_edges.insert(key);
        observations.sort_by_key(|(node, row, ..)| {
            (node_key(node), row.netns_inum, row.zone_id, row.status_bits)
        });
        let mut translations = observations.iter().filter(|(_, ct, ..)| {
            ct.orig_dst_ip != ct.reply_src_ip || ct.orig_dst_port != ct.reply_src_port
        });
        let translation = translations.next();
        let (ct_node, ct, src_node, src_pod, dst_node, dst_pod) =
            *translation.unwrap_or(&observations[0]);
        let is_dnat = translation.is_some();
        let mut scopes = BTreeMap::new();
        if conntrack_service_tuple(ct).is_some_and(|key| service_backends[&key].len() != 1)
            || translations.any(|(_, other, ..)| {
                other.orig_dst_ip != ct.orig_dst_ip || other.orig_dst_port != ct.orig_dst_port
            })
            || observations.iter().any(|(node, row, ..)| {
                let scope = (row.netns_inum, row.zone_id);
                scopes
                    .insert(node_key(node), scope)
                    .is_some_and(|previous| previous != scope)
                    || row.reply_dst_ip != ct.reply_dst_ip
                    || row.reply_dst_port != ct.reply_dst_port
            })
        {
            continue;
        }
        let snk = node_key(src_node);
        let dnk = node_key(dst_node);
        let src_key = |ip: &str, port: i64| {
            (
                snk.clone(),
                protocol.clone(),
                ct.orig_src_ip.clone(),
                ct.orig_src_port,
                ip.to_string(),
                port,
            )
        };
        let dst_key = |ip: &str, port: i64| {
            (
                dnk.clone(),
                protocol.clone(),
                ct.reply_src_ip.clone(),
                ct.reply_src_port,
                ip.to_string(),
                port,
            )
        };
        let src_sock = unique_socket(
            &sock_map,
            src_key(&ct.orig_dst_ip, ct.orig_dst_port),
            src_key(&ct.reply_src_ip, ct.reply_src_port),
        )
        .filter(|socket| compatible_socket(socket, src_pod));
        let dst_sock = unique_socket(
            &sock_map,
            dst_key(&ct.reply_dst_ip, ct.reply_dst_port),
            dst_key(&ct.orig_src_ip, ct.orig_src_port),
        )
        .filter(|socket| compatible_socket(socket, dst_pod));
        let src_tw = if src_sock.is_none() && protocol == "TCP" {
            unique_socket(
                &tw_map,
                src_key(&ct.orig_dst_ip, ct.orig_dst_port),
                src_key(&ct.reply_src_ip, ct.reply_src_port),
            )
            .filter(|socket| compatible_netns(socket.netns_inum, src_pod))
        } else {
            None
        };
        let dst_tw = if dst_sock.is_none() && protocol == "TCP" {
            unique_socket(
                &tw_map,
                dst_key(&ct.reply_dst_ip, ct.reply_dst_port),
                dst_key(&ct.orig_src_ip, ct.orig_src_port),
            )
            .filter(|socket| compatible_netns(socket.netns_inum, dst_pod))
        } else {
            None
        };

        let src_present = src_sock.is_some() || src_tw.is_some();
        let dst_present = dst_sock.is_some() || dst_tw.is_some();
        let tcp_seq = if protocol == "TCP" {
            check_tcp_seq_pair(src_sock, src_tw, dst_sock, dst_tw)
        } else {
            check_tcp_seq_pair(None, None, None, None)
        };
        let peer_matches = collect_peer_ram_matches(src_pod, src_sock, dst_pod, dst_sock);
        let seq_ok = tcp_seq
            .get("matched")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let (rel_kind, tier, mut confidence) = if is_dnat && (src_present || dst_present) {
            if src_tw.is_some() || dst_tw.is_some() {
                ("conntrack_dnat_timewait", "tier1_conntrack_dnat", "HIGH")
            } else {
                ("conntrack_dnat", "tier1_conntrack_dnat", "HIGH")
            }
        } else if !is_dnat && src_present && dst_present {
            if protocol != "TCP" {
                ("direct_socket_5tuple", "tier2_direct_socket", "HIGH")
            } else if src_tw.is_some() || dst_tw.is_some() {
                ("direct_tcp_timewait", "tier2_direct_tcp", "HIGH")
            } else {
                ("direct_tcp_5tuple", "tier2_direct_tcp", "HIGH")
            }
        } else {
            ("conntrack_only", "tier3_conntrack", "MEDIUM")
        };
        if seq_ok || !peer_matches.is_empty() {
            confidence = "HIGH";
        }
        let (src_process_key, src_pid) = socket_owner(src_sock, src_pod);
        let (dst_process_key, dst_pid) = socket_owner(dst_sock, dst_pod);
        let flow_category = classify_flow_category(src_pid, dst_pid);

        rel_seq += 1;
        let (dom, obs_at) = capture_clock(src_node);
        let conntrack_observations: Vec<_> = observations.iter().map(|(node, row, ..)| {
                let (clock_domain, capture_start) = capture_clock(node);
                json!({
                    "node_id": node_key(node), "node": node.node_name,
                    "netns_inum": row.netns_inum, "zone_id": row.zone_id, "status_bits": row.status_bits,
                    "orig": format!("{}:{}->{}:{}", row.orig_src_ip, row.orig_src_port, row.orig_dst_ip, row.orig_dst_port),
                    "reply": format!("{}:{}->{}:{}", row.reply_src_ip, row.reply_src_port, row.reply_dst_ip, row.reply_dst_port),
                    "capture_started_at": capture_start, "capture_clock_domain": clock_domain,
                    "capture_started_ns": node.capture_started_ns,
                })
            }).collect();
        relations.push(CorrelatedRelation {
                relation_id: format!("cluster:rel:{rel_seq}"),
                relation_kind: rel_kind.to_string(),
                tier: tier.to_string(),
                src_node_id: snk,
                src_node: src_node.node_name.clone(),
                src_pod_uid: src_pod.pod_uid.clone(),
                src_pod_name: src_pod.pod_name.clone(),
                src_process_key,
                src_pid,
                src_endpoint: src_ep,
                dst_node_id: dnk,
                dst_node: dst_node.node_name.clone(),
                dst_pod_uid: dst_pod.pod_uid.clone(),
                dst_pod_name: dst_pod.pod_name.clone(),
                dst_process_key,
                dst_pid,
                dst_endpoint: dst_ep,
                service_vip: is_dnat.then(|| format!("{}:{}", ct.orig_dst_ip, ct.orig_dst_port)),
            protocol: protocol.to_ascii_lowercase(),
                observed_clock_domain: dom,
                observed_at: obs_at,
                confidence: confidence.to_string(),
                basis_json: json!({
                    "conntrack_node": ct_node.node_name,
                    "conntrack_observations": conntrack_observations,
                    "time_kind": "capture_start",
                    "protocol": protocol,
                    "status_bits": ct.status_bits,
                    "orig": format!("{}:{}->{}:{}", ct.orig_src_ip, ct.orig_src_port, ct.orig_dst_ip, ct.orig_dst_port),
                    "reply": format!("{}:{}->{}:{}", ct.reply_src_ip, ct.reply_src_port, ct.reply_dst_ip, ct.reply_dst_port),
                    "src_socket": src_sock.is_some(),
                    "src_timewait": src_tw.is_some(),
                    "dst_socket": dst_sock.is_some(),
                    "dst_timewait": dst_tw.is_some(),
                    "tcp_seq_check": tcp_seq,
                    "peer_ram_payload_matches": peer_matches,
                })
                .to_string(),
                flow_category,
            });
    }

    let mut ordered_nodes: Vec<_> = nodes.iter().collect();
    ordered_nodes.sort_by_key(|node| node_key(node));

    // Tier 2: Direct TCP 5-tuple without NAT
    for &src_node in &ordered_nodes {
        let snk = node_key(src_node);
        for sk_a in &src_node.sockets {
            let protocol = sk_a.protocol.to_ascii_uppercase();
            let local_key = (
                snk.clone(),
                protocol.clone(),
                sk_a.src_ip.clone(),
                sk_a.src_port,
                sk_a.dst_ip.clone(),
                sk_a.dst_port,
            );
            if protocol != "TCP"
                || sock_map.get(&local_key).and_then(|s| *s).is_none()
                || is_loopback_or_unspecified(Some(&sk_a.src_ip))
                || is_loopback_or_unspecified(Some(&sk_a.dst_ip))
            {
                continue;
            }
            let Some((pod_node, src_pod)) = ip_to_pod.get(&sk_a.src_ip).copied() else {
                continue;
            };
            let Some((dst_node, dst_pod)) = ip_to_pod.get(&sk_a.dst_ip).copied() else {
                continue;
            };
            let dnk = node_key(dst_node);
            if src_pod.pod_uid == dst_pod.pod_uid
                || snk == dnk
                || node_key(pod_node) != snk
                || !compatible_socket(sk_a, src_pod)
            {
                continue;
            }
            let rev_sock = sock_map
                .get(&(
                    dnk.clone(),
                    protocol.clone(),
                    sk_a.dst_ip.clone(),
                    sk_a.dst_port,
                    sk_a.src_ip.clone(),
                    sk_a.src_port,
                ))
                .and_then(|s| *s)
                .filter(|s| compatible_socket(s, dst_pod));
            let rev_tw = if rev_sock.is_none() {
                tw_map
                    .get(&(
                        dnk.clone(),
                        protocol.clone(),
                        sk_a.dst_ip.clone(),
                        sk_a.dst_port,
                        sk_a.src_ip.clone(),
                        sk_a.src_port,
                    ))
                    .and_then(|s| *s)
                    .filter(|s| compatible_netns(s.netns_inum, dst_pod))
            } else {
                None
            };
            if rev_sock.is_none() && rev_tw.is_none() {
                continue;
            }
            let src_ep = format!("{}:{}", sk_a.src_ip, sk_a.src_port);
            let dst_ep = format!("{}:{}", sk_a.dst_ip, sk_a.dst_port);
            let rev_key = (
                protocol.clone(),
                dst_pod.pod_uid.clone(),
                src_pod.pod_uid.clone(),
                dst_ep.clone(),
                src_ep.clone(),
            );
            if seen_edges.contains(&rev_key)
                || !seen_edges.insert((
                    protocol,
                    src_pod.pod_uid.clone(),
                    dst_pod.pod_uid.clone(),
                    src_ep.clone(),
                    dst_ep.clone(),
                ))
            {
                continue;
            }
            let tcp_seq = check_tcp_seq_pair(Some(sk_a), None, rev_sock, rev_tw);
            let peer_matches = collect_peer_ram_matches(src_pod, Some(sk_a), dst_pod, rev_sock);
            let (src_process_key, src_pid) = socket_owner(Some(sk_a), src_pod);
            let (dst_process_key, dst_pid) = socket_owner(rev_sock, dst_pod);
            rel_seq += 1;
            let (dom, obs_at) = capture_clock(src_node);
            relations.push(CorrelatedRelation {
                relation_id: format!("cluster:rel:{rel_seq}"),
                relation_kind: if rev_tw.is_some() {
                    "direct_tcp_timewait"
                } else {
                    "direct_tcp_5tuple"
                }
                .to_string(),
                tier: "tier2_direct_tcp".to_string(),
                src_node_id: snk.clone(),
                src_node: src_node.node_name.clone(),
                src_pod_uid: src_pod.pod_uid.clone(),
                src_pod_name: src_pod.pod_name.clone(),
                src_process_key,
                src_pid,
                src_endpoint: src_ep,
                dst_node_id: dnk,
                dst_node: dst_node.node_name.clone(),
                dst_pod_uid: dst_pod.pod_uid.clone(),
                dst_pod_name: dst_pod.pod_name.clone(),
                dst_process_key,
                dst_pid,
                dst_endpoint: dst_ep,
                service_vip: None,
                protocol: "tcp".to_string(),
                observed_clock_domain: dom,
                observed_at: obs_at,
                confidence: "HIGH".to_string(),
                basis_json: json!({
                    "time_kind": "capture_start",
                    "protocol": sk_a.protocol,
                    "state": sk_a.state,
                    "peer_in_timewait": rev_tw.is_some(),
                    "tcp_seq_check": tcp_seq,
                    "peer_ram_payload_matches": peer_matches,
                })
                .to_string(),
                flow_category: classify_flow_category(src_pid, dst_pid),
            });
        }

        for tw_a in &src_node.timewaits {
            let protocol = "TCP".to_string();
            let local_key = (
                snk.clone(),
                protocol.clone(),
                tw_a.src_ip.clone(),
                tw_a.src_port,
                tw_a.dst_ip.clone(),
                tw_a.dst_port,
            );
            if tw_map.get(&local_key).and_then(|s| *s).is_none()
                || is_loopback_or_unspecified(Some(&tw_a.src_ip))
                || is_loopback_or_unspecified(Some(&tw_a.dst_ip))
            {
                continue;
            }
            let Some((pod_node, src_pod)) = ip_to_pod.get(&tw_a.src_ip).copied() else {
                continue;
            };
            let Some((dst_node, dst_pod)) = ip_to_pod.get(&tw_a.dst_ip).copied() else {
                continue;
            };
            let dnk = node_key(dst_node);
            if src_pod.pod_uid == dst_pod.pod_uid
                || snk == dnk
                || node_key(pod_node) != snk
                || !compatible_netns(tw_a.netns_inum, src_pod)
            {
                continue;
            }
            let rev_sock = sock_map
                .get(&(
                    dnk.clone(),
                    protocol.clone(),
                    tw_a.dst_ip.clone(),
                    tw_a.dst_port,
                    tw_a.src_ip.clone(),
                    tw_a.src_port,
                ))
                .and_then(|s| *s)
                .filter(|s| compatible_socket(s, dst_pod));
            let rev_tw = if rev_sock.is_none() {
                tw_map
                    .get(&(
                        dnk.clone(),
                        protocol.clone(),
                        tw_a.dst_ip.clone(),
                        tw_a.dst_port,
                        tw_a.src_ip.clone(),
                        tw_a.src_port,
                    ))
                    .and_then(|s| *s)
                    .filter(|s| compatible_netns(s.netns_inum, dst_pod))
            } else {
                None
            };
            if rev_sock.is_none() && rev_tw.is_none() {
                continue;
            }
            let src_ep = format!("{}:{}", tw_a.src_ip, tw_a.src_port);
            let dst_ep = format!("{}:{}", tw_a.dst_ip, tw_a.dst_port);
            let rev_key = (
                protocol.clone(),
                dst_pod.pod_uid.clone(),
                src_pod.pod_uid.clone(),
                dst_ep.clone(),
                src_ep.clone(),
            );
            if seen_edges.contains(&rev_key)
                || !seen_edges.insert((
                    protocol,
                    src_pod.pod_uid.clone(),
                    dst_pod.pod_uid.clone(),
                    src_ep.clone(),
                    dst_ep.clone(),
                ))
            {
                continue;
            }
            let tcp_seq = check_tcp_seq_pair(None, Some(tw_a), rev_sock, rev_tw);
            let peer_matches = collect_peer_ram_matches(src_pod, None, dst_pod, rev_sock);
            let (dst_process_key, dst_pid) = socket_owner(rev_sock, dst_pod);
            rel_seq += 1;
            let (dom, obs_at) = capture_clock(src_node);
            relations.push(CorrelatedRelation {
                relation_id: format!("cluster:rel:{rel_seq}"),
                relation_kind: "direct_tcp_timewait".to_string(),
                tier: "tier2_direct_tcp".to_string(),
                src_node_id: snk.clone(),
                src_node: src_node.node_name.clone(),
                src_pod_uid: src_pod.pod_uid.clone(),
                src_pod_name: src_pod.pod_name.clone(),
                src_process_key: None,
                src_pid: None,
                src_endpoint: src_ep,
                dst_node_id: dnk,
                dst_node: dst_node.node_name.clone(),
                dst_pod_uid: dst_pod.pod_uid.clone(),
                dst_pod_name: dst_pod.pod_name.clone(),
                dst_process_key,
                dst_pid,
                dst_endpoint: dst_ep,
                service_vip: None,
                protocol: "tcp".to_string(),
                observed_clock_domain: dom,
                observed_at: obs_at,
                confidence: "HIGH".to_string(),
                basis_json: json!({
                    "time_kind": "capture_start",
                    "protocol": "TCP",
                    "state": "TIME_WAIT",
                    "src_in_timewait": true,
                    "peer_in_timewait": rev_tw.is_some(),
                    "tcp_seq_check": tcp_seq,
                    "peer_ram_payload_matches": peer_matches,
                })
                .to_string(),
                flow_category: classify_flow_category(None, dst_pid),
            });
        }
    }

    // Tier 4: Unmatched active cross-node pod-to-pod socket
    for src_node in ordered_nodes {
        let snk = node_key(src_node);
        for sk_a in &src_node.sockets {
            let st_norm = normalize_tcp_state(Some(&sk_a.state)).unwrap_or_default();
            let protocol = sk_a.protocol.to_ascii_uppercase();
            let local_key = (
                snk.clone(),
                protocol.clone(),
                sk_a.src_ip.clone(),
                sk_a.src_port,
                sk_a.dst_ip.clone(),
                sk_a.dst_port,
            );
            if st_norm == "LISTEN"
                || sock_map.get(&local_key).and_then(|s| *s).is_none()
                || is_loopback_or_unspecified(Some(&sk_a.src_ip))
                || is_loopback_or_unspecified(Some(&sk_a.dst_ip))
            {
                continue;
            }
            let Some((pod_node, src_pod)) = ip_to_pod.get(&sk_a.src_ip).copied() else {
                continue;
            };
            let Some((dst_node, dst_pod)) = ip_to_pod.get(&sk_a.dst_ip).copied() else {
                continue;
            };
            let dnk = node_key(dst_node);
            if src_pod.pod_uid == dst_pod.pod_uid
                || snk == dnk
                || node_key(pod_node) != snk
                || !compatible_socket(sk_a, src_pod)
            {
                continue;
            }
            let src_ep = format!("{}:{}", sk_a.src_ip, sk_a.src_port);
            let dst_ep = format!("{}:{}", sk_a.dst_ip, sk_a.dst_port);
            let rev_key = (
                protocol.clone(),
                dst_pod.pod_uid.clone(),
                src_pod.pod_uid.clone(),
                dst_ep.clone(),
                src_ep.clone(),
            );
            if seen_edges.contains(&rev_key)
                || !seen_edges.insert((
                    protocol,
                    src_pod.pod_uid.clone(),
                    dst_pod.pod_uid.clone(),
                    src_ep.clone(),
                    dst_ep.clone(),
                ))
            {
                continue;
            }
            let peer_matches = collect_peer_ram_matches(src_pod, Some(sk_a), dst_pod, None);
            let (src_process_key, src_pid) = socket_owner(Some(sk_a), src_pod);
            rel_seq += 1;
            let (dom, obs_at) = capture_clock(src_node);
            relations.push(CorrelatedRelation {
                relation_id: format!("cluster:rel:{rel_seq}"),
                relation_kind: if peer_matches.is_empty() {
                    "unmatched_cross_node_active"
                } else {
                    "peer_ram_payload"
                }
                .to_string(),
                tier: "tier4_unmatched_socket".to_string(),
                src_node_id: snk.clone(),
                src_node: src_node.node_name.clone(),
                src_pod_uid: src_pod.pod_uid.clone(),
                src_pod_name: src_pod.pod_name.clone(),
                src_process_key,
                src_pid,
                src_endpoint: src_ep,
                dst_node_id: dnk,
                dst_node: dst_node.node_name.clone(),
                dst_pod_uid: dst_pod.pod_uid.clone(),
                dst_pod_name: dst_pod.pod_name.clone(),
                dst_process_key: None,
                dst_pid: None,
                dst_endpoint: dst_ep,
                service_vip: None,
                protocol: sk_a.protocol.to_ascii_lowercase(),
                observed_clock_domain: dom,
                observed_at: obs_at,
                confidence: if peer_matches.is_empty() {
                    "PARTIAL"
                } else {
                    "HIGH"
                }
                .to_string(),
                basis_json: json!({
                    "time_kind": "capture_start",
                    "protocol": sk_a.protocol,
                    "state": sk_a.state,
                    "peer_ram_payload_matches": peer_matches,
                })
                .to_string(),
                flow_category: classify_flow_category(src_pid, None),
            });
        }
    }

    relations
}

fn is_host_cri_daemon_proc(kp: &kkrow_kernel::processes::ProcessRecord) -> bool {
    if kp.pod_uid.is_some() {
        return false;
    }
    let comm_base = kp.comm.to_ascii_lowercase();
    let exe_base = kp
        .exe_path
        .as_deref()
        .and_then(|e| e.rsplit('/').next())
        .unwrap_or("")
        .to_ascii_lowercase();
    let is_name = |n: &str| {
        matches!(
            n,
            "containerd"
                | "k3s"
                | "k3s-server"
                | "k3s-agent"
                | "kubelet"
                | "crio"
                | "cri-o"
                | "dockerd"
        )
    };
    is_name(&comm_base) || (!exe_base.is_empty() && is_name(&exe_base))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cluster_timewait_requires_a_unique_real_pod_for_the_namespace() {
        let client = PodRow {
            pod_uid: "client-pod".into(),
            netns_inum: Some(10),
            ..Default::default()
        };
        let orphan = PodRow {
            pod_uid: "orphan-netns-10".into(),
            ..client.clone()
        };
        let client_node = NodeNetworkEvidence {
            node_id: "node-a".into(),
            pods: vec![client.clone()],
            timewaits: vec![TimewaitRow {
                src_ip: "10.0.0.10".into(),
                src_port: 30000,
                dst_ip: "10.0.1.10".into(),
                dst_port: 80,
                netns_inum: Some(10),
                ..Default::default()
            }],
            ..Default::default()
        };
        let server_node = NodeNetworkEvidence {
            node_id: "node-b".into(),
            pods: vec![PodRow {
                pod_uid: "server-pod".into(),
                pod_ip: Some("10.0.1.10".into()),
                ..Default::default()
            }],
            sockets: vec![SocketRow {
                protocol: "TCP".into(),
                state: "ESTABLISHED".into(),
                src_ip: "10.0.1.10".into(),
                src_port: 80,
                dst_ip: "10.0.0.10".into(),
                dst_port: 30000,
                ..Default::default()
            }],
            ..Default::default()
        };
        let control = correlate_nodes(&[client_node.clone(), server_node.clone()]);
        assert_eq!(control.len(), 1);
        assert_eq!(control[0].src_pod_uid, "client-pod");
        for pods in [vec![orphan.clone()], vec![client, orphan]] {
            let unresolved = NodeNetworkEvidence {
                pods,
                ..client_node.clone()
            };
            assert!(correlate_nodes(&[unresolved, server_node.clone()]).is_empty());
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_daemon_provenance_item(
    target_id: &str,
    input_id: &str,
    memory_source: &str,
    core_path: &Path,
    kp: Option<&kkrow_kernel::processes::ProcessRecord>,
    pid_fallback: i64,
    comm_fallback: &str,
    case: &DumpCase,
    vma_avail: &kkrow_core::elf_core::VmaAvailabilitySummary,
) -> kkrow_runtime::EvidenceRecordItem {
    let payload = json!({
        "target_role": "host_daemon",
        "memory_source": memory_source,
        "core_path": core_path.to_string_lossy(),
        "input_id": input_id,
        "process_identity": {
            "process_key": kp.map(|p| p.process_key.as_str()),
            "host_pid": kp.map(|p| p.host_pid).unwrap_or(pid_fallback),
            "ppid": kp.map(|p| p.ppid),
            "comm": kp.map(|p| p.comm.as_str()).unwrap_or(comm_fallback),
            "exe_path": kp.and_then(|p| p.exe_path.as_deref()),
            "argv": kp.map(|p| &p.argv),
            "starttime_ticks": kp.map(|p| p.starttime_ticks),
            "task_address": kp.map(|p| p.task_address.as_str()),
            "cgroup_path": kp.and_then(|p| p.cgroup_path.as_deref()),
        },
        "capture_window": {
            "started_at": case.started_at(),
            "finished_at": case.finished_at(),
            "capture_policy": case.capture_policy(),
        },
        "vma_availability": vma_avail,
    });
    kkrow_runtime::EvidenceRecordItem {
        record_id: format!("runtime:core:{target_id}:host_daemon_provenance"),
        target_id: target_id.to_string(),
        input_id: input_id.to_string(),
        kind: "host_daemon_provenance".to_string(),
        detail_file: None,
        json_pointer: None,
        payload,
    }
}

fn analyze_host_daemons(
    spec: &NodeInputSpec,
    case: &Arc<DumpCase>,
    kernel_report: &kkrow_kernel::KernelAnalysisReport,
    progress: &Reporter,
) -> Vec<kkrow_runtime::TargetAnalysisResult> {
    use kkrow_core::elf_core::{ElfCore, PodTarget, ResidentThreadSpec, ResidentVmaSpec};
    use kkrow_core::paging::PageTable;

    let mut out = Vec::new();
    let mut covered_pids: HashSet<i64> = HashSet::new();

    for (idx, path) in spec.daemon_core_paths.iter().enumerate() {
        let core = match ElfCore::open(path) {
            Ok(core) => core,
            Err(error) => {
                let target_id = format!("daemon:core:{idx}");
                let record = build_daemon_provenance_item(
                    &target_id,
                    &format!("core:{target_id}"),
                    "daemon_core",
                    path,
                    None,
                    0,
                    "unknown",
                    case,
                    &Default::default(),
                );
                out.push(kkrow_runtime::TargetAnalysisResult {
                    engine: "runtime".into(),
                    runtime: "unknown".into(),
                    status: "failed".into(),
                    records: vec![record],
                    runtime_issues: vec![kkrow_runtime::RuntimeIssueRecord {
                        code: "daemon_core_unavailable".into(),
                        severity: "error".into(),
                        target_id: target_id.clone(),
                        runtime: "unknown".into(),
                        message: format!("Cannot read supplied daemon Core: {error:#}"),
                    }],
                    target_id,
                    ..Default::default()
                });
                continue;
            }
        };
        let vma_avail = core.summarize_vma_availability();
        let elf_pid = core
            .prpsinfo
            .as_ref()
            .map(|p| p.pid as i64)
            .filter(|&p| p > 0)
            .or_else(|| {
                core.prstatus
                    .first()
                    .map(|p| p.pid as i64)
                    .filter(|&p| p > 0)
            });
        let elf_comm = core
            .prpsinfo
            .as_ref()
            .map(|p| p.fname.clone())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                core.main_image_path()
                    .and_then(|p| p.rsplit('/').next())
                    .map(str::to_string)
            })
            .unwrap_or_else(|| "daemon".to_string());

        let matched_proc = elf_pid
            .and_then(|pid| {
                kernel_report
                    .processes
                    .iter()
                    .find(|kp| kp.pod_uid.is_none() && kp.host_pid == pid)
            })
            .or_else(|| {
                let cands: Vec<_> = kernel_report
                    .processes
                    .iter()
                    .filter(|kp| {
                        is_host_cri_daemon_proc(kp) && kp.comm.eq_ignore_ascii_case(&elf_comm)
                    })
                    .collect();
                (cands.len() == 1).then(|| cands[0])
            });

        let pid = matched_proc.map(|p| p.host_pid).or(elf_pid).unwrap_or(0);
        let comm = matched_proc.map(|p| p.comm.clone()).unwrap_or(elf_comm);
        if pid > 0 {
            covered_pids.insert(pid);
        }
        let target_id = if pid > 0 {
            format!("daemon:{comm}:{pid}")
        } else {
            format!("daemon:core:{idx}")
        };
        let target = PodTarget {
            target_id: target_id.clone(),
            host_pid: pid,
            starttime_ticks: matched_proc.map(|p| p.starttime_ticks).unwrap_or(0),
            pod_uid: None,
            pod_name: None,
            pod_namespace: None,
            container_id: None,
            container_name: None,
            cgroup: matched_proc.and_then(|p| p.cgroup_path.clone()),
            executable: matched_proc
                .and_then(|p| p.exe_path.clone())
                .or_else(|| core.main_image_path().map(str::to_string)),
            args: matched_proc.map(|p| p.argv.clone()).unwrap_or_default(),
            capture_status: "daemon_core".to_string(),
            core_sha256: None,
            begin_ns: None,
            end_ns: None,
            core_path: path.clone(),
            manifest_path: PathBuf::new(),
            manifest_mappings: Vec::new(),
        };
        let mut res = kkrow_runtime::analyze_elf_core_with_target(&target, &core, progress);
        let input_id = format!("core:{target_id}");
        res.records.push(build_daemon_provenance_item(
            &target_id,
            &input_id,
            "daemon_core",
            path,
            matched_proc,
            pid,
            &comm,
            case,
            &vma_avail,
        ));
        out.push(res);
    }

    for kp in &kernel_report.processes {
        if !is_host_cri_daemon_proc(kp) || covered_pids.contains(&kp.host_pid) {
            continue;
        }
        let Some(pgd_phys) = kp.mm_pgd_phys else {
            continue;
        };
        let vmas: Vec<ResidentVmaSpec> = kernel_report
            .vmas
            .iter()
            .filter(|v| v.process_key == kp.process_key && v.vm_end > v.vm_start)
            .map(|v| {
                let mut flags = 0u32;
                if v.vm_flags & 0x1 != 0 {
                    flags |= 4;
                }
                if v.vm_flags & 0x2 != 0 {
                    flags |= 2;
                }
                if v.vm_flags & 0x4 != 0 {
                    flags |= 1;
                }
                ResidentVmaSpec {
                    start: v.vm_start,
                    end: v.vm_end,
                    flags,
                    file_offset: v.vm_pgoff.saturating_mul(4096),
                    path: v.file_path.clone(),
                }
            })
            .collect();
        if vmas.is_empty() {
            continue;
        }
        let threads: Vec<ResidentThreadSpec> = kernel_report
            .threads
            .iter()
            .filter(|t| t.process_key == kp.process_key)
            .filter_map(|t| {
                let va = u64::from_str_radix(t.task_address.trim_start_matches("0x"), 16).ok()?;
                let prstatus = kernel_report.kernel.read_task_prstatus(va, t.tid as i32)?;
                Some(ResidentThreadSpec {
                    tid: t.tid as i32,
                    prstatus,
                })
            })
            .collect();
        let auxv = kernel_report.kernel.read_mm_auxv(kp.mm_address);
        let pt = PageTable::new(Arc::clone(case), pgd_phys);
        let virtual_path = PathBuf::from(kp.exe_path.as_deref().unwrap_or(&kp.comm));
        let Ok((core, vma_avail)) = ElfCore::from_resident_process_memory(
            virtual_path,
            &pt,
            kp.host_pid as i32,
            kp.ppid as i32,
            &kp.comm,
            &kp.argv.join(" "),
            &vmas,
            &threads,
            &auxv,
        ) else {
            continue;
        };

        let target_id = format!("daemon:{}:{}", kp.comm, kp.host_pid);
        let prov_item = build_daemon_provenance_item(
            &target_id,
            "lime:primary",
            "resident_kernel_lime",
            &case.image_path,
            Some(kp),
            kp.host_pid,
            &kp.comm,
            case,
            &vma_avail,
        );

        if vma_avail.available_bytes == 0 || vma_avail.heap_rw_available_bytes == 0 {
            let msg = format!(
                "Host daemon {} pid={} resident VMA coverage insufficient in {} (available={}B, heap_rw={}B)",
                kp.comm,
                kp.host_pid,
                case.capture_policy(),
                vma_avail.available_bytes,
                vma_avail.heap_rw_available_bytes,
            );
            let runtime_issues = if vma_avail.policy_excluded_bytes > 0 {
                Vec::new()
            } else {
                vec![kkrow_runtime::RuntimeIssueRecord {
                    code: "daemon_lime_vma_unavailable".to_string(),
                    severity: "warning".to_string(),
                    target_id: target_id.clone(),
                    runtime: "go".to_string(),
                    message: msg,
                }]
            };
            out.push(kkrow_runtime::TargetAnalysisResult {
                target_id,
                engine: "runtime".to_string(),
                runtime: "go".to_string(),
                version: None,
                status: "unavailable_by_capture_policy".to_string(),
                records: vec![prov_item],
                runtime_issues,
                ..Default::default()
            });
            continue;
        }

        let target = PodTarget {
            target_id: target_id.clone(),
            host_pid: kp.host_pid,
            starttime_ticks: kp.starttime_ticks,
            pod_uid: None,
            pod_name: None,
            pod_namespace: None,
            container_id: None,
            container_name: None,
            cgroup: kp.cgroup_path.clone(),
            executable: kp.exe_path.clone(),
            args: kp.argv.clone(),
            capture_status: "resident_daemon_lime".to_string(),
            core_sha256: None,
            begin_ns: None,
            end_ns: None,
            core_path: case.image_path.clone(),
            manifest_path: PathBuf::new(),
            manifest_mappings: Vec::new(),
        };
        let mut res = kkrow_runtime::analyze_elf_core_with_target(&target, &core, progress);
        for rec in &mut res.records {
            rec.input_id = "lime:primary".to_string();
        }
        for cu in &mut res.code_units {
            cu.input_id = "lime:primary".to_string();
        }
        for b in &mut res.blobs {
            b.input_id = "lime:primary".to_string();
        }
        for obj in &mut res.runtime_objects {
            obj.input_id = "lime:primary".to_string();
        }
        res.records.push(prov_item);
        out.push(res);
    }

    out
}

#[cfg(test)]
mod memory_tests {
    use super::{node_batch_size, pipeline_concurrency};

    #[test]
    fn limits_parallel_nodes_without_stalling_the_last_node() {
        const GIB: u64 = 1 << 30;
        assert_eq!(node_batch_size(Some(0), 4), 1);
        assert_eq!(node_batch_size(Some(6 * GIB), 4), 2);
        assert_eq!(node_batch_size(Some(32 * GIB), 1), 1);
        assert_eq!(node_batch_size(None, 4), 4);
    }

    #[test]
    fn caps_default_pipeline_concurrency_to_avoid_swap_thrashing() {
        const GIB: u64 = 1 << 30;
        assert_eq!(pipeline_concurrency(Some(3 * GIB), 4, None), 1);
        assert_eq!(pipeline_concurrency(Some(12 * GIB), 4, None), 2);
        assert_eq!(pipeline_concurrency(Some(32 * GIB), 4, None), 3);
        assert_eq!(pipeline_concurrency(Some(12 * GIB), 4, Some(1)), 1);
        assert_eq!(pipeline_concurrency(Some(12 * GIB), 4, Some(4)), 4);
    }
}
