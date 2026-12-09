pub mod carve;
pub mod control_socket;
pub mod cri_wire;
pub mod dcache;
pub mod file_path;
pub mod isolation;
pub mod network;
pub mod page_cache;
pub mod page_layout;
pub mod printk;
pub mod processes;
pub mod slab;
pub mod tty;
pub mod vma;

use anyhow::Result;
use kkrow_core::capture::DumpCase;
use kkrow_core::isf::Isf;
use kkrow_core::linux::LinuxKernel;
use kkrow_core::progress::Reporter;
use std::collections::{BTreeSet, HashSet};
use std::path::PathBuf;
use std::sync::Arc;

pub struct KernelAnalysisReport {
    pub kernel: Arc<LinuxKernel>,
    pub node_name: String,
    pub boot_id: String,
    pub kernel_release: String,
    pub capture_policy: String,
    pub policy_summary: carve::CapturePolicySummary,
    pub root_pgt_physical: u64,
    pub kaslr_slide: u64,
    pub processes: Vec<processes::ProcessRecord>,
    pub fds: Vec<processes::KernelFdRecord>,
    pub threads: Vec<processes::KernelThreadRecord>,
    pub thread_activities: Vec<processes::KernelThreadActivityRecord>,
    pub syscall_buffers: Vec<processes::KernelSyscallBufferRecord>,
    pub pipes: Vec<processes::KernelPipeRecord>,
    pub vmas: Vec<vma::KernelVmaEntry>,
    pub code_anomalies: Vec<vma::KernelCodeAnomalyRecord>,
    pub coverage: Vec<processes::CoverageRecord>,
    pub dcache_files: Vec<dcache::DcacheFileRecord>,
    pub overlay_upper_dirs: BTreeSet<String>,
    pub network: network::NetworkScanResult,
    pub control_trace: kkrow_core::control_socket::ControlTrace,
    pub isolation: kkrow_core::isolation::IsolationSnapshot,
    pub printk_events: Vec<printk::PrintkEventRecord>,
    pub slab: slab::SlabScanResult,
    pub tty_buffers: Vec<tty::KernelTtyBufferRecord>,
    pub carved_artifacts: Vec<carve::CarvedForensicArtifact>,
    pub scan_warnings: Vec<String>,
}

impl KernelAnalysisReport {
    /// Whether the kernel superblock inode lists were scanned for upper directories.
    pub fn dcache_scanned(&self) -> bool {
        self.coverage.iter().any(|r| {
            r.scope == "kernel_dcache" && r.subject == "super_blocks" && r.observed_count > 0
        })
    }
}

pub fn analyze_kernel(
    case: Arc<DumpCase>,
    isf: Arc<Isf>,
    target_pids: &HashSet<i64>,
) -> Result<KernelAnalysisReport> {
    analyze_kernel_with_options(case, isf, target_pids, &[])
}

pub fn analyze_kernel_with_options(
    case: Arc<DumpCase>,
    isf: Arc<Isf>,
    target_pids: &HashSet<i64>,
    daemon_cores: &[PathBuf],
) -> Result<KernelAnalysisReport> {
    analyze_kernel_with_progress(case, isf, target_pids, daemon_cores, &Reporter::default())
}

pub fn analyze_kernel_with_progress(
    case: Arc<DumpCase>,
    isf: Arc<Isf>,
    target_pids: &HashSet<i64>,
    daemon_cores: &[PathBuf],
    progress: &Reporter,
) -> Result<KernelAnalysisReport> {
    let scope = kkrow_core::control_socket::CaptureScope {
        capture_id: case.directory.to_string_lossy().into_owned(),
        node_name: case.source_node_name().into(),
        boot_id: case.source_boot_id().into(),
    };
    analyze_kernel_with_isolation_options_and_progress(
        case,
        isf,
        target_pids,
        daemon_cores,
        &scope,
        &Default::default(),
        &Default::default(),
        progress,
    )
}

pub fn analyze_kernel_with_control_options(
    case: Arc<DumpCase>,
    isf: Arc<Isf>,
    target_pids: &HashSet<i64>,
    daemon_cores: &[PathBuf],
    scope: &kkrow_core::control_socket::CaptureScope,
    options: &kkrow_core::control_socket::ControlSocketOptions,
) -> Result<KernelAnalysisReport> {
    analyze_kernel_with_isolation_options(
        case,
        isf,
        target_pids,
        daemon_cores,
        scope,
        options,
        &Default::default(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn analyze_kernel_with_isolation_options(
    case: Arc<DumpCase>,
    isf: Arc<Isf>,
    target_pids: &HashSet<i64>,
    daemon_cores: &[PathBuf],
    scope: &kkrow_core::control_socket::CaptureScope,
    options: &kkrow_core::control_socket::ControlSocketOptions,
    isolation_options: &kkrow_core::isolation::IsolationOptions,
) -> Result<KernelAnalysisReport> {
    analyze_kernel_with_isolation_options_and_progress(
        case,
        isf,
        target_pids,
        daemon_cores,
        scope,
        options,
        isolation_options,
        &Reporter::default(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn analyze_kernel_with_isolation_options_and_progress(
    case: Arc<DumpCase>,
    isf: Arc<Isf>,
    target_pids: &HashSet<i64>,
    daemon_cores: &[PathBuf],
    scope: &kkrow_core::control_socket::CaptureScope,
    options: &kkrow_core::control_socket::ControlSocketOptions,
    isolation_options: &kkrow_core::isolation::IsolationOptions,
    progress: &Reporter,
) -> Result<KernelAnalysisReport> {
    let stage = progress.start("kernel", "address translation");
    #[allow(clippy::arc_with_non_send_sync)]
    let kernel = Arc::new(LinuxKernel::initialize(
        Arc::clone(&case),
        Arc::clone(&isf),
    )?);
    stage.finish("complete");

    let policy_summary = carve::summarize_capture_policy(&case);
    let banner_owned = kernel.read_kernel_banner().unwrap_or_default();
    let banner = banner_owned.as_str();
    let parts: Vec<&str> = banner.split_whitespace().collect();
    let kernel_release = if parts.len() >= 3
        && parts[0].eq_ignore_ascii_case("linux")
        && parts[1].eq_ignore_ascii_case("version")
    {
        parts[2].to_string()
    } else {
        banner.chars().take(48).collect()
    };

    let stage = progress.start("kernel", "processes / FDs / threads / memory maps");
    let mut proc_res = processes::scan_processes(&kernel, target_pids)?;
    stage.finish("complete");
    let stage = progress.start("kernel", "host sharing / host access");
    let expanded_isolation_pids = expand_isolation_target_pids(&proc_res.processes, target_pids);
    let isolation = isolation::scan_isolation(
        &kernel,
        scope,
        &proc_res.processes,
        &expanded_isolation_pids,
        isolation_options,
    );
    stage.finish("complete");
    let stage = progress.start("kernel", "sockets / conntrack / network queues");
    let mut network_res = network::scan_network_with_workload_sockets(
        &kernel,
        &proc_res.fds,
        &proc_res.workload_socket_fds,
    )?;
    stage.finish("complete");
    let stage = progress.start("kernel", "runtime control sockets");
    // The live FD inventory already includes host daemons and kernel tasks.
    let control_fds = &proc_res.fds;
    let endpoints = control_socket::scan_control_endpoints(
        &kernel,
        &proc_res.processes,
        control_fds,
        &network_res.sockets,
        options,
    );
    let holders = control_socket::socket_holders(&proc_res.processes, control_fds);
    let connections =
        control_socket::build_control_connections(scope, &endpoints, &holders, options);
    let evidence = control_socket::scan_control_queue_evidence(&kernel, &connections, options);
    let calls = connections
        .iter()
        .flat_map(|connection| {
            kkrow_core::control_protocol::decode_cri_calls(
                &kkrow_core::control_socket::ControlConnectionInput {
                    connection,
                    evidence: &evidence,
                },
                options,
            )
        })
        .collect();
    let mut diagnostics = control_socket::control_layout_diagnostics(&kernel.isf);
    diagnostics.extend(endpoints.iter().flat_map(|e| e.reasons.iter().cloned()));
    diagnostics.sort();
    diagnostics.dedup();
    let control_trace = kkrow_core::control_socket::ControlTrace {
        scope: scope.clone(),
        diagnostics,
        connections,
        evidence,
        calls,
    };
    stage.finish("complete");
    let mut scan_warnings = Vec::new();
    let stage = progress.start("kernel", "file cache / VFS");
    let dcache_scan = dcache::scan_dcache_files(&kernel);
    stage.finish(
        if dcache_scan.as_ref().is_ok_and(|scan| scan.dcache_scanned) {
            "complete"
        } else {
            "unavailable"
        },
    );
    let mut dcache_res = match dcache_scan {
        Ok(res) => {
            if !res.dcache_scanned {
                scan_warnings.push("dcache upper directory scan unavailable: missing kernel layout or unreadable superblock list".into());
            }
            res
        }
        Err(err) => {
            scan_warnings.push(format!("dcache scan failed: {err}"));
            dcache::DcacheScanResult::default()
        }
    };
    processes::finalize_process_exec_layers(
        &mut proc_res.processes,
        &dcache_res.overlay_upper_dirs,
        &isolation,
        dcache_res.dcache_scanned,
    );
    proc_res.coverage.push(processes::CoverageRecord {
        scope: "kernel_dcache".into(),
        subject: "super_blocks".into(),
        status: if dcache_res.dcache_scanned {
            "traversed"
        } else {
            "unavailable"
        }
        .into(),
        observed_count: i64::from(dcache_res.dcache_scanned),
        skipped_count: i64::from(!dcache_res.dcache_scanned),
        reason: "Superblock traversal for OverlayFS work directories".into(),
        ..Default::default()
    });
    if let Err(err) = dcache::add_open_tmpfs(&kernel, &proc_res.fds, &mut dcache_res.files) {
        scan_warnings.push(format!("open tmpfs page cache unavailable: {err}"));
    }
    let stage = progress.start("kernel", "printk logs");
    let printk_scan = printk::scan_printk(&kernel);
    stage.finish(if printk_scan.is_ok() {
        "complete"
    } else {
        "unavailable"
    });
    let printk_events = match printk_scan {
        Ok(ev) => ev,
        Err(err) => {
            scan_warnings.push(format!("printk scan failed: {err}"));
            Vec::new()
        }
    };
    let stage = progress.start("kernel", "SLAB / terminated task remnants");
    let live_skbs: HashSet<u64> = network_res
        .socket_payloads
        .iter()
        .filter_map(|p| u64::from_str_radix(p.skb_address.trim_start_matches("0x"), 16).ok())
        .collect();
    let slab_scan = slab::scan_slab_with_live_skbs(
        &kernel,
        &proc_res.live_task_addrs,
        &proc_res.live_nsproxy_addrs,
        &live_skbs,
    );
    stage.finish(if slab_scan.is_ok() {
        "complete"
    } else {
        "unavailable"
    });
    let mut slab_res = match slab_scan {
        Ok(res) => res,
        Err(err) => {
            scan_warnings.push(format!("slab scan failed: {err}"));
            slab::SlabScanResult::default()
        }
    };
    network_res.residual_tls_skbs = slab_res.residual_tls_skbs.clone();

    // Merge dcache superblock residuals + extract any /var/log/pods hints from dcache paths too
    let mut seen_res: HashSet<String> = slab_res
        .vfs_residuals
        .iter()
        .map(|r| r.inode_address.clone())
        .collect();
    let mut seen_hints: HashSet<(String, Option<String>)> = slab_res
        .pod_hints
        .iter()
        .map(|h| (h.pod_uid.clone(), h.pod_name.clone()))
        .collect();
    for f in &dcache_res.files {
        if let Some((ns, pod, uid, container)) = slab::parse_var_log_pods_path(&f.path) {
            if seen_hints.insert((uid.clone(), Some(pod.clone()))) {
                slab_res.pod_hints.push(slab::PodPathHint {
                    pod_uid: uid,
                    pod_namespace: Some(ns),
                    pod_name: Some(pod),
                    container_name: container,
                    source: "dcache_var_log_pods".to_string(),
                    path: f.path.clone(),
                });
            }
        }
    }
    for res in dcache_res.residuals {
        if seen_res.insert(res.inode_address.clone()) {
            slab_res.vfs_residuals.push(res);
        }
    }

    let stage = progress.start("kernel", "TTY buffers");
    let tty_buffers = tty::scan_tty_buffers(
        &kernel,
        &proc_res.processes,
        &proc_res.fds,
        &slab_res.dead_tasks,
    );
    stage.finish("complete");
    let stage = progress.start("kernel", "Pod / container remnants");
    let carved_artifacts = carve::scan_carved_artifacts(
        &kernel,
        &proc_res.processes,
        &dcache_res.files,
        &slab_res.vfs_residuals,
        &printk_events,
        daemon_cores,
    );
    stage.finish("complete");

    let mut fds = proc_res.fds;
    fds.extend(proc_res.workload_socket_fds);

    Ok(KernelAnalysisReport {
        kernel: Arc::clone(&kernel),
        node_name: case.source_node_name().to_string(),
        boot_id: case.source_boot_id().to_string(),
        kernel_release,
        capture_policy: case.capture_policy().to_string(),
        policy_summary,
        root_pgt_physical: kernel.root_pgt_physical,
        kaslr_slide: kernel.relocation,
        processes: proc_res.processes,
        fds,
        threads: proc_res.threads,
        thread_activities: proc_res.thread_activities,
        syscall_buffers: proc_res.syscall_buffers,
        pipes: proc_res.pipes,
        vmas: proc_res.vmas,
        code_anomalies: proc_res.code_anomalies,
        coverage: proc_res.coverage,
        dcache_files: dcache_res.files,
        overlay_upper_dirs: dcache_res.overlay_upper_dirs,
        network: network_res,
        control_trace,
        isolation,
        printk_events,
        slab: slab_res,
        tty_buffers,
        carved_artifacts,
        scan_warnings,
    })
}

fn expand_isolation_target_pids(
    processes: &[processes::ProcessRecord],
    target_pids: &std::collections::HashSet<i64>,
) -> std::collections::HashSet<i64> {
    let mut selected: std::collections::HashSet<i64> = target_pids.clone();
    // Collect isolation metadata across all user-space processes without comm/distro allowlists.
    for p in processes {
        if p.mm_address != 0 {
            selected.insert(p.host_pid);
        }
    }
    selected
}
