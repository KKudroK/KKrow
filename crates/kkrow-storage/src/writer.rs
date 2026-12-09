//! Single-pass Schema v13 SQLite writer (`analysis.db`, 51 STRICT tables, 0 views, 0 sidecar packs).

use anyhow::{Context, Result};
use chrono::Utc;
use kkrow_core::capture::DumpCase;
use kkrow_core::elf_core::{ElfCore, PodManifestLoaded, PodTarget};
use kkrow_kernel::processes::{KernelThreadActivityRecord, KernelThreadRecord};
use kkrow_kernel::KernelAnalysisReport;
use kkrow_runtime::TargetAnalysisResult;
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use crate::blob_store::{
    addr_to_blob, capture_time_skew, deterministic_capture_id, hex_str_to_blob, init_v13_database,
    parse_hex_addr, parse_timestamp_ns, BlobWriter, SCHEMA_VERSION,
};
use crate::net::{
    normalize_container_id, normalize_ip, normalize_pod_uid, normalize_tcp_state, slugify_node,
};

/// Input bundle required to persist a single-node analysis result directory.
pub struct WriteParams<'a> {
    pub out_dir: &'a Path,
    pub run_id: &'a str,
    pub kernel_report: &'a KernelAnalysisReport,
    pub isf_path: &'a Path,
    pub pod_manifests: &'a [PodManifestLoaded],
    pub pod_targets: &'a [PodTarget],
    pub pod_core_dirs: &'a [PathBuf],
    pub runtime_results: &'a [TargetAnalysisResult],
    pub verify_hashes: bool,
    pub started_at: &'a str,
    pub finished_at: &'a str,
}

/// Summary returned after committing a single-node analysis output directory.
#[derive(Debug, Clone)]
pub struct SingleNodeWriteSummary {
    pub out_dir: PathBuf,
    pub run_id: String,
    pub overall_status: String,
    pub node_name: String,
    pub boot_id: String,
    pub kernel_release: String,
    pub capture_policy: String,
    pub post_analysis_hash_verified: bool,
    pub record_count: usize,
    pub warning_count: usize,
    pub error_count: usize,
}

pub(crate) struct NodeIngestOutcome {
    pub node_id: String,
    pub node_name: String,
    pub boot_id: String,
    pub kernel_release: String,
    pub capture_policy: String,
    pub overall_status: String,
    pub isolation_status: String,
    pub record_count: usize,
    pub warning_count: usize,
    pub error_count: usize,
}

pub(crate) fn input_fingerprint(
    path: &Path,
    verify_hashes: bool,
    precomputed_sha: Option<&str>,
) -> Result<(String, u64)> {
    let meta =
        fs::metadata(path).with_context(|| format!("Missing input file {}", path.display()))?;
    let size = meta.len();
    if let Some(sha) = precomputed_sha {
        if !sha.is_empty() {
            return Ok((sha.to_string(), size));
        }
    }
    if verify_hashes {
        let sha = kkrow_core::capture::sha256_file(path)?;
        return Ok((sha, size));
    }
    #[cfg(windows)]
    let mtime_ns = {
        use std::os::windows::fs::MetadataExt;
        (meta.last_write_time() as u128).saturating_mul(100)
    };
    #[cfg(not(windows))]
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    Ok((format!("stat:{size}:{mtime_ns}"), size))
}

fn clean_preview_utf8(bytes: &[u8], max_chars: usize) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    let s = String::from_utf8_lossy(&bytes[..bytes.len().min(max_chars * 4)]);
    let mut out = String::with_capacity(s.len().min(max_chars));
    let mut printable = 0usize;
    for ch in s.chars().take(max_chars) {
        if ch == '\r' || ch == '\n' || ch == '\t' {
            out.push(' ');
            printable += 1;
        } else if !ch.is_control() && ch != '\u{fffd}' {
            out.push(ch);
            printable += 1;
        } else {
            out.push('.');
        }
    }
    if printable == 0 {
        None
    } else {
        Some(out)
    }
}

/// Write a complete standalone Schema v13 `analysis.db` for a single node.
pub fn write_analysis_outputs(p: &WriteParams<'_>) -> Result<SingleNodeWriteSummary> {
    write_analysis_outputs_with_progress(p, &kkrow_core::progress::Reporter::default())
}

pub fn write_analysis_outputs_with_progress(
    p: &WriteParams<'_>,
    progress: &kkrow_core::progress::Reporter,
) -> Result<SingleNodeWriteSummary> {
    write_analysis_outputs_with_progress_options(p, progress, false)
}

pub fn write_analysis_outputs_with_progress_options(
    p: &WriteParams<'_>,
    progress: &kkrow_core::progress::Reporter,
    skip_aead_core_scan: bool,
) -> Result<SingleNodeWriteSummary> {
    write_single_node_v13(p, progress, skip_aead_core_scan, &BTreeMap::new())
}

pub(crate) fn write_single_node_v13(
    p: &WriteParams<'_>,
    progress: &kkrow_core::progress::Reporter,
    skip_aead_core_scan: bool,
    snapshot_pod_ips: &BTreeMap<String, IpAddr>,
) -> Result<SingleNodeWriteSummary> {
    fs::create_dir_all(p.out_dir)?;
    let db_path = p.out_dir.join("analysis.db");
    let mut conn = init_v13_database(&db_path)?;
    let mut blobs = BlobWriter::new();

    conn.execute(
        "INSERT INTO analysis_runs(
            run_id, schema_version, tool_version, mode, started_at, finished_at,
            overall_status, view_state
         ) VALUES (?1, ?2, ?3, 'single', ?4, ?5, 'running', 'building')",
        params![
            p.run_id,
            SCHEMA_VERSION,
            env!("CARGO_PKG_VERSION"),
            p.started_at,
            p.finished_at,
        ],
    )?;

    let node_name = resolve_node_name(p.kernel_report);
    let node_id = slugify_node(&node_name);
    let outcome = {
        let tx = conn.transaction()?;
        let res = ingest_node_into_v13(
            &tx,
            &mut blobs,
            p,
            &node_id,
            skip_aead_core_scan,
            snapshot_pod_ips,
            progress,
        )?;
        tx.commit()?;
        res
    };

    {
        let tx = conn.transaction()?;
        finalize_v13_database(
            &tx,
            &mut blobs,
            p.run_id,
            p.finished_at,
            &outcome.overall_status,
            progress,
        )?;
        tx.commit()?;
    }
    seal_v13_journal(&conn, p.run_id)?;

    Ok(SingleNodeWriteSummary {
        out_dir: p.out_dir.to_path_buf(),
        run_id: p.run_id.to_string(),
        overall_status: outcome.overall_status,
        node_name: outcome.node_name,
        boot_id: outcome.boot_id,
        kernel_release: outcome.kernel_release,
        capture_policy: outcome.capture_policy,
        post_analysis_hash_verified: p.verify_hashes
            && p.pod_manifests
                .iter()
                .all(|manifest| manifest.missing_cores.is_empty()),
        record_count: outcome.record_count,
        warning_count: outcome.warning_count,
        error_count: outcome.error_count,
    })
}

pub(crate) fn resolve_node_name(report: &KernelAnalysisReport) -> String {
    if !report.node_name.is_empty() {
        return report.node_name.clone();
    }
    let sn = report.kernel.case.source_node_name();
    if sn.is_empty() {
        "node".to_string()
    } else {
        sn.to_string()
    }
}

/// Ingest one complete node (kernel + PodDump cores + runtimes + pod inventory + drift + sessions +
/// credentials + AEAD) directly into Schema v13 tables inside an active transaction.
#[allow(clippy::too_many_arguments)]
pub(crate) fn ingest_node_into_v13(
    db: &Connection,
    blobs: &mut BlobWriter,
    p: &WriteParams<'_>,
    node_id: &str,
    skip_aead_core_scan: bool,
    snapshot_pod_ips: &BTreeMap<String, IpAddr>,
    progress: &kkrow_core::progress::Reporter,
) -> Result<NodeIngestOutcome> {
    let node_name = resolve_node_name(p.kernel_report);
    let node_progress = progress.for_node(&node_name);
    let node_storage_stage =
        node_progress.start("storage", "write node results / correlate evidence");
    let stage = node_progress.start("storage", "capture metadata / PodDump core inventory");
    let case = &p.kernel_report.kernel.case;
    let boot_id = if !p.kernel_report.boot_id.is_empty() {
        p.kernel_report.boot_id.clone()
    } else {
        let sb = case.source_boot_id();
        if sb.is_empty() {
            "unknown".to_string()
        } else {
            sb.to_string()
        }
    };
    let capture_id =
        deterministic_capture_id(&node_name, &boot_id, &case.manifest_sha256, case.image_size);
    let kernel_release = if !p.kernel_report.kernel_release.is_empty() {
        p.kernel_report.kernel_release.clone()
    } else {
        p.kernel_report
            .kernel
            .read_kernel_banner()
            .unwrap_or_else(|| case.kernel_banner().unwrap_or("").to_string())
    };
    let capture_policy = if !p.kernel_report.capture_policy.is_empty() {
        p.kernel_report.capture_policy.clone()
    } else {
        let cp = case.capture_policy();
        if cp.is_empty() {
            "unknown".to_string()
        } else {
            cp.to_string()
        }
    };

    let rt_by_target: HashMap<&str, &TargetAnalysisResult> = p
        .runtime_results
        .iter()
        .map(|r| (r.target_id.as_str(), r))
        .collect();
    let is_opportunistic_daemon = |r: &TargetAnalysisResult| -> bool {
        r.records.iter().any(|rec| {
            rec.kind == "host_daemon_provenance"
                && rec.payload.get("memory_source").and_then(Value::as_str)
                    == Some("resident_kernel_lime")
        })
    };
    let significant_rts: Vec<&TargetAnalysisResult> = p
        .runtime_results
        .iter()
        .filter(|r| !is_opportunistic_daemon(r))
        .collect();
    let runtime_status = if significant_rts.is_empty() {
        // Daemons discovered only in LiME are optional, even when some heap pages survived.
        if p.pod_targets.is_empty() {
            "not_requested"
        } else {
            "partial"
        }
    } else if significant_rts.iter().any(|r| r.status == "failed") {
        if significant_rts
            .iter()
            .any(|r| matches!(r.status.as_str(), "complete" | "partial"))
        {
            "partial"
        } else {
            "failed"
        }
    } else if significant_rts
        .iter()
        .any(|r| r.status == "partial" || r.status == "unsupported")
    {
        "partial"
    } else {
        "complete"
    };
    let kernel_status =
        if p.kernel_report.processes.is_empty() || !p.kernel_report.scan_warnings.is_empty() {
            "partial"
        } else {
            "complete"
        };
    let mut manifest_warnings: Vec<String> = Vec::new();
    for m in p.pod_manifests {
        manifest_warnings.extend(m.warnings.iter().cloned());
    }
    let missing_cores = p.pod_manifests.iter().flat_map(|m| &m.missing_cores);
    let missing_core_count = missing_cores.clone().count();
    let overall_status = if kernel_status == "failed" && runtime_status == "failed" {
        "failed"
    } else if kernel_status == "partial"
        || matches!(runtime_status, "partial" | "failed")
        || !manifest_warnings.is_empty()
        || missing_core_count > 0
    {
        "partial"
    } else {
        "complete"
    };

    let cap_start = case.started_at();
    let cap_end = case.finished_at();
    let cap_start_ns = parse_timestamp_ns(cap_start)
        .or_else(|| case.manifest.get("start_ns").and_then(Value::as_i64));
    let cap_end_ns =
        parse_timestamp_ns(cap_end).or_else(|| case.manifest.get("end_ns").and_then(Value::as_i64));
    let wall_start = case
        .manifest
        .get("wall_start_unix_ns")
        .and_then(Value::as_i64)
        .filter(|&ns| ns > 0)
        .map(|ns| {
            chrono::DateTime::from_timestamp_nanos(ns)
                .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
        });
    let recorded_capture_start = cap_start
        .filter(|start| chrono::DateTime::parse_from_rfc3339(start).is_ok())
        .or(wall_start.as_deref())
        .or(cap_start);
    let ps = &p.kernel_report.policy_summary;
    let iso_status = p.kernel_report.isolation.feature_status.clone();

    // 1. `capture_nodes`
    let kaslr_blob = addr_to_blob(p.kernel_report.kaslr_slide);
    let pgt_blob = addr_to_blob(p.kernel_report.root_pgt_physical);
    db.execute(
        "INSERT INTO capture_nodes(
            node_id, run_id, node_name, boot_id, capture_id, kernel_release,
            capture_policy, policy_status, policy_note, ram_bytes_total, selected_bytes,
            excluded_bytes, kaslr_slide_be, root_pgt_phys_be,
            capture_started_at, capture_ended_at, capture_started_ns, capture_ended_ns,
            isolation_status, overall_status, isf_path
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14,
            ?15, ?16, ?17, ?18, ?19, ?20, ?21
         )",
        params![
            node_id,
            p.run_id,
            node_name,
            boot_id,
            capture_id,
            kernel_release,
            capture_policy,
            ps.policy_status,
            ps.policy_note,
            ps.ram_bytes_total,
            ps.selected_bytes,
            ps.policy_excluded_bytes,
            &kaslr_blob[..],
            &pgt_blob[..],
            recorded_capture_start,
            cap_end,
            cap_start_ns,
            cap_end_ns,
            iso_status,
            overall_status,
            p.isf_path.to_string_lossy().as_ref(),
        ],
    )?;

    // 2. `inputs` + physical memory inventory (`memory_regions`, `memory_extents`, `content_blobs`)
    let mut inserted_input_ids: HashSet<String> = HashSet::new();
    let kernel_cap_status = case
        .manifest
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("complete_for_policy");
    let (lime_sha, lime_sz) = input_fingerprint(&case.image_path, p.verify_hashes, None)?;
    db.execute(
        "INSERT INTO inputs(
            node_id, input_id, run_id, input_kind, file_path, sha256, size_bytes,
            captured_started_at, captured_ended_at, capture_started_ns, capture_ended_ns,
            clock_domain, capture_status, address_space, target_id, inventory_status
         ) VALUES (?1, 'lime:primary', ?2, 'kernel_lime', ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'wall_utc', ?10, 'physical', NULL, 'complete')",
        params![
            node_id,
            p.run_id,
            case.image_path.to_string_lossy().as_ref(),
            lime_sha,
            lime_sz as i64,
            cap_start,
            cap_end,
            cap_start_ns,
            cap_end_ns,
            kernel_cap_status,
        ],
    )?;
    inserted_input_ids.insert("lime:primary".to_string());

    crate::kernel_inventory::save_physical_v13(db, blobs, node_id, case)
        .context("save LiME physical memory inventory into v13")?;

    // Kernel manifest & ranges ledger & ISF inputs
    for cand in ["manifest.json", "kernel_manifest.json"] {
        let mp = case.directory.join(cand);
        if mp.is_file() {
            let (msha, msz) = input_fingerprint(&mp, p.verify_hashes, Some(&case.manifest_sha256))?;
            db.execute(
                "INSERT OR IGNORE INTO inputs(
                    node_id, input_id, run_id, input_kind, file_path, sha256, size_bytes,
                    captured_started_at, captured_ended_at, capture_started_ns, capture_ended_ns,
                    capture_status
                 ) VALUES (?1, 'kernel:manifest', ?2, 'kernel_manifest', ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    node_id,
                    p.run_id,
                    mp.to_string_lossy().as_ref(),
                    msha,
                    msz as i64,
                    cap_start,
                    cap_end,
                    cap_start_ns,
                    cap_end_ns,
                    kernel_cap_status,
                ],
            )?;
            inserted_input_ids.insert("kernel:manifest".to_string());
            break;
        }
    }
    if case.ledger_path != case.image_path && case.ledger_path.is_file() {
        let (rsha, rsz) = input_fingerprint(&case.ledger_path, p.verify_hashes, None)?;
        db.execute(
            "INSERT OR IGNORE INTO inputs(
                node_id, input_id, run_id, input_kind, file_path, sha256, size_bytes,
                captured_started_at, captured_ended_at, capture_started_ns, capture_ended_ns,
                capture_status
             ) VALUES (?1, 'kernel:ranges', ?2, 'kernel_ranges', ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                node_id,
                p.run_id,
                case.ledger_path.to_string_lossy().as_ref(),
                rsha,
                rsz as i64,
                cap_start,
                cap_end,
                cap_start_ns,
                cap_end_ns,
                kernel_cap_status,
            ],
        )?;
        inserted_input_ids.insert("kernel:ranges".to_string());
    }
    let (isf_sha, isf_sz) = input_fingerprint(p.isf_path, p.verify_hashes, None)?;
    db.execute(
        "INSERT OR IGNORE INTO inputs(
            node_id, input_id, run_id, input_kind, file_path, sha256, size_bytes, capture_status
         ) VALUES (?1, 'kernel:isf', ?2, 'kernel_isf', ?3, ?4, ?5, 'provided')",
        params![
            node_id,
            p.run_id,
            p.isf_path.to_string_lossy().as_ref(),
            isf_sha,
            isf_sz as i64,
        ],
    )?;
    inserted_input_ids.insert("kernel:isf".to_string());

    // PodDump & container Core manifests
    for (idx, m) in p.pod_manifests.iter().enumerate() {
        let (_, msz) = input_fingerprint(&m.manifest_path, false, Some(&m.manifest_sha256))?;
        let mid = format!("pod:manifest:{idx}");
        db.execute(
            "INSERT OR IGNORE INTO inputs(
                node_id, input_id, run_id, input_kind, file_path, sha256, size_bytes,
                captured_started_at, captured_ended_at, capture_started_ns, capture_ended_ns,
                capture_status
             ) VALUES (?1, ?2, ?3, 'poddump_manifest', ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                node_id,
                mid,
                p.run_id,
                m.manifest_path.to_string_lossy().as_ref(),
                m.manifest_sha256,
                msz as i64,
                m.begin_ns.map(|v| v.to_string()),
                m.end_ns.map(|v| v.to_string()),
                m.begin_ns,
                m.end_ns,
                m.status.as_deref().unwrap_or("provided"),
            ],
        )?;
        inserted_input_ids.insert(mid);
    }
    let mut external_manifests: HashSet<PathBuf> = HashSet::new();
    for t in p.pod_targets {
        if !t.target_id.starts_with("container:")
            || !external_manifests.insert(t.manifest_path.clone())
        {
            continue;
        }
        let iid = format!("container:manifest:{}", external_manifests.len() - 1);
        if t.manifest_path.is_file() {
            let (sha, sz) = input_fingerprint(&t.manifest_path, p.verify_hashes, None)?;
            db.execute(
                "INSERT OR IGNORE INTO inputs(
                    node_id, input_id, run_id, input_kind, file_path, sha256, size_bytes, capture_status
                 ) VALUES (?1, ?2, ?3, 'container_core_manifest', ?4, ?5, ?6, 'provided')",
                params![node_id, iid, p.run_id, t.manifest_path.to_string_lossy().as_ref(), sha, sz as i64],
            )?;
            inserted_input_ids.insert(iid);
        }
    }

    // PodDump ELF Core inputs + streaming ELF Core inventory into v13
    let manifest_gaps: HashMap<_, _> = p
        .pod_manifests
        .iter()
        .enumerate()
        .flat_map(|(index, m)| {
            m.memory_gaps.iter().map(move |(target, gaps)| {
                (
                    (m.manifest_path.as_path(), target.as_str()),
                    (format!("pod:manifest:{index}"), gaps.as_slice()),
                )
            })
        })
        .collect();
    let mut target_input_ids: HashMap<String, String> = HashMap::new();
    for t in p.pod_targets {
        let input_id = format!("core:{}", t.target_id);
        let pre = if p.verify_hashes {
            t.core_sha256.as_deref()
        } else {
            None
        };
        let core_exists = t.core_path.is_file();
        let (c_sha, c_sz) = if core_exists {
            input_fingerprint(&t.core_path, p.verify_hashes, pre)?
        } else {
            (pre.unwrap_or("").to_string(), 0)
        };
        let ikind = if t.target_id.starts_with("container:") {
            "container_core"
        } else {
            "poddump_core"
        };
        let inv_status = if core_exists {
            "complete"
        } else {
            "unavailable"
        };
        db.execute(
            "INSERT OR IGNORE INTO inputs(
                node_id, input_id, run_id, input_kind, file_path, sha256, size_bytes,
                captured_started_at, captured_ended_at, capture_started_ns, capture_ended_ns,
                capture_status, address_space, target_id, inventory_status
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 'process_virtual', ?13, ?14)",
            params![
                node_id,
                input_id,
                p.run_id,
                ikind,
                t.core_path.to_string_lossy().as_ref(),
                c_sha,
                c_sz as i64,
                t.begin_ns.map(|v| v.to_string()),
                t.end_ns.map(|v| v.to_string()),
                t.begin_ns,
                t.end_ns,
                t.capture_status,
                t.target_id,
                inv_status,
            ],
        )?;
        if inserted_input_ids.insert(input_id.clone()) && core_exists {
            if let Err(err) = crate::core_inventory::store_core_v13(
                db,
                blobs,
                node_id,
                &input_id,
                &t.core_path,
                Some(t),
                manifest_gaps
                    .get(&(t.manifest_path.as_path(), t.target_id.as_str()))
                    .map(|(id, gaps)| (id.as_str(), *gaps)),
            ) {
                db.execute(
                    "UPDATE inputs SET inventory_status = 'error', inventory_detail = ?3
                     WHERE node_id = ?1 AND input_id = ?2",
                    params![node_id, input_id, format!("{err:#}")],
                )?;
            }
        }
        target_input_ids.insert(t.target_id.clone(), input_id);
    }
    stage.finish("complete");

    // 3. Unified `processes` (`live`, `exited_slab`, `core_only`, `census_only`) + `process_candidates`
    let stage = node_progress.start("storage", "processes / threads / VMAs / FDs / sockets");
    let mut targets_by_pid: HashMap<i64, Vec<&PodTarget>> = HashMap::new();
    for t in p.pod_targets {
        targets_by_pid.entry(t.host_pid).or_default().push(t);
    }
    let mut kernel_pid_counts: HashMap<i64, usize> = HashMap::new();
    for kp in &p.kernel_report.processes {
        *kernel_pid_counts.entry(kp.host_pid).or_default() += 1;
    }

    let mut matched_target_ids: HashSet<String> = HashSet::new();
    let mut targets_with_candidates: HashSet<String> = HashSet::new();
    let mut process_key_by_pid: HashMap<i64, String> = HashMap::new();
    let mut process_key_by_target: HashMap<String, String> = HashMap::new();
    let mut inserted_process_keys: HashSet<String> = HashSet::new();
    let mut pod_uid_by_pid: HashMap<i64, String> = HashMap::new();
    let mut live_pid_start_seen: HashSet<(i64, i64)> = HashSet::new();

    let mut stmt_proc = db.prepare_cached(
        "INSERT OR REPLACE INTO processes(
            node_id, process_key, lifecycle, target_id, host_pid, host_tgid, ns_pid, ppid,
            parent_process_key, parent_comm, tracer_pid, comm, exe_path, exe_inode_addr_be,
            exe_unlinked, spoofed_comm, starttime_ticks, start_boottime_ns,
            task_addr_be, mm_addr_be, mm_pgd_phys_be, cred_addr_be, real_cred_addr_be,
            cred_differs, uid, euid, suid, gid, egid, cap_effective, cap_permitted, cap_bounding,
            loginuid, sessionid, task_state, exit_state, exit_code, exit_status, term_signal,
            task_flags, utime_ns, stime_ns, sum_exec_runtime_ns,
            cgroup_path, pod_uid, pod_name, pod_namespace, container_id, container_name,
            uts_nodename, netns_inum, mntns_inum, userns_inum, pidns_inum, ipcns_inum,
            utsns_inum, cgroupns_inum, runtime_family, runtime_version, match_status,
            attribution_skew_state, attribution_skew_ns, is_shim_exec_child,
            delta_ticks_after_sandbox, argv_json, environ_json, host_mounts_json, exec_layer, exec_backing_path
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14,
            ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29,
            ?30, ?31, ?32, ?33, ?34, ?35, ?36, ?37, ?38, ?39, ?40, ?41, ?42, ?43,
            ?44, ?45, ?46, ?47, ?48, ?49, ?50, ?51, ?52, ?53, ?54, ?55, ?56, ?57,
            ?58, ?59, ?60, ?61, ?62, ?63, ?64, ?65, ?66, ?67, ?68, ?69
         )",
    )?;
    let mut stmt_cand = db.prepare_cached(
        "INSERT OR REPLACE INTO process_candidates(
            node_id, target_id, candidate_key, host_pid, core_starttime_ticks,
            kernel_process_key, kernel_starttime_ticks, task_addr_be, candidate_status, basis
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
    )?;

    // 3a. Live kernel processes
    for kp in &p.kernel_report.processes {
        let pkey = kp.process_key.clone();
        let k_pod = normalize_pod_uid(kp.pod_uid.as_deref());
        let k_cid = normalize_container_id(kp.container_id.as_deref());
        let task_blob = hex_str_to_blob(Some(&kp.task_address));

        let pid_targets = targets_by_pid.get(&kp.host_pid);
        let k_pid_cnt = kernel_pid_counts.get(&kp.host_pid).copied().unwrap_or(0);
        let t_pid_cnt = pid_targets.map_or(0, Vec::len);

        let mut eligible: Vec<(&PodTarget, &'static str)> = Vec::new();
        if let Some(vec) = pid_targets {
            for t in vec {
                targets_with_candidates.insert(t.target_id.clone());
                let cand_key = format!("cand:{pkey}");
                if t.target_id.starts_with("container:") && t.starttime_ticks == 0 {
                    stmt_cand.execute(params![
                        node_id,
                        t.target_id,
                        cand_key,
                        kp.host_pid,
                        t.starttime_ticks,
                        pkey,
                        kp.starttime_ticks,
                        task_blob.as_ref().map(|b| &b[..]),
                        "rejected_identity_conflict",
                        "external container Core missing starttime_ticks; PID alone is unsafe",
                    ])?;
                    continue;
                }
                let mut conflict: Option<&str> = None;
                if t.target_id.starts_with("container:") {
                    if let (Some(kcg), Some(tcg)) = (kp.cgroup_path.as_deref(), t.cgroup.as_deref())
                    {
                        if kcg != tcg {
                            conflict = Some("cgroup_path mismatch between Core and kernel task");
                        }
                    }
                }
                if conflict.is_none() {
                    if let (Some(ku), Some(tu)) = (
                        k_pod.as_deref(),
                        normalize_pod_uid(t.pod_uid.as_deref()).as_deref(),
                    ) {
                        if ku != tu {
                            conflict = Some("pod_uid mismatch between Core and kernel task");
                        }
                    }
                }
                if conflict.is_none() {
                    if let (Some(kc), Some(tc)) = (
                        k_cid.as_deref(),
                        normalize_container_id(t.container_id.as_deref()).as_deref(),
                    ) {
                        if kc != tc {
                            conflict = Some("container_id mismatch between Core and kernel task");
                        }
                    }
                }
                if let Some(reason) = conflict {
                    stmt_cand.execute(params![
                        node_id,
                        t.target_id,
                        cand_key,
                        kp.host_pid,
                        t.starttime_ticks,
                        pkey,
                        kp.starttime_ticks,
                        task_blob.as_ref().map(|b| &b[..]),
                        "rejected_identity_conflict",
                        reason,
                    ])?;
                    continue;
                }
                if kp.starttime_ticks > 0 && t.starttime_ticks > 0 {
                    if (kp.starttime_ticks - t.starttime_ticks).abs() <= 2 {
                        eligible.push((*t, "verified_ticks"));
                    } else {
                        stmt_cand.execute(params![
                            node_id, t.target_id, cand_key, kp.host_pid, t.starttime_ticks,
                            pkey, kp.starttime_ticks, task_blob.as_ref().map(|b| &b[..]),
                            "rejected_tick_mismatch",
                            format!(
                                "starttime_ticks delta {} exceeds +-2 tolerance (core={}, kernel={})",
                                (kp.starttime_ticks - t.starttime_ticks).abs(),
                                t.starttime_ticks,
                                kp.starttime_ticks
                            ),
                        ])?;
                    }
                } else if t_pid_cnt == 1 && k_pid_cnt == 1 {
                    eligible.push((*t, "pid_only_unverified_ticks"));
                } else {
                    stmt_cand.execute(params![
                        node_id, t.target_id, cand_key, kp.host_pid, t.starttime_ticks,
                        pkey, kp.starttime_ticks, task_blob.as_ref().map(|b| &b[..]),
                        "ambiguous_multiple_candidates",
                        format!(
                            "starttime_ticks unavailable (core={}, kernel={}) with non-unique PID {}",
                            t.starttime_ticks, kp.starttime_ticks, kp.host_pid
                        ),
                    ])?;
                }
            }
        }

        let matched = if eligible.len() == 1 {
            let (t, bl) = eligible[0];
            stmt_cand.execute(params![
                node_id,
                t.target_id,
                format!("cand:{pkey}"),
                kp.host_pid,
                t.starttime_ticks,
                pkey,
                kp.starttime_ticks,
                task_blob.as_ref().map(|b| &b[..]),
                if bl == "verified_ticks" {
                    "matched_verified_ticks"
                } else {
                    "matched_pid_only_unique"
                },
                format!("host_pid={} ({bl})", kp.host_pid),
            ])?;
            Some(t)
        } else {
            for (t, _) in &eligible {
                stmt_cand.execute(params![
                    node_id,
                    t.target_id,
                    format!("cand:{pkey}"),
                    kp.host_pid,
                    t.starttime_ticks,
                    pkey,
                    kp.starttime_ticks,
                    task_blob.as_ref().map(|b| &b[..]),
                    "ambiguous_multiple_candidates",
                    format!(
                        "{} eligible Core candidates for host_pid={}",
                        eligible.len(),
                        kp.host_pid
                    ),
                ])?;
            }
            None
        };
        let match_status = if matched.is_some() {
            "matched"
        } else if eligible.len() > 1 {
            "ambiguous"
        } else {
            "kernel_only"
        };
        let (skew_state, skew_ns) = match matched {
            Some(t) => {
                let (st, ns) = capture_time_skew(t.begin_ns, t.end_ns, cap_start_ns, cap_end_ns);
                (Some(st), ns)
            }
            None => (None, None),
        };

        let target_id = matched.map(|t| t.target_id.clone());
        let pod_uid =
            k_pod.or_else(|| matched.and_then(|t| normalize_pod_uid(t.pod_uid.as_deref())));
        let container_id = k_cid
            .or_else(|| matched.and_then(|t| normalize_container_id(t.container_id.as_deref())));
        let pod_name = matched.and_then(|t| t.pod_name.clone());
        let pod_namespace = matched.and_then(|t| t.pod_namespace.clone());
        let container_name = matched.and_then(|t| t.container_name.clone());
        let cgroup = kp
            .cgroup_path
            .clone()
            .or_else(|| matched.and_then(|t| t.cgroup.clone()));

        let rt = target_id
            .as_deref()
            .and_then(|tid| rt_by_target.get(tid).copied());
        let rt_family = rt.map(|r| r.runtime.as_str());
        let rt_version = rt.and_then(|r| r.version.as_deref());

        let exe_ino_blob = hex_str_to_blob(kp.exe_inode_addr.as_deref());
        let mm_blob = (kp.mm_address != 0).then(|| addr_to_blob(kp.mm_address));
        let pgd_blob = kp.mm_pgd_phys.map(addr_to_blob);
        let cred_blob = hex_str_to_blob(kp.cred_address.as_deref());
        let real_cred_blob = hex_str_to_blob(kp.real_cred_address.as_deref());

        stmt_proc.execute(params![
            node_id,
            pkey,
            "live",
            target_id,
            kp.host_pid,
            kp.host_tgid,
            kp.ns_pid,
            kp.ppid,
            Option::<String>::None, // backfilled right after all processes inserted
            kp.parent_comm,
            kp.tracer_pid,
            kp.comm,
            kp.exe_path,
            exe_ino_blob.as_ref().map(|b| &b[..]),
            i64::from(kp.exe_unlinked),
            i64::from(kp.spoofed_comm),
            kp.starttime_ticks,
            Option::<i64>::None,
            task_blob.as_ref().map(|b| &b[..]),
            mm_blob.as_ref().map(|b| &b[..]),
            pgd_blob.as_ref().map(|b| &b[..]),
            cred_blob.as_ref().map(|b| &b[..]),
            real_cred_blob.as_ref().map(|b| &b[..]),
            i64::from(kp.cred_differs),
            kp.uid.map(i64::from),
            kp.euid.map(i64::from),
            kp.suid.map(i64::from),
            kp.gid.map(i64::from),
            kp.egid.map(i64::from),
            kp.cap_effective.map(|v| v as i64),
            kp.cap_permitted.map(|v| v as i64),
            kp.cap_bounding.map(|v| v as i64),
            kp.loginuid.map(i64::from),
            kp.sessionid.map(i64::from),
            kp.task_state.map(|s| format!("{s:#x}")),
            kp.exit_state.map(|s| format!("{s:#x}")),
            Option::<i64>::None,
            Option::<i64>::None,
            Option::<i64>::None,
            kp.task_flags.map(i64::from),
            kp.utime_ns.map(|v| v as i64),
            kp.stime_ns.map(|v| v as i64),
            kp.sum_exec_runtime_ns.map(|v| v as i64),
            cgroup,
            pod_uid,
            pod_name,
            pod_namespace,
            container_id,
            container_name,
            kp.uts_nodename,
            kp.netns_inum,
            kp.mntns_inum,
            kp.userns_inum,
            kp.pidns_inum,
            kp.ipcns_inum,
            kp.utsns_inum,
            kp.cgroupns_inum,
            rt_family,
            rt_version,
            match_status,
            skew_state,
            skew_ns,
            i64::from(kp.is_shim_exec_child),
            kp.delta_ticks_after_sandbox,
            serde_json::to_string(&kp.argv)?,
            serde_json::to_string(&kp.environ)?,
            serde_json::to_string(&kp.host_mounts)?,
            kp.exec_layer,
            kp.exec_backing_path,
        ])?;

        if let Some(ref puid) = pod_uid {
            pod_uid_by_pid
                .entry(kp.host_pid)
                .or_insert_with(|| puid.clone());
        }
        if let Some(tid) = target_id {
            matched_target_ids.insert(tid.clone());
            process_key_by_target.insert(tid, pkey.clone());
        }
        live_pid_start_seen.insert((kp.host_pid, kp.starttime_ticks));
        inserted_process_keys.insert(pkey.clone());
        process_key_by_pid.entry(kp.host_pid).or_insert(pkey);
    }

    // 3b. Exited SLAB tasks (`lifecycle = 'exited_slab'`)
    for (idx, dt) in p.kernel_report.slab.dead_tasks.iter().enumerate() {
        let pid = dt.host_pid.unwrap_or(-((idx + 1) as i64));
        let pkey = format!("slab:{}", dt.task_address);
        let task_blob = hex_str_to_blob(Some(&dt.task_address));
        let mm_blob = dt.mm_address.filter(|&a| a != 0).map(addr_to_blob);
        let fields_val: Option<Value> = serde_json::from_str(&dt.fields_json).ok();
        let parent_comm = fields_val
            .as_ref()
            .and_then(|v| v.get("parent_comm"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let puid = normalize_pod_uid(dt.pod_uid.as_deref());
        let cid = normalize_container_id(dt.container_id.as_deref());
        stmt_proc.execute(params![
            node_id,
            pkey,
            "exited_slab",
            Option::<String>::None,
            pid,
            dt.host_tgid,
            Option::<i64>::None,
            dt.ppid,
            Option::<String>::None,
            parent_comm,
            Option::<i64>::None,
            dt.comm.as_deref().unwrap_or("<exited>"),
            Option::<String>::None,
            Option::<&[u8]>::None,
            0i64,
            0i64,
            Option::<i64>::None,
            dt.start_boottime_ns,
            task_blob.as_ref().map(|b| &b[..]),
            mm_blob.as_ref().map(|b| &b[..]),
            Option::<&[u8]>::None,
            Option::<&[u8]>::None,
            Option::<&[u8]>::None,
            0i64,
            dt.uid.map(i64::from),
            dt.euid.map(i64::from),
            Option::<i64>::None,
            Option::<i64>::None,
            Option::<i64>::None,
            dt.cap_effective.map(|v| v as i64),
            Option::<i64>::None,
            Option::<i64>::None,
            Option::<i64>::None,
            Option::<i64>::None,
            dt.state,
            Option::<String>::None,
            dt.exit_code,
            dt.exit_status,
            dt.term_signal,
            Option::<i64>::None,
            Option::<i64>::None,
            Option::<i64>::None,
            Option::<i64>::None,
            dt.cgroup_path,
            puid,
            dt.pod_name,
            Option::<String>::None,
            cid,
            Option::<String>::None,
            Option::<String>::None,
            Option::<i64>::None,
            Option::<i64>::None,
            Option::<i64>::None,
            Option::<i64>::None,
            Option::<i64>::None,
            Option::<i64>::None,
            Option::<i64>::None,
            Option::<String>::None,
            Option::<String>::None,
            "slab_residual",
            Option::<String>::None,
            Option::<i64>::None,
            0i64,
            Option::<i64>::None,
            "[]",
            "[]",
            "[]",
            None::<&str>,
            None::<&str>,
        ])?;
        inserted_process_keys.insert(pkey);
    }

    // 3c. Unmatched PodTargets (`lifecycle = 'core_only'`)
    for t in p.pod_targets {
        if matched_target_ids.contains(&t.target_id) {
            continue;
        }
        if !targets_with_candidates.contains(&t.target_id) {
            stmt_cand.execute(params![
                node_id,
                t.target_id,
                format!("core_only:{}", t.target_id),
                t.host_pid,
                t.starttime_ticks,
                Option::<String>::None,
                Option::<i64>::None,
                Option::<&[u8]>::None,
                "core_only_no_task",
                format!("No live kernel task observed for host_pid={}", t.host_pid),
            ])?;
        }
        let pkey = format!("core_only:{}", t.target_id);
        let comm = ElfCore::open(&t.core_path)
            .ok()
            .and_then(|c| c.prpsinfo.as_ref().map(|pr| pr.fname.clone()))
            .filter(|s| !s.is_empty())
            .or_else(|| {
                t.executable.as_deref().and_then(|e| {
                    Path::new(e)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .map(str::to_string)
                })
            })
            .unwrap_or_else(|| "-".to_string());
        let rt = rt_by_target.get(t.target_id.as_str()).copied();
        let pod_uid = normalize_pod_uid(t.pod_uid.as_deref());
        let container_id = normalize_container_id(t.container_id.as_deref());
        let (skew_state, skew_ns) =
            capture_time_skew(t.begin_ns, t.end_ns, cap_start_ns, cap_end_ns);

        stmt_proc.execute(params![
            node_id,
            pkey,
            "core_only",
            t.target_id,
            t.host_pid,
            t.host_pid,
            Option::<i64>::None,
            Option::<i64>::None,
            Option::<String>::None,
            Option::<String>::None,
            Option::<i64>::None,
            comm,
            t.executable,
            Option::<&[u8]>::None,
            0i64,
            0i64,
            t.starttime_ticks,
            Option::<i64>::None,
            Option::<&[u8]>::None,
            Option::<&[u8]>::None,
            Option::<&[u8]>::None,
            Option::<&[u8]>::None,
            Option::<&[u8]>::None,
            0i64,
            Option::<i64>::None,
            Option::<i64>::None,
            Option::<i64>::None,
            Option::<i64>::None,
            Option::<i64>::None,
            Option::<i64>::None,
            Option::<i64>::None,
            Option::<i64>::None,
            Option::<i64>::None,
            Option::<i64>::None,
            Option::<String>::None,
            Option::<String>::None,
            Option::<i64>::None,
            Option::<i64>::None,
            Option::<i64>::None,
            Option::<i64>::None,
            Option::<i64>::None,
            Option::<i64>::None,
            Option::<i64>::None,
            t.cgroup,
            pod_uid,
            t.pod_name,
            t.pod_namespace,
            container_id,
            t.container_name,
            Option::<String>::None,
            Option::<i64>::None,
            Option::<i64>::None,
            Option::<i64>::None,
            Option::<i64>::None,
            Option::<i64>::None,
            Option::<i64>::None,
            Option::<i64>::None,
            rt.map(|r| r.runtime.as_str()),
            rt.and_then(|r| r.version.as_deref()),
            "core_only",
            skew_state,
            skew_ns,
            0i64,
            Option::<i64>::None,
            serde_json::to_string(&t.args)?,
            "[]",
            "[]",
            None::<&str>,
            None::<&str>,
        ])?;
        live_pid_start_seen.insert((t.host_pid, t.starttime_ticks));
        inserted_process_keys.insert(pkey.clone());
        process_key_by_target.insert(t.target_id.clone(), pkey.clone());
        process_key_by_pid.entry(t.host_pid).or_insert(pkey);
    }

    // 3d. PodDump manifest census processes not already in live/core_only (`lifecycle = 'census_only'`)
    for m in p.pod_manifests {
        for cp in &m.census_processes {
            if live_pid_start_seen.contains(&(cp.host_pid, cp.starttime_ticks))
                || (cp.starttime_ticks == 0 && process_key_by_pid.contains_key(&cp.host_pid))
            {
                continue;
            }
            let pkey = format!("census:{}:{}", cp.census_index, cp.process_key);
            if !inserted_process_keys.insert(pkey.clone()) {
                continue;
            }
            let comm = cp
                .comm
                .clone()
                .or_else(|| {
                    cp.executable.as_deref().and_then(|e| {
                        Path::new(e)
                            .file_name()
                            .and_then(|s| s.to_str())
                            .map(str::to_string)
                    })
                })
                .unwrap_or_else(|| "<census>".to_string());
            stmt_proc.execute(params![
                node_id,
                pkey,
                "census_only",
                Option::<String>::None,
                cp.host_pid,
                cp.host_pid,
                Option::<i64>::None,
                cp.ppid,
                Option::<String>::None,
                Option::<String>::None,
                Option::<i64>::None,
                comm,
                cp.executable,
                Option::<&[u8]>::None,
                0i64,
                0i64,
                cp.starttime_ticks,
                cp.observed_ns,
                Option::<&[u8]>::None,
                Option::<&[u8]>::None,
                Option::<&[u8]>::None,
                Option::<&[u8]>::None,
                Option::<&[u8]>::None,
                0i64,
                Option::<i64>::None,
                Option::<i64>::None,
                Option::<i64>::None,
                Option::<i64>::None,
                Option::<i64>::None,
                Option::<i64>::None,
                Option::<i64>::None,
                Option::<i64>::None,
                Option::<i64>::None,
                Option::<i64>::None,
                cp.state,
                Option::<String>::None,
                Option::<i64>::None,
                Option::<i64>::None,
                Option::<i64>::None,
                Option::<i64>::None,
                Option::<i64>::None,
                Option::<i64>::None,
                Option::<i64>::None,
                cp.cgroup,
                normalize_pod_uid(cp.pod_uid.as_deref()),
                cp.pod_name,
                cp.pod_namespace,
                normalize_container_id(cp.container_id.as_deref()),
                cp.container_name,
                Option::<String>::None,
                Option::<i64>::None,
                Option::<i64>::None,
                Option::<i64>::None,
                Option::<i64>::None,
                Option::<i64>::None,
                Option::<i64>::None,
                Option::<i64>::None,
                Option::<String>::None,
                Option::<String>::None,
                "census_only",
                Option::<String>::None,
                Option::<i64>::None,
                0i64,
                Option::<i64>::None,
                serde_json::to_string(&cp.args)?,
                "[]",
                "[]",
                None::<&str>,
                None::<&str>,
            ])?;
        }
    }

    // 3e. Resolve `parent_process_key` on live/exited_slab/census_only processes
    db.execute(
        "UPDATE processes
         SET parent_process_key = (
             SELECT p2.process_key
             FROM processes p2
             WHERE p2.node_id = processes.node_id
               AND p2.host_pid = processes.ppid
               AND p2.process_key != processes.process_key
             ORDER BY CASE p2.lifecycle WHEN 'live' THEN 0 WHEN 'core_only' THEN 1 ELSE 2 END
             LIMIT 1
         )
         WHERE node_id = ?1 AND ppid IS NOT NULL AND ppid > 0 AND parent_process_key IS NULL",
        [node_id],
    )?;

    // 3f. Link host daemon runtime results (--daemon-core and resident LiME VMAs)
    for rt in p.runtime_results {
        let Some(prov) = rt
            .records
            .iter()
            .find(|r| r.kind == "host_daemon_provenance")
        else {
            continue;
        };
        let mem_src = prov
            .payload
            .get("memory_source")
            .and_then(Value::as_str)
            .unwrap_or("resident_kernel_lime");
        let input_id = prov
            .payload
            .get("input_id")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| format!("core:{}", rt.target_id));
        if mem_src == "daemon_core" {
            if let Some(cpath) = prov.payload.get("core_path").and_then(Value::as_str) {
                let cp = PathBuf::from(cpath);
                let (dsha, dsz, status) = match input_fingerprint(&cp, p.verify_hashes, None) {
                    Ok((sha, size)) => (sha, size, "provided"),
                    Err(err) => {
                        db.execute(
                            "INSERT INTO diagnostics(node_id, stage, severity, code, target_id, message)
                             VALUES (?1, 'memory_inventory', 'warning', 'daemon_input_unavailable', ?2, ?3)",
                            params![node_id, rt.target_id, format!("{err:#}")],
                        )?;
                        (String::new(), 0, "unavailable")
                    }
                };
                db.execute(
                    "INSERT OR IGNORE INTO inputs(
                        node_id, input_id, run_id, input_kind, file_path, sha256, size_bytes,
                        captured_started_at, captured_ended_at, capture_started_ns, capture_ended_ns,
                        capture_status, address_space, target_id, inventory_status
                     ) VALUES (?1, ?2, ?3, 'daemon_core', ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 'process_virtual', ?12, ?13)",
                    params![
                        node_id, input_id, p.run_id, cpath, dsha, dsz as i64,
                        cap_start, cap_end, cap_start_ns, cap_end_ns, status, rt.target_id,
                        if status == "provided" { "complete" } else { "unavailable" },
                    ],
                )?;
                if inserted_input_ids.insert(input_id.clone()) && status == "provided" {
                    let _ = crate::core_inventory::store_core_v13(
                        db, blobs, node_id, &input_id, &cp, None, None,
                    );
                }
            }
        }
        if inserted_input_ids.contains(&input_id) {
            target_input_ids.insert(rt.target_id.clone(), input_id.clone());
        } else {
            target_input_ids.insert(rt.target_id.clone(), "lime:primary".to_string());
        }
        let pkey = prov
            .payload
            .pointer("/process_identity/process_key")
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| {
                prov.payload
                    .pointer("/process_identity/host_pid")
                    .and_then(Value::as_i64)
                    .filter(|&pid| pid > 0)
                    .and_then(|pid| process_key_by_pid.get(&pid).cloned())
            });
        if let Some(ref pk) = pkey {
            let mstatus = if mem_src == "daemon_core" {
                "daemon_core"
            } else {
                "daemon_lime_resident"
            };
            db.execute(
                "UPDATE processes
                 SET target_id = ?1, match_status = ?2, runtime_family = ?3, runtime_version = ?4
                 WHERE node_id = ?5 AND process_key = ?6",
                params![rt.target_id, mstatus, rt.runtime, rt.version, node_id, pk],
            )?;
            process_key_by_target.insert(rt.target_id.clone(), pk.clone());
        }
    }

    // 4. `threads` (merged kernel_threads + thread_activities with 6 syscall args & decoded paths)
    {
        let mut act_by_key_tid: HashMap<(&str, i64), &KernelThreadActivityRecord> = HashMap::new();
        for a in &p.kernel_report.thread_activities {
            act_by_key_tid
                .entry((a.process_key.as_str(), a.tid))
                .or_insert(a);
        }
        let mut th_by_key_tid: HashMap<(&str, i64), &KernelThreadRecord> = HashMap::new();
        for t in &p.kernel_report.threads {
            th_by_key_tid
                .entry((t.process_key.as_str(), t.tid))
                .or_insert(t);
        }
        let mut stmt_th = db.prepare_cached(
            "INSERT OR REPLACE INTO threads(
                node_id, process_key, tid, task_addr_be, comm, state, on_cpu,
                syscall_nr, syscall_name, syscall_ret, arg0, arg1, arg2, arg3, arg4, arg5,
                rip_be, rsp_be, rbp_be, path_arg, argv_args_json, sockaddr_arg, frames_json
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                ?17, ?18, ?19, ?20, ?21, ?22, ?23
             )",
        )?;
        let mut seen_th: HashSet<(String, i64)> = HashSet::new();
        for th in &p.kernel_report.threads {
            if !inserted_process_keys.contains(&th.process_key) {
                continue;
            }
            seen_th.insert((th.process_key.clone(), th.tid));
            let act = act_by_key_tid
                .get(&(th.process_key.as_str(), th.tid))
                .copied();
            let tblob = hex_str_to_blob(Some(&th.task_address));
            let rip_b = hex_str_to_blob(th.rip.as_deref());
            let rsp_b = hex_str_to_blob(th.rsp.as_deref());
            let rbp_b = hex_str_to_blob(th.rbp.as_deref());
            let sys_nr = act.and_then(|a| a.syscall_nr).or(th.orig_ax);
            let sys_ret = act
                .and_then(|a| a.ret_ax)
                .or_else(|| th.ax.map(|v| v as i64));
            let arg0 = act.and_then(|a| a.arg0).or(th.di).map(|v| v as i64);
            let arg1 = act.and_then(|a| a.arg1).or(th.si).map(|v| v as i64);
            let arg2 = act.and_then(|a| a.arg2).or(th.dx).map(|v| v as i64);
            let arg3 = act.and_then(|a| a.arg3).or(th.r10).map(|v| v as i64);
            let arg4 = act.and_then(|a| a.arg4).or(th.r8).map(|v| v as i64);
            let arg5 = act.and_then(|a| a.arg5).or(th.r9).map(|v| v as i64);
            let argv_j = act
                .filter(|a| !a.argv_args.is_empty())
                .map(|a| serde_json::to_string(&a.argv_args))
                .transpose()?;
            let frames_j = act
                .map(|a| serde_json::to_string(&a.kernel_frames))
                .transpose()?
                .unwrap_or_else(|| "[]".to_string());
            stmt_th.execute(params![
                node_id,
                th.process_key,
                th.tid,
                tblob.as_ref().map(|b| &b[..]),
                th.comm,
                act.and_then(|a| a.wait_channel.as_deref()),
                0i64,
                sys_nr,
                act.and_then(|a| a.syscall_name.as_deref()),
                sys_ret,
                arg0,
                arg1,
                arg2,
                arg3,
                arg4,
                arg5,
                rip_b.as_ref().map(|b| &b[..]),
                rsp_b.as_ref().map(|b| &b[..]),
                rbp_b.as_ref().map(|b| &b[..]),
                act.and_then(|a| a.path_arg.as_deref()),
                argv_j,
                act.and_then(|a| a.sockaddr_arg.as_deref()),
                frames_j,
            ])?;
        }
        for act in &p.kernel_report.thread_activities {
            if !inserted_process_keys.contains(&act.process_key)
                || !seen_th.insert((act.process_key.clone(), act.tid))
            {
                continue;
            }
            let argv_j = (!act.argv_args.is_empty())
                .then(|| serde_json::to_string(&act.argv_args))
                .transpose()?;
            stmt_th.execute(params![
                node_id,
                act.process_key,
                act.tid,
                Option::<&[u8]>::None,
                "",
                act.wait_channel.as_deref(),
                0i64,
                act.syscall_nr,
                act.syscall_name.as_deref(),
                act.ret_ax,
                act.arg0.map(|v| v as i64),
                act.arg1.map(|v| v as i64),
                act.arg2.map(|v| v as i64),
                act.arg3.map(|v| v as i64),
                act.arg4.map(|v| v as i64),
                act.arg5.map(|v| v as i64),
                Option::<&[u8]>::None,
                Option::<&[u8]>::None,
                Option::<&[u8]>::None,
                act.path_arg.as_deref(),
                argv_j,
                act.sockaddr_arg.as_deref(),
                serde_json::to_string(&act.kernel_frames)?,
            ])?;
        }
        let _ = th_by_key_tid;
    }

    // 5. `vmas`
    {
        let mut stmt_vma = db.prepare_cached(
            "INSERT OR REPLACE INTO vmas(
                node_id, process_key, start_va_be, end_va_be, perms, flags, file_offset,
                path, inode_addr_be, inode_number, unlinked, is_anonymous, is_exec, is_writable
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, ?10, ?11, ?12, ?13)",
        )?;
        for v in &p.kernel_report.vmas {
            let pkey = if inserted_process_keys.contains(&v.process_key) {
                v.process_key.as_str()
            } else if let Some(pk) = process_key_by_pid.get(&v.host_pid) {
                pk.as_str()
            } else {
                continue;
            };
            let sva = addr_to_blob(v.vm_start);
            let eva = addr_to_blob(v.vm_end);
            let ino_b = hex_str_to_blob(v.inode_address.as_deref());
            let fpath = (!v.file_path.is_empty()).then_some(v.file_path.as_str());
            stmt_vma.execute(params![
                node_id,
                pkey,
                &sva[..],
                &eva[..],
                v.perms,
                v.vm_flags as i64,
                v.vm_pgoff.saturating_mul(4096) as i64,
                fpath,
                ino_b.as_ref().map(|b| &b[..]),
                i64::from(v.is_unlinked_exec),
                i64::from(v.is_anonymous_exec || fpath.is_none()),
                i64::from((v.vm_flags & 0x4) != 0),
                i64::from((v.vm_flags & 0x2) != 0),
            ])?;
        }
    }

    // 6. `code_anomalies` (EVERY anomalous page, zero truncation!)
    {
        let mut stmt_anom = db.prepare_cached(
            "INSERT INTO code_anomalies(
                node_id, process_key, vma_start_va_be, page_va_be, phys_addr_be,
                anomaly_kind, backing_path, byte_length, diff_bytes, content_sha256, detail_json
             ) VALUES (?1, ?2, ?3, ?4, NULL, ?5, ?6, ?7, ?8, ?9, ?10)",
        )?;
        for ca in &p.kernel_report.code_anomalies {
            let pkey = if inserted_process_keys.contains(&ca.process_key) {
                ca.process_key.as_str()
            } else if let Some(pk) = process_key_by_pid.get(&ca.host_pid) {
                pk.as_str()
            } else {
                continue;
            };
            let vma_b = addr_to_blob(ca.vm_start);
            let page_b = addr_to_blob(ca.page_va.unwrap_or(ca.vm_start));
            let bpath = (!ca.path.is_empty()).then_some(ca.path.as_str());
            let (blen, csha) = if let Some(ref phex) = ca.preview_hex {
                if let Ok(raw) = hex::decode(phex.trim()) {
                    if !raw.is_empty() {
                        let sha = blobs.put_bytes(db, &raw)?;
                        (raw.len() as i64, Some(sha))
                    } else {
                        (0i64, None)
                    }
                } else {
                    (0i64, None)
                }
            } else {
                (0i64, None)
            };
            let detail_json = json!({
                "vm_end": format!("{:#x}", ca.vm_end),
                "perms": ca.perms,
                "page_sha256": ca.page_sha256,
                "note": ca.note,
            })
            .to_string();
            stmt_anom.execute(params![
                node_id,
                pkey,
                &vma_b[..],
                &page_b[..],
                ca.anomaly_kind,
                bpath,
                blen.max(4096),
                blen,
                csha.as_ref().map(|h| &h[..]),
                detail_json,
            ])?;
        }
    }

    // 7. `open_files` (ALL Phase 2 fields!)
    let mut fd_by_pkey_sock: HashMap<(String, u64), i64> = HashMap::new();
    {
        let mut stmt_fd = db.prepare_cached(
            "INSERT OR REPLACE INTO open_files(
                node_id, process_key, fd, file_addr_be, kind, path, inode_addr_be, inode_number,
                sk_addr_be, pipe_inode_addr_be, f_pos, f_flags, f_mode, f_cred_uid,
                close_on_exec, filesystem_magic, unlinked, superblock_addr_be, mapping_addr_be
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14,
                ?15, ?16, ?17, ?18, ?19
             )",
        )?;
        for fd in &p.kernel_report.fds {
            let pkey = if inserted_process_keys.contains(&fd.process_key) {
                fd.process_key.as_str()
            } else if let Some(pk) = process_key_by_pid.get(&fd.host_pid) {
                pk.as_str()
            } else {
                continue;
            };
            let file_b = hex_str_to_blob(Some(&fd.file_address));
            let ino_b = hex_str_to_blob(fd.inode_address.as_deref());
            let ino_num = fd
                .inode_number
                .as_deref()
                .and_then(|s| s.parse::<i64>().ok());
            let sk_addr = fd.sk_address.as_deref().and_then(parse_hex_addr);
            if let Some(sa) = sk_addr {
                fd_by_pkey_sock
                    .entry((pkey.to_string(), sa))
                    .or_insert(fd.fd);
            }
            let sk_b = sk_addr.map(addr_to_blob);
            let pipe_b = hex_str_to_blob(fd.pipe_inode_addr.as_deref());
            let sb_b = hex_str_to_blob(fd.superblock_address.as_deref());
            let map_b = hex_str_to_blob(fd.mapping_address.as_deref());
            stmt_fd.execute(params![
                node_id,
                pkey,
                fd.fd,
                file_b.as_ref().map(|b| &b[..]),
                fd.kind,
                fd.path,
                ino_b.as_ref().map(|b| &b[..]),
                ino_num,
                sk_b.as_ref().map(|b| &b[..]),
                pipe_b.as_ref().map(|b| &b[..]),
                fd.f_pos.map(|v| v as i64),
                fd.f_flags.map(i64::from),
                fd.f_mode.map(i64::from),
                fd.f_cred_uid.map(i64::from),
                fd.close_on_exec.map(i64::from),
                fd.filesystem_magic.map(|v| v as i64),
                fd.unlinked.map(|v| if v != 0 { 1i64 } else { 0i64 }),
                sb_b.as_ref().map(|b| &b[..]),
                map_b.as_ref().map(|b| &b[..]),
            ])?;
        }
    }

    // 8. `pipes` + pipe `data_buffers` (`pipe_unread` / `pipe_residual`)
    {
        let mut stmt_pipe = db.prepare_cached(
            "INSERT OR REPLACE INTO pipes(
                node_id, pipe_inode_addr_be, inode_number, ring_size, head, tail,
                readers, writers, files, unread_bytes, unread_sha256,
                residual_bytes, residual_sha256, preview_text
             ) VALUES (?1, ?2, NULL, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        )?;
        let mut stmt_pbuf = db.prepare_cached(
            "INSERT INTO data_buffers(
                node_id, buffer_kind, direction, temporal_state, process_key,
                pipe_inode_addr_be, byte_length, content_sha256, preview_text
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )?;
        for pipe in &p.kernel_report.pipes {
            let Some(pblob) = hex_str_to_blob(Some(&pipe.pipe_inode_addr)) else {
                continue;
            };
            let unread_sha = (!pipe.unread_bytes.is_empty())
                .then(|| blobs.put_bytes(db, &pipe.unread_bytes))
                .transpose()?;
            let res_sha = (!pipe.residual_bytes.is_empty())
                .then(|| blobs.put_bytes(db, &pipe.residual_bytes))
                .transpose()?;
            let unread_prev = clean_preview_utf8(&pipe.unread_bytes, 400);
            let res_prev = clean_preview_utf8(&pipe.residual_bytes, 400);
            let pipe_prev = unread_prev.clone().or_else(|| res_prev.clone());
            stmt_pipe.execute(params![
                node_id,
                &pblob[..],
                pipe.ring_size.unwrap_or(0) as i64,
                pipe.head.unwrap_or(0) as i64,
                pipe.tail.unwrap_or(0) as i64,
                pipe.readers.unwrap_or(0) as i64,
                pipe.writers.unwrap_or(0) as i64,
                pipe.files.unwrap_or(0) as i64,
                pipe.unread_bytes.len() as i64,
                unread_sha.as_ref().map(|h| &h[..]),
                pipe.residual_bytes.len() as i64,
                res_sha.as_ref().map(|h| &h[..]),
                pipe_prev,
            ])?;
            let holder_pk = pipe
                .holder_pids
                .iter()
                .find_map(|pid| process_key_by_pid.get(pid).map(String::as_str));
            if let Some(usha) = unread_sha {
                stmt_pbuf.execute(params![
                    node_id,
                    "pipe_unread",
                    "write",
                    "in_progress",
                    holder_pk,
                    &pblob[..],
                    pipe.unread_bytes.len() as i64,
                    &usha[..],
                    unread_prev,
                ])?;
            }
            if let Some(rsha) = res_sha {
                stmt_pbuf.execute(params![
                    node_id,
                    "pipe_residual",
                    "residual",
                    "residual",
                    holder_pk,
                    &pblob[..],
                    pipe.residual_bytes.len() as i64,
                    &rsha[..],
                    res_prev,
                ])?;
            }
        }
    }

    // 9. `sockets` (live + timewait + socket_states + ktls flag) + `socket_owners`
    // MUST happen BEFORE `kernel_inventory::save_kernel_structures_v13` (FK from `socket_filters`)!
    {
        let state_by_sock: HashMap<&str, &kkrow_kernel::network::KernelSocketStateRecord> = p
            .kernel_report
            .network
            .socket_states
            .iter()
            .map(|s| (s.sock_address.as_str(), s))
            .collect();
        let ktls_socks: HashSet<&str> = p
            .kernel_report
            .network
            .ktls_sessions
            .iter()
            .map(|k| k.sock_address.as_str())
            .collect();

        let mut stmt_sk = db.prepare_cached(
            "INSERT OR REPLACE INTO sockets(
                node_id, sock_addr_be, file_addr_be, inode_number, netns_inum, family, protocol,
                state, src_ip, src_port, dst_ip, dst_port, unix_path, peer_sk_addr_be,
                snd_nxt, rcv_nxt, snd_una, copied_seq, bytes_sent, bytes_received,
                segs_in, segs_out, lsndtime, rcv_tstamp, sk_err, sk_err_soft, sk_shutdown,
                is_timewait, has_ktls
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14,
                ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29
             )",
        )?;
        let mut stmt_own = db.prepare_cached(
            "INSERT OR IGNORE INTO socket_owners(
                node_id, sock_addr_be, process_key, fd, host_pid, pod_uid
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?;

        for sk in &p.kernel_report.network.sockets {
            let Some(sa) = parse_hex_addr(&sk.sock_address) else {
                continue;
            };
            let sb = addr_to_blob(sa);
            let fb = hex_str_to_blob(sk.file_address.as_deref());
            let pb = hex_str_to_blob(sk.peer_sk_address.as_deref());
            let ino = sk
                .inode_number
                .as_deref()
                .and_then(|s| s.parse::<i64>().ok());
            let st = state_by_sock.get(sk.sock_address.as_str()).copied();
            let state_norm =
                normalize_tcp_state(Some(&sk.state)).unwrap_or_else(|| sk.state.clone());
            stmt_sk.execute(params![
                node_id,
                &sb[..],
                fb.as_ref().map(|b| &b[..]),
                ino,
                sk.netns_inum,
                sk.family,
                sk.protocol,
                state_norm,
                normalize_ip(sk.src_ip.as_deref()),
                sk.src_port,
                normalize_ip(sk.dst_ip.as_deref()),
                sk.dst_port,
                sk.unix_path,
                pb.as_ref().map(|b| &b[..]),
                st.map(|s| s.snd_nxt),
                st.map(|s| s.rcv_nxt),
                st.map(|s| s.snd_una),
                st.map(|s| s.copied_seq),
                sk.bytes_sent.map(|v| v as i64),
                sk.bytes_received.map(|v| v as i64),
                sk.segs_in.map(i64::from),
                sk.segs_out.map(i64::from),
                sk.lsndtime.map(i64::from),
                sk.rcv_tstamp.map(i64::from),
                sk.sk_err.map(i64::from),
                sk.sk_err_soft.map(i64::from),
                sk.sk_shutdown.map(i64::from),
                0i64,
                i64::from(ktls_socks.contains(sk.sock_address.as_str())),
            ])?;
            for &pid in &sk.owner_pids {
                if let Some(pk) = process_key_by_pid.get(&pid) {
                    let fd = fd_by_pkey_sock
                        .get(&(pk.clone(), sa))
                        .copied()
                        .unwrap_or(-1);
                    stmt_own.execute(params![
                        node_id,
                        &sb[..],
                        pk,
                        fd,
                        pid,
                        pod_uid_by_pid.get(&pid),
                    ])?;
                }
            }
        }
        // Timewait sockets merged into `sockets(is_timewait = 1)`
        for tw in &p.kernel_report.network.timewait_sockets {
            let Some(sb) = hex_str_to_blob(Some(&tw.sk_address)) else {
                continue;
            };
            let state_norm =
                normalize_tcp_state(Some(&tw.state)).unwrap_or_else(|| "TIME_WAIT".to_string());
            stmt_sk.execute(params![
                node_id,
                &sb[..],
                Option::<&[u8]>::None,
                Option::<i64>::None,
                tw.netns_inum,
                tw.family,
                "TCP",
                state_norm,
                normalize_ip(tw.src_ip.as_deref()),
                tw.src_port,
                normalize_ip(tw.dst_ip.as_deref()),
                tw.dst_port,
                Option::<String>::None,
                Option::<&[u8]>::None,
                tw.tw_snd_nxt,
                tw.tw_rcv_nxt,
                Option::<i64>::None,
                Option::<i64>::None,
                Option::<i64>::None,
                Option::<i64>::None,
                Option::<i64>::None,
                Option::<i64>::None,
                Option::<i64>::None,
                Option::<i64>::None,
                Option::<i64>::None,
                Option::<i64>::None,
                Option::<i64>::None,
                1i64,
                0i64,
            ])?;
        }
    }

    // 10. `data_buffers` for socket skbs, syscall buffers, and TTY buffers
    {
        let mut stmt_buf = db.prepare_cached(
            "INSERT INTO data_buffers(
                node_id, buffer_kind, direction, temporal_state, process_key, tid, fd,
                sock_addr_be, peer_sk_addr_be, pipe_inode_addr_be, skb_addr_be, buffer_va_be,
                phys_addr_be, source_file_offset, tcp_seq, consumed_bytes, byte_length,
                content_sha256, preview_text, parsed_json
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, ?10, ?11, NULL, NULL,
                ?12, ?13, ?14, ?15, ?16, ?17
             )",
        )?;
        let sock_owner_pk: HashMap<&str, &str> = p
            .kernel_report
            .network
            .sockets
            .iter()
            .filter_map(|sk| {
                let pid = sk.owner_pids.first()?;
                let pk = process_key_by_pid.get(pid)?;
                Some((sk.sock_address.as_str(), pk.as_str()))
            })
            .collect();
        for sp in &p.kernel_report.network.socket_payloads {
            let dir = match sp.direction.as_str() {
                "write" | "send" => "send",
                "receive" | "backlog_receive" => "receive",
                "peer_receive" => "peer_receive",
                "retransmit" => "retransmit",
                "ofo_receive" | "out_of_order" => "out_of_order",
                "residual" => "residual",
                _ => "unknown",
            };
            let raw = if !sp.raw_bytes.is_empty() {
                sp.raw_bytes.clone()
            } else if let Some(ref ph) = sp.payload_hex {
                hex::decode(ph).unwrap_or_default()
            } else {
                Vec::new()
            };
            let csha = (!raw.is_empty())
                .then(|| blobs.put_bytes(db, &raw))
                .transpose()?;
            let sb = hex_str_to_blob(Some(&sp.sock_address));
            let pb = hex_str_to_blob(sp.peer_sk_address.as_deref());
            let skb_b = hex_str_to_blob(Some(&sp.skb_address));
            let prev = sp
                .http_start_line
                .clone()
                .or_else(|| sp.text_preview.clone())
                .or_else(|| clean_preview_utf8(&raw, 400));
            let parsed = (!sp.cri_messages.is_empty())
                .then(|| serde_json::to_string(&sp.cri_messages))
                .transpose()?;
            stmt_buf.execute(params![
                node_id,
                "socket_skb",
                dir,
                if dir == "residual" {
                    "residual"
                } else {
                    "in_progress"
                },
                sock_owner_pk.get(sp.sock_address.as_str()).copied(),
                Option::<i64>::None,
                Option::<i64>::None,
                sb.as_ref().map(|b| &b[..]),
                pb.as_ref().map(|b| &b[..]),
                skb_b.as_ref().map(|b| &b[..]),
                Option::<&[u8]>::None,
                sp.seq.map(i64::from),
                sp.consumed_bytes.unwrap_or(0) as i64,
                sp.bytes_len.max(raw.len() as i64),
                csha.as_ref().map(|h| &h[..]),
                prev,
                parsed,
            ])?;
        }
        for sb in &p.kernel_report.syscall_buffers {
            let pk = inserted_process_keys
                .contains(&sb.process_key)
                .then_some(sb.process_key.as_str());
            let dir = match sb.direction.as_str() {
                "read" | "receive" => "read",
                "write" | "send" => "write",
                _ => "unknown",
            };
            let raw = if !sb.raw_bytes.is_empty() {
                sb.raw_bytes.clone()
            } else if let Some(ref rh) = sb.raw_hex {
                hex::decode(rh).unwrap_or_else(|_| sb.preview_text.as_bytes().to_vec())
            } else {
                sb.preview_text.as_bytes().to_vec()
            };
            let csha = (!raw.is_empty())
                .then(|| blobs.put_bytes(db, &raw))
                .transpose()?;
            let va_b = sb.buffer_va.map(addr_to_blob);
            stmt_buf.execute(params![
                node_id,
                "syscall_buf",
                dir,
                "in_progress",
                pk,
                Some(sb.tid),
                sb.fd,
                Option::<&[u8]>::None,
                Option::<&[u8]>::None,
                Option::<&[u8]>::None,
                va_b.as_ref().map(|b| &b[..]),
                Option::<i64>::None,
                0i64,
                raw.len() as i64,
                csha.as_ref().map(|h| &h[..]),
                (!sb.preview_text.is_empty()).then_some(sb.preview_text.as_str()),
                json!({ "syscall_nr": sb.syscall_nr, "requested_bytes": sb.requested_bytes })
                    .to_string(),
            ])?;
        }
        for tb in &p.kernel_report.tty_buffers {
            let pk = tb
                .host_pid
                .and_then(|pid| process_key_by_pid.get(&pid).map(String::as_str));
            let dir = match tb.source_kind.as_str() {
                "n_tty_echo" => "write",
                "flip_free" => "residual",
                _ => "read",
            };
            let tstate = if tb.source_kind == "flip_free" {
                "residual"
            } else {
                "retained"
            };
            let csha = (!tb.preview_text.is_empty())
                .then(|| blobs.put_bytes(db, tb.preview_text.as_bytes()))
                .transpose()?;
            let tty_b = hex_str_to_blob(Some(&tb.tty_address));
            stmt_buf.execute(params![
                node_id,
                "tty_buf",
                dir,
                tstate,
                pk,
                Option::<i64>::None,
                Option::<i64>::None,
                Option::<&[u8]>::None,
                Option::<&[u8]>::None,
                Option::<&[u8]>::None,
                tty_b.as_ref().map(|b| &b[..]),
                Option::<i64>::None,
                0i64,
                tb.byte_len.max(tb.preview_text.len() as i64),
                csha.as_ref().map(|h| &h[..]),
                (!tb.preview_text.is_empty()).then_some(tb.preview_text.as_str()),
                json!({
                    "tty_name": tb.name,
                    "driver_kind": tb.driver_kind,
                    "source_kind": tb.source_kind,
                    "reachability": tb.reachability,
                    "index": tb.index,
                    "pod_uid": normalize_pod_uid(tb.pod_uid.as_deref()),
                })
                .to_string(),
            ])?;
        }
    }

    // 11. `conntrack` & `neighbors` & `kernel_log` & `carved_artifacts` & `coverage` & `diagnostics`
    {
        let mut stmt_ct = db.prepare_cached(
            "INSERT OR REPLACE INTO conntrack(
                node_id, ct_addr_be, netns_inum, zone_id, protocol,
                orig_src_ip, orig_src_port, orig_dst_ip, orig_dst_port,
                reply_src_ip, reply_src_port, reply_dst_ip, reply_dst_port,
                status_bits, translated
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        )?;
        for ct in &p.kernel_report.network.conntrack {
            let Some(cb) = hex_str_to_blob(Some(&ct.ct_address)) else {
                continue;
            };
            stmt_ct.execute(params![
                node_id,
                &cb[..],
                ct.netns_inum,
                ct.zone_id,
                ct.protocol,
                normalize_ip(Some(&ct.orig_src_ip)).unwrap_or_else(|| ct.orig_src_ip.clone()),
                ct.orig_src_port,
                normalize_ip(Some(&ct.orig_dst_ip)).unwrap_or_else(|| ct.orig_dst_ip.clone()),
                ct.orig_dst_port,
                normalize_ip(Some(&ct.reply_src_ip)).unwrap_or_else(|| ct.reply_src_ip.clone()),
                ct.reply_src_port,
                normalize_ip(Some(&ct.reply_dst_ip)).unwrap_or_else(|| ct.reply_dst_ip.clone()),
                ct.reply_dst_port,
                ct.status_bits as i64,
                i64::from(ct.translated),
            ])?;
        }

        let mut stmt_nb = db.prepare_cached(
            "INSERT OR REPLACE INTO neighbors(
                node_id, neigh_addr_be, netns_inum, family, ip_addr, mac_addr, dev_name, state
             ) VALUES (?1, ?2, NULL, 'AF_INET', ?3, ?4, ?5, ?6)",
        )?;
        for arp in &p.kernel_report.network.arp_neighbors {
            let Some(nb) = hex_str_to_blob(Some(&arp.neighbour_address)) else {
                continue;
            };
            stmt_nb.execute(params![
                node_id,
                &nb[..],
                normalize_ip(Some(&arp.ip_address)).unwrap_or_else(|| arp.ip_address.clone()),
                arp.mac_address,
                arp.interface,
                arp.nud_state,
            ])?;
        }

        let mut stmt_kl = db.prepare_cached(
            "INSERT OR REPLACE INTO kernel_log(node_id, seq, timestamp_ns, level, facility, message)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?;
        for ev in &p.kernel_report.printk_events {
            stmt_kl.execute(params![
                node_id,
                ev.seq,
                ev.ts_nsec,
                ev.level,
                ev.facility,
                ev.message,
            ])?;
        }

        let mut stmt_ca = db.prepare_cached(
            "INSERT INTO carved_artifacts(
                node_id, artifact_kind, phys_addr_be, source_file_offset, byte_length,
                pod_uid, process_key, content_sha256, preview_text, detail_json
             ) VALUES (?1, ?2, NULL, NULL, ?3, ?4, ?5, ?6, ?7, ?8)",
        )?;
        for ca in &p.kernel_report.carved_artifacts {
            let raw_text = ca.raw_json.as_deref().unwrap_or(ca.summary.as_str());
            let csha = (!raw_text.is_empty())
                .then(|| blobs.put_bytes(db, raw_text.as_bytes()))
                .transpose()?;
            let pk = ca
                .host_pid
                .and_then(|pid| process_key_by_pid.get(&pid).map(String::as_str));
            let detail = json!({
                "source": ca.source,
                "pod_name": ca.pod_name,
                "pod_namespace": ca.pod_namespace,
                "container_id": normalize_container_id(ca.container_id.as_deref()),
                "container_name": ca.container_name,
                "host_pid": ca.host_pid,
                "comm": ca.comm,
                "reason": ca.reason,
                "observed_utc": ca.observed_utc,
            })
            .to_string();
            stmt_ca.execute(params![
                node_id,
                ca.artifact_kind,
                raw_text.len() as i64,
                normalize_pod_uid(ca.pod_uid.as_deref()),
                pk,
                csha.as_ref().map(|h| &h[..]),
                ca.summary,
                detail,
            ])?;
        }

        let mut stmt_cov = db.prepare_cached(
            "INSERT INTO coverage(
                node_id, subsystem, scope_kind, item_count, capped, limit_value,
                omitted_count, status, note
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )?;
        for cov in &p.kernel_report.coverage {
            stmt_cov.execute(params![
                node_id,
                cov.scope,
                cov.subject,
                cov.observed_count.max(0),
                i64::from(cov.skipped_count > 0 || cov.status == "capped"),
                cov.limit_value,
                cov.skipped_count.max(0),
                cov.status,
                (!cov.reason.is_empty()).then_some(cov.reason.as_str()),
            ])?;
        }
    }

    let mut warning_count = manifest_warnings.len() + missing_core_count;
    let mut error_count = 0usize;
    {
        let mut stmt_diag = db.prepare_cached(
            "INSERT INTO diagnostics(node_id, stage, severity, code, target_id, message, detail_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL)",
        )?;
        for cov in &p.kernel_report.coverage {
            if cov.scope == "kernel_fds" && cov.skipped_count > 0 {
                warning_count += 1;
                stmt_diag.execute(params![
                    node_id,
                    "kernel",
                    "warning",
                    "fd_scan_incomplete",
                    Option::<String>::None,
                    cov.reason,
                ])?;
            }
        }
        for msg in &manifest_warnings {
            stmt_diag.execute(params![
                node_id,
                "pipeline",
                "warning",
                "poddump_manifest",
                Option::<String>::None,
                msg
            ])?;
        }
        for core in missing_cores {
            stmt_diag.execute(params![
                node_id,
                "input",
                "warning",
                "poddump_core_missing",
                core.target_id,
                format!(
                    "Missing PodDump core file '{}' for target {} in {}; skipped",
                    core.file_name,
                    core.target_id,
                    core.manifest_path.display()
                ),
            ])?;
        }
        for msg in &p.kernel_report.scan_warnings {
            warning_count += 1;
            stmt_diag.execute(params![
                node_id,
                "kernel",
                "warning",
                "kernel_scan_warning",
                Option::<String>::None,
                msg
            ])?;
        }
        for msg in &p.kernel_report.control_trace.diagnostics {
            stmt_diag.execute(params![
                node_id,
                "control_socket",
                "info",
                "control_socket_diagnostic",
                Option::<String>::None,
                msg
            ])?;
        }
        for rt in p.runtime_results {
            for iss in &rt.runtime_issues {
                let sev = match iss.severity.as_str() {
                    "error" => {
                        error_count += 1;
                        "error"
                    }
                    "warning" => {
                        warning_count += 1;
                        "warning"
                    }
                    _ => "info",
                };
                stmt_diag.execute(params![
                    node_id,
                    "runtime",
                    sev,
                    iss.code,
                    iss.target_id,
                    iss.message
                ])?;
            }
        }
    }
    stage.finish("complete");

    // 12. Kernel ISF structures + decoded member blobs + indexed field reads + socket_filters + files/file_extents
    let stage = node_progress.start("storage", "ISF kernel structures / cached files");
    crate::kernel_inventory::save_kernel_structures_v13(db, blobs, node_id, p.kernel_report)
        .context("save kernel ISF structures and file extents into v13")?;
    // Also persist VFS residual unlinked inodes not already present in `files`
    {
        let mut ins_vf = db.prepare_cached(
            "INSERT OR IGNORE INTO files(
                node_id, file_id, path, fs_type, inode_addr_be, inode_number,
                size_bytes, cached_pages, cached_bytes, unlinked, status, sha256, issues_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, ?7, ?8, ?9, ?10, NULL, '[]')",
        )?;
        for vf in &p.kernel_report.slab.vfs_residuals {
            let ino_b = hex_str_to_blob(Some(&vf.inode_address));
            let cb = vf.cached_bytes.unwrap_or(0);
            let cp = (cb.max(0) + 4095) / 4096;
            ins_vf.execute(params![
                node_id,
                format!("vfs_residual:{}", vf.inode_address),
                vf.path,
                vf.fs_kind,
                ino_b.as_ref().map(|b| &b[..]),
                vf.size_bytes.unwrap_or(0),
                cp,
                cb,
                if vf.unlinked != 0 { 1i64 } else { 0i64 },
                vf.vfs_state,
            ])?;
        }
    }
    stage.finish("complete");

    // 13. Runtime code units, call edges, goroutines, typed objects, roots, links
    let stage = node_progress.start("storage", "runtime code / goroutines / objects");
    for rt in p.runtime_results {
        let default_iid = target_input_ids
            .get(&rt.target_id)
            .map(String::as_str)
            .unwrap_or("lime:primary");
        crate::code_store::store_runtime_target_v13(db, blobs, node_id, default_iid, rt)?;
    }
    stage.finish("complete");

    // 14. Isolation namespaces & host_accesses (before intra-node relations so host netns is ready)
    let stage = node_progress.start("storage", "namespaces / isolation / pods");
    crate::isolation::persist_isolation_v13(
        db,
        node_id,
        &p.kernel_report.isolation,
        &p.kernel_report.control_trace,
        &p.kernel_report.processes,
    )?;

    // 15. Pod reconstruction, process backfill, snapshot Pod IPs, intra-node peer relations
    crate::pod_inventory::populate_pods_and_backfill_v13(
        db,
        node_id,
        &node_name,
        p.pod_manifests,
        &p.kernel_report.slab.pod_hints,
        &p.kernel_report.slab.namespaces,
        &p.kernel_report.network.socket_payloads,
    )?;
    crate::pod_inventory::backfill_snapshot_pod_ips_v13(db, node_id, snapshot_pod_ips)?;
    crate::kernel_inventory::backfill_pod_interface_ips_v13(db, node_id, p.kernel_report)?;
    // Refresh socket_owners.pod_uid after process pod backfill
    db.execute(
        "UPDATE socket_owners
         SET pod_uid = (
             SELECT p.pod_uid FROM processes p
             WHERE p.node_id = socket_owners.node_id AND p.process_key = socket_owners.process_key
         )
         WHERE node_id = ?1 AND pod_uid IS NULL",
        [node_id],
    )?;
    crate::pod_inventory::derive_intra_node_relations_v13(db, node_id, cap_start)?;
    stage.finish("complete");

    // 16. Container drift & memfd ELF reconstruction
    let stage = node_progress.start("storage", "container drift / recovered ELF code");
    crate::drift::populate_container_drift_v13(
        db,
        blobs,
        node_id,
        p.kernel_report,
        p.pod_targets,
        p.runtime_results,
    )?;
    stage.finish("complete");

    // 17. Control socket trace, runtime resource bindings & sessions
    let stage = node_progress.start("storage", "sessions / bindings / control sockets");
    crate::control_socket::persist_control_trace_v13(
        db,
        blobs,
        node_id,
        &p.kernel_report.control_trace,
    )?;
    crate::sessions::populate_sessions_and_bindings_v13(
        db,
        blobs,
        node_id,
        p.runtime_results,
        Some(&p.kernel_report.network),
    )?;
    stage.finish("complete");

    // 18. Credentials, secret sightings, and recovered K8s API requests
    let stage = node_progress.start("storage", "credentials / API requests / secret lineage");
    crate::credentials::populate_credentials_v13(
        db,
        blobs,
        node_id,
        p.kernel_report,
        p.pod_targets,
        p.runtime_results,
    )?;
    stage.finish("complete");

    // 19. Verified intra-node AEAD decryption (drift files + socket/syscall/runtime frames)
    let stage = node_progress.start("storage", "symmetric AEAD decryption");
    crate::sessions::populate_symmetric_aead_decryption_v13(
        db,
        blobs,
        node_id,
        p.kernel_report,
        p.pod_targets,
        p.runtime_results,
        skip_aead_core_scan,
    )?;
    stage.finish("complete");

    let record_count: i64 = db
        .query_row(
            "SELECT
                (SELECT count(*) FROM processes WHERE node_id = ?1)
              + (SELECT count(*) FROM open_files WHERE node_id = ?1)
              + (SELECT count(*) FROM sockets WHERE node_id = ?1)
              + (SELECT count(*) FROM code_units WHERE node_id = ?1)
              + (SELECT count(*) FROM runtime_objects WHERE node_id = ?1)
              + (SELECT count(*) FROM sessions WHERE node_id = ?1)
              + (SELECT count(*) FROM drift_files WHERE node_id = ?1)",
            [node_id],
            |r| r.get(0),
        )
        .unwrap_or(0);

    node_storage_stage.finish("complete");

    Ok(NodeIngestOutcome {
        node_id: node_id.to_string(),
        node_name,
        boot_id,
        kernel_release,
        capture_policy,
        overall_status: overall_status.to_string(),
        isolation_status: iso_status,
        record_count: record_count.max(0) as usize,
        warning_count,
        error_count,
    })
}

/// Finalize the unified v13 `analysis.db` (single-node or cluster):
/// cross-node AEAD, cluster-wide secret lineage summary, replica diffs, KAIROS 9-verb provenance
/// activities, indicators, precomputed pod counts, and atomic `view_state = 'complete'`.
pub(crate) fn finalize_v13_database(
    db: &Connection,
    blobs: &mut BlobWriter,
    run_id: &str,
    finished_at: &str,
    overall_status: &str,
    progress: &kkrow_core::progress::Reporter,
) -> Result<()> {
    let stage = progress.start(
        "finalize",
        "cross-node AEAD / secrets / replica diff / KAIROS 9-verb activities",
    );
    {
        let s = progress.start("finalize_step", "populate_cluster_aead_decryption_v13");
        crate::sessions::populate_cluster_aead_decryption_v13(db, blobs)?;
        s.finish("complete");
    }
    {
        let s = progress.start("finalize_step", "finalize_secrets_v13");
        crate::credentials::finalize_secrets_v13(db)?;
        s.finish("complete");
    }
    {
        let s = progress.start("finalize_step", "materialize_replica_differences_v13");
        crate::diff::materialize_replica_differences_v13(db)?;
        s.finish("complete");
    }
    let total_activities = {
        let s = progress.start("finalize_step", "materialize_activities_v13");
        let n = crate::activities::materialize_activities_v13(db)?;
        s.finish("complete");
        n
    };
    {
        let s = progress.start("finalize_step", "indicators::materialize_v13");
        crate::indicators::materialize_v13(db)?;
        s.finish("complete");
    }
    {
        let s = progress.start("finalize_step", "refresh_pod_summaries_v13");
        crate::pod_inventory::refresh_pod_summaries_v13(db)?;
        s.finish("complete");
    }

    let total_nodes: i64 = db.query_row("SELECT count(*) FROM capture_nodes", [], |r| r.get(0))?;
    let total_pods: i64 = db.query_row("SELECT count(*) FROM pods", [], |r| r.get(0))?;
    let total_processes: i64 = db.query_row("SELECT count(*) FROM processes", [], |r| r.get(0))?;
    let total_sockets: i64 = db.query_row("SELECT count(*) FROM sockets", [], |r| r.get(0))?;
    let total_sessions: i64 = db.query_row("SELECT count(*) FROM sessions", [], |r| r.get(0))?;
    let total_secrets: i64 = db.query_row("SELECT count(*) FROM secrets", [], |r| r.get(0))?;
    let total_drift: i64 = db.query_row("SELECT count(*) FROM drift_files", [], |r| r.get(0))?;
    let total_code_units: i64 =
        db.query_row("SELECT count(*) FROM code_units", [], |r| r.get(0))?;
    let total_goroutines: i64 =
        db.query_row("SELECT count(*) FROM goroutines", [], |r| r.get(0))?;
    let total_objects: i64 =
        db.query_row("SELECT count(*) FROM runtime_objects", [], |r| r.get(0))?;
    let total_peer_relations: i64 =
        db.query_row("SELECT count(*) FROM peer_relations", [], |r| r.get(0))?;
    let total_host_accesses: i64 =
        db.query_row("SELECT count(*) FROM host_accesses", [], |r| r.get(0))?;
    let total_indicators: i64 =
        db.query_row("SELECT count(*) FROM indicators", [], |r| r.get(0))?;
    let total_blobs: i64 = db.query_row("SELECT count(*) FROM content_blobs", [], |r| r.get(0))?;

    let summary_json = json!({
        "nodes": total_nodes,
        "pods": total_pods,
        "processes": total_processes,
        "sockets": total_sockets,
        "sessions": total_sessions,
        "secrets": total_secrets,
        "drift_files": total_drift,
        "code_units": total_code_units,
        "goroutines": total_goroutines,
        "runtime_objects": total_objects,
        "peer_relations": total_peer_relations,
        "host_accesses": total_host_accesses,
        "indicators": total_indicators,
        "activities": total_activities,
        "content_blobs": total_blobs,
    })
    .to_string();

    db.execute(
        "UPDATE analysis_runs
         SET finished_at = ?2,
             overall_status = ?3,
             total_nodes = ?4,
             total_pods = ?5,
             total_processes = ?6,
             total_activities = ?7,
             summary_json = ?8
         WHERE run_id = ?1",
        params![
            run_id,
            finished_at,
            overall_status,
            total_nodes,
            total_pods,
            total_processes,
            total_activities as i64,
            summary_json,
        ],
    )?;
    stage.finish("complete");
    Ok(())
}

/// Verify foreign-key integrity, switch to durable `journal_mode = DELETE`, and atomically
/// mark `analysis_runs.view_state = 'complete'` so `analysis.db` is a single portable file.
pub(crate) fn seal_v13_journal(conn: &Connection, run_id: &str) -> Result<()> {
    conn.execute_batch("PRAGMA foreign_keys = ON;")?;
    {
        let mut fk_stmt = conn.prepare("PRAGMA foreign_key_check")?;
        let mut rows = fk_stmt.query([])?;
        if let Some(row) = rows.next()? {
            let table: String = row.get(0)?;
            let rowid: Option<i64> = row.get(1)?;
            let parent: String = row.get(2)?;
            let fkid: i64 = row.get(3)?;
            anyhow::bail!(
                "Schema v13 foreign key violation in table '{table}' (rowid={rowid:?}, parent='{parent}', fkid={fkid})"
            );
        }
    }
    conn.execute_batch(
        "PRAGMA locking_mode = NORMAL;
         PRAGMA journal_mode = DELETE;
         PRAGMA synchronous = FULL;",
    )?;
    conn.execute(
        "UPDATE analysis_runs SET view_state = 'complete' WHERE run_id = ?1",
        params![run_id],
    )?;
    Ok(())
}

/// Generate a fresh UUIDv4-style run identifier without external dependencies.
pub fn new_run_id() -> String {
    let now = Utc::now().timestamp_nanos_opt().unwrap_or(0) as u64;
    let pid = std::process::id() as u64;
    let mut hasher = Sha256::new();
    hasher.update(now.to_le_bytes());
    hasher.update(pid.to_le_bytes());
    let d = hasher.finalize();
    format!(
        "{}-{}-{:04x}-{:04x}-{}",
        hex::encode(&d[0..4]),
        hex::encode(&d[4..6]),
        ((u16::from_be_bytes([d[6], d[7]]) & 0x0fff) | 0x4000),
        ((u16::from_be_bytes([d[8], d[9]]) & 0x3fff) | 0x8000),
        hex::encode(&d[10..16]),
    )
}

/// Inspect `DumpCase` metadata to resolve an ISF path from explicit file(s) or a symbols directory.
pub fn resolve_isf_for_kernel(case: &DumpCase, candidates: &[PathBuf]) -> Result<PathBuf> {
    if candidates.len() == 1 && candidates[0].is_file() {
        return Ok(candidates[0].clone());
    }
    let mut files = Vec::new();
    for cand in candidates {
        if cand.is_file() {
            files.push(cand.clone());
        } else if cand.is_dir() {
            for entry in fs::read_dir(cand)? {
                let p = entry?.path();
                if p.is_file() {
                    let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                    if name.ends_with(".isf.json")
                        || name.ends_with(".isf.json.xz")
                        || name.ends_with(".json")
                    {
                        files.push(p);
                    }
                }
            }
        }
    }
    anyhow::ensure!(
        !files.is_empty(),
        "No ISF files found in provided --isf paths"
    );
    if files.len() == 1 {
        return Ok(files.into_iter().next().unwrap());
    }
    let scanned_banner;
    let banner = if let Some(b) = case.kernel_banner() {
        b
    } else {
        scanned_banner = case.scan_kernel_banner_ascii().unwrap_or_default();
        scanned_banner.as_str()
    };
    let release_token = banner
        .split_whitespace()
        .nth(2)
        .unwrap_or("")
        .to_ascii_lowercase();
    if !release_token.is_empty() {
        if let Some(found) = files.iter().find(|p| {
            p.file_name()
                .and_then(|s| s.to_str())
                .map(|n| n.to_ascii_lowercase().contains(&release_token))
                .unwrap_or(false)
        }) {
            return Ok(found.clone());
        }
    }
    let cap_syms = case.source_symbols();
    if let (Some(&cap_b), Some(&cap_i)) = (cap_syms.get("linux_banner"), cap_syms.get("init_task"))
    {
        let cap_delta = cap_b.wrapping_sub(cap_i);
        for f in &files {
            if let Ok(isf) = kkrow_core::isf::Isf::load(f) {
                if let (Some(ib), Some(ii)) = (
                    isf.symbol_addr("linux_banner"),
                    isf.symbol_addr("init_task"),
                ) {
                    if ib.wrapping_sub(ii) == cap_delta {
                        return Ok(f.clone());
                    }
                }
            }
        }
    }
    Ok(files[0].clone())
}
