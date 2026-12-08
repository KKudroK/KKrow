use crate::dcache::DcacheFileRecord;
use crate::printk::PrintkEventRecord;
use crate::processes::ProcessRecord;
use crate::slab::{parse_var_log_pods_path, VfsResidualRecord};
use crate::vma::walk_mm_vmas;
use kkrow_core::capture::{DumpCase, RangeStatus};
use kkrow_core::elf_core::{extract_pod_uid_from_cgroup, ElfCore};
use kkrow_core::linux::LinuxKernel;
use kkrow_core::paging::PageTable;
use rayon::prelude::*;
use regex::bytes::Regex as BytesRegex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CapturePolicySummary {
    pub profile: String,
    pub filter_flags: Vec<String>,
    pub excluded_anon_pages: i64,
    pub excluded_buddy_free_pages: i64,
    pub captured_slab_pages: i64,
    pub captured_pagecache_pages: i64,
    pub ram_bytes_total: i64,
    pub selected_bytes: i64,
    pub policy_excluded_bytes: i64,
    pub policy_status: String, // RECOVERED_FULL | POLICY_EXCLUDED
    pub policy_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CarvedForensicArtifact {
    pub artifact_kind: String, // k8s_pod_json | k8s_event_json | overlayfs_mount | containerd_bundle | pod_log_path | oom_dmesg | loader_error | pod_uid_path
    pub source: String,        // daemon_core | resident_daemon_ram | kernel_dcache | kernel_printk
    pub host_pid: Option<i64>,
    pub comm: Option<String>,
    pub pod_uid: Option<String>,
    pub pod_namespace: Option<String>,
    pub pod_name: Option<String>,
    pub container_id: Option<String>,
    pub container_name: Option<String>,
    pub reason: Option<String>,
    pub observed_utc: Option<String>,
    pub summary: String,
    pub raw_json: Option<String>,
}

pub fn summarize_capture_policy(case: &DumpCase) -> CapturePolicySummary {
    let manifest = &case.manifest;
    let profile = manifest
        .get("profile")
        .or_else(|| manifest.get("capture_profile"))
        .or_else(|| manifest.get("policy"))
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| case.capture_policy().to_string());

    let mut filter_flags = Vec::new();
    if let Some(arr) = manifest.get("filter_flags").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(s) = item.as_str() {
                filter_flags.push(s.to_string());
            }
        }
    }
    if let Some(obj) = manifest.get("filter").and_then(|v| v.as_object()) {
        for (k, v) in obj {
            if v.as_bool() == Some(true) || v.is_string() {
                filter_flags.push(format!("{k}={v}"));
            }
        }
    }

    let stats = manifest.get("page_stats").or_else(|| manifest.get("stats"));
    let stat_i64 = |keys: &[&str]| -> i64 {
        for k in keys {
            if let Some(v) = stats.and_then(|s| s.get(*k)).and_then(|v| v.as_i64()) {
                return v;
            }
            if let Some(v) = manifest.get(*k).and_then(|v| v.as_i64()) {
                return v;
            }
        }
        0
    };

    let excluded_anon_pages = stat_i64(&["excluded_anon_pages", "anon_excluded_pages"]);
    let excluded_buddy_free_pages =
        stat_i64(&["excluded_buddy_free_pages", "buddy_excluded_pages"]);
    let captured_slab_pages = stat_i64(&["captured_slab_pages", "slab_pages"]);
    let captured_pagecache_pages = stat_i64(&["captured_pagecache_pages", "pagecache_pages"]);

    let ram_bytes_total: i64 = case
        .ram_ranges
        .iter()
        .map(|(a, b)| b.saturating_sub(*a) as i64)
        .sum();
    let selected_bytes = case.selected_bytes as i64;
    let policy_excluded_bytes = case.policy_excluded_bytes as i64;

    let policy_excluded =
        policy_excluded_bytes > 0 || profile.contains("focused") || profile.contains("exclude");
    let policy_status = if policy_excluded {
        "POLICY_EXCLUDED"
    } else {
        "RECOVERED_FULL"
    }
    .to_string();

    let policy_note = if policy_excluded {
        let pct = if ram_bytes_total > 0 {
            (policy_excluded_bytes as f64) * 100.0 / (ram_bytes_total as f64)
        } else {
            0.0
        };
        format!(
            "profile={profile}: {policy_excluded_bytes} bytes ({pct:.1}% of RAM) policy-excluded from LiME; uncollected host daemon / user anon pages cannot distinguish kill vs missing pages"
        )
    } else {
        format!("profile={profile}: selected={selected_bytes} bytes")
    };

    CapturePolicySummary {
        profile,
        filter_flags,
        excluded_anon_pages,
        excluded_buddy_free_pages,
        captured_slab_pages,
        captured_pagecache_pages,
        ram_bytes_total,
        selected_bytes,
        policy_excluded_bytes,
        policy_status,
        policy_note,
    }
}

// A serialized API response can span nonadjacent physical pages. Reassemble it
// in file order; recover_file_bytes rejects gaps, overlaps and short reads.
fn cached_pod_status(
    kernel: &LinuxKernel,
    file: &DcacheFileRecord,
    live_pods: &HashSet<&str>,
) -> Option<(Value, String)> {
    if !file.path.ends_with(".json")
        || !(1..=65536).contains(&file.size_bytes)
        || file.cached_bytes < file.size_bytes
    {
        return None;
    }
    let bytes =
        crate::page_cache::recover_file_bytes(&kernel.case, file.size_bytes as u64, &file.extents)
            .ok()?;
    let raw = String::from_utf8(bytes).ok()?;
    let value: Value = serde_json::from_str(&raw).ok()?;
    if value["apiVersion"] != "v1" || value["kind"] != "Pod" || !value["status"].is_object() {
        return None;
    }
    let uid = value.pointer("/metadata/uid")?.as_str()?;
    live_pods.contains(uid).then_some((value, raw))
}

pub fn scan_carved_artifacts(
    kernel: &LinuxKernel,
    processes: &[ProcessRecord],
    dcache_files: &[DcacheFileRecord],
    vfs_residuals: &[VfsResidualRecord],
    printk_events: &[PrintkEventRecord],
    daemon_cores: &[PathBuf],
) -> Vec<CarvedForensicArtifact> {
    let mut out = Vec::new();
    let mut seen_keys = HashSet::new();

    // 1. Optional host daemon ELF cores (--daemon-core <PATH>)
    for core_path in daemon_cores {
        let Ok(core) = ElfCore::open(core_path) else {
            continue;
        };
        let label = core_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("daemon.core")
            .to_string();
        let pid = core.prstatus.first().map(|p| p.pid as i64);
        let mut scanned = 0usize;
        for seg in &core.segments {
            if scanned >= 128 * 1024 * 1024 {
                break;
            }
            let off = seg.p_offset as usize;
            let len = (seg.p_filesz as usize).min(32 * 1024 * 1024);
            if off.saturating_add(len) > core.map.len() {
                continue;
            }
            let slice = &core.map[off..off + len];
            scanned += slice.len();
            carve_byte_buffer(
                slice,
                "daemon_core",
                pid,
                Some(&label),
                &mut seen_keys,
                &mut out,
            );
        }
    }

    // 2. Resident host daemon user pages (only if actually resident in LiME)
    for proc_rec in processes {
        let is_cp = matches!(
            proc_rec.comm.as_str(),
            "k3s" | "k3s-server" | "k3s-agent" | "kube-apiserver" | "etcd"
        );
        let is_daemon = is_cp
            || matches!(
                proc_rec.comm.as_str(),
                "kubelet"
                    | "containerd"
                    | "containerd-shim"
                    | "containerd-shim-"
                    | "crio"
                    | "dockerd"
            )
            || proc_rec.comm.starts_with("containerd-shim");
        if !is_daemon {
            continue;
        }
        let max_daemon_budget = if is_cp {
            64 * 1024 * 1024
        } else {
            16 * 1024 * 1024
        };
        let Some(pgd) = proc_rec.mm_pgd_phys else {
            continue;
        };
        let vmas = walk_mm_vmas(
            kernel,
            &proc_rec.process_key,
            proc_rec.host_pid,
            proc_rec.mm_address,
        );
        let pt = PageTable::new(Arc::clone(&kernel.case), pgd);
        let mut read_budget = 0usize;
        for vma in &vmas {
            // Only writable private/anon/heap mappings
            if (vma.vm_flags & 0x2) == 0 || read_budget >= max_daemon_budget {
                continue;
            }
            if vma.vm_start >= 0x7fff_0000_0000 {
                continue;
            }
            let span = (vma.vm_end - vma.vm_start).min(8 * 1024 * 1024) as usize;
            let mut va = vma.vm_start;
            let mut buf = Vec::new();
            while va < vma.vm_start + span as u64 {
                if let Ok(page) = pt.read(va, 4096) {
                    buf.extend_from_slice(&page);
                } else if !buf.is_empty() {
                    read_budget += buf.len();
                    carve_byte_buffer(
                        &buf,
                        "resident_daemon_ram",
                        Some(proc_rec.host_pid),
                        Some(&proc_rec.comm),
                        &mut seen_keys,
                        &mut out,
                    );
                    buf.clear();
                }
                va = va.saturating_add(4096);
            }
            if !buf.is_empty() {
                read_budget += buf.len();
                carve_byte_buffer(
                    &buf,
                    "resident_daemon_ram",
                    Some(proc_rec.host_pid),
                    Some(&proc_rec.comm),
                    &mut seen_keys,
                    &mut out,
                );
            }
        }
    }

    // 3. Kernel dentry / dcache / VFS residual forensic paths
    let mut path_iter: Vec<&str> = Vec::with_capacity(dcache_files.len() + vfs_residuals.len());
    let live_pods: HashSet<_> = processes
        .iter()
        .filter_map(|p| p.pod_uid.as_deref())
        .collect();
    for f in dcache_files {
        path_iter.push(f.path.as_str());
        if let Some((pod, raw)) = cached_pod_status(kernel, f, &live_pods) {
            let meta = &pod["metadata"];
            out.push(CarvedForensicArtifact {
                artifact_kind: "cached_pod_status".into(),
                source: "kernel_dcache".into(),
                host_pid: None,
                comm: None,
                container_id: None,
                container_name: None,
                pod_uid: meta["uid"].as_str().map(str::to_owned),
                pod_namespace: meta["namespace"].as_str().map(str::to_owned),
                pod_name: meta["name"].as_str().map(str::to_owned),
                reason: None,
                observed_utc: None,
                summary: format!("Pod status in {} (file {})", f.path, f.file_id),
                raw_json: Some(raw),
            });
        }
    }
    for r in vfs_residuals {
        path_iter.push(r.path.as_str());
    }
    for path in path_iter {
        if out.len() >= 1024 {
            break;
        }
        if let Some((ns, pod, uid, container)) = parse_var_log_pods_path(path) {
            let key = format!("pod_log:{path}");
            if seen_keys.insert(key) {
                out.push(CarvedForensicArtifact {
                    artifact_kind: "pod_log_path".to_string(),
                    source: "kernel_dcache".to_string(),
                    host_pid: None,
                    comm: None,
                    pod_uid: Some(uid),
                    pod_namespace: Some(ns),
                    pod_name: Some(pod),
                    container_id: None,
                    container_name: container,
                    reason: None,
                    observed_utc: None,
                    summary: path.to_string(),
                    raw_json: None,
                });
            }
        } else if path.contains("/io.containerd.runtime.v2.task/k8s.io/") {
            let cid = path
                .split("/k8s.io/")
                .nth(1)
                .and_then(|s| s.split('/').next())
                .filter(|s| s.len() >= 12)
                .map(str::to_string);
            let key = format!("bundle:{path}");
            if seen_keys.insert(key) {
                out.push(CarvedForensicArtifact {
                    artifact_kind: "containerd_bundle".to_string(),
                    source: "kernel_dcache".to_string(),
                    host_pid: None,
                    comm: None,
                    pod_uid: extract_pod_uid_from_cgroup(path),
                    pod_namespace: None,
                    pod_name: None,
                    container_id: cid,
                    container_name: None,
                    reason: None,
                    observed_utc: None,
                    summary: path.to_string(),
                    raw_json: None,
                });
            }
        } else if path.contains("/overlayfs/") || path.contains("/snapshots/") {
            let key = format!("ovl:{path}");
            if seen_keys.insert(key) && (path.contains("snapshots") || path.contains("merged")) {
                out.push(CarvedForensicArtifact {
                    artifact_kind: "overlayfs_mount".to_string(),
                    source: "kernel_dcache".to_string(),
                    host_pid: None,
                    comm: None,
                    pod_uid: extract_pod_uid_from_cgroup(path),
                    pod_namespace: None,
                    pod_name: None,
                    container_id: None,
                    container_name: None,
                    reason: None,
                    observed_utc: None,
                    summary: path.to_string(),
                    raw_json: None,
                });
            }
        }
    }

    // 4. Printk OOM / container exit kernel messages
    for ev in printk_events {
        let low = ev.message.to_ascii_lowercase();
        if low.contains("killed process")
            || low.contains("out of memory")
            || low.contains("oom-kill")
            || low.contains("memory cgroup")
        {
            let key = format!("oom:{}:{}", ev.seq, ev.message);
            if seen_keys.insert(key) {
                let pod_uid = extract_pod_uid_from_cgroup(&ev.message);
                let host_pid = parse_killed_pid(&ev.message);
                out.push(CarvedForensicArtifact {
                    artifact_kind: "oom_dmesg".to_string(),
                    source: "kernel_printk".to_string(),
                    host_pid,
                    comm: None,
                    pod_uid,
                    pod_namespace: None,
                    pod_name: None,
                    container_id: None,
                    container_name: None,
                    reason: Some("OOMKilling".to_string()),
                    observed_utc: (!ev.ts_nsec.is_empty())
                        .then(|| format!("boot+{}ns", ev.ts_nsec)),
                    summary: ev.message.clone(),
                    raw_json: None,
                });
            }
        }
    }

    // 5. Fast bounded physical RAM residual scan for K8s specs, host persistence units, cron jobs, SSH keys, and build artifacts
    carve_physical_ram_residuals(&kernel.case, &mut seen_keys, &mut out);

    out
}

fn parse_killed_pid(msg: &str) -> Option<i64> {
    let lower = msg.to_ascii_lowercase();
    let idx = lower.find("killed process ")?;
    let rest = &msg[idx + "killed process ".len()..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<i64>().ok()
}

fn k8s_marker_regex() -> &'static BytesRegex {
    static RE: OnceLock<BytesRegex> = OnceLock::new();
    RE.get_or_init(|| {
        BytesRegex::new(
            r#"(?:"apiVersion"\s*:|"kind"\s*:\s*"(?:Event|Pod|DaemonSet|CronJob|Job|Deployment|ReplicaSet|StatefulSet|ClusterRoleBinding|RoleBinding|ClusterRole|Role|NodeList|PodList|SecretList|Secret|ServiceAccount)"|"ownerReferences"\s*:\s*\[)"#,
        )
        .unwrap()
    })
}

fn find_enclosing_json_objects(
    buf: &[u8],
    marker_pos: usize,
    max_back: usize,
    max_len: usize,
) -> Vec<&[u8]> {
    let back_start = marker_pos.saturating_sub(max_back);
    let mut found = Vec::new();
    let mut tried = 0usize;
    for idx in (back_start..=marker_pos).rev() {
        if buf[idx] == b'{' {
            tried += 1;
            if let Some(json_slice) = extract_balanced_json(&buf[idx..], max_len) {
                if idx + json_slice.len() > marker_pos {
                    found.push(json_slice);
                    if found.len() >= 4 {
                        break;
                    }
                }
            }
            if tried >= 48 {
                break;
            }
        }
    }
    found
}

fn carve_byte_buffer(
    buf: &[u8],
    source: &str,
    host_pid: Option<i64>,
    comm: Option<&str>,
    seen_keys: &mut HashSet<String>,
    out: &mut Vec<CarvedForensicArtifact>,
) {
    let mut parsed_starts = HashSet::new();
    for mat in k8s_marker_regex().find_iter(buf) {
        if out.len() >= 1024 {
            break;
        }
        carve_k8s_json_match(
            buf,
            mat.start(),
            mat.as_bytes(),
            source,
            host_pid,
            comm,
            &mut parsed_starts,
            seen_keys,
            out,
        );
    }

    // Also scan for loader errors / overlayfs options / /var/log/pods strings
    for marker in [
        b"error while loading shared libraries:".as_slice(),
        b"symbol lookup error:".as_slice(),
        b"lowerdir=".as_slice(),
        b"/var/log/pods/".as_slice(),
    ] {
        let mut pos = 0usize;
        while pos + marker.len() < buf.len() && out.len() < 1024 {
            let Some(found) = find_subslice(&buf[pos..], marker) else {
                break;
            };
            let abs = pos + found;
            pos = abs + marker.len();
            let line_start = buf[abs.saturating_sub(128)..abs]
                .iter()
                .rposition(|&b| b == 0 || b == b'\n')
                .map(|i| abs.saturating_sub(128) + i + 1)
                .unwrap_or(abs);
            let line_end = buf[abs..buf.len().min(abs + 512)]
                .iter()
                .position(|&b| b == 0 || b == b'\n' || b == b'"')
                .map(|i| abs + i)
                .unwrap_or(buf.len().min(abs + 512));
            let s = String::from_utf8_lossy(&buf[line_start..line_end])
                .trim()
                .to_string();
            if s.len() < 8 {
                continue;
            }
            if marker == b"/var/log/pods/" {
                if let Some((ns, pod, uid, container)) = parse_var_log_pods_path(&s) {
                    if seen_keys.insert(format!("carve_log:{s}")) {
                        out.push(CarvedForensicArtifact {
                            artifact_kind: "pod_log_path".to_string(),
                            source: source.to_string(),
                            host_pid,
                            comm: comm.map(str::to_string),
                            pod_uid: Some(uid),
                            pod_namespace: Some(ns),
                            pod_name: Some(pod),
                            container_id: None,
                            container_name: container,
                            reason: None,
                            observed_utc: None,
                            summary: s,
                            raw_json: None,
                        });
                    }
                }
            } else if marker == b"lowerdir=" {
                if seen_keys.insert(format!("carve_ovl:{s}")) {
                    out.push(CarvedForensicArtifact {
                        artifact_kind: "overlayfs_mount".to_string(),
                        source: source.to_string(),
                        host_pid,
                        comm: comm.map(str::to_string),
                        pod_uid: extract_pod_uid_from_cgroup(&s),
                        pod_namespace: None,
                        pod_name: None,
                        container_id: None,
                        container_name: None,
                        reason: None,
                        observed_utc: None,
                        summary: s,
                        raw_json: None,
                    });
                }
            } else if seen_keys.insert(format!("carve_ld:{s}")) {
                out.push(CarvedForensicArtifact {
                    artifact_kind: "loader_error".to_string(),
                    source: source.to_string(),
                    host_pid,
                    comm: comm.map(str::to_string),
                    pod_uid: None,
                    pod_namespace: None,
                    pod_name: None,
                    container_id: None,
                    container_name: None,
                    reason: Some("shared_library_error".to_string()),
                    observed_utc: None,
                    summary: s,
                    raw_json: None,
                });
            }
        }
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    let first = needle[0];
    let mut i = 0;
    let limit = haystack.len() - needle.len();
    while i <= limit {
        if haystack[i] == first && haystack[i..i + needle.len()] == *needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn extract_balanced_delim(slice: &[u8], open: u8, close: u8, max_len: usize) -> Option<&[u8]> {
    let limit = slice.len().min(max_len);
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    for (i, &b) in slice[..limit].iter().enumerate() {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        if b == b'"' {
            in_str = true;
        } else if b == open {
            depth += 1;
        } else if b == close {
            depth -= 1;
            if depth == 0 {
                return Some(&slice[..=i]);
            }
            if depth < 0 {
                return None;
            }
        } else if b == b'\0' {
            return None;
        }
    }
    None
}

fn extract_balanced_json(slice: &[u8], max_len: usize) -> Option<&[u8]> {
    extract_balanced_delim(slice, b'{', b'}', max_len)
}

fn try_carve_pod_owner_ref_fragment(
    buf: &[u8],
    mat_start: usize,
    source: &str,
    host_pid: Option<i64>,
    comm: Option<&str>,
    seen_keys: &mut HashSet<String>,
    out: &mut Vec<CarvedForensicArtifact>,
) {
    let hdr = &buf[mat_start..buf.len().min(mat_start + 64)];
    let Some(rel_lb) = hdr.iter().position(|&b| b == b'[') else {
        return;
    };
    let arr_start = mat_start + rel_lb;
    let Some(arr_slice) = extract_balanced_delim(&buf[arr_start..], b'[', b']', 2048) else {
        return;
    };
    let arr_end = arr_start + arr_slice.len();
    let search_from = mat_start.saturating_sub(1024);
    let Some(rel_pod) = find_subslice(&buf[search_from..mat_start], b"{\"kind\":\"Pod\"") else {
        return;
    };
    let pod_start = search_from + rel_pod;
    if buf[pod_start..arr_end].contains(&0) {
        return;
    }
    let Ok(prefix) = std::str::from_utf8(&buf[pod_start..arr_end]) else {
        return;
    };
    let reconstructed = format!("{prefix}}}}}");
    if let Ok(val) = serde_json::from_str::<Value>(&reconstructed) {
        if val.get("kind").and_then(|v| v.as_str()) == Some("Pod")
            && val.pointer("/metadata/ownerReferences").is_some()
        {
            classify_k8s_json(val, &reconstructed, source, host_pid, comm, seen_keys, out);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn carve_k8s_json_match(
    buf: &[u8],
    mat_start: usize,
    mat_bytes: &[u8],
    source: &str,
    host_pid: Option<i64>,
    comm: Option<&str>,
    parsed_starts: &mut HashSet<usize>,
    seen_keys: &mut HashSet<String>,
    out: &mut Vec<CarvedForensicArtifact>,
) {
    let mut classified_kind = false;
    for json_slice in find_enclosing_json_objects(buf, mat_start, 4096, 65536) {
        let rel_start = json_slice.as_ptr() as usize - buf.as_ptr() as usize;
        if !parsed_starts.insert(rel_start) {
            continue;
        }
        if let Ok(text) = std::str::from_utf8(json_slice) {
            if let Ok(val) = serde_json::from_str::<Value>(text) {
                if val.get("kind").and_then(|v| v.as_str()).is_some() {
                    classified_kind = true;
                }
                classify_k8s_json(val, text, source, host_pid, comm, seen_keys, out);
            }
        }
    }
    if !classified_kind && mat_bytes.starts_with(b"\"ownerReferences\"") {
        try_carve_pod_owner_ref_fragment(buf, mat_start, source, host_pid, comm, seen_keys, out);
    }
}

fn classify_k8s_json(
    val: Value,
    raw: &str,
    source: &str,
    host_pid: Option<i64>,
    comm: Option<&str>,
    seen_keys: &mut HashSet<String>,
    out: &mut Vec<CarvedForensicArtifact>,
) {
    if raw.contains("openAPIV3Schema")
        || raw.contains("x-kubernetes-group-version-kind")
        || raw.contains("\"singularName\"")
        || (val.get("properties").is_some() && val.get("metadata").is_none())
    {
        return;
    }
    let kind = val.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    let meta = val.get("metadata");
    match kind {
        "Event" => {
            let reason = val
                .get("reason")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let msg = val
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let inv = val.get("involvedObject");
            let uid = inv
                .and_then(|o| o.get("uid"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let ns = inv
                .and_then(|o| o.get("namespace"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let name = inv
                .and_then(|o| o.get("name"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let ts = val
                .get("lastTimestamp")
                .or_else(|| val.get("eventTime"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let key = format!(
                "ev:{}:{}:{}",
                uid.as_deref().unwrap_or(""),
                reason.as_deref().unwrap_or(""),
                msg
            );
            if seen_keys.insert(key) {
                out.push(CarvedForensicArtifact {
                    artifact_kind: "k8s_event_json".to_string(),
                    source: source.to_string(),
                    host_pid,
                    comm: comm.map(str::to_string),
                    pod_uid: uid,
                    pod_namespace: ns,
                    pod_name: name,
                    container_id: None,
                    container_name: None,
                    reason: reason.clone(),
                    observed_utc: ts,
                    summary: format!("{}: {}", reason.as_deref().unwrap_or("Event"), msg),
                    raw_json: Some(raw.to_string()),
                });
            }
        }
        "Pod" => {
            let uid = meta
                .and_then(|m| m.get("uid"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let ns = meta
                .and_then(|m| m.get("namespace"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let name = meta
                .and_then(|m| m.get("name"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let phase = val
                .get("status")
                .and_then(|s| s.get("phase"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let del_ts = meta
                .and_then(|m| m.get("deletionTimestamp"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let owner = meta
                .and_then(|m| m.get("ownerReferences"))
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|o| {
                    let ok = o.get("kind").and_then(|x| x.as_str())?;
                    let on = o.get("name").and_then(|x| x.as_str())?;
                    Some(format!("{ok}/{on}"))
                });
            let sa = val
                .get("spec")
                .and_then(|s| s.get("serviceAccountName"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let key = format!(
                "{kind}:{source}:{host_pid:?}:{:x}",
                Sha256::digest(raw.as_bytes())
            );
            if seen_keys.insert(key) {
                let mut extra = Vec::new();
                if let Some(ref ow) = owner {
                    extra.push(format!("owner={ow}"));
                }
                if let Some(ref sa_n) = sa {
                    extra.push(format!("sa={sa_n}"));
                }
                if val
                    .get("spec")
                    .and_then(|s| s.get("hostPID"))
                    .and_then(|v| v.as_bool())
                    == Some(true)
                {
                    extra.push("hostPID=true".to_string());
                }
                if val
                    .get("spec")
                    .and_then(|s| s.get("hostNetwork"))
                    .and_then(|v| v.as_bool())
                    == Some(true)
                {
                    extra.push("hostNetwork=true".to_string());
                }
                let extra_str = if extra.is_empty() {
                    String::new()
                } else {
                    format!(" {}", extra.join(" "))
                };
                out.push(CarvedForensicArtifact {
                    artifact_kind: "k8s_pod_json".to_string(),
                    source: source.to_string(),
                    host_pid,
                    comm: comm.map(str::to_string),
                    pod_uid: uid,
                    pod_namespace: ns.clone(),
                    pod_name: name.clone(),
                    container_id: None,
                    container_name: None,
                    reason: owner.or(phase.clone()),
                    observed_utc: del_ts,
                    summary: format!(
                        "Pod {}/{} phase={}{}",
                        ns.as_deref().unwrap_or("-"),
                        name.as_deref().unwrap_or("-"),
                        phase.as_deref().unwrap_or("-"),
                        extra_str
                    ),
                    raw_json: Some(raw.to_string()),
                });
            }
        }
        "DaemonSet" | "CronJob" | "Job" | "Deployment" | "ReplicaSet" | "StatefulSet" => {
            let Some(name) = meta
                .and_then(|m| m.get("name"))
                .and_then(|v| v.as_str())
                .map(str::to_string)
            else {
                return;
            };
            let uid = meta
                .and_then(|m| m.get("uid"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let ns = meta
                .and_then(|m| m.get("namespace"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let schedule = val
                .get("spec")
                .and_then(|s| s.get("schedule"))
                .and_then(|v| v.as_str());
            let image = val
                .pointer("/spec/template/spec/containers/0/image")
                .or_else(|| val.pointer("/spec/jobTemplate/spec/template/spec/containers/0/image"))
                .and_then(|v| v.as_str());
            let key = format!(
                "{kind}:{source}:{host_pid:?}:{:x}",
                Sha256::digest(raw.as_bytes())
            );
            if seen_keys.insert(key) {
                let mut parts = vec![format!("{kind} {}/{}", ns.as_deref().unwrap_or("-"), name)];
                if let Some(sc) = schedule {
                    parts.push(format!("schedule=\"{sc}\""));
                }
                if let Some(im) = image {
                    parts.push(format!("image={im}"));
                }
                out.push(CarvedForensicArtifact {
                    artifact_kind: "k8s_controller_json".to_string(),
                    source: source.to_string(),
                    host_pid,
                    comm: comm.map(str::to_string),
                    pod_uid: None,
                    pod_namespace: ns,
                    pod_name: Some(name),
                    container_id: None,
                    container_name: Some(kind.to_string()),
                    reason: Some(kind.to_string()),
                    observed_utc: uid,
                    summary: parts.join(" "),
                    raw_json: Some(raw.to_string()),
                });
            }
        }
        "ClusterRoleBinding" | "RoleBinding" | "ClusterRole" | "Role" => {
            let Some(name) = meta
                .and_then(|m| m.get("name"))
                .and_then(|v| v.as_str())
                .map(str::to_string)
            else {
                return;
            };
            if val.get("subjects").is_none()
                && val.get("roleRef").is_none()
                && val.get("rules").is_none()
            {
                return;
            }
            let ns = meta
                .and_then(|m| m.get("namespace"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let role_ref = val
                .get("roleRef")
                .and_then(|r| {
                    let rk = r.get("kind").and_then(|x| x.as_str())?;
                    let rn = r.get("name").and_then(|x| x.as_str())?;
                    Some(format!("{rk}/{rn}"))
                })
                .unwrap_or_else(|| "-".to_string());
            let subj = val
                .get("subjects")
                .and_then(|s| s.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|it| {
                            let sk = it.get("kind").and_then(|x| x.as_str()).unwrap_or("");
                            let sns = it.get("namespace").and_then(|x| x.as_str()).unwrap_or("");
                            let sn = it.get("name").and_then(|x| x.as_str())?;
                            if sns.is_empty() {
                                Some(format!("{sk}:{sn}"))
                            } else {
                                Some(format!("{sk}:{sns}/{sn}"))
                            }
                        })
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .unwrap_or_default();
            let key = format!(
                "rbac:{kind}:{}:{name}:{role_ref}:{subj}:{}",
                ns.as_deref().unwrap_or(""),
                meta.and_then(|m| m.get("uid"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
            );
            if seen_keys.insert(key) {
                out.push(CarvedForensicArtifact {
                    artifact_kind: "k8s_rbac_json".to_string(),
                    source: source.to_string(),
                    host_pid,
                    comm: comm.map(str::to_string),
                    pod_uid: None,
                    pod_namespace: ns,
                    pod_name: Some(name.clone()),
                    container_id: None,
                    container_name: Some(kind.to_string()),
                    reason: Some(role_ref.clone()),
                    observed_utc: None,
                    summary: if subj.is_empty() {
                        format!("{kind} {name} roleRef={role_ref}")
                    } else {
                        format!("{kind} {name} roleRef={role_ref} subjects=[{subj}]")
                    },
                    raw_json: Some(raw.to_string()),
                });
            }
        }
        "PodList" | "NodeList" | "SecretList" | "Secret" | "ServiceAccount" => {
            let item_count = val.get("items").and_then(|v| v.as_array()).map(|a| a.len());
            let name = meta
                .and_then(|m| m.get("name"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let ns = meta
                .and_then(|m| m.get("namespace"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            if item_count.is_none() && name.is_none() {
                return;
            }
            let key = format!(
                "kobj:{kind}:{}:{}:{}",
                ns.as_deref().unwrap_or(""),
                name.as_deref().unwrap_or(""),
                item_count.unwrap_or(0)
            );
            if seen_keys.insert(key) {
                let summary = if let Some(n) = name.as_deref() {
                    format!("{kind} {}/{}", ns.as_deref().unwrap_or("-"), n)
                } else {
                    format!("{kind} items={}", item_count.unwrap_or(0))
                };
                out.push(CarvedForensicArtifact {
                    artifact_kind: "k8s_api_object_json".to_string(),
                    source: source.to_string(),
                    host_pid,
                    comm: comm.map(str::to_string),
                    pod_uid: None,
                    pod_namespace: ns,
                    pod_name: name,
                    container_id: None,
                    container_name: Some(kind.to_string()),
                    reason: None,
                    observed_utc: None,
                    summary,
                    raw_json: Some(raw.chars().take(4096).collect()),
                });
            }
            if kind == "PodList" {
                if let Some(items) = val.get("items").and_then(|v| v.as_array()) {
                    for item in items.iter().take(64) {
                        if let Some(mut pod) = item.as_object().cloned() {
                            pod.entry("kind")
                                .or_insert_with(|| Value::String("Pod".to_string()));
                            if let Some(version) = val.get("apiVersion").and_then(Value::as_str) {
                                pod.entry("apiVersion")
                                    .or_insert_with(|| Value::String(version.to_string()));
                            }
                            let pod_val = Value::Object(pod);
                            if let Ok(item_raw) = serde_json::to_string(&pod_val) {
                                classify_k8s_json(
                                    pod_val, &item_raw, source, host_pid, comm, seen_keys, out,
                                );
                            }
                        }
                    }
                }
            }
        }
        _ => {}
    }
}

fn ram_k8s_json_regex() -> &'static BytesRegex {
    static RE: OnceLock<BytesRegex> = OnceLock::new();
    RE.get_or_init(|| {
        BytesRegex::new(
            r#"(?:"kind"\s*:\s*"(?:DaemonSet|CronJob|Job|Deployment|ReplicaSet|StatefulSet|ClusterRoleBinding|RoleBinding|ClusterRole|Role|NodeList|PodList|SecretList)"|"ownerReferences"\s*:\s*\[)"#,
        )
        .unwrap()
    })
}

fn ram_residual_text_regex() -> &'static BytesRegex {
    static RE: OnceLock<BytesRegex> = OnceLock::new();
    RE.get_or_init(|| {
        BytesRegex::new(
            r#"(?:ExecStart=[^\x00\r\n]{4,220}|ssh-(?:ed25519|rsa|dss) AAAA[0-9A-Za-z+/]{32,512}={0,3}|ecdsa-sha2-nistp(?:256|384|521) AAAA[0-9A-Za-z+/]{32,512}={0,3}|/etc/cron\.d/[a-zA-Z0-9._-]{2,64}|(?:^|\n)[ \t]*(?:@(?:reboot|hourly|daily|weekly|monthly)|[0-9*/,-]{1,15}[ \t]+[0-9*/,-]{1,15}[ \t]+[0-9*/,-]{1,15}[ \t]+[0-9*/,-]{1,15}[ \t]+[0-9*/,-]{1,15})[ \t]+(?:root|[a-z_][a-z0-9_-]{0,16})[ \t]+[^\r\n\x00]{4,180}|FROM [a-zA-Z0-9._:/@-]{3,80}[^\x00]{0,360}\b(?:RUN|COPY|ADD|ENTRYPOINT|CMD)\b|go build [^\r\n\x00]{3,180}|"RepoTags"\s*:\s*\[[^\x00\]\r\n]{3,160}\])"#,
        )
        .unwrap()
    })
}

fn has_non_distro_exec_target(s: &str) -> bool {
    [
        "/usr/local/",
        "/opt/",
        "/tmp/",
        "/var/tmp/",
        "/root/",
        "/home/",
        "/dev/shm/",
        "/bin/sh -c",
        "/bin/bash -c",
        "sh -c ",
        "bash -c ",
    ]
    .iter()
    .any(|m| s.contains(m))
}

fn extract_printable_block(
    buf: &[u8],
    start: usize,
    end: usize,
    radius_before: usize,
    radius_after: usize,
) -> String {
    let lo_bound = start.saturating_sub(radius_before);
    let mut b = start;
    while b > lo_bound {
        let ch = buf[b - 1];
        if ch == 0 || ch < 0x09 || (ch > 0x0d && ch < 0x20) || ch >= 0x7f {
            break;
        }
        b -= 1;
    }
    let hi_bound = (end + radius_after).min(buf.len());
    let mut e = end;
    while e < hi_bound {
        let ch = buf[e];
        if ch == 0 || ch < 0x09 || (ch > 0x0d && ch < 0x20) || ch >= 0x7f {
            break;
        }
        e += 1;
    }
    String::from_utf8_lossy(&buf[b..e]).trim().to_string()
}

// OpenSSH encodes the algorithm and its key fields as length-prefixed byte strings.
pub fn ssh_public_key_fingerprint(algo: &str, encoded: &str) -> Option<String> {
    fn field<'a>(bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
        let (size, rest) = bytes.split_at_checked(4)?;
        let len = u32::from_be_bytes(size.try_into().ok()?) as usize;
        let (value, rest) = rest.split_at_checked(len)?;
        *bytes = rest;
        (!value.is_empty()).then_some(value)
    }
    let raw = kkrow_core::tls_crypto::decode_base64_flex(encoded)?;
    let mut bytes = raw.as_slice();
    if field(&mut bytes)? != algo.as_bytes() {
        return None;
    }
    match algo {
        "ssh-ed25519" if field(&mut bytes)?.len() == 32 => {}
        "ssh-rsa" => {
            field(&mut bytes)?;
            field(&mut bytes)?;
        }
        "ssh-dss" => {
            for _ in 0..4 {
                field(&mut bytes)?;
            }
        }
        "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521" => {
            if field(&mut bytes)? != algo.strip_prefix("ecdsa-sha2-")?.as_bytes() {
                return None;
            }
            let point = field(&mut bytes)?;
            let size = match algo {
                "ecdsa-sha2-nistp256" => 32,
                "ecdsa-sha2-nistp384" => 48,
                _ => 66,
            };
            if !matches!((point[0],point.len()), (4,n) if n==1+2*size)
                && !matches!((point[0],point.len()), (2|3,n) if n==1+size)
            {
                return None;
            }
        }
        _ => return None,
    }
    bytes.is_empty().then(|| hex::encode(Sha256::digest(&raw)))
}

fn carve_physical_ram_residuals(
    case: &DumpCase,
    seen_keys: &mut HashSet<String>,
    out: &mut Vec<CarvedForensicArtifact>,
) {
    const CHUNK_SIZE: usize = 8 * 1024 * 1024;
    const OVERLAP: usize = 16 * 1024;

    let mut slices = Vec::new();
    for r in &case.ranges {
        if r.status != RangeStatus::Selected {
            continue;
        }
        let Some(poff) = r.payload_offset else {
            continue;
        };
        let len = r.end.saturating_sub(r.start) as usize;
        let start = poff as usize;
        let end = start.saturating_add(len).min(case.map.len());
        if start >= end {
            continue;
        }
        let seg = &case.map[start..end];
        let mut off = 0usize;
        while off < seg.len() {
            let win_end = (off + CHUNK_SIZE).min(seg.len());
            slices.push((r.start + off as u64, &seg[off..win_end]));
            if win_end == seg.len() {
                break;
            }
            off = win_end.saturating_sub(OVERLAP);
        }
    }

    let k8s_re = ram_k8s_json_regex();
    let txt_re = ram_residual_text_regex();

    let per_chunk: Vec<Vec<CarvedForensicArtifact>> = slices
        .par_iter()
        .map(|&(phys_start, chunk)| {
            let mut local_seen = HashSet::new();
            let mut local_parsed_starts = HashSet::new();
            let mut local_out = Vec::new();

            for mat in k8s_re.find_iter(chunk) {
                if local_out.len() >= 192 {
                    break;
                }
                carve_k8s_json_match(
                    chunk,
                    mat.start(),
                    mat.as_bytes(),
                    "kernel_page_residual",
                    None,
                    None,
                    &mut local_parsed_starts,
                    &mut local_seen,
                    &mut local_out,
                );
            }

            for mat in txt_re.find_iter(chunk) {
                if local_out.len() >= 96 {
                    break;
                }
                let matched = String::from_utf8_lossy(mat.as_bytes()).trim().to_string();
                if matched.starts_with("ExecStart=") {
                    let block = extract_printable_block(chunk, mat.start(), mat.end(), 512, 256);
                    if (block.contains("[Service]")
                        || block.contains("[Unit]")
                        || block.contains("WantedBy="))
                        && has_non_distro_exec_target(&matched)
                        && local_seen.insert(format!("systemd:{matched}"))
                    {
                        let desc = block
                            .lines()
                            .find(|l| l.starts_with("Description="))
                            .map(str::to_string);
                        local_out.push(CarvedForensicArtifact {
                            artifact_kind: "systemd_unit_residual".to_string(),
                            source: "kernel_page_residual".to_string(),
                            host_pid: None,
                            comm: None,
                            pod_uid: None,
                            pod_namespace: None,
                            pod_name: desc,
                            container_id: None,
                            container_name: Some("systemd".to_string()),
                            reason: Some(matched),
                            observed_utc: None,
                            summary: block
                                .lines()
                                .take(8)
                                .collect::<Vec<_>>()
                                .join(" | ")
                                .chars()
                                .take(360)
                                .collect(),
                            raw_json: None,
                        });
                    }
                } else if matched.starts_with("ssh-") || matched.starts_with("ecdsa-") {
                    let ctx = extract_printable_block(chunk, mat.start(), mat.end(), 96, 192);
                    if ctx.contains("authorized_keys") || ctx.contains("/.ssh/") {
                        let line = &chunk[mat.start()..chunk.len().min(mat.start() + 16384)];
                        let Some(space) = line.iter().position(|&b| b == b' ') else {
                            continue;
                        };
                        let key = &line[space + 1..];
                        let end = key
                            .iter()
                            .position(|b| !(b.is_ascii_alphanumeric() || b"+/=".contains(b)))
                            .unwrap_or(key.len());
                        let algo = std::str::from_utf8(&line[..space]).unwrap_or("");
                        let encoded = std::str::from_utf8(&key[..end]).unwrap_or("");
                        let fingerprint = ssh_public_key_fingerprint(algo, encoded);
                        let reason = fingerprint
                            .map(|fp| format!("openssh_public_key sha256={fp}"))
                            .unwrap_or_else(|| {
                                format!(
                                    "partial_openssh_public_key physical={:#x}",
                                    phys_start + mat.start() as u64
                                )
                            });
                        if local_seen.insert(reason.clone()) {
                            local_out.push(CarvedForensicArtifact {
                                artifact_kind: "ssh_authorized_key_residual".to_string(),
                                source: "kernel_page_residual".to_string(),
                                host_pid: None,
                                comm: None,
                                pod_uid: None,
                                pod_namespace: None,
                                pod_name: None,
                                container_id: None,
                                container_name: Some("authorized_keys".to_string()),
                                reason: Some(reason),
                                observed_utc: None,
                                summary: format!("{algo} {encoded}"),
                                raw_json: None,
                            });
                        }
                    }
                } else if matched.starts_with("/etc/cron.d/")
                    || (matched.contains(' ')
                        && (matched.contains("/usr/local/")
                            || matched.contains("/opt/")
                            || matched.contains("/tmp/")
                            || matched.contains("/var/tmp/")
                            || matched.contains("/root/")
                            || matched.contains("/home/")
                            || matched.contains("/dev/shm/")
                            || matched.contains("sh -c")
                            || matched.contains("curl ")
                            || matched.contains("wget ")))
                {
                    let clean = matched.trim();
                    if local_seen.insert(format!("cron:{clean}")) {
                        local_out.push(CarvedForensicArtifact {
                            artifact_kind: "cron_job_residual".to_string(),
                            source: "kernel_page_residual".to_string(),
                            host_pid: None,
                            comm: None,
                            pod_uid: None,
                            pod_namespace: None,
                            pod_name: None,
                            container_id: None,
                            container_name: Some("cron".to_string()),
                            reason: Some("cron_schedule_or_file".to_string()),
                            observed_utc: None,
                            summary: clean.chars().take(280).collect(),
                            raw_json: None,
                        });
                    }
                } else if matched.starts_with("FROM ")
                    || matched.starts_with("go build ")
                    || matched.starts_with("\"RepoTags\"")
                {
                    let block = extract_printable_block(chunk, mat.start(), mat.end(), 64, 256);
                    let valid_build = if matched.starts_with("go build ") {
                        block.contains("/tmp/")
                            || block.contains("/var/tmp/")
                            || block.contains(".go")
                    } else if matched.starts_with("FROM ") {
                        block.lines().count() >= 2
                            && (block.contains("RUN ")
                                || block.contains("COPY ")
                                || block.contains("CMD ")
                                || block.contains("ENTRYPOINT "))
                            && !block.contains("Usage: ")
                    } else {
                        true
                    };
                    if valid_build
                        && local_seen.insert(format!(
                            "build:{}",
                            matched.chars().take(120).collect::<String>()
                        ))
                    {
                        local_out.push(CarvedForensicArtifact {
                            artifact_kind: "host_build_residual".to_string(),
                            source: "kernel_page_residual".to_string(),
                            host_pid: None,
                            comm: None,
                            pod_uid: None,
                            pod_namespace: None,
                            pod_name: None,
                            container_id: None,
                            container_name: Some("image_build".to_string()),
                            reason: Some("build_residual".to_string()),
                            observed_utc: None,
                            summary: block
                                .lines()
                                .take(6)
                                .collect::<Vec<_>>()
                                .join(" | ")
                                .chars()
                                .take(320)
                                .collect(),
                            raw_json: None,
                        });
                    }
                }
            }
            local_out
        })
        .collect();

    let mut added = 0usize;
    for items in per_chunk {
        for item in items {
            if added >= 512 || out.len() >= 2048 {
                return;
            }
            let dedup = if item.artifact_kind == "ssh_authorized_key_residual" {
                item.reason.clone().unwrap_or_else(|| item.summary.clone())
            } else if let Some(raw) = &item.raw_json {
                format!(
                    "{}:{}",
                    item.artifact_kind,
                    hex::encode(Sha256::digest(raw.as_bytes()))
                )
            } else {
                format!(
                    "{}:{}:{}",
                    item.artifact_kind,
                    item.pod_name.as_deref().unwrap_or(""),
                    item.summary
                )
            };
            if seen_keys.insert(dedup) {
                added += 1;
                out.push(item);
            }
        }
    }
}

#[cfg(test)]
mod pod_tests {
    use super::*;

    #[test]
    fn v1_pod_list_items_preserve_type_and_controller_evidence_when_carved() {
        let raw = r#"{"apiVersion":"v1","kind":"PodList","items":[{"metadata":{"name":"worker-0","namespace":"prod","uid":"pod-a","ownerReferences":[{"apiVersion":"apps/v1","kind":"StatefulSet","name":"worker","uid":"worker-set","controller":true}]}}]}"#;
        let mut artifacts = Vec::new();
        carve_byte_buffer(
            raw.as_bytes(),
            "daemon_core",
            None,
            None,
            &mut HashSet::new(),
            &mut artifacts,
        );

        let pod = artifacts
            .iter()
            .find(|artifact| artifact.artifact_kind == "k8s_pod_json")
            .unwrap();
        let recovered: Value = serde_json::from_str(pod.raw_json.as_deref().unwrap()).unwrap();
        assert_eq!(recovered["apiVersion"], "v1");
        assert_eq!(recovered["kind"], "Pod");
        assert_eq!(recovered["metadata"]["uid"], "pod-a");
        assert_eq!(
            recovered["metadata"]["ownerReferences"][0]["uid"],
            "worker-set"
        );
        assert_eq!(
            recovered["metadata"]["ownerReferences"][0]["controller"],
            true
        );
    }
}

#[cfg(test)]
mod public_key_tests {
    use super::ssh_public_key_fingerprint;
    #[test]
    fn same_prefix_keys_and_incomplete_key_are_distinct() {
        let a="AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBGsX0fLhLEJH+Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT+NC4v4af5uO5+tKfA+eFivOM1drMV7Oy7ZAaDe/UfU=";
        let b="AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBHzyexiNA09+ilI4AwS1GsPAiWnid/IbNaYLSPxHZpl4B3dVENuO0EApPZrGn3Qw27p9reY86YIpngS3nSJ4c9E=";
        let algo = "ecdsa-sha2-nistp256";
        assert_eq!(&a[..48], &b[..48]);
        let one = ssh_public_key_fingerprint(algo, a).unwrap();
        let two = ssh_public_key_fingerprint(algo, b).unwrap();
        assert_ne!(one, two);
        assert!(ssh_public_key_fingerprint(algo, &a[..120]).is_none());
    }
}
