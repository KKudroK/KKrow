//! Post-start container drift classification and kernel page-cache ELF64 reconstruction.

use anyhow::Result;
use kkrow_core::elf_core::{
    inspect_elf_bytes, normalize_file_byte_ranges, subtract_file_byte_ranges,
    ElfByteClassification, ElfCore, FileByteRange, PodTarget,
};
use kkrow_kernel::dcache::{
    extract_overlay_snapshot_path, is_overlay_snapshot_dir, DcacheFileRecord,
};
use kkrow_kernel::processes::{is_kvaddr, KernelFdRecord, ProcessRecord};
use kkrow_kernel::KernelAnalysisReport;
use kkrow_runtime::{reconstruct_elf_image_with_coverage, TargetAnalysisResult};
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

use crate::blob_store::BlobWriter;
use crate::net::{normalize_container_id, normalize_pod_uid, parse_pod_path};

#[derive(Clone, Debug)]
struct ProcOwnerInfo {
    process_key: Option<String>,
    host_pid: i64,
    comm: String,
    pod_uid: Option<String>,
    container_id: Option<String>,
}

fn is_kubelet_or_cgroup_pseudo_dir(path: &str) -> bool {
    let p = path.trim();
    if p.starts_with("/kubepods.slice") || (p.contains("/kubepods") && p.ends_with(".slice")) {
        return true;
    }
    for marker in ["/var/lib/kubelet/pods/", "/kubelet/pods/"] {
        if let Some(rest) = p.strip_prefix(marker) {
            let trimmed = rest.trim_end_matches('/');
            if !trimmed.contains('/')
                || trimmed.ends_with("/volumeDevices")
                || trimmed.ends_with("/userns")
                || trimmed.ends_with("/._check_writable")
            {
                return true;
            }
        }
    }
    false
}

fn is_projected_k8s_secret_or_log(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.contains("kubernetes.io~projected")
        || lower.contains("kubernetes.io~secret")
        || lower.contains("kubernetes.io~configmap")
        || lower.contains("/var/log/pods/")
        || lower.contains("/var/log/containers/")
        || lower.contains("/..20")
        || (lower.contains("/serviceaccount/")
            && (lower.ends_with("/token")
                || lower.ends_with("/ca.crt")
                || lower.ends_with("/namespace")))
}

fn is_system_readonly_or_infra_path(path: &str) -> bool {
    let p = path.trim();
    if p.is_empty()
        || p.starts_with("pipe:[")
        || p.starts_with("socket:[")
        || p.starts_with("anon_inode:")
        || p.starts_with("/proc/")
        || p.starts_with("/sys/")
        || p.starts_with("/dev/null")
        || p.starts_with("/dev/ptmx")
        || p.starts_with("/dev/pts/")
        || p.starts_with("/dev/tty")
        || p.starts_with("/dev/zero")
        || p.starts_with("/dev/urandom")
        || p.starts_with("/dev/random")
    {
        return true;
    }
    p.starts_with("/usr/lib/")
        || p.starts_with("/usr/lib64/")
        || p.starts_with("/usr/share/")
        || p.starts_with("/lib/")
        || p.starts_with("/lib64/")
        || p.starts_with("/usr/bin/")
        || p.starts_with("/usr/sbin/")
        || p.starts_with("/bin/")
        || p.starts_with("/sbin/")
        || p.starts_with("/etc/ld.so")
        || p.starts_with("/etc/ssl/")
        || p.starts_with("/var/lib/containerd/")
        || p.starts_with("/var/lib/rancher/k3s/agent/containerd/")
        || p.starts_with("/var/lib/docker/overlay2/")
        || p.starts_with("/var/lib/containers/storage/overlay/")
        || p.starts_with("/run/containerd/")
        || p.starts_with("/var/lib/kubelet/plugins/")
        || p.starts_with("/var/lib/cni/")
        || p.starts_with("/run/systemd/")
        || p.starts_with("/var/lib/dpkg/")
        || p.starts_with("/var/lib/apt/")
        || p.starts_with("/tmp/runc-process")
        || p.starts_with("/tmp/kubelet")
        || p.starts_with("/tmp/.ICE-unix")
        || p.starts_with("/tmp/.X11-unix")
        || p.starts_with("/tmp/.XIM-unix")
        || p.starts_with("/tmp/.font-unix")
        || p.starts_with("/tmp/systemd-private-")
        || p.starts_with("/var/tmp/dnf-")
        || p.starts_with("/var/tmp/rpm-tmp.")
        || p.starts_with("/var/tmp/cloud-init")
        || p.starts_with("/usr/src/debug/")
        || p.starts_with("/memfd:dbus-broker-log")
        || p.starts_with("/memfd:systemd")
        || (p.starts_with("/tmp/cc")
            && (p.ends_with(".o")
                || p.ends_with(".s")
                || p.ends_with(".c")
                || p.ends_with(".le")
                || p.ends_with(".ld")
                || p.ends_with(".gch")))
}

fn is_encrypted_artifact_ext(lower: &str) -> bool {
    [
        ".enc",
        ".locked",
        ".crypt",
        ".encrypted",
        ".ransom",
        ".gpg",
        ".age",
        ".bak",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

pub(super) fn service_file_name(path: &str) -> Option<&str> {
    let name = [
        "/etc/systemd/system/",
        "/run/systemd/system/",
        "/usr/lib/systemd/system/",
        "/lib/systemd/system/",
    ]
    .iter()
    .find_map(|prefix| path.strip_prefix(prefix))?;
    (!name.contains('/') && name.len() > ".service".len() && name.ends_with(".service"))
        .then_some(name)
}

fn is_host_persistence_config_path(path: &str) -> bool {
    let p = path.trim();
    if p.ends_with("/.ssh/authorized_keys") {
        return true;
    }
    if service_file_name(p).is_some() {
        return true;
    }
    if p == "/etc/crontab" {
        return true;
    }
    if let Some(rest) = p.strip_prefix("/etc/cron.d/") {
        return !rest.is_empty() && !rest.starts_with('.') && !rest.contains('/');
    }
    p.starts_with("/var/spool/cron/crontabs/")
}

fn image_document_path(path: &str) -> bool {
    path.ends_with("/index.json") || crate::image_identity::blob_hash(path).is_some()
}

fn temporary_artifact_kind(path: &str) -> Option<&'static str> {
    let p = path.trim();
    let lower = p.to_ascii_lowercase();
    if !(lower.starts_with("/tmp/") || lower.starts_with("/var/tmp/")) {
        return None;
    }
    if lower.starts_with("/tmp/go-build")
        || lower.starts_with("/tmp/runc-process")
        || lower.starts_with("/tmp/kubelet")
        || lower.starts_with("/tmp/systemd-private-")
    {
        return None;
    }
    let base = lower.rsplit('/').next().unwrap_or("");
    if matches!(base, "dockerfile" | "containerfile")
        || base == "go.mod"
        || base == "go.sum"
        || base == "build.sh"
        || base.ends_with(".go")
    {
        Some("host_build_artifact")
    } else if base.ends_with(".tar") || base.ends_with(".tar.gz") || base.ends_with(".tgz") {
        Some("temporary_archive")
    } else {
        None
    }
}

const TMPFS_MAGIC: u64 = 0x0102_1994;
const OVERLAYFS_MAGIC: u64 = 0x794c_7630;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ArtifactBacking {
    Other,
    UnconfirmedSnapshot,
    OverlayUpper,
    Tmpfs,
    ExecutableVolume,
}

fn at_or_below(path: &str, root: &str) -> bool {
    path.strip_prefix(root)
        .is_some_and(|rel| rel.is_empty() || rel.starts_with('/'))
}

fn runtime_mountpoint(path: &str) -> bool {
    matches!(
        path,
        "/etc/hosts" | "/etc/resolv.conf" | "/etc/hostname" | "/etc/mtab" | "/dev/termination-log"
    )
}

fn runtime_storage(path: &str) -> bool {
    [
        "/var/lib/containerd",
        "/var/lib/rancher/k3s/agent/containerd",
        "/var/lib/docker/overlay2",
        "/var/lib/containers/storage/overlay",
        "/run/containerd",
        "/run/k3s/containerd",
        "/var/lib/kubelet/plugins",
    ]
    .iter()
    .any(|root| at_or_below(path, root))
}

fn volume_source(path: &str) -> bool {
    path.starts_with('/')
        && path != "/"
        && !runtime_mountpoint(path)
        && !runtime_storage(path)
        && !["/proc", "/sys", "/dev"]
            .iter()
            .any(|root| at_or_below(path, root))
}

fn on_pod_volume(path: &str, namespace_roots: &[&str], process: Option<&ProcessRecord>) -> bool {
    if !volume_source(path) || is_projected_k8s_secret_or_log(path) {
        return false;
    }
    path.starts_with("/var/lib/kubelet/pods/")
        || namespace_roots.iter().any(|root| at_or_below(path, root))
        || process.is_some_and(|p| {
            p.host_mounts.iter().any(|m| {
                volume_source(&m.source_path)
                    && volume_source(&m.mountpoint)
                    && at_or_below(path, m.source_path.trim_end_matches('/'))
            })
        })
}

fn physical_snapshot(file: &DcacheFileRecord) -> Option<(&str, &str)> {
    (file.fs_type != "overlay")
        .then(|| extract_overlay_snapshot_path(&file.path))
        .flatten()
}

fn is_cache_or_wal(lower: &str) -> bool {
    lower.ends_with(".log")
        || lower.contains("/.cache/")
        || lower.ends_with("-wal")
        || lower.ends_with("-shm")
        || lower.contains("sqlite")
}

fn classify_drift_candidate(
    path: &str,
    unlinked: i64,
    is_exec_anomaly: bool,
    has_pod: bool,
    backing: ArtifactBacking,
    size_bytes: Option<i64>,
) -> Option<&'static str> {
    use ArtifactBacking::*;
    let p = path.trim();
    let name = p.strip_prefix('/').unwrap_or(p);
    if name.starts_with("memfd:dbus-broker-log") || name.starts_with("memfd:systemd") {
        return None;
    }
    if name.starts_with("memfd:") || p.contains("/memfd:") {
        return Some("memfd_fileless");
    }
    if is_exec_anomaly {
        return Some("modified_exec_vma");
    }
    if backing == UnconfirmedSnapshot && unlinked == 0 {
        return None;
    }
    if is_host_persistence_config_path(p) {
        return Some("host_persistence_config");
    }
    if let Some(kind) = temporary_artifact_kind(p) {
        return Some(kind);
    }
    if is_projected_k8s_secret_or_log(p) || is_kubelet_or_cgroup_pseudo_dir(p) {
        return None;
    }
    let lower = p.to_ascii_lowercase();
    if unlinked != 0 {
        if is_system_readonly_or_infra_path(p) {
            return has_pod.then_some("unlinked_artifact");
        }
        // Keep the legacy scope of host deletions. These path filters apply only
        // after the kernel has already reported an unlinked inode.
        let host_candidate = [
            "/tmp/",
            "/var/tmp/",
            "/dev/shm/",
            "/data/",
            "/mnt/",
            "/srv/",
            "/opt/",
            "/home/",
        ]
        .iter()
        .any(|prefix| lower.starts_with(prefix))
            || is_encrypted_artifact_ext(&lower)
            || lower.ends_with(".bin")
            || (p.strip_prefix('/').is_some_and(|name| !name.contains('/'))
                && [".txt", ".sh", ".py", ".json", ".elf"]
                    .iter()
                    .any(|ext| lower.ends_with(ext)));
        return ((has_pod || backing == OverlayUpper || host_candidate)
            && !is_cache_or_wal(&lower))
        .then_some("unlinked_artifact");
    }
    let device = if backing == OverlayUpper {
        matches!(
            p,
            "/dev/null"
                | "/dev/zero"
                | "/dev/full"
                | "/dev/random"
                | "/dev/urandom"
                | "/dev/ptmx"
                | "/dev/tty"
        ) || at_or_below(p, "/dev/pts")
    } else {
        at_or_below(p, "/dev") && !p.starts_with("/dev/shm/")
    };
    if !p.starts_with('/')
        || p == "/"
        || at_or_below(p, "/proc")
        || at_or_below(p, "/sys")
        || device
        || runtime_storage(p)
    {
        return None;
    }
    if has_pod && is_encrypted_artifact_ext(&lower) {
        return Some("encrypted_artifact");
    }
    if is_cache_or_wal(&lower) {
        return None;
    }
    match backing {
        OverlayUpper if !(size_bytes == Some(0) && runtime_mountpoint(p)) => {
            Some("overlay_upper_artifact")
        }
        Tmpfs
            if has_pod
                && !matches!(p.rsplit('/').next(), Some("token" | "ca.crt" | "namespace")) =>
        {
            Some("tmpfs_artifact")
        }
        ExecutableVolume if has_pod => Some("volume_artifact"),
        _ => None,
    }
}

/// Some kernels keep the real open file in the overlay file's private_data.
/// A matching backing_file.user_path (both mount and dentry) ties it to this
/// exact FD even when the isolation scan has no host alias for its mount.
fn overlay_fd_backing_inode(
    kernel: &kkrow_core::linux::LinuxKernel,
    fd: &KernelFdRecord,
) -> Option<String> {
    let file = crate::blob_store::parse_hex_addr(&fd.file_address).filter(|a| is_kvaddr(*a))?;
    let field = |addr: u64, ty, name| addr.checked_add(kernel.isf.field_offset(ty, name)?);
    let ptr = |addr| kernel.layer.read_u64(addr).ok().filter(|a| is_kvaddr(*a));
    let backing = ptr(field(file, "file", "private_data")?)?;
    backing.checked_add(kernel.isf.type_size("backing_file")?)?;
    let (user_path, basis) = kkrow_kernel::file_path::mapped_path_address(kernel, backing).ok()?;
    if basis != "backing_file.user_path" {
        return None;
    }
    let fd_path = field(file, "file", "f_path")?;
    for name in ["mnt", "dentry"] {
        if ptr(field(user_path, "path", name)?)? != ptr(field(fd_path, "path", name)?)? {
            return None;
        }
    }
    let inode = ptr(field(backing, "file", "f_inode")?)?;
    Some(format!("{inode:#x}"))
}

struct UpperMount<'a> {
    root: &'a str,
    mountpoint: &'a str,
    namespace: u64,
    owner: Option<&'a ProcOwnerInfo>,
}

fn printable_preview_from_bytes(bytes: &[u8], max_chars: usize) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    if let Ok(s) = std::str::from_utf8(bytes) {
        let trimmed = s.trim_matches('\0').trim();
        if !trimmed.is_empty() && trimmed.chars().any(|c| c.is_ascii_alphanumeric()) {
            return Some(trimmed.chars().take(max_chars).collect());
        }
    }
    let mut runs: Vec<String> = Vec::new();
    let mut cur = String::new();
    for &b in &bytes[..bytes.len().min(4096)] {
        if (0x20..=0x7e).contains(&b) {
            cur.push(b as char);
        } else {
            if cur.len() >= 4 {
                runs.push(std::mem::take(&mut cur));
                if runs.iter().map(|r| r.len() + 3).sum::<usize>() >= max_chars {
                    break;
                }
            }
            cur.clear();
        }
    }
    if cur.len() >= 4 {
        runs.push(cur);
    }
    if runs.is_empty() {
        None
    } else {
        Some(runs.join(" | ").chars().take(max_chars).collect())
    }
}

#[derive(Default)]
struct HybridAssembly {
    bytes: Option<Vec<u8>>,
    expected_bytes: u64,
    page_cache_ranges: Vec<FileByteRange>,
    core_vma_ranges: Vec<FileByteRange>,
    cow_writable_excluded_ranges: Vec<FileByteRange>,
    covered_ranges: Vec<FileByteRange>,
    missing_ranges: Vec<FileByteRange>,
}

fn sum_file_ranges(ranges: &[FileByteRange]) -> u64 {
    ranges.iter().map(|r| r.end.saturating_sub(r.start)).sum()
}

#[allow(clippy::too_many_arguments)]
fn assemble_hybrid_drift_bytes(
    kernel_report: &KernelAnalysisReport,
    pod_targets: &[PodTarget],
    core_cache: &mut HashMap<usize, Option<std::sync::Arc<ElfCore>>>,
    drift_kind: &str,
    path: &str,
    host_pid: Option<i64>,
    container_id: Option<&str>,
    pod_uid: Option<&str>,
    dcache_rec: Option<&DcacheFileRecord>,
    fallback_size: Option<i64>,
) -> HybridAssembly {
    const MAX_ELF_BYTES: u64 = 32 * 1024 * 1024;
    let dcache_size = dcache_rec
        .and_then(|d| u64::try_from(d.size_bytes).ok())
        .filter(|&s| s > 0);
    let fb_size = fallback_size
        .and_then(|s| u64::try_from(s).ok())
        .filter(|&s| s > 0);

    let mut expected_bytes = dcache_size.or(fb_size).unwrap_or(0);
    let mut buf: Vec<u8> = Vec::new();
    let mut pc_ranges_raw: Vec<FileByteRange> = Vec::new();

    if let Some(dc) = dcache_rec {
        if !dc.extents.is_empty() && dc.size_bytes > 0 && (dc.size_bytes as u64) <= MAX_ELF_BYTES {
            expected_bytes = dc.size_bytes as u64;
            buf = vec![0u8; expected_bytes as usize];
            for ext in &dc.extents {
                if ext.file_offset >= expected_bytes || ext.length == 0 {
                    continue;
                }
                let rlen = ext.length.min(expected_bytes - ext.file_offset);
                if let Ok(chunk) = kernel_report
                    .kernel
                    .case
                    .read_physical(ext.phys_addr, rlen as usize)
                {
                    let start = ext.file_offset as usize;
                    let end = start.saturating_add(chunk.len()).min(buf.len());
                    let copy_len = end.saturating_sub(start);
                    if copy_len > 0 {
                        buf[start..end].copy_from_slice(&chunk[..copy_len]);
                        pc_ranges_raw.push(FileByteRange {
                            start: ext.file_offset,
                            end: ext.file_offset + copy_len as u64,
                        });
                    }
                }
            }
        }
    }

    let page_cache_ranges = normalize_file_byte_ranges(&pc_ranges_raw);
    let mut core_vma_raw: Vec<FileByteRange> = Vec::new();
    let mut cow_writable_raw: Vec<FileByteRange> = Vec::new();

    let vma_eligible = !pod_targets.is_empty()
        && (expected_bytes == 0 || expected_bytes <= MAX_ELF_BYTES)
        && (drift_kind == "memfd_fileless"
            || drift_kind == "modified_exec_vma"
            || (drift_kind == "overlay_upper_artifact"
                && expected_bytes > 0
                && !page_cache_ranges.is_empty())
            || drift_kind == "unlinked_artifact"
            || path.starts_with("memfd:")
            || path.contains("/memfd:"));

    if vma_eligible {
        let mut candidate_indices: Vec<usize> = Vec::new();
        let mut seen_idx: HashSet<usize> = HashSet::new();
        for (idx, t) in pod_targets.iter().enumerate() {
            if host_pid.is_some_and(|p| p == t.host_pid) && seen_idx.insert(idx) {
                candidate_indices.push(idx);
            }
        }
        if let Some(cid) = container_id {
            for (idx, t) in pod_targets.iter().enumerate() {
                if normalize_container_id(t.container_id.as_deref()).as_deref() == Some(cid)
                    && seen_idx.insert(idx)
                {
                    candidate_indices.push(idx);
                }
            }
        }
        if let Some(uid) = pod_uid.filter(|_| drift_kind != "overlay_upper_artifact") {
            for (idx, t) in pod_targets.iter().enumerate() {
                if normalize_pod_uid(t.pod_uid.as_deref()).as_deref() == Some(uid)
                    && seen_idx.insert(idx)
                {
                    candidate_indices.push(idx);
                }
            }
        }

        for idx in candidate_indices {
            let core_opt = core_cache.entry(idx).or_insert_with(|| {
                let t = &pod_targets[idx];
                ElfCore::open_with_mappings(&t.core_path, &t.manifest_mappings)
                    .ok()
                    .map(std::sync::Arc::new)
            });
            let Some(core) = core_opt.as_ref() else {
                continue;
            };
            let extracted = core.extract_file_backed_vma_bytes(
                path,
                (expected_bytes > 0).then_some(expected_bytes),
            );
            if extracted.total_mapped_bytes == 0 && extracted.chunks.is_empty() {
                continue;
            }
            if expected_bytes == 0 {
                let max_cov_end = extracted
                    .covered_ranges
                    .iter()
                    .chain(extracted.cow_writable_excluded_ranges.iter())
                    .map(|r| r.end)
                    .max()
                    .unwrap_or(0);
                expected_bytes = max_cov_end
                    .max(extracted.total_mapped_bytes)
                    .min(MAX_ELF_BYTES);
            }
            if expected_bytes > 0 && expected_bytes <= MAX_ELF_BYTES {
                if buf.is_empty() {
                    buf = vec![0u8; expected_bytes as usize];
                } else if (buf.len() as u64) < expected_bytes {
                    buf.resize(expected_bytes as usize, 0);
                }
            }
            let buf_limit = buf.len() as u64;
            for (chunk_off, chunk_data) in extracted.chunks {
                let chunk_end = chunk_off
                    .saturating_add(chunk_data.len() as u64)
                    .min(buf_limit);
                if chunk_end <= chunk_off {
                    continue;
                }
                let gaps = subtract_file_byte_ranges(
                    &[FileByteRange {
                        start: chunk_off,
                        end: chunk_end,
                    }],
                    &page_cache_ranges,
                );
                let _ = &pod_targets[idx];
                for g in gaps {
                    let s_off = (g.start - chunk_off) as usize;
                    let len = (g.end - g.start) as usize;
                    buf[g.start as usize..g.end as usize]
                        .copy_from_slice(&chunk_data[s_off..s_off + len]);
                    core_vma_raw.push(g);
                }
            }
            cow_writable_raw.extend(extracted.cow_writable_excluded_ranges);
            break;
        }
    }

    let core_vma_ranges = normalize_file_byte_ranges(&core_vma_raw);
    let mut combined = page_cache_ranges.clone();
    combined.extend(core_vma_ranges.iter().copied());
    let covered_ranges = normalize_file_byte_ranges(&combined);
    let cow_writable_excluded_ranges = subtract_file_byte_ranges(
        &normalize_file_byte_ranges(&cow_writable_raw),
        &page_cache_ranges,
    );
    let missing_ranges = if expected_bytes > 0 {
        subtract_file_byte_ranges(
            &[FileByteRange {
                start: 0,
                end: expected_bytes,
            }],
            &covered_ranges,
        )
    } else {
        Vec::new()
    };
    let bytes = if !covered_ranges.is_empty() && !buf.is_empty() {
        Some(buf)
    } else {
        None
    };

    HybridAssembly {
        bytes,
        expected_bytes,
        page_cache_ranges,
        core_vma_ranges,
        cow_writable_excluded_ranges,
        covered_ranges,
        missing_ranges,
    }
}

fn prefer_dcache(existing: &DcacheFileRecord, cand: &DcacheFileRecord) -> bool {
    (
        !cand.extents.is_empty(),
        cand.cached_bytes,
        cand.extents.len(),
    ) > (
        !existing.extents.is_empty(),
        existing.cached_bytes,
        existing.extents.len(),
    )
}

// Preserve the recovery lookup for older kinds. A bare path is never used to
// establish the filesystem, layer, or pod of a new container artifact.
fn recovery_dcache<'a>(
    observed: Option<&'a DcacheFileRecord>,
    by_path: &HashMap<String, &'a DcacheFileRecord>,
    path: &str,
    kind: &str,
) -> Option<&'a DcacheFileRecord> {
    observed.or_else(|| match kind {
        "memfd_fileless"
        | "modified_exec_vma"
        | "unlinked_artifact"
        | "host_persistence_config"
        | "host_build_artifact"
        | "temporary_archive" => by_path.get(path).copied(),
        _ => None,
    })
}

fn upgrade_dcache_rec<'a>(
    rec: Option<&'a DcacheFileRecord>,
    by_inode_size: &HashMap<(String, i64), &'a DcacheFileRecord>,
) -> Option<&'a DcacheFileRecord> {
    let dc = rec?;
    if !dc.extents.is_empty() {
        return Some(dc);
    }
    if !dc.inode_address.is_empty() && dc.size_bytes > 0 {
        if let Some(&better) = by_inode_size.get(&(dc.inode_address.clone(), dc.size_bytes)) {
            return Some(better);
        }
    }
    Some(dc)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn populate_container_drift_v13(
    db: &Connection,
    blobs: &mut BlobWriter,
    node_id: &str,
    kernel_report: &KernelAnalysisReport,
    pod_targets: &[PodTarget],
    runtime_results: &[TargetAnalysisResult],
) -> Result<()> {
    let mut pod_meta_by_uid: HashMap<String, (Option<String>, Option<String>)> = HashMap::new();
    {
        let mut s =
            db.prepare("SELECT pod_uid, pod_name, pod_namespace FROM pods WHERE node_id = ?1")?;
        let mut rows = s.query([node_id])?;
        while let Some(r) = rows.next()? {
            if let Some(uid) = normalize_pod_uid(Some(&r.get::<_, String>(0)?)) {
                pod_meta_by_uid.insert(uid, (r.get(1)?, r.get(2)?));
            }
        }
    }

    let mut proc_by_pid: HashMap<i64, ProcOwnerInfo> = HashMap::new();
    let mut proc_by_pkey: HashMap<String, ProcOwnerInfo> = HashMap::new();
    let mut proc_by_target: HashMap<String, ProcOwnerInfo> = HashMap::new();
    {
        let mut s = db.prepare(
            "SELECT process_key, target_id, host_pid, comm, pod_uid, container_id
             FROM processes WHERE node_id = ?1",
        )?;
        let mut rows = s.query([node_id])?;
        while let Some(r) = rows.next()? {
            let pkey: String = r.get(0)?;
            let target_id: Option<String> = r.get(1)?;
            let info = ProcOwnerInfo {
                process_key: Some(pkey.clone()),
                host_pid: r.get(2)?,
                comm: r.get(3)?,
                pod_uid: normalize_pod_uid(r.get::<_, Option<String>>(4)?.as_deref()),
                container_id: normalize_container_id(r.get::<_, Option<String>>(5)?.as_deref()),
            };
            proc_by_pid
                .entry(info.host_pid)
                .or_insert_with(|| info.clone());
            proc_by_pkey.insert(pkey, info.clone());
            if let Some(tid) = target_id {
                proc_by_target.insert(tid, info);
            }
        }
    }

    let mut dcache_by_inode: HashMap<String, &DcacheFileRecord> = HashMap::new();
    let mut dcache_by_path: HashMap<String, &DcacheFileRecord> = HashMap::new();
    let mut dcache_extents_by_inode_size: HashMap<(String, i64), &DcacheFileRecord> =
        HashMap::new();
    for f in &kernel_report.dcache_files {
        dcache_by_inode
            .entry(f.inode_address.clone())
            .and_modify(|cur| {
                if prefer_dcache(cur, f) {
                    *cur = f;
                }
            })
            .or_insert(f);
        dcache_by_path
            .entry(f.path.clone())
            .and_modify(|cur| {
                if prefer_dcache(cur, f) {
                    *cur = f;
                }
            })
            .or_insert(f);
        if !f.extents.is_empty() && !f.inode_address.is_empty() && f.size_bytes > 0 {
            dcache_extents_by_inode_size
                .entry((f.inode_address.clone(), f.size_bytes))
                .and_modify(|cur| {
                    if prefer_dcache(cur, f) {
                        *cur = f;
                    }
                })
                .or_insert(f);
        }
    }

    // Track inode/path -> process owner hints from open FDs, VMAs, and process executables
    // An unscoped path shared by multiple processes cannot identify a single owner.
    let mut owners_by_path: HashMap<String, Vec<ProcOwnerInfo>> = HashMap::new();
    let mut owner_by_inode: HashMap<String, Option<ProcOwnerInfo>> = HashMap::new();
    let mut record_inode_owner = |inode: &str, info: &ProcOwnerInfo| {
        owner_by_inode
            .entry(inode.to_owned())
            .and_modify(|prior| {
                if prior
                    .as_ref()
                    .is_some_and(|p| p.host_pid != info.host_pid || p.pod_uid != info.pod_uid)
                {
                    *prior = None;
                }
            })
            .or_insert_with(|| Some(info.clone()));
    };
    let mut insert_owner_path = |p: &str, info: &ProcOwnerInfo| {
        if p.is_empty() {
            return;
        }
        for cand in std::iter::once(p).chain(p.strip_suffix(" (deleted)")) {
            let vec = owners_by_path.entry(cand.to_string()).or_default();
            if !vec.iter().any(|existing| {
                existing.pod_uid == info.pod_uid && existing.host_pid == info.host_pid
            }) {
                vec.push(info.clone());
            }
        }
    };
    fn lookup_owner_by_path<'a>(
        owners_by_path: &'a HashMap<String, Vec<ProcOwnerInfo>>,
        p: &str,
    ) -> Option<&'a ProcOwnerInfo> {
        let list = owners_by_path.get(p)?;
        (list.len() == 1).then(|| &list[0])
    }
    for fd in &kernel_report.fds {
        if let Some(info) = proc_by_pkey
            .get(&fd.process_key)
            .or_else(|| proc_by_pid.get(&fd.host_pid))
        {
            insert_owner_path(&fd.path, info);
            if let Some(ref ino) = fd.inode_address {
                record_inode_owner(ino, info);
            }
        }
    }
    for vma in &kernel_report.vmas {
        if let Some(info) = proc_by_pkey
            .get(&vma.process_key)
            .or_else(|| proc_by_pid.get(&vma.host_pid))
        {
            insert_owner_path(&vma.file_path, info);
            if let Some(ref ino) = vma.inode_address {
                record_inode_owner(ino, info);
            }
        }
    }
    for kp in &kernel_report.processes {
        if let Some(info) = proc_by_pkey
            .get(&kp.process_key)
            .or_else(|| proc_by_pid.get(&kp.host_pid))
        {
            if let Some(ref exe) = kp.exe_path {
                insert_owner_path(exe, info);
            }
            if let Some(ref ino) = kp.exe_inode_addr {
                record_inode_owner(ino, info);
            }
        }
    }
    for rt in runtime_results {
        let Some(info) = proc_by_target.get(rt.target_id.as_str()) else {
            continue;
        };
        for rec in &rt.records {
            let p_opt = match rec.kind.as_str() {
                "go_object" => {
                    let tname = rec
                        .payload
                        .get("type_name")
                        .or_else(|| rec.payload.get("type"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if tname.ends_with("os.file") || tname.ends_with("os.File") {
                        rec.payload
                            .pointer("/fields/name")
                            .or_else(|| rec.payload.pointer("/fields/file/fields/name"))
                            .or_else(|| rec.payload.pointer("/fields/file/name"))
                            .or_else(|| rec.payload.pointer("/value/name"))
                            .or_else(|| rec.payload.pointer("/value/file/name"))
                            .and_then(Value::as_str)
                    } else {
                        None
                    }
                }
                "c_stdio_file" => rec
                    .payload
                    .get("path")
                    .or_else(|| rec.payload.get("filename"))
                    .and_then(Value::as_str),
                "rust_process_child" => rec.payload.get("program").and_then(Value::as_str),
                _ => None,
            };
            if let Some(p) = p_opt {
                let p = p.trim();
                if p.starts_with('/') && !is_system_readonly_or_infra_path(p) {
                    insert_owner_path(p, info);
                }
            }
        }
    }

    // Build OverlayFS upperdir snapshot -> container mountpoint + Pod owner map from isolation.mounts,
    // plus unambiguous workload host_mount sources (e.g., `/var/log` mounted into an encryption pod).
    let mut mnt_ns_to_owner: HashMap<u64, ProcOwnerInfo> = HashMap::new();
    let mut namespace_by_key = HashMap::new();
    let mut namespace_by_inum = HashMap::new();
    let host_mnt_ns = kernel_report
        .isolation
        .host
        .namespaces
        .get("mount")
        .and_then(|o| o.value.as_ref())
        .map(|n| n.address);
    for t in &kernel_report.isolation.tasks {
        let Some(puid) = normalize_pod_uid(t.pod_uid.as_deref()) else {
            continue;
        };
        let Some(ns) = t.namespaces.get("mount").and_then(|o| o.value.as_ref()) else {
            continue;
        };
        let ns_addr = ns.address;
        if Some(ns_addr) == host_mnt_ns || t.scope != kernel_report.isolation.scope {
            continue;
        }
        namespace_by_key.insert(t.process_key.as_str(), ns_addr);
        if let Some(inum) = ns.inum {
            namespace_by_inum.insert(inum, ns_addr);
        }
        let info = proc_by_pkey
            .get(&t.process_key)
            .cloned()
            .or_else(|| proc_by_pid.get(&t.host_tgid).cloned())
            .unwrap_or(ProcOwnerInfo {
                process_key: Some(t.process_key.clone()),
                host_pid: t.host_tgid,
                comm: t.comm.clone(),
                pod_uid: Some(puid),
                container_id: normalize_container_id(t.container_id.as_deref()),
            });
        mnt_ns_to_owner.entry(ns_addr).or_insert(info);
    }
    let process_records: HashMap<_, _> = kernel_report
        .processes
        .iter()
        .map(|p| (p.process_key.as_str(), p))
        .collect();
    let namespace = |key: &str| {
        namespace_by_key.get(key).copied().or_else(|| {
            let inum = u64::try_from(process_records.get(key)?.mntns_inum?).ok()?;
            namespace_by_inum.get(&inum).copied()
        })
    };
    let mut overlay_upper_maps = Vec::new();
    let mut mountpoints: HashMap<u64, Vec<&str>> = HashMap::new();
    let mut volume_roots: HashMap<u64, Vec<&str>> = HashMap::new();
    for mnt in &kernel_report.isolation.mounts {
        if Some(mnt.namespace_address) == host_mnt_ns || mnt.scope != kernel_report.isolation.scope
        {
            continue;
        }
        let Some(cpath) = mnt.container_path.value.as_deref() else {
            continue;
        };
        let cpath = cpath.trim_end_matches('/');
        mountpoints
            .entry(mnt.namespace_address)
            .or_default()
            .push(cpath);
        for hp in &mnt.host_paths {
            let root = hp.trim_end_matches('/');
            if is_overlay_snapshot_dir(root) && kernel_report.overlay_upper_dirs.contains(root) {
                overlay_upper_maps.push(UpperMount {
                    root,
                    mountpoint: cpath,
                    namespace: mnt.namespace_address,
                    owner: mnt_ns_to_owner.get(&mnt.namespace_address),
                });
            } else if volume_source(root) && volume_source(cpath) {
                volume_roots
                    .entry(mnt.namespace_address)
                    .or_default()
                    .push(root);
            }
        }
    }
    // Resolve only the longest applicable mount in this namespace. A sibling
    // container in the same pod may have the very same path in a different upperdir.
    let upper_for_path = |key: &str, path: &str, owner: Option<&ProcOwnerInfo>| {
        let owner = owner.filter(|o| o.pod_uid.is_some())?;
        let ns = namespace(key);
        let mounts = overlay_upper_maps
            .iter()
            .filter(|m| {
                if let Some(ns) = ns {
                    m.namespace == ns
                } else {
                    m.owner.is_some_and(|o| {
                        o.pod_uid == owner.pod_uid
                            && owner.container_id.is_some()
                            && o.container_id == owner.container_id
                    })
                }
            })
            .filter(|m| at_or_below(path, m.mountpoint));
        let longest = mounts.clone().map(|m| m.mountpoint.len()).max()?;
        let mut matches = mounts.filter(|m| m.mountpoint.len() == longest);
        let m = matches.next()?;
        if matches.any(|other| other.root != m.root)
            || mountpoints.get(&m.namespace).is_some_and(|points| {
                points
                    .iter()
                    .any(|sub| sub.len() > longest && at_or_below(path, sub))
            })
        {
            return None;
        }
        let rel = path.strip_prefix(m.mountpoint)?;
        dcache_by_path.get(&format!("{}{rel}", m.root)).copied()
    };

    let mut host_mount_src_owners: HashMap<String, Vec<ProcOwnerInfo>> = HashMap::new();
    let mut record_mount_owner = |root: &str, info: &ProcOwnerInfo| {
        if info.pod_uid.is_none()
            || !volume_source(root)
            || at_or_below(root, "/var/log/pods")
            || is_projected_k8s_secret_or_log(root)
        {
            return;
        }
        let owners = host_mount_src_owners
            .entry(root.trim_end_matches('/').to_owned())
            .or_default();
        if !owners.iter().any(|o| o.pod_uid == info.pod_uid) {
            owners.push(info.clone());
        }
    };
    for (ns, roots) in &volume_roots {
        if let Some(owner) = mnt_ns_to_owner.get(ns) {
            for root in roots {
                record_mount_owner(root, owner);
            }
        }
    }
    for kp in &kernel_report.processes {
        if let Some(info) = proc_by_pkey.get(&kp.process_key) {
            for hm in &kp.host_mounts {
                if volume_source(&hm.mountpoint) {
                    record_mount_owner(&hm.source_path, info);
                }
            }
        }
    }

    let mounted_owner = |path: &str| {
        host_mount_src_owners
            .iter()
            .filter(|(src, _)| at_or_below(path, src))
            .max_by_key(|(src, _)| src.len())
            .and_then(|(_, owners)| (owners.len() == 1).then(|| &owners[0]))
    };
    let dcache_scanned = kernel_report.dcache_scanned();
    let snapshot_backing = |root: &str| {
        if kernel_report.overlay_upper_dirs.contains(root) {
            ArtifactBacking::OverlayUpper
        } else {
            ArtifactBacking::UnconfirmedSnapshot
        }
    };
    let mut observed_upper_owners: HashMap<&str, &ProcOwnerInfo> = HashMap::new();
    let mut seen: HashSet<(String, String, String)> = HashSet::new();
    let mut drift_idx = 0usize;
    let mut recovered_go_mod_by_pid_path: HashMap<(Option<i64>, String), String> = HashMap::new();
    let mut core_cache: HashMap<usize, Option<std::sync::Arc<ElfCore>>> = HashMap::new();

    let mut stmt_drift = db.prepare(
        "INSERT OR REPLACE INTO drift_files(
            drift_id, node_id, pod_uid, pod_name, pod_namespace, process_key, host_pid,
            drift_kind, backing_source, file_id, path, fs_type, size_bytes, recovered_bytes,
            unlinked, sha256, content_sha256, decrypted_sha256, decrypt_basis,
            preview_text, basis_json
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7,
            ?8, ?9, ?10, ?11, ?12, ?13, ?14,
            ?15, ?16, ?17, NULL, NULL,
            ?18, ?19
         )",
    )?;

    let mut persist_drift = |drift_kind: &str,
                             backing_source: &str,
                             path: &str,
                             file_id: Option<&str>,
                             inode_address: Option<&str>,
                             unlinked: i64,
                             owner: Option<&ProcOwnerInfo>,
                             dcache_rec: Option<&DcacheFileRecord>,
                             fallback_size: Option<i64>,
                             fallback_preview: Option<String>,
                             mut extra_basis: Value|
     -> Result<()> {
        let path_pod = parse_pod_path(path);
        let pod_uid = owner
            .and_then(|o| o.pod_uid.clone())
            .or_else(|| path_pod.as_ref().and_then(|p| p.pod_uid.clone()));
        let host_pid = owner.map(|o| o.host_pid);
        let process_key = owner.and_then(|o| o.process_key.clone());
        let container_id = owner.and_then(|o| o.container_id.clone());
        let comm = owner.map(|o| o.comm.clone());

        let assembled = assemble_hybrid_drift_bytes(
            kernel_report,
            pod_targets,
            &mut core_cache,
            drift_kind,
            path,
            host_pid,
            container_id.as_deref(),
            pod_uid.as_deref(),
            dcache_rec,
            fallback_size,
        );
        let page_cache_bytes = sum_file_ranges(&assembled.page_cache_ranges);
        let core_vma_bytes = sum_file_ranges(&assembled.core_vma_ranges);
        let recovered_total = sum_file_ranges(&assembled.covered_ranges);
        let missing_bytes = sum_file_ranges(&assembled.missing_ranges);

        let mut drift_kind = drift_kind;
        if backing_source == "kernel_dcache"
            && image_document_path(path)
            && assembled.expected_bytes > 0
            && recovered_total == assembled.expected_bytes
            && page_cache_bytes == recovered_total
            && missing_bytes == 0
        {
            if let Some(bytes) = assembled.bytes.as_deref() {
                if let Some(document) = crate::image_identity::document(path, bytes) {
                    extra_basis["image_document"] = document;
                    drift_kind = "oci_image_document";
                }
            }
        }
        if drift_kind == "oci_document_candidate" {
            return Ok(());
        }

        // Suppress unattributed host/upper ghosts that yielded no recoverable bytes
        if pod_uid.is_none()
            && drift_kind != "memfd_fileless"
            && drift_kind != "modified_exec_vma"
            && drift_kind != "host_persistence_config"
            && drift_kind != "host_build_artifact"
            && drift_kind != "temporary_archive"
            && assembled.bytes.is_none()
        {
            return Ok(());
        }

        let scope_key = if pod_uid.is_none()
            && matches!(
                drift_kind,
                "host_persistence_config" | "host_build_artifact"
            ) {
            String::new()
        } else {
            pod_uid
                .clone()
                .or_else(|| file_id.map(str::to_string))
                .or_else(|| inode_address.map(str::to_string))
                .unwrap_or_else(|| host_pid.map(|p| p.to_string()).unwrap_or_default())
        };
        if drift_kind == "overlay_upper_artifact"
            && backing_source == "vfs_residual"
            && unlinked == 0
            && seen.contains(&(
                "unlinked_artifact".to_string(),
                path.to_string(),
                scope_key.clone(),
            ))
        {
            return Ok(());
        }
        let key = (drift_kind.to_string(), path.to_string(), scope_key);
        if !seen.insert(key) {
            return Ok(());
        }
        drift_idx += 1;
        let drift_id = format!("{node_id}:drift:{drift_idx}");

        let content_sha256: Option<[u8; 32]> = if let Some(ref whole_bytes) = assembled.bytes {
            const MAX_STORED_DRIFT_BYTES: usize = 32 * 1024 * 1024;
            if !whole_bytes.is_empty() && whole_bytes.len() <= MAX_STORED_DRIFT_BYTES {
                Some(blobs.put_bytes(db, whole_bytes)?)
            } else {
                None
            }
        } else {
            None
        };

        let (pod_name, pod_ns) = match pod_uid.as_deref().and_then(|u| pod_meta_by_uid.get(u)) {
            Some((n, ns)) => (n.clone(), ns.clone()),
            None => (
                path_pod.as_ref().and_then(|p| p.pod_name.clone()),
                path_pod.as_ref().and_then(|p| p.pod_namespace.clone()),
            ),
        };

        let size_bytes = if assembled.expected_bytes > 0 {
            assembled.expected_bytes as i64
        } else {
            dcache_rec
                .map(|d| d.size_bytes)
                .or(fallback_size)
                .unwrap_or(0)
        };
        let recovered_bytes = if recovered_total > 0 {
            recovered_total as i64
        } else {
            dcache_rec.map(|d| d.cached_bytes).unwrap_or(0)
        };
        let whole_file_complete = assembled.expected_bytes > 0
            && missing_bytes == 0
            && recovered_total == assembled.expected_bytes;
        let sha256 = if whole_file_complete {
            assembled
                .bytes
                .as_ref()
                .map(|b| hex::encode(Sha256::digest(b)))
        } else {
            None
        };

        let mut is_executable =
            if drift_kind == "memfd_fileless" || drift_kind == "modified_exec_vma" {
                1i64
            } else {
                0i64
            };
        let mut elf_classification = "non_elf_data".to_string();
        let mut reconstructed_unit_count = 0i64;
        let mut elf_detail = json!({});
        let mut code_cov_summary: Option<kkrow_runtime::ElfCodeCoverageSummary> = None;

        if let Some(ref bytes) = assembled.bytes {
            match inspect_elf_bytes(bytes) {
                ElfByteClassification::ValidElf64X86_64 {
                    e_type,
                    e_entry,
                    phnum,
                    shnum,
                } => {
                    is_executable = 1;
                    elf_classification = "valid_elf64_x86_64".to_string();
                    elf_detail = json!({
                        "e_type": e_type,
                        "e_entry": format!("{e_entry:#x}"),
                        "phnum": phnum,
                        "shnum": shnum,
                    });
                    let allow_recon = bytes.len() <= 32 * 1024 * 1024
                        && (drift_kind == "memfd_fileless"
                            || drift_kind == "unlinked_artifact"
                            || (!path.ends_with(".so") && !path.contains(".so.")));
                    if allow_recon {
                        let recon_tid = format!("kernel_drift:{drift_idx}");
                        if let Ok(Some((rt, code_cov))) = reconstruct_elf_image_with_coverage(
                            "lime:primary",
                            &recon_tid,
                            path,
                            bytes,
                            &assembled.covered_ranges,
                        ) {
                            code_cov_summary = Some(code_cov);
                            for rec in &rt.records {
                                if rec.kind == "elf_buildinfo" {
                                    elf_detail["go_buildinfo"] = rec.payload.clone();
                                    if let Some(mpath) = rec
                                        .payload
                                        .get("go_module_path")
                                        .and_then(|v| v.as_str())
                                        .filter(|s| !s.is_empty())
                                    {
                                        recovered_go_mod_by_pid_path.insert(
                                            (host_pid, path.to_string()),
                                            mpath.to_string(),
                                        );
                                    }
                                }
                            }
                            let decoded = crate::code_store::store_code_units_v13(
                                db,
                                blobs,
                                node_id,
                                "lime:primary",
                                &rt,
                            )?;
                            reconstructed_unit_count = decoded as i64;
                        }
                    }
                }
                ElfByteClassification::ElfMagicPayloadOnly {
                    reason,
                    printable_runs,
                } => {
                    is_executable = 1;
                    elf_classification = "elf_magic_payload_only".to_string();
                    elf_detail = json!({
                        "reason": reason,
                        "printable_runs": printable_runs,
                    });
                }
                ElfByteClassification::NonElf => {
                    elf_classification = "non_elf_data".to_string();
                }
            }
        } else if drift_kind == "modified_exec_vma" {
            elf_classification = "exec_page_anomaly".to_string();
        } else if file_id.is_none() && dcache_rec.is_none() && fallback_preview.is_none() {
            elf_classification = "unrecovered_backing".to_string();
        }

        let preview_text = assembled
            .bytes
            .as_deref()
            .and_then(|b| printable_preview_from_bytes(b, 240))
            .or(fallback_preview);

        let reconstruction_mode =
            if page_cache_bytes > 0 && core_vma_bytes > 0 && missing_bytes == 0 {
                "hybrid_page_cache_plus_core_vma"
            } else if page_cache_bytes > 0 && core_vma_bytes > 0 {
                "partial_hybrid_with_missing_gaps"
            } else if page_cache_bytes > 0 && missing_bytes == 0 {
                "complete_page_cache"
            } else if core_vma_bytes > 0 && missing_bytes == 0 {
                "complete_core_vma_only"
            } else if recovered_total > 0 {
                "partial_with_missing_gaps"
            } else {
                "unrecovered"
            };

        let byte_and_code_coverage = json!({
            "expected_bytes": assembled.expected_bytes,
            "page_cache_bytes": page_cache_bytes,
            "core_vma_bytes": core_vma_bytes,
            "recovered_bytes": recovered_total,
            "missing_bytes": missing_bytes,
            "page_cache_ranges": assembled.page_cache_ranges,
            "core_vma_ranges": assembled.core_vma_ranges,
            "cow_writable_vma_excluded_ranges": assembled.cow_writable_excluded_ranges,
            "missing_ranges": assembled.missing_ranges,
            "whole_file_sha256_verified": sha256.is_some(),
            "reconstruction_mode": reconstruction_mode,
            "functions_total": code_cov_summary.as_ref().map(|c| c.functions_total).unwrap_or(0),
            "functions_complete": code_cov_summary.as_ref().map(|c| c.functions_complete).unwrap_or(0),
            "functions_partial": code_cov_summary.as_ref().map(|c| c.functions_partial).unwrap_or(0),
            "functions_unrecovered": code_cov_summary.as_ref().map(|c| c.functions_unrecovered).unwrap_or(0),
            "function_coverage": code_cov_summary.as_ref().map(|c| &c.functions),
        });

        // The session reader treats a string ELF classification as a reason to
        // skip trial decryption. Ciphertext and unavailable bytes carry no ELF verdict.
        let elf_classification = if drift_kind == "encrypted_artifact"
            && matches!(
                elf_classification.as_str(),
                "non_elf_data" | "unrecovered_backing"
            ) {
            None
        } else {
            Some(elf_classification)
        };
        let basis = json!({
            "backing_source": backing_source,
            "comm": comm,
            "container_id": container_id,
            "inode_address": inode_address,
            "is_executable": is_executable != 0,
            "elf_classification": elf_classification,
            "elf_detail": elf_detail,
            "reconstructed_unit_count": reconstructed_unit_count,
            "page_cache_issues": dcache_rec.map(|d| &d.issues),
            "contiguous_bytes_available": whole_file_complete,
            "zero_padded": false,
            "byte_and_code_coverage": byte_and_code_coverage,
            "extra": extra_basis,
        });

        stmt_drift.execute(params![
            drift_id,
            node_id,
            pod_uid,
            pod_name,
            pod_ns,
            process_key,
            host_pid,
            drift_kind,
            backing_source,
            file_id,
            path,
            dcache_rec.map(|d| d.fs_type.as_str()),
            size_bytes,
            recovered_bytes,
            if unlinked != 0 { 1i64 } else { 0i64 },
            sha256,
            content_sha256.as_ref().map(|h| &h[..]),
            preview_text,
            basis.to_string(),
        ])?;
        Ok(())
    };

    // 1. Kernel code anomalies (modified text pages / anonymous exec VMAs)
    for ca in &kernel_report.code_anomalies {
        let owner = proc_by_pkey
            .get(&ca.process_key)
            .or_else(|| proc_by_pid.get(&ca.host_pid));
        let path = if ca.path.is_empty() {
            format!("anon_exec:{:#x}-{:#x}", ca.vm_start, ca.vm_end)
        } else {
            ca.path.clone()
        };
        let dcache_rec = kernel_report
            .vmas
            .iter()
            .find(|vma| {
                vma.process_key == ca.process_key
                    && vma.vm_start == ca.vm_start
                    && vma.vm_end == ca.vm_end
            })
            .and_then(|vma| vma.inode_address.as_ref())
            .and_then(|inode| dcache_by_inode.get(inode).copied());
        persist_drift(
            "modified_exec_vma",
            "kernel_code_anomaly",
            &path,
            dcache_rec.map(|d| d.file_id.as_str()),
            dcache_rec.map(|d| d.inode_address.as_str()),
            0,
            owner,
            dcache_rec,
            None,
            Some(ca.note.clone()),
            json!({
                "anomaly_kind": ca.anomaly_kind,
                "vm_start": format!("{:#x}", ca.vm_start),
                "vm_end": format!("{:#x}", ca.vm_end),
                "perms": ca.perms,
                "page_va": ca.page_va.map(|v| format!("{v:#x}")),
            }),
        )?;
    }

    // 2. Open FDs pointing to memfd / unlinked / dropped workload files
    for fd in &kernel_report.fds {
        let owner = proc_by_pkey
            .get(&fd.process_key)
            .or_else(|| proc_by_pid.get(&fd.host_pid));
        let opening_pod = owner.filter(|o| o.pod_uid.is_some());
        let encrypted_owner = is_encrypted_artifact_ext(&fd.path.to_ascii_lowercase())
            .then(|| mounted_owner(&fd.path))
            .flatten();
        let owner = opening_pod.or(encrypted_owner).or(owner);
        let has_pod = owner.is_some_and(|o| o.pod_uid.is_some());
        let unlinked = fd.unlinked.unwrap_or(0);
        let inode_dc = fd
            .inode_address
            .as_ref()
            .and_then(|ino| dcache_by_inode.get(ino).copied());
        let overlay = fd.filesystem_magic == Some(OVERLAYFS_MAGIC)
            || (fd.filesystem_magic.is_none() && inode_dc.is_some_and(|d| d.fs_type == "overlay"));
        let real_dc = if opening_pod.is_some() && overlay {
            match overlay_fd_backing_inode(&kernel_report.kernel, fd) {
                Some(ino) => dcache_by_inode.get(&ino).copied(),
                None => upper_for_path(&fd.process_key, &fd.path, opening_pod),
            }
        } else {
            None
        };
        let dc = real_dc.or(inode_dc);
        let backing = if let Some((root, _)) = dc.and_then(physical_snapshot) {
            snapshot_backing(root)
        } else if fd.filesystem_magic == Some(TMPFS_MAGIC)
            || (fd.filesystem_magic.is_none() && inode_dc.is_some_and(|d| d.fs_type == "tmpfs"))
        {
            ArtifactBacking::Tmpfs
        } else {
            ArtifactBacking::Other
        };
        let Some(kind) = classify_drift_candidate(
            &fd.path,
            unlinked,
            false,
            has_pod,
            backing,
            dc.map(|d| d.size_bytes),
        ) else {
            continue;
        };
        if let (ArtifactBacking::OverlayUpper, Some(dc), Some(o)) = (backing, dc, owner) {
            observed_upper_owners.entry(&dc.path).or_insert(o);
        }
        let dcache_rec = upgrade_dcache_rec(
            recovery_dcache(dc, &dcache_by_path, &fd.path, kind),
            &dcache_extents_by_inode_size,
        );
        persist_drift(
            kind,
            "open_fd",
            &fd.path,
            dcache_rec.map(|d| d.file_id.as_str()),
            fd.inode_address.as_deref(),
            unlinked,
            owner,
            dcache_rec,
            None,
            None,
            json!({
                "fd": fd.fd, "fd_kind": fd.kind, "filesystem_magic": fd.filesystem_magic,
                "from_overlay_upper": backing == ArtifactBacking::OverlayUpper,
                "backing_path": dc.map(|d| &d.path), "backing_inode": dc.map(|d| &d.inode_address),
            }),
        )?;
    }

    // 3. Executable/mapped VMAs for memfd or unlinked files not already seen via FDs
    for vma in &kernel_report.vmas {
        let inode_dc = vma
            .inode_address
            .as_ref()
            .and_then(|ino| dcache_by_inode.get(ino).copied());
        let raw = vma.backing_path.as_deref().filter(|p| !p.is_empty());
        let snapshot = raw
            .and_then(extract_overlay_snapshot_path)
            .or_else(|| inode_dc.and_then(physical_snapshot));
        let path = match (vma.file_path.as_str(), snapshot) {
            ("", Some((_, rel))) => rel.to_owned(),
            ("", _) if vma.is_anonymous_exec => {
                format!("anon_exec:{:#x}-{:#x}", vma.vm_start, vma.vm_end)
            }
            ("", _) => match raw {
                Some(path) => path.to_owned(),
                None => continue,
            },
            (path, _) => extract_overlay_snapshot_path(path)
                .map_or(path, |(_, rel)| rel)
                .to_owned(),
        };
        let owner = proc_by_pkey
            .get(&vma.process_key)
            .or_else(|| proc_by_pid.get(&vma.host_pid));
        let has_pod = owner.is_some_and(|o| o.pod_uid.is_some());
        let fs = vma
            .backing_fs_type
            .as_deref()
            .or_else(|| inode_dc.map(|d| d.fs_type.as_str()));
        let tmpfs = fs == Some("tmpfs") || vma.s_magic == Some(TMPFS_MAGIC);
        let overlay = fs == Some("overlay") || vma.s_magic == Some(OVERLAYFS_MAGIC);
        let ns_upper = if snapshot.is_none() && !tmpfs && (raw.is_none() || overlay) {
            upper_for_path(&vma.process_key, &path, owner)
        } else {
            None
        };
        let backing = if let Some((root, _)) = snapshot {
            if overlay && inode_dc.and_then(physical_snapshot).is_none() {
                ArtifactBacking::UnconfirmedSnapshot
            } else {
                snapshot_backing(root)
            }
        } else if ns_upper.is_some() {
            ArtifactBacking::OverlayUpper
        } else if tmpfs {
            ArtifactBacking::Tmpfs
        } else if has_pod
            && vma.vm_flags & 4 != 0
            && !overlay
            && !matches!(
                fs,
                None | Some("" | "memfd" | "proc" | "sysfs" | "cgroup" | "cgroup2")
            )
            && volume_source(&path)
            && raw.is_some_and(|bp| {
                on_pod_volume(
                    bp,
                    namespace(&vma.process_key)
                        .and_then(|ns| volume_roots.get(&ns))
                        .map_or(&[], Vec::as_slice),
                    process_records.get(vma.process_key.as_str()).copied(),
                )
            })
        {
            ArtifactBacking::ExecutableVolume
        } else {
            ArtifactBacking::Other
        };
        let dc = ns_upper
            .or_else(|| {
                raw.filter(|p| {
                    extract_overlay_snapshot_path(p).is_some()
                        || backing == ArtifactBacking::ExecutableVolume
                })
                .and_then(|bp| dcache_by_path.get(bp).copied())
            })
            .or(inode_dc);
        let unlinked = i64::from(vma.is_unlinked_exec);
        let Some(kind) = classify_drift_candidate(
            &path,
            unlinked,
            vma.is_anonymous_exec,
            has_pod,
            backing,
            dc.map(|d| d.size_bytes),
        ) else {
            continue;
        };
        if let (ArtifactBacking::OverlayUpper, Some(dc), Some(o)) = (backing, dc, owner) {
            observed_upper_owners.entry(&dc.path).or_insert(o);
        }
        let dcache_rec = upgrade_dcache_rec(
            recovery_dcache(dc, &dcache_by_path, &vma.file_path, kind),
            &dcache_extents_by_inode_size,
        );
        persist_drift(
            kind,
            "task_vma",
            &path,
            dcache_rec.map(|d| d.file_id.as_str()),
            vma.inode_address.as_deref(),
            unlinked,
            owner,
            dcache_rec,
            None,
            None,
            json!({
                "perms": vma.perms, "vm_start": format!("{:#x}", vma.vm_start),
                "backing_path": ns_upper.map(|d| d.path.as_str()).or(raw).or_else(|| dc.map(|d| d.path.as_str())),
                "backing_fs_type": fs, "s_magic": vma.s_magic, "from_overlay_upper": backing == ArtifactBacking::OverlayUpper,
            }),
        )?;
    }

    // 4. Dcache page-cache files (e.g. stealth_loader.bin, /exploit_plan.txt, /data/*, memfd:,
    // closed container OverlayFS upperdir files, and workload-mounted `.enc`/artifact files)
    let is_ext_artifact = |p: &str| is_encrypted_artifact_ext(&p.to_ascii_lowercase());
    let visible_snapshot = |raw_path: &str, root, rel| {
        let mount = overlay_upper_maps.iter().find(|m| m.root == root);
        let visible = format!("{}{rel}", mount.map_or("", |m| m.mountpoint));
        let owner = observed_upper_owners
            .get(raw_path)
            .copied()
            .or_else(|| mount.and_then(|m| m.owner));
        (visible, owner)
    };
    let mut dcache_sorted: Vec<&DcacheFileRecord> = kernel_report.dcache_files.iter().collect();
    dcache_sorted.sort_by(|a, b| {
        (!b.extents.is_empty(), b.cached_bytes, b.extents.len()).cmp(&(
            !a.extents.is_empty(),
            a.cached_bytes,
            a.extents.len(),
        ))
    });
    for dc_raw in dcache_sorted {
        let dc = upgrade_dcache_rec(Some(dc_raw), &dcache_extents_by_inode_size).unwrap_or(dc_raw);
        let snapshot = physical_snapshot(dc_raw);
        let backing = if let Some((root, _)) = snapshot {
            snapshot_backing(root)
        } else if dc_raw.fs_type == "tmpfs" {
            ArtifactBacking::Tmpfs
        } else {
            ArtifactBacking::Other
        };
        let from_overlay_upper = backing == ArtifactBacking::OverlayUpper;
        let mut effective_path = dc_raw.path.clone();
        let mut mapped_owner = None;
        if let Some((root, rel)) = snapshot.filter(|_| from_overlay_upper) {
            (effective_path, mapped_owner) = visible_snapshot(dc_raw.path.as_str(), root, rel);
        }
        if mapped_owner.is_none() && !from_overlay_upper && is_ext_artifact(&effective_path) {
            mapped_owner = mounted_owner(&effective_path);
        }
        let inode_owner = owner_by_inode.get(&dc_raw.inode_address);
        let inode_owner_info = inode_owner.and_then(Option::as_ref);
        let owner = inode_owner_info
            .filter(|o| o.pod_uid.is_some())
            .or(mapped_owner)
            .or(inode_owner_info)
            .or_else(|| {
                // A bare filename cannot attribute a tmpfs inode or distinguish host and pod builds.
                if inode_owner.is_some()
                    || (backing == ArtifactBacking::Tmpfs
                        && dc_raw.unlinked == 0
                        && !effective_path.contains("memfd:"))
                    || temporary_artifact_kind(&effective_path).is_some()
                    || image_document_path(&effective_path)
                    || is_ext_artifact(&effective_path)
                {
                    return None;
                }
                lookup_owner_by_path(&owners_by_path, &dc_raw.path)
            });
        let pod_volume = dc_raw.path.starts_with("/var/lib/kubelet/pods/")
            && parse_pod_path(&dc_raw.path)
                .and_then(|p| p.pod_uid)
                .is_some();
        let has_pod = owner.is_some_and(|o| o.pod_uid.is_some()) || pod_volume;
        let kind = classify_drift_candidate(
            &effective_path,
            dc_raw.unlinked,
            false,
            has_pod,
            backing,
            Some(dc_raw.size_bytes),
        );
        let possible_document = image_document_path(&effective_path)
            && (1..=1024 * 1024).contains(&dc.size_bytes)
            && !dc.extents.is_empty();
        let Some(kind) = kind.or(possible_document.then_some("oci_document_candidate")) else {
            continue;
        };
        persist_drift(
            kind,
            "kernel_dcache",
            &effective_path,
            Some(dc.file_id.as_str()),
            Some(dc.inode_address.as_str()),
            dc.unlinked,
            owner,
            Some(dc),
            Some(dc.size_bytes),
            None,
            json!({
                "fs_type": dc.fs_type,
                "status": dc.status,
                "from_overlay_upper": from_overlay_upper,
                "dcache_scanned": dcache_scanned,
                "raw_dcache_path": (effective_path != dc_raw.path).then_some(dc_raw.path.as_str()),
            }),
        )?;
    }

    // 5. VFS residual files (unlinked tmpfs scripts/files)
    for vf in &kernel_report.slab.vfs_residuals {
        let p = vf.path.as_str();
        if p.is_empty() || is_kubelet_or_cgroup_pseudo_dir(p) {
            continue;
        }
        let owner = match owner_by_inode.get(&vf.inode_address) {
            Some(observed) => observed.as_ref(),
            None if temporary_artifact_kind(p).is_none() && !is_ext_artifact(p) => {
                lookup_owner_by_path(&owners_by_path, p)
            }
            None => None,
        };
        let snapshot = extract_overlay_snapshot_path(p);
        let backing = snapshot.map_or(ArtifactBacking::Other, |(root, _)| snapshot_backing(root));
        let mut effective = p.to_owned();
        let mut mapped_owner = None;
        if let Some((root, rel)) = snapshot.filter(|_| backing == ArtifactBacking::OverlayUpper) {
            (effective, mapped_owner) = visible_snapshot(p, root, rel);
        } else if is_ext_artifact(p) {
            mapped_owner = mounted_owner(p);
        }
        let owner = owner
            .filter(|o| o.pod_uid.is_some())
            .or(mapped_owner)
            .or(owner);
        let has_pod = owner.is_some_and(|o| o.pod_uid.is_some())
            || parse_pod_path(p).and_then(|p| p.pod_uid).is_some();
        let Some(kind) = classify_drift_candidate(
            &effective,
            vf.unlinked,
            false,
            has_pod,
            backing,
            vf.size_bytes,
        ) else {
            continue;
        };
        let dcache_rec = upgrade_dcache_rec(
            dcache_by_inode
                .get(&vf.inode_address)
                .copied()
                .or_else(|| dcache_by_path.get(p).copied()),
            &dcache_extents_by_inode_size,
        );
        persist_drift(
            kind,
            "vfs_residual",
            &effective,
            dcache_rec.map(|d| d.file_id.as_str()),
            Some(vf.inode_address.as_str()),
            vf.unlinked,
            owner,
            dcache_rec,
            vf.size_bytes,
            vf.preview_text.clone(),
            json!({ "fs_kind": vf.fs_kind, "vfs_state": vf.vfs_state, "from_overlay_upper": backing == ArtifactBacking::OverlayUpper }),
        )?;
    }

    // 5b. Carved kernel page residuals for host persistence configs & host build artifacts
    for (ca_idx, ca) in kernel_report.carved_artifacts.iter().enumerate() {
        let (dkind, synth_path) = match ca.artifact_kind.as_str() {
            "systemd_unit_residual" => (
                "host_persistence_config",
                format!("carved:systemd:{ca_idx}"),
            ),
            "cron_job_residual" => {
                let p = if ca.summary.starts_with("/etc/cron.d/") {
                    ca.summary
                        .split_whitespace()
                        .next()
                        .unwrap_or(&ca.summary)
                        .to_string()
                } else {
                    format!("carved:cron:{ca_idx}")
                };
                ("host_persistence_config", p)
            }
            "ssh_authorized_key_residual" => (
                "host_persistence_config",
                format!("carved:authorized_keys:{ca_idx}"),
            ),
            "host_build_residual" => ("host_build_artifact", format!("carved:host_build:{ca_idx}")),
            _ => continue,
        };
        let already_in_dcache = dcache_by_path.contains_key(&synth_path);
        if already_in_dcache {
            if ca.artifact_kind == "cron_job_residual" {
                db.execute(
                    "UPDATE drift_files
                     SET preview_text = ?1
                     WHERE node_id = ?2 AND drift_kind = 'host_persistence_config'
                       AND path = ?3
                       AND (preview_text IS NULL OR preview_text = '')",
                    params![ca.summary, node_id, synth_path],
                )?;
            }
            continue;
        }
        persist_drift(
            dkind,
            "kernel_page_residual",
            &synth_path,
            None,
            None,
            0,
            None,
            None,
            None,
            Some(ca.summary.clone()),
            json!({
                "carved_kind": ca.artifact_kind,
                "fragment_length": ca.summary.len(),
                "reason": ca.reason,
                "container_name": ca.container_name,
            }),
        )?;
    }

    // 6. Host mount exposures and process identity mismatches
    let mut pmeta_by_uid: HashMap<String, (Option<String>, Option<String>)> = HashMap::new();
    {
        let mut s =
            db.prepare("SELECT pod_uid, pod_name, pod_namespace FROM pods WHERE node_id = ?1")?;
        let mut rows = s.query([node_id])?;
        while let Some(r) = rows.next()? {
            if let Some(uid) = normalize_pod_uid(Some(&r.get::<_, String>(0)?)) {
                pmeta_by_uid.insert(uid, (r.get(1)?, r.get(2)?));
            }
        }
    }
    populate_process_drift_findings(
        db,
        node_id,
        &kernel_report.processes,
        runtime_results,
        &recovered_go_mod_by_pid_path,
        &pmeta_by_uid,
        &mut drift_idx,
    )?;

    Ok(())
}

pub(crate) fn path_basename(s: &str) -> String {
    let trimmed = s.trim();
    let no_del = trimmed.strip_suffix(" (deleted)").unwrap_or(trimmed);
    no_del
        .rsplit('/')
        .next()
        .unwrap_or(no_del)
        .to_ascii_lowercase()
}

pub(crate) fn populate_process_drift_findings(
    db: &Connection,
    node_id: &str,
    processes: &[ProcessRecord],
    runtime_results: &[TargetAnalysisResult],
    recovered_go_mod_by_pid_path: &HashMap<(Option<i64>, String), String>,
    pod_meta_by_uid: &HashMap<String, (Option<String>, Option<String>)>,
    drift_idx: &mut usize,
) -> Result<()> {
    let mut pid_by_target: HashMap<String, i64> = HashMap::new();
    {
        let mut s = db.prepare(
            "SELECT target_id, host_pid FROM processes WHERE node_id = ?1 AND target_id IS NOT NULL",
        )?;
        let mut rows = s.query([node_id])?;
        while let Some(r) = rows.next()? {
            pid_by_target.insert(r.get(0)?, r.get(1)?);
        }
    }

    let mut go_mod_by_pid: HashMap<i64, String> = HashMap::new();
    let mut stack_argv_by_pid: HashMap<i64, Vec<String>> = HashMap::new();
    for rt in runtime_results {
        let pid_opt = pid_by_target.get(&rt.target_id).copied().or_else(|| {
            rt.target_id
                .split(':')
                .next()
                .and_then(|p| p.parse::<i64>().ok())
        });
        let Some(pid) = pid_opt else {
            continue;
        };
        for rec in &rt.records {
            if rec.kind == "identity" || rec.kind == "go_identification" {
                if let Some(mp) = rec
                    .payload
                    .get("go_module_path")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                {
                    go_mod_by_pid.insert(pid, mp.to_string());
                }
            } else if rec.kind == "native_process_vector" {
                if let Some(arr) = rec.payload.get("argv").and_then(|v| v.as_array()) {
                    let vec_s: Vec<String> = arr
                        .iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect();
                    if !vec_s.is_empty() {
                        stack_argv_by_pid.insert(pid, vec_s);
                    }
                }
            }
        }
    }

    let mut stmt_drift = db.prepare(
        "INSERT OR REPLACE INTO drift_files(
            drift_id, node_id, pod_uid, pod_name, pod_namespace, process_key, host_pid,
            drift_kind, backing_source, file_id, path, fs_type, size_bytes, recovered_bytes,
            unlinked, sha256, content_sha256, decrypted_sha256, decrypt_basis,
            preview_text, basis_json
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7,
            ?8, ?9, NULL, ?10, NULL, 0, 0,
            ?11, NULL, NULL, NULL, NULL,
            ?12, ?13
         )",
    )?;
    let mut seen_proc_drift: HashSet<(String, i64, String)> = HashSet::new();

    for kp in processes {
        let norm_puid = normalize_pod_uid(kp.pod_uid.as_deref());
        let norm_cid = normalize_container_id(kp.container_id.as_deref());
        let (pod_name, pod_ns) = norm_puid
            .as_deref()
            .and_then(|u| pod_meta_by_uid.get(u))
            .cloned()
            .unwrap_or((None, None));

        if let Some(ref puid) = norm_puid {
            let own_pod_prefix = format!("/var/lib/kubelet/pods/{puid}/");
            let own_pod_prefix_lower = own_pod_prefix.to_ascii_lowercase();
            for hm in &kp.host_mounts {
                if hm.exposure_kind == "kubelet_dir"
                    && hm
                        .source_path
                        .to_ascii_lowercase()
                        .starts_with(&own_pod_prefix_lower)
                    && !hm.mountpoint.to_ascii_lowercase().contains("kubelet")
                {
                    continue;
                }
                let path = format!("{} <- {}", hm.mountpoint, hm.source_path);
                if !seen_proc_drift.insert((
                    "host_socket_mount".to_string(),
                    kp.host_pid,
                    path.clone(),
                )) {
                    continue;
                }
                *drift_idx += 1;
                let drift_id = format!("{node_id}:drift:{}", *drift_idx);
                let prev = format!(
                    "kind={} mountpoint={} source={} dev={}",
                    hm.exposure_kind,
                    hm.mountpoint,
                    hm.source_path,
                    hm.devname.as_deref().unwrap_or("-")
                );
                let basis = json!({
                    "backing_source": "mount_namespace",
                    "comm": kp.comm,
                    "container_id": norm_cid,
                    "elf_classification": "mount_exposure",
                    "exposure_kind": hm.exposure_kind,
                    "mountpoint": hm.mountpoint,
                    "source_path": hm.source_path,
                    "devname": hm.devname,
                    "mntns_inum": kp.mntns_inum,
                });
                stmt_drift.execute(params![
                    drift_id,
                    node_id,
                    norm_puid,
                    pod_name,
                    pod_ns,
                    kp.process_key,
                    kp.host_pid,
                    "host_socket_mount",
                    "mount_namespace",
                    path,
                    0i64,
                    prev,
                    basis.to_string(),
                ])?;
            }
        }

        let exe_s = kp.exe_path.as_deref().unwrap_or("");
        let mm_arg0 = kp.argv.first().map(String::as_str).unwrap_or("");
        let stack_argv = stack_argv_by_pid.get(&kp.host_pid).cloned();
        let stack_arg0 = stack_argv
            .as_ref()
            .and_then(|v| v.first())
            .map(String::as_str)
            .unwrap_or("");
        let go_mod = go_mod_by_pid
            .get(&kp.host_pid)
            .cloned()
            .or_else(|| {
                recovered_go_mod_by_pid_path
                    .get(&(Some(kp.host_pid), exe_s.to_string()))
                    .cloned()
            })
            .or_else(|| {
                recovered_go_mod_by_pid_path
                    .iter()
                    .find(|((pid_opt, _), _)| *pid_opt == Some(kp.host_pid))
                    .map(|(_, m)| m.clone())
            });

        let is_k3s_multicall = exe_s.ends_with("/k3s")
            && matches!(
                kp.comm.as_str(),
                "containerd"
                    | "crictl"
                    | "ctr"
                    | "kubectl"
                    | "kubelet"
                    | "runc"
                    | "k3s-server"
                    | "k3s-agent"
            );
        let mut reasons: Vec<&'static str> = Vec::new();
        if kp.spoofed_comm && !is_k3s_multicall {
            reasons.push("kernel_spoofed_comm");
        }
        if !mm_arg0.is_empty()
            && !stack_arg0.is_empty()
            && path_basename(mm_arg0) != path_basename(stack_arg0)
        {
            reasons.push("mm_argv_vs_stack_argv_mismatch");
        }
        let is_memfd_or_unlinked =
            kp.exe_unlinked || exe_s.contains("memfd:") || exe_s.contains("(deleted)");
        if is_memfd_or_unlinked {
            let exe_base = path_basename(exe_s);
            if (!kp.comm.is_empty() && !exe_base.is_empty() && path_basename(&kp.comm) != exe_base)
                || (!mm_arg0.is_empty()
                    && !exe_base.is_empty()
                    && path_basename(mm_arg0) != exe_base)
            {
                reasons.push("memfd_or_unlinked_name_mismatch");
            }
            if let Some(ref mp) = go_mod {
                let mod_base = path_basename(mp);
                if !mod_base.is_empty()
                    && !kp.comm.is_empty()
                    && mod_base != path_basename(&kp.comm)
                    && !kp
                        .comm
                        .to_ascii_lowercase()
                        .starts_with(&mod_base.chars().take(6).collect::<String>())
                {
                    reasons.push("go_buildinfo_module_mismatch");
                }
            }
        }

        if !reasons.is_empty() {
            let path = if !exe_s.is_empty() {
                exe_s.to_string()
            } else {
                format!("pid:{}:{}", kp.host_pid, kp.comm)
            };
            if seen_proc_drift.insert(("identity_mismatch".to_string(), kp.host_pid, path.clone()))
            {
                *drift_idx += 1;
                let drift_id = format!("{node_id}:drift:{}", *drift_idx);
                let prev = format!(
                    "comm={} mm_argv[0]={} stack_argv[0]={} go_mod={} reasons={}",
                    kp.comm,
                    if mm_arg0.is_empty() { "-" } else { mm_arg0 },
                    if stack_arg0.is_empty() {
                        "-"
                    } else {
                        stack_arg0
                    },
                    go_mod.as_deref().unwrap_or("-"),
                    reasons.join(",")
                );
                let basis = json!({
                    "backing_source": "process_identity",
                    "comm": kp.comm,
                    "container_id": norm_cid,
                    "is_executable": true,
                    "elf_classification": "process_masquerade_indicator",
                    "mm_argv": kp.argv,
                    "stack_argv": stack_argv,
                    "exe_path": kp.exe_path,
                    "exe_unlinked": kp.exe_unlinked,
                    "spoofed_comm": kp.spoofed_comm,
                    "go_module_path": go_mod,
                    "reasons": reasons,
                });
                stmt_drift.execute(params![
                    drift_id,
                    node_id,
                    norm_puid,
                    pod_name,
                    pod_ns,
                    kp.process_key,
                    kp.host_pid,
                    "identity_mismatch",
                    "process_identity",
                    path,
                    if kp.exe_unlinked { 1i64 } else { 0i64 },
                    prev,
                    basis.to_string(),
                ])?;
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blob_store::SCHEMA_V13;
    use kkrow_kernel::processes::HostMountExposure;
    use kkrow_runtime::EvidenceRecordItem;
    use rusqlite::Connection;

    #[test]
    fn emits_host_socket_mount_and_identity_mismatch_drift_findings() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA_V13).unwrap();
        db.execute_batch(
            "INSERT INTO analysis_runs(run_id, schema_version, tool_version, mode, started_at, finished_at, overall_status, view_state)
             VALUES ('r1', 13, '0.1', 'single', 't0', 't1', 'complete', 'complete');
             INSERT INTO capture_nodes(node_id, run_id, node_name, boot_id, capture_id, kernel_release, capture_policy, policy_status, overall_status, isf_path)
             VALUES ('n1', 'r1', 'n1', 'b1', 'cap1', '6.8', 'full', 'RECOVERED_FULL', 'complete', 'isf.json');
             INSERT INTO pods(node_id, pod_uid, pod_name, pod_namespace, state, confidence)
             VALUES ('n1', 'aaaaaaaa-1111-2222-3333-444444444444', 'web-pod', 'default', 'active', 'HIGH');
             INSERT INTO processes(node_id, process_key, lifecycle, target_id, host_pid, comm, pod_uid, pod_name, pod_namespace, match_status)
             VALUES ('n1', '200:5000', 'live', '200:5000', 200, 'kworker/u4:2', 'aaaaaaaa-1111-2222-3333-444444444444', 'web-pod', 'default', 'matched');",
        )
        .unwrap();

        let kp = ProcessRecord {
            process_key: "200:5000".into(),
            host_pid: 200,
            comm: "kworker/u4:2".into(),
            pod_uid: Some("aaaaaaaa-1111-2222-3333-444444444444".into()),
            exe_path: Some("/memfd:stage2 (deleted)".into()),
            exe_unlinked: true,
            spoofed_comm: true,
            argv: vec!["/usr/bin/kube-proxy".into()],
            host_mounts: vec![
                HostMountExposure {
                    mountpoint: "/etc/hosts".into(),
                    source_path:
                        "/var/lib/kubelet/pods/aaaaaaaa-1111-2222-3333-444444444444/etc-hosts"
                            .into(),
                    devname: Some("/dev/vda1".into()),
                    exposure_kind: "kubelet_dir".into(),
                },
                HostMountExposure {
                    mountpoint: "/var/run/containerd/containerd.sock".into(),
                    source_path: "/run/k3s/containerd/containerd.sock".into(),
                    devname: Some("tmpfs".into()),
                    exposure_kind: "runtime_socket".into(),
                },
            ],
            ..Default::default()
        };
        let rt = TargetAnalysisResult {
            target_id: "200:5000".into(),
            engine: "runtime".into(),
            runtime: "go".into(),
            version: Some("go1.26.8".into()),
            status: "complete".into(),
            records: vec![
                EvidenceRecordItem {
                    record_id: "r:id".into(),
                    target_id: "200:5000".into(),
                    input_id: "core:200".into(),
                    kind: "identity".into(),
                    detail_file: None,
                    json_pointer: None,
                    payload: json!({ "go_module_path": "github.com/acme/c2-agent" }),
                },
                EvidenceRecordItem {
                    record_id: "r:pv".into(),
                    target_id: "200:5000".into(),
                    input_id: "core:200".into(),
                    kind: "native_process_vector".into(),
                    detail_file: None,
                    json_pointer: None,
                    payload: json!({ "argc": 1, "argv": ["/memfd:stage2"] }),
                },
            ],
            ..Default::default()
        };

        let mut idx = 0usize;
        let pod_meta = HashMap::from([(
            "aaaaaaaa-1111-2222-3333-444444444444".to_string(),
            (Some("web-pod".to_string()), Some("default".to_string())),
        )]);
        populate_process_drift_findings(
            &db,
            "n1",
            &[kp],
            &[rt],
            &HashMap::new(),
            &pod_meta,
            &mut idx,
        )
        .unwrap();

        let kinds: Vec<String> = db
            .prepare("SELECT drift_kind FROM drift_files ORDER BY drift_kind")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(kinds, vec!["host_socket_mount", "identity_mismatch"]);

        let basis: String = db
            .query_row(
                "SELECT basis_json FROM drift_files WHERE drift_kind = 'identity_mismatch'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let v: Value = serde_json::from_str(&basis).unwrap();
        let reasons: Vec<&str> = v["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|x| x.as_str())
            .collect();
        assert!(reasons.contains(&"kernel_spoofed_comm"));
        assert!(reasons.contains(&"mm_argv_vs_stack_argv_mismatch"));
        assert!(reasons.contains(&"memfd_or_unlinked_name_mismatch"));
        assert!(reasons.contains(&"go_buildinfo_module_mismatch"));
    }

    #[test]
    fn upperdir_mount_stubs_and_container_noise_are_excluded() {
        use ArtifactBacking::{OverlayUpper, Tmpfs};
        for path in [
            "/etc/hosts",
            "/etc/resolv.conf",
            "/etc/hostname",
            "/etc/mtab",
            "/dev/termination-log",
        ] {
            assert_eq!(
                classify_drift_candidate(path, 0, false, true, OverlayUpper, Some(0)),
                None
            );
            assert_eq!(
                classify_drift_candidate(path, 0, false, true, OverlayUpper, Some(1)),
                Some("overlay_upper_artifact")
            );
        }
        for path in [
            "/proc/1/status",
            "/sys/anything",
            "/dev/null",
            "/var/log/x.log",
            "/tmp/.cache/tool",
            "/var/db/app.db-wal",
            "/var/db/app.db-shm",
            "/work/sqlite/cache",
            "/var/lib/kubelet/pods/uid/volumes/kubernetes.io~configmap/key",
        ] {
            for backing in [OverlayUpper, Tmpfs] {
                assert_eq!(
                    classify_drift_candidate(path, 0, false, true, backing, Some(42)),
                    None,
                    "{path}"
                );
            }
        }
        for path in [
            "/dev/pts/0",
            "/token",
            "/ca.crt",
            "/namespace",
            "/..2026_12_09/token",
        ] {
            assert_eq!(
                classify_drift_candidate(path, 0, false, true, Tmpfs, Some(42)),
                None,
                "{path}"
            );
        }
    }

    #[test]
    fn extracts_and_validates_overlay_snapshot_paths() {
        assert_eq!(
            extract_overlay_snapshot_path(
                "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/18/fs/usr/local/bin/kube-proxy"
            ),
            Some((
                "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/18/fs",
                "/usr/local/bin/kube-proxy"
            ))
        );
        assert_eq!(
            extract_overlay_snapshot_path(
                "/var/lib/rancher/k3s/agent/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/42/fs/tmp/implant"
            ),
            Some((
                "/var/lib/rancher/k3s/agent/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/42/fs",
                "/tmp/implant"
            ))
        );
        assert_eq!(
            extract_overlay_snapshot_path("/var/lib/docker/overlay2/layer99/diff/usr/bin/tool"),
            Some(("/var/lib/docker/overlay2/layer99/diff", "/usr/bin/tool"))
        );
        assert_eq!(
            extract_overlay_snapshot_path(
                "/var/lib/containers/storage/overlay/abcd1234/diff/app/drop.bin"
            ),
            Some((
                "/var/lib/containers/storage/overlay/abcd1234/diff",
                "/app/drop.bin"
            ))
        );
        assert_eq!(
            extract_overlay_snapshot_path(
                "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/18/work/work"
            ),
            None
        );
        assert!(is_overlay_snapshot_dir(
            "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/134/fs"
        ));
        assert!(is_overlay_snapshot_dir("/var/lib/docker/overlay2/abc/diff"));
        assert!(!is_overlay_snapshot_dir(
            "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/134/fs/sub/fs"
        ));
    }
}
