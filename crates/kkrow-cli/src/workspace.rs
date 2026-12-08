//! Explicit input bundles and a directory-local result selection.

use anyhow::{bail, ensure, Context, Result};
use kkrow_core::capture::DumpCase;
use kkrow_core::elf_core::{
    load_container_core_manifest, load_pod_manifest_detailed, parse_strict_pod_uuid,
    validate_elf_core_file, MissingPodCore,
};
use kkrow_storage::{AnalysisReader, NodeInputSpec};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

const CONTEXT_FILE: &str = ".kkrow.json";
const LEGACY_CONTEXT_FILE: &str = ".rrudrok.json";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CaseFile {
    pub version: u32,
    pub cluster: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_metadata: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub service_ips: BTreeSet<IpAddr>,
    pub nodes: Vec<CaseNode>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CaseNode {
    pub kernel_dump: PathBuf,
    pub isf: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_node: Option<String>,
    #[serde(default)]
    pub pod_manifests: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pod_core_dirs: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub container_core_manifests: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub daemon_cores: Vec<PathBuf>,
}

#[derive(Deserialize)]
struct SnapshotMetadata {
    pods: BTreeMap<String, Vec<SnapshotPod>>,
}

#[derive(Deserialize)]
struct SnapshotPod {
    uid: String,
    ip: Option<String>,
}

fn usable_ip(ip: IpAddr) -> bool {
    !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast()
}

fn snapshot_pod_ips(pods: &[SnapshotPod]) -> Result<BTreeMap<String, IpAddr>> {
    let mut ips = BTreeMap::new();
    for pod in pods {
        let Some(raw) = pod.ip.as_deref().map(str::trim).filter(|ip| !ip.is_empty()) else {
            continue;
        };
        let uid = parse_strict_pod_uuid(&pod.uid)
            .with_context(|| format!("Invalid Pod UID in snapshot metadata: {}", pod.uid))?;
        let ip = raw
            .parse::<IpAddr>()
            .with_context(|| format!("Invalid Pod IP for {uid} in snapshot metadata"))?
            .to_canonical();
        ensure!(
            usable_ip(ip),
            "Invalid Pod IP {ip} for {uid} in snapshot metadata"
        );
        let previous = ips.insert(uid.clone(), ip);
        ensure!(
            previous.is_none_or(|previous| previous == ip),
            "Conflicting Pod IPs for {uid} in snapshot metadata"
        );
    }
    Ok(ips)
}

fn resolve(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_owned()
    } else {
        base.join(path)
    }
}

pub fn clean_display_path(path: &Path) -> String {
    let text = path.display().to_string();
    if let Some(unc) = text.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(stripped) = text.strip_prefix(r"\\?\") {
        stripped.to_owned()
    } else {
        text
    }
}

pub fn load_case(
    path: &Path,
    verify_hashes: bool,
) -> Result<(CaseFile, Vec<NodeInputSpec>, Vec<MissingPodCore>)> {
    let resolved_case_path;
    let path = if path.is_dir() {
        resolved_case_path = path.join("case.json");
        ensure!(
            resolved_case_path.is_file(),
            "Directory {} does not contain case.json; pass a case.json file path",
            clean_display_path(path)
        );
        resolved_case_path.as_path()
    } else {
        path
    };
    let mut case: CaseFile = serde_json::from_slice(
        &fs::read(path)
            .with_context(|| format!("Cannot read case {}", clean_display_path(path)))?,
    )
    .context("Invalid case file")?;
    if case.version != 1 || case.cluster.trim().is_empty() || case.nodes.is_empty() {
        bail!("Case requires version=1, a non-empty cluster name, and at least one node");
    }
    let base = path.parent().unwrap_or(Path::new("."));
    case.service_ips = case.service_ips.iter().map(IpAddr::to_canonical).collect();
    ensure!(
        case.service_ips.iter().copied().all(usable_ip),
        "Invalid Service IP in case file"
    );
    let mut specs = case
        .nodes
        .iter()
        .map(|n| NodeInputSpec {
            kernel_dump_dir: resolve(base, &n.kernel_dump),
            isf_candidates: vec![resolve(base, &n.isf)],
            pod_manifest_paths: n.pod_manifests.iter().map(|p| resolve(base, p)).collect(),
            pod_core_dirs: n.pod_core_dirs.iter().map(|p| resolve(base, p)).collect(),
            container_core_manifests: n
                .container_core_manifests
                .iter()
                .map(|p| resolve(base, p))
                .collect(),
            daemon_core_paths: n.daemon_cores.iter().map(|p| resolve(base, p)).collect(),
            verify_hashes,
            ..Default::default()
        })
        .collect::<Vec<_>>();
    let missing_cores = validate_specs(&specs)?;
    if let Some(metadata_path) = case.snapshot_metadata.as_mut() {
        let requested = resolve(base, metadata_path);
        *metadata_path = fs::canonicalize(&requested)
            .with_context(|| format!("Cannot locate snapshot metadata {}", requested.display()))?;
        let bytes = fs::read(&*metadata_path).with_context(|| {
            format!("Cannot read snapshot metadata {}", metadata_path.display())
        })?;
        let mut metadata: SnapshotMetadata = serde_json::from_slice(&bytes)
            .with_context(|| format!("Invalid snapshot metadata {}", metadata_path.display()))?;
        for (node, spec) in case.nodes.iter().zip(&mut specs) {
            let dump = DumpCase::open(&spec.kernel_dump_dir, false)?;
            let key = node
                .snapshot_node
                .as_deref()
                .unwrap_or_else(|| dump.source_node_name());
            let pods = metadata.pods.remove(key);
            ensure!(
                node.snapshot_node.is_none() || pods.is_some(),
                "Missing or duplicate snapshot node {key}"
            );
            if let Some(pods) = pods {
                spec.snapshot_pod_ips = snapshot_pod_ips(&pods)?;
            }
        }
    } else {
        ensure!(
            case.nodes.iter().all(|node| node.snapshot_node.is_none()),
            "snapshot_node requires snapshot_metadata"
        );
    }
    Ok((case, specs, missing_cores))
}

/// Reject ambiguous node attribution before creating any output.
pub fn validate_specs(specs: &[NodeInputSpec]) -> Result<Vec<MissingPodCore>> {
    let mut nodes = HashSet::new();
    let mut manifests = HashSet::new();
    let mut missing_cores = Vec::new();
    for spec in specs {
        let missing_start = missing_cores.len();
        let mut target_ids = HashSet::new();
        let kernel = DumpCase::open(&spec.kernel_dump_dir, false)?;
        if !nodes.insert(kernel.source_node_name().to_ascii_lowercase()) {
            bail!(
                "Duplicate node name '{}'; keep separate clusters/captures in separate cases",
                kernel.source_node_name()
            );
        }
        for path in &spec.isf_candidates {
            if !path.exists() {
                bail!("ISF path does not exist: {}", path.display());
            }
        }
        for path in &spec.pod_manifest_paths {
            let resolved = fs::canonicalize(path)
                .with_context(|| format!("Cannot locate PodDump manifest {}", path.display()))?;
            if !manifests.insert(resolved) {
                bail!("Duplicate PodDump manifest: {}", path.display());
            }
            let pod = load_pod_manifest_detailed(path, &spec.pod_core_dirs, false)?;
            for target_id in pod
                .targets
                .iter()
                .map(|target| &target.target_id)
                .chain(pod.missing_cores.iter().map(|core| &core.target_id))
            {
                if !target_ids.insert(target_id.clone()) {
                    bail!("Duplicate Core target identity: {target_id}");
                }
            }
            missing_cores.extend(pod.missing_cores);
            if let Some(boot) = pod.boot_id.as_deref().filter(|s| !s.is_empty()) {
                let kboot = kernel.source_boot_id();
                if !kboot.is_empty() && !boot.eq_ignore_ascii_case(kboot) {
                    bail!(
                        "PodDump boot_id does not match node '{}': {}",
                        kernel.source_node_name(),
                        path.display()
                    );
                }
            }
            if !kernel.is_raw_lime_only() {
                if let Some(node) = pod.node.as_deref().filter(|s| !s.is_empty()) {
                    if !node.eq_ignore_ascii_case(kernel.source_node_name()) {
                        bail!(
                            "PodDump node does not match '{}': {}",
                            kernel.source_node_name(),
                            path.display()
                        );
                    }
                }
            }
        }
        for path in &spec.container_core_manifests {
            let resolved = fs::canonicalize(path).with_context(|| {
                format!("Cannot locate container Core manifest {}", path.display())
            })?;
            if !manifests.insert(resolved) {
                bail!("Duplicate Core manifest: {}", path.display());
            }
            let (manifest, targets) = load_container_core_manifest(path, spec.verify_hashes)?;
            if !manifest
                .boot_id
                .eq_ignore_ascii_case(kernel.source_boot_id())
            {
                bail!(
                    "Container Core boot_id does not match node '{}': {}",
                    kernel.source_node_name(),
                    path.display()
                );
            }
            if !kernel.is_raw_lime_only()
                && !manifest
                    .node
                    .eq_ignore_ascii_case(kernel.source_node_name())
            {
                bail!(
                    "Container Core node does not match '{}': {}",
                    kernel.source_node_name(),
                    path.display()
                );
            }
            for target in targets {
                let identity = format!("{}:{}", target.host_pid, target.starttime_ticks);
                if missing_cores[missing_start..]
                    .iter()
                    .any(|core| core.target_id == identity)
                {
                    bail!("Duplicate Core target identity: {identity}");
                }
                if !target_ids.insert(target.target_id.clone()) {
                    bail!("Duplicate Core target identity: {}", target.target_id);
                }
            }
        }
        for path in &spec.daemon_core_paths {
            validate_elf_core_file(path).with_context(|| {
                format!(
                    "Invalid daemon core {} (expected ELF64 ET_CORE)",
                    path.display()
                )
            })?;
        }
    }
    Ok(missing_cores)
}

pub fn init_case(path: &Path) -> Result<()> {
    use std::io::Write;
    let value = CaseFile {
        version: 1,
        cluster: "lab".into(),
        snapshot_metadata: None,
        service_ips: BTreeSet::new(),
        nodes: vec![CaseNode {
            kernel_dump: "evidence/node_1/kernel".into(),
            isf: "evidence/symbols/kernel.isf.json".into(),
            snapshot_node: None,
            pod_manifests: vec!["evidence/node_1/pod/manifest.json".into()],
            pod_core_dirs: vec![],
            container_core_manifests: vec![],
            daemon_cores: vec![],
        }],
    };
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| {
            format!(
                "Cannot create {}; existing files are preserved",
                path.display()
            )
        })?;
    writeln!(file, "{}", serde_json::to_string_pretty(&value)?)?;
    Ok(())
}

pub fn case_scope(case: Option<&CaseFile>, specs: &[NodeInputSpec]) -> Result<Vec<u8>> {
    let nodes = specs
        .iter()
        .map(|spec| {
            let kernel = DumpCase::open(&spec.kernel_dump_dir, false)?;
            Ok(serde_json::json!({
                "node": kernel.source_node_name(),
                "boot_id": kernel.source_boot_id(),
                "kernel_manifest_sha256": kernel.manifest_sha256,
                "kernel_dump": fs::canonicalize(&spec.kernel_dump_dir)?,
                "pod_manifests": spec.pod_manifest_paths,
                "container_core_manifests": spec.container_core_manifests,
                "isf_candidates": spec.isf_candidates,
            }))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(serde_json::to_vec_pretty(&serde_json::json!({
        "version": 1, "cluster": case.map(|case| &case.cluster), "nodes": nodes, "atomic_snapshot": false,
        "snapshot_metadata": case.and_then(|case| case.snapshot_metadata.as_deref()),
        "service_ips": case.into_iter().flat_map(|case| &case.service_ips).collect::<Vec<_>>(),
    }))?)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    version: u32,
    out: PathBuf,
}

pub fn select_output(path: &Path) -> Result<PathBuf> {
    let resolved = fs::canonicalize(path)
        .with_context(|| format!("Cannot locate analysis result {}", path.display()))?;
    AnalysisReader::open(&resolved)?;
    let value = Selection {
        version: 1,
        out: resolved.clone(),
    };
    fs::write(CONTEXT_FILE, serde_json::to_vec_pretty(&value)?)?;
    Ok(resolved)
}

pub fn resolve_output(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = explicit {
        return Ok(path.to_owned());
    }
    if let Some(path) = ["KKROW_OUT", "RRUDROK_OUT"]
        .into_iter()
        .filter_map(std::env::var_os)
        .find(|s| !s.is_empty())
    {
        return Ok(path.into());
    }
    for file in [CONTEXT_FILE, LEGACY_CONTEXT_FILE] {
        let data = match fs::read(file) {
            Ok(data) => data,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err).with_context(|| format!("Cannot read {file}")),
        };
        let value: Selection = serde_json::from_slice(&data)
            .with_context(|| format!("Invalid {file}; run `kkrow use <DIR>` again"))?;
        if value.version != 1 {
            bail!("Unsupported {file} version");
        }
        return Ok(value.out);
    }
    if Path::new("analysis.db").is_file() {
        return std::env::current_dir().map_err(Into::into);
    }
    bail!("Select a result: kkrow use <DIR> (or pass -o <DIR>)")
}
