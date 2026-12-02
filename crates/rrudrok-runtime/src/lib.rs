//! Runtime analysis engine: identifies Go / Rust / Native / Managed runtimes and
//! produces unified TargetAnalysisResult outputs (`engine = "runtime"`).

mod call_evidence;
mod call_inputs;
pub mod code_idioms;
pub mod code_recon;
pub mod core_scan;
pub mod go_objects;
pub mod go_rt;
pub mod heap_glibc;
pub mod identify;
pub mod lib_extract;
pub mod native_rt;
pub mod rust_rt;
pub mod rust_scope;
pub mod rust_view;
pub mod tls_carve;

use code_recon::{CodeReport, ReconstructedFunction};
use rayon::prelude::*;
use rrudrok_core::elf_core::{ElfCore, PodTarget};
use rrudrok_core::elf_image::safe_text;
use rrudrok_core::progress::Reporter;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub const FEATURES: &[&str] = &["code", "objects", "goroutines", "frames", "types"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceRecordItem {
    pub record_id: String,
    pub target_id: String,
    pub input_id: String,
    pub kind: String,
    pub detail_file: Option<String>,
    pub json_pointer: Option<String>,
    pub payload: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetObservationRecord {
    pub target_id: String,
    pub section: String,
    pub record_id: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeUnitRecord {
    pub unit_id: String,
    pub target_id: String,
    pub input_id: String,
    pub module_id: String,
    pub name: String,
    pub kind: String,
    pub record_id: String,
    pub start_addr: u64,
    pub end_addr: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeRepRecord {
    pub representation_id: String,
    pub unit_id: String,
    pub kind: String,
    pub producer: String,
    pub producer_version: String,
    pub status: String,
    pub record_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapturedBlobRecord {
    pub blob_id: String,
    pub input_id: String,
    pub address_space: String,
    pub start_addr: u64,
    pub file_offset: Option<u64>,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeObjectRecord {
    pub object_id: String,
    pub target_id: String,
    pub input_id: String,
    pub address: Option<u64>,
    pub type_name: String,
    pub object_kind: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeRootRecord {
    pub root_id: String,
    pub target_id: String,
    pub input_id: String,
    pub kind: String,
    pub root_name: Option<String>,
    pub goroutine_address: Option<String>,
    pub frame_index: Option<i64>,
    pub slot_address: u64,
    pub value_address: Option<u64>,
    pub func_name: Option<String>,
    pub raw_pc: Option<u64>,
    pub argp: Option<u64>,
    pub frame_identity: Option<String>,
    pub status: String,
    pub target_object_id: Option<String>,
    pub basis: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeLinkRecord {
    pub link_id: String,
    pub target_id: String,
    pub input_id: String,
    pub source_id: String,
    pub dst_id: String,
    pub relationship: String,
    pub member_name: Option<String>,
    pub element_index: Option<i64>,
    pub status: String,
    pub record_id: Option<String>,
    pub basis: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GoroutineRowRecord {
    pub target_id: String,
    pub goid: String,
    pub g_address: Option<String>,
    #[serde(default)]
    pub tid: Option<i64>,
    pub atomicstatus: Option<i64>,
    pub status_label: Option<String>,
    pub waitreason: Option<String>,
    pub top_func_name: Option<String>,
    pub top_pc: Option<String>,
    pub stack_lo: Option<String>,
    pub stack_hi: Option<String>,
    pub frame_count: i64,
    pub detail_file: Option<String>,
    pub json_pointer: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityRecord {
    pub feature: String,
    pub status: String,
    pub target_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeIssueRecord {
    pub code: String,
    pub severity: String,
    pub target_id: String,
    pub runtime: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TargetAnalysisResult {
    pub target_id: String,
    /// Must always remain "runtime" across native/rust/go/unsupported backends.
    pub engine: String,
    pub runtime: String,
    pub version: Option<String>,
    pub status: String,
    pub records: Vec<EvidenceRecordItem>,
    pub observations: Vec<TargetObservationRecord>,
    pub code_units: Vec<CodeUnitRecord>,
    pub code_reps: Vec<CodeRepRecord>,
    pub blobs: Vec<CapturedBlobRecord>,
    pub runtime_objects: Vec<RuntimeObjectRecord>,
    pub goroutines: Vec<GoroutineRowRecord>,
    pub capabilities: Vec<CapabilityRecord>,
    pub runtime_issues: Vec<RuntimeIssueRecord>,
    #[serde(default)]
    pub core_scan: Option<core_scan::CoreGenericScan>,
    #[serde(default)]
    pub runtime_roots: Vec<RuntimeRootRecord>,
    #[serde(default)]
    pub runtime_links: Vec<RuntimeLinkRecord>,
}

pub fn analyze_targets(targets: &[PodTarget]) -> Vec<TargetAnalysisResult> {
    targets.par_iter().map(analyze_target).collect()
}

pub fn analyze_target(target: &PodTarget) -> TargetAnalysisResult {
    analyze_target_with_progress(target, &Reporter::default())
}

pub fn analyze_target_with_progress(
    target: &PodTarget,
    progress: &Reporter,
) -> TargetAnalysisResult {
    let progress = progress.for_target(target);
    let stage = progress.start("runtime", "open Core");
    if !target.core_path.is_file() {
        stage.finish("unavailable");
        return make_unavailable_target(target, "Target core dump missing");
    }
    let core = match ElfCore::open_with_mappings(&target.core_path, &target.manifest_mappings) {
        Ok(c) => c,
        Err(e) => {
            stage.finish("unavailable");
            return make_unavailable_target(target, &format!("Failed to parse Core ELF: {e}"));
        }
    };
    stage.finish("complete");
    analyze_elf_core_with_target(target, &core, &progress)
}

pub fn analyze_elf_core_with_target(
    target: &PodTarget,
    core: &ElfCore,
    progress: &Reporter,
) -> TargetAnalysisResult {
    let progress = progress.for_target(target);
    let stage = progress.start("runtime", "HTTP buffers / credentials");
    let core_scan = Some(core_scan::scan_elf_core_generic(core));
    stage.finish("complete");
    let stage = progress.start("runtime", "identify runtime / version");
    let identity = identify::identify_runtime(core);
    stage.finish("complete");
    let progress = progress.with_runtime(&identity.kind, identity.version.as_deref());
    let stage = progress.start("runtime", &format!("{} analysis", identity.kind));
    let mut res = match identity.kind.as_str() {
        "native" => native_rt::analyze_native_with_progress(target, core, &identity, &progress),
        "rust" => rust_rt::analyze_rust_with_progress(target, core, &identity, &progress),
        "go" => go_rt::analyze_go_with_progress(target, core, &identity, &progress),
        other => make_unsupported_managed(target, other, &identity),
    };
    if identity.kind == "rust" && res.status == "unavailable" {
        stage.finish(&res.status);
        return res;
    }
    if matches!(identity.kind.as_str(), "native" | "rust")
        || (identity.kind == "go" && res.status != "unavailable")
    {
        let tls_stage = progress.start("runtime", "TLS key schedule / cipher state carving");
        if let Some(mat) = tls_carve::scan_core_tls_material_raw(&target.target_id, core) {
            let prefix = format!("runtime:core:{}", target.target_id);
            let core_input_id = if target.capture_status == "resident_daemon_lime" {
                "lime:primary".to_string()
            } else {
                format!("core:{}", target.target_id)
            };
            if let Ok(payload) = serde_json::to_value(&mat) {
                res.records.push(EvidenceRecordItem {
                    record_id: format!("{prefix}:tls_material"),
                    target_id: target.target_id.clone(),
                    input_id: core_input_id.clone(),
                    kind: "runtime_tls_material".to_string(),
                    detail_file: Some("runtime-state.json".to_string()),
                    json_pointer: Some("/tls_material".to_string()),
                    payload,
                });
            }

            let mut emitted_hexes: std::collections::HashSet<String> =
                std::collections::HashSet::new();
            let mut carved_idx = 0usize;
            for aes in &mat.aes_schedules {
                let k_low = aes.key_hex.to_ascii_lowercase();
                if k_low.len() < 32 || !emitted_hexes.insert(k_low.clone()) {
                    continue;
                }
                let cipher_name = match k_low.len() / 2 {
                    32 => "AES-256",
                    24 => "AES-192",
                    _ => "AES-128",
                };
                let obj_id = format!("{prefix}:object:carved_crypto:{carved_idx}");
                carved_idx += 1;
                res.records.push(EvidenceRecordItem {
                    record_id: obj_id.clone(),
                    target_id: target.target_id.clone(),
                    input_id: core_input_id.clone(),
                    kind: "carved_crypto_material".to_string(),
                    detail_file: Some("runtime-state.json".to_string()),
                    json_pointer: Some(format!("/carved_crypto/{}", carved_idx - 1)),
                    payload: serde_json::json!({
                        "id": format!("carved_aes_{}", carved_idx - 1),
                        "holder": "writable_memory_scan",
                        "kind": "carved_crypto_material",
                        "category": "crypto",
                        "cipher": cipher_name,
                        "type_name": format!("crypto.key_schedule.{cipher_name}"),
                        "key_hex": k_low,
                        "word_swapped": aes.word_swapped,
                        "neighborhood_count": aes.neighborhoods_hex.len(),
                        "basis": "tls_carve:aes_key_schedule_scan",
                    }),
                });
                res.observations.push(TargetObservationRecord {
                    target_id: target.target_id.clone(),
                    section: "objects".to_string(),
                    record_id: obj_id.clone(),
                    status: "available".to_string(),
                });
                res.runtime_objects.push(RuntimeObjectRecord {
                    object_id: obj_id,
                    target_id: target.target_id.clone(),
                    input_id: core_input_id.clone(),
                    address: None,
                    type_name: format!("crypto.key_schedule.{cipher_name}"),
                    object_kind: "carved_crypto_material".to_string(),
                    status: "observed".to_string(),
                });
            }
            for cc in &mat.chacha_candidates {
                let k_low = hex::encode(cc.key);
                if !emitted_hexes.insert(k_low.clone()) {
                    continue;
                }
                let obj_id = format!("{prefix}:object:carved_crypto:{carved_idx}");
                carved_idx += 1;
                res.records.push(EvidenceRecordItem {
                    record_id: obj_id.clone(),
                    target_id: target.target_id.clone(),
                    input_id: core_input_id.clone(),
                    kind: "carved_crypto_material".to_string(),
                    detail_file: Some("runtime-state.json".to_string()),
                    json_pointer: Some(format!("/carved_crypto/{}", carved_idx - 1)),
                    payload: serde_json::json!({
                        "id": format!("carved_chacha_{}", carved_idx - 1),
                        "holder": "writable_memory_scan",
                        "kind": "carved_crypto_material",
                        "category": "crypto",
                        "cipher": "ChaCha20-Poly1305",
                        "type_name": "crypto.key_schedule.ChaCha20-Poly1305",
                        "key_hex": k_low,
                        "nonce_sample_hex": hex::encode(cc.nonce_sample),
                        "basis": format!("tls_carve:{}", cc.basis),
                    }),
                });
                res.observations.push(TargetObservationRecord {
                    target_id: target.target_id.clone(),
                    section: "objects".to_string(),
                    record_id: obj_id.clone(),
                    status: "available".to_string(),
                });
                res.runtime_objects.push(RuntimeObjectRecord {
                    object_id: obj_id,
                    target_id: target.target_id.clone(),
                    input_id: core_input_id.clone(),
                    address: None,
                    type_name: "crypto.key_schedule.ChaCha20-Poly1305".to_string(),
                    object_kind: "carved_crypto_material".to_string(),
                    status: "observed".to_string(),
                });
            }
        }
        tls_stage.finish("complete");
    }
    res.core_scan = core_scan;
    stage.finish(&res.status);
    res
}

/// Reconstruct functions, CFG, disassembly, and pseudocode directly from kernel-recovered ELF64 bytes
/// (e.g., `memfd:` or unlinked cached files in `memory.lime`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FunctionRecoveryCoverage {
    pub name: String,
    pub start_addr: u64,
    pub end_addr: u64,
    pub recovered_bytes: u64,
    pub expected_bytes: u64,
    pub status: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ElfCodeCoverageSummary {
    pub functions_total: usize,
    pub functions_complete: usize,
    pub functions_partial: usize,
    pub functions_unrecovered: usize,
    #[serde(default)]
    pub functions: Vec<FunctionRecoveryCoverage>,
}

fn summarize_elf_code_coverage(
    core: &ElfCore,
    ctx: &rrudrok_core::elf_image::ElfAnalysisContext,
    code: &CodeReport,
) -> ElfCodeCoverageSummary {
    use rrudrok_core::elf_core::{normalize_file_byte_ranges, FileByteRange};
    use std::collections::BTreeMap;

    let mut by_start: BTreeMap<u64, (u64, String, Option<&ReconstructedFunction>)> =
        BTreeMap::new();
    for (start, end, name, _) in &ctx.functions {
        if *end > *start {
            by_start
                .entry(*start)
                .and_modify(|e| {
                    e.0 = e.0.max(*end);
                    if e.1.is_empty() && !name.is_empty() {
                        e.1 = name.clone();
                    }
                })
                .or_insert((*end, name.clone(), None));
        }
    }
    for rf in &code.functions {
        by_start
            .entry(rf.start)
            .and_modify(|e| {
                e.2 = Some(rf);
                if e.0 <= rf.start && rf.end > rf.start {
                    e.0 = rf.end;
                }
                if e.1.is_empty() && !rf.display_name.is_empty() {
                    e.1 = rf.display_name.clone();
                }
            })
            .or_insert((rf.end.max(rf.start), rf.display_name.clone(), Some(rf)));
    }

    let mut summary = ElfCodeCoverageSummary::default();
    for (start, (expected_end, name, opt_rf)) in by_start {
        let expected_bytes = expected_end.saturating_sub(start);
        let mut cov_ranges = Vec::new();
        for seg in &core.segments {
            let seg_end = seg.p_vaddr.saturating_add(seg.p_filesz);
            let ov_start = start.max(seg.p_vaddr);
            let ov_end = expected_end.min(seg_end);
            if ov_end > ov_start {
                cov_ranges.push(FileByteRange {
                    start: ov_start,
                    end: ov_end,
                });
            }
        }
        let recovered_bytes: u64 = normalize_file_byte_ranges(&cov_ranges)
            .into_iter()
            .map(|r| r.end - r.start)
            .sum();
        let has_insns = opt_rf.is_some_and(|rf| !rf.instructions.is_empty());
        let status = if expected_bytes == 0 {
            if has_insns {
                "complete"
            } else {
                "unrecovered"
            }
        } else if recovered_bytes == 0 {
            "unrecovered"
        } else if recovered_bytes < expected_bytes {
            "partial"
        } else if has_insns {
            "complete"
        } else {
            "unrecovered"
        };
        summary.functions_total += 1;
        match status {
            "complete" => summary.functions_complete += 1,
            "partial" => summary.functions_partial += 1,
            _ => summary.functions_unrecovered += 1,
        }
        summary.functions.push(FunctionRecoveryCoverage {
            name,
            start_addr: start,
            end_addr: expected_end,
            recovered_bytes,
            expected_bytes,
            status: status.to_string(),
        });
    }
    summary
}

pub fn reconstruct_elf_image_bytes(
    input_id: &str,
    target_id: &str,
    module_path: &str,
    bytes: &[u8],
) -> anyhow::Result<Option<TargetAnalysisResult>> {
    let full = rrudrok_core::elf_core::FileByteRange {
        start: 0,
        end: bytes.len() as u64,
    };
    reconstruct_elf_image_inner(input_id, target_id, module_path, bytes, &[full], None)
}

/// Reconstruct ELF functions and return per-function coverage summary restricted to `covered_ranges`.
pub fn reconstruct_elf_image_with_coverage(
    input_id: &str,
    target_id: &str,
    module_path: &str,
    bytes: &[u8],
    covered_ranges: &[rrudrok_core::elf_core::FileByteRange],
) -> anyhow::Result<Option<(TargetAnalysisResult, ElfCodeCoverageSummary)>> {
    let mut cov = ElfCodeCoverageSummary::default();
    let res = reconstruct_elf_image_inner(
        input_id,
        target_id,
        module_path,
        bytes,
        covered_ranges,
        Some(&mut cov),
    )?;
    Ok(res.map(|r| (r, cov)))
}

fn reconstruct_elf_image_inner(
    input_id: &str,
    target_id: &str,
    module_path: &str,
    bytes: &[u8],
    covered_ranges: &[rrudrok_core::elf_core::FileByteRange],
    cov_out: Option<&mut ElfCodeCoverageSummary>,
) -> anyhow::Result<Option<TargetAnalysisResult>> {
    use rrudrok_core::elf_core::{inspect_elf_bytes, ElfByteClassification};
    let e_entry = match inspect_elf_bytes(bytes) {
        ElfByteClassification::ValidElf64X86_64 { e_entry, .. } => e_entry,
        _ => return Ok(None),
    };
    let vpath = std::path::PathBuf::from(module_path);
    let core = ElfCore::from_elf_image_bytes_with_coverage(vpath.clone(), bytes, covered_ranges)?;
    let mut ctx = rrudrok_core::elf_image::ElfAnalysisContext::build(&core);
    code_recon::discover_eh_less_functions(&core, &mut ctx);
    let mut seeds = Vec::new();
    if let Some(at_entry) = core.auxv_value(9) {
        seeds.push(at_entry);
    } else if e_entry != 0 {
        seeds.push(e_entry);
    }
    let prefix = format!("kernel:elf:{target_id}");
    let dummy_target = PodTarget {
        target_id: target_id.to_string(),
        host_pid: 0,
        starttime_ticks: 0,
        pod_uid: None,
        pod_name: None,
        pod_namespace: None,
        container_id: None,
        container_name: None,
        cgroup: None,
        executable: Some(module_path.to_string()),
        args: Vec::new(),
        capture_status: "kernel_pagecache".to_string(),
        core_sha256: None,
        begin_ns: None,
        end_ns: None,
        core_path: vpath,
        manifest_path: std::path::PathBuf::new(),
        manifest_mappings: Vec::new(),
    };
    let (go_hits, _) = identify::scan_go_buildinfo_bytes(0, bytes);
    let ident = identify::identify_runtime(&core);
    let dialect = if !go_hits.is_empty() || ident.kind == "go" {
        code_recon::RuntimeDialect::Go
    } else if ident.kind == "rust" {
        code_recon::RuntimeDialect::Rust
    } else if ident.language_hint.contains("cpp")
        || ctx
            .symbols_by_addr
            .values()
            .any(|s| s.raw_name.starts_with("_Z"))
    {
        code_recon::RuntimeDialect::NativeCpp
    } else {
        code_recon::RuntimeDialect::NativeC
    };
    let code = code_recon::reconstruct_code_with_dialect(&core, &ctx, dialect, None, &seeds, None);
    if let Some(out) = cov_out {
        *out = summarize_elf_code_coverage(&core, &ctx, &code);
    }

    let mut records = Vec::new();
    let mut code_units = Vec::new();
    let mut code_reps = Vec::new();
    let mut blobs = Vec::new();
    make_code_records(
        &dummy_target,
        &prefix,
        input_id,
        "kernel_recovered_elf_function",
        "kernel_elf_reconstructor",
        "0.1.0",
        &code,
        &mut records,
        &mut code_units,
        &mut code_reps,
        &mut blobs,
    );
    let go_version = go_hits.first().map(|h| h.raw_version.clone());
    if let Some(hit) = go_hits.first() {
        records.push(EvidenceRecordItem {
            record_id: format!("{prefix}:buildinfo"),
            target_id: target_id.to_string(),
            input_id: input_id.to_string(),
            kind: "elf_buildinfo".to_string(),
            detail_file: None,
            json_pointer: None,
            payload: serde_json::json!({
                "go_version": hit.raw_version,
                "go_release": hit.release,
                "go_module_path": hit.module_path,
                "go_main_module": hit.main_module,
                "go_dependencies": hit.dependencies,
                "basis": "reconstructed_elf_go_buildinfo",
            }),
        });
    }

    Ok(Some(TargetAnalysisResult {
        target_id: target_id.to_string(),
        engine: "kernel_elf".to_string(),
        runtime: "elf64".to_string(),
        version: go_version,
        status: code.status,
        records,
        observations: Vec::new(),
        code_units,
        code_reps,
        blobs,
        runtime_objects: Vec::new(),
        goroutines: Vec::new(),
        capabilities: Vec::new(),
        runtime_issues: Vec::new(),
        core_scan: None,
        ..Default::default()
    }))
}

fn make_unavailable_target(target: &PodTarget, msg: &str) -> TargetAnalysisResult {
    let prefix = format!("runtime:core:{}", target.target_id);
    let core_input_id = format!("core:{}", target.target_id);
    let mut records = Vec::new();
    let mut observations = Vec::new();
    let payload = serde_json::json!({
        "runtime": "unknown",
        "status": "unavailable",
        "capture_status": target.capture_status,
        "issues": [msg],
    });
    make_identity_observation(
        target,
        &prefix,
        &core_input_id,
        payload,
        "not_captured",
        &mut records,
        &mut observations,
    );
    let caps = FEATURES
        .iter()
        .map(|f| CapabilityRecord {
            feature: (*f).to_string(),
            status: "not_captured".to_string(),
            target_id: target.target_id.clone(),
        })
        .collect();
    TargetAnalysisResult {
        target_id: target.target_id.clone(),
        engine: "runtime".to_string(),
        runtime: "unknown".to_string(),
        version: None,
        status: "unavailable".to_string(),
        records,
        observations,
        code_units: Vec::new(),
        code_reps: Vec::new(),
        blobs: Vec::new(),
        runtime_objects: Vec::new(),
        goroutines: Vec::new(),
        capabilities: caps,
        runtime_issues: vec![RuntimeIssueRecord {
            code: "target_unavailable".to_string(),
            severity: "warning".to_string(),
            target_id: target.target_id.clone(),
            runtime: "unknown".to_string(),
            message: msg.to_string(),
        }],
        core_scan: None,
        ..Default::default()
    }
}

fn make_unsupported_managed(
    target: &PodTarget,
    runtime_kind: &str,
    identity: &identify::RuntimeIdentity,
) -> TargetAnalysisResult {
    let prefix = format!("runtime:core:{}", target.target_id);
    let core_input_id = format!("core:{}", target.target_id);
    let mut records = Vec::new();
    let mut observations = Vec::new();
    let msg = format!(
        "Managed runtime '{runtime_kind}' identified; deep memory analyzer is unsupported in this release"
    );
    let payload = serde_json::json!({
        "runtime": runtime_kind,
        "version": identity.version,
        "status": "unsupported",
        "routing": { "status": "unsupported", "reasons": identity.basis },
        "identification": identity,
        "capture_status": target.capture_status,
        "issues": [msg],
    });
    make_identity_observation(
        target,
        &prefix,
        &core_input_id,
        payload,
        "unsupported",
        &mut records,
        &mut observations,
    );
    let caps = FEATURES
        .iter()
        .map(|f| CapabilityRecord {
            feature: (*f).to_string(),
            status: "unsupported".to_string(),
            target_id: target.target_id.clone(),
        })
        .collect();
    TargetAnalysisResult {
        target_id: target.target_id.clone(),
        engine: "runtime".to_string(),
        runtime: runtime_kind.to_string(),
        version: identity.version.clone(),
        status: "unsupported".to_string(),
        records,
        observations,
        code_units: Vec::new(),
        code_reps: Vec::new(),
        blobs: Vec::new(),
        runtime_objects: Vec::new(),
        goroutines: Vec::new(),
        capabilities: caps,
        runtime_issues: vec![crate::RuntimeIssueRecord {
            code: "unsupported_runtime".to_string(),
            severity: "warning".to_string(),
            target_id: target.target_id.clone(),
            runtime: runtime_kind.to_string(),
            message: msg,
        }],
        core_scan: None,
        ..Default::default()
    }
}

pub(crate) fn availability(status: &str, count: usize, issues: &[String]) -> &'static str {
    if count > 0 {
        return "available";
    }
    if issues
        .iter()
        .any(|i| i.contains("budget") || i.contains("limit"))
    {
        return "limit_reached";
    }
    match status {
        "unsupported" => "unsupported",
        "failed" => "failed",
        "not_run" => "not_run",
        "unavailable" => "not_captured",
        "invalid" | "conflict" => "parse_error",
        "partial" => "not_captured",
        _ => "no_match",
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_native_capabilities(
    target_id: &str,
    code_status: &str,
    decoded_count: usize,
    code_issues: &[String],
    obj_status: &str,
    obj_count: usize,
    heap_issues: &[String],
    state_status: &str,
    frame_count: usize,
    state_issues: &[String],
    cpp_type_count: usize,
) -> Vec<CapabilityRecord> {
    vec![
        CapabilityRecord {
            feature: "code".to_string(),
            status: availability(code_status, decoded_count, code_issues).to_string(),
            target_id: target_id.to_string(),
        },
        CapabilityRecord {
            feature: "objects".to_string(),
            status: availability(obj_status, obj_count, heap_issues).to_string(),
            target_id: target_id.to_string(),
        },
        CapabilityRecord {
            feature: "goroutines".to_string(),
            status: "unsupported".to_string(),
            target_id: target_id.to_string(),
        },
        CapabilityRecord {
            feature: "frames".to_string(),
            status: availability(state_status, frame_count, state_issues).to_string(),
            target_id: target_id.to_string(),
        },
        CapabilityRecord {
            feature: "types".to_string(),
            status: availability(obj_status, cpp_type_count, &[]).to_string(),
            target_id: target_id.to_string(),
        },
    ]
}

pub(crate) fn build_warnings(
    target_id: &str,
    code: &str,
    issues: &[String],
) -> Vec<RuntimeIssueRecord> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for msg in issues.iter().take(64) {
        if seen.insert(msg) {
            out.push(RuntimeIssueRecord {
                code: code.to_string(),
                severity: "warning".to_string(),
                target_id: target_id.to_string(),
                runtime: "runtime".to_string(),
                message: safe_text(msg),
            });
        }
    }
    out
}

pub(crate) fn make_identity_observation(
    target: &PodTarget,
    prefix: &str,
    core_input_id: &str,
    payload: serde_json::Value,
    obs_status: &str,
    records: &mut Vec<EvidenceRecordItem>,
    observations: &mut Vec<TargetObservationRecord>,
) {
    let rec_id = format!("{prefix}:identity");
    records.push(EvidenceRecordItem {
        record_id: rec_id.clone(),
        target_id: target.target_id.clone(),
        input_id: core_input_id.to_string(),
        kind: "identity".to_string(),
        detail_file: Some("metadata.json".to_string()),
        json_pointer: Some(String::new()),
        payload,
    });
    observations.push(TargetObservationRecord {
        target_id: target.target_id.clone(),
        section: "identity".to_string(),
        record_id: rec_id,
        status: obs_status.to_string(),
    });
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn make_code_records(
    target: &PodTarget,
    prefix: &str,
    core_input_id: &str,
    fn_record_kind: &str,
    producer: &str,
    producer_version: &str,
    code: &CodeReport,
    records: &mut Vec<EvidenceRecordItem>,
    code_units: &mut Vec<CodeUnitRecord>,
    code_reps: &mut Vec<CodeRepRecord>,
    blobs: &mut Vec<CapturedBlobRecord>,
) {
    for (idx, f) in code.functions.iter().enumerate() {
        emit_one_function(
            target,
            prefix,
            core_input_id,
            fn_record_kind,
            producer,
            producer_version,
            idx,
            f,
            records,
            code_units,
            code_reps,
            blobs,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_one_function(
    target: &PodTarget,
    prefix: &str,
    core_input_id: &str,
    fn_record_kind: &str,
    producer: &str,
    producer_version: &str,
    idx: usize,
    f: &ReconstructedFunction,
    records: &mut Vec<EvidenceRecordItem>,
    code_units: &mut Vec<CodeUnitRecord>,
    code_reps: &mut Vec<CodeRepRecord>,
    blobs: &mut Vec<CapturedBlobRecord>,
) {
    let unit_id = format!("{prefix}:function:{:x}", f.start);
    let source = format!("/functions/{idx}");
    let pseudo_rendered = f.rust_view.as_ref().map(|v| v.complete).unwrap_or_else(|| {
        f.pseudocode
            .as_ref()
            .map(|p| p.complete && p.mode != "machine_listing")
            .unwrap_or(false)
    });
    let status = if f.complete && pseudo_rendered {
        "complete"
    } else {
        "partial"
    };

    let mut fn_payload = serde_json::json!({
        "function": {
            "name": f.name,
            "display_name": f.display_name,
            "name_source": f.name_source,
            "entry_pc": format!("{:#x}", f.start),
            "end": format!("{:#x}", f.end),
            "module": f.module,
            "module_path": f.module_path,
            "source_file": f.source_file,
            "source_line": f.source_line,
            "dialect": f.dialect,
            "boundary": f.boundary,
            "reasons": f.reasons,
        },
        "instruction_count": f.instructions.len(),
        "processing_complete": !f.instructions.is_empty() && f.gaps.is_empty(),
        "structured_complete": pseudo_rendered,
        "cfg_closed": f.cfg_closed,
        "call_count": f.calls.len(),
        "issues": f.issues,
        "gaps": f.gaps,
        "execution_history": false,
        "original_source": false,
    });
    if let Some(view) = &f.rust_view {
        fn_payload["primary_representation"] = serde_json::json!("rust_like");
        fn_payload["source_language"] = serde_json::json!("rust");
        fn_payload["source_issues"] = serde_json::json!(view.issues);
    }
    records.push(EvidenceRecordItem {
        record_id: unit_id.clone(),
        target_id: target.target_id.clone(),
        input_id: core_input_id.to_string(),
        kind: fn_record_kind.to_string(),
        detail_file: Some("code-reconstruction.json".to_string()),
        json_pointer: Some(source.clone()),
        payload: fn_payload,
    });
    code_units.push(CodeUnitRecord {
        unit_id: unit_id.clone(),
        target_id: target.target_id.clone(),
        input_id: core_input_id.to_string(),
        module_id: f.module.clone().unwrap_or_else(|| "?".to_string()),
        name: f.display_name.clone(),
        kind: "function".to_string(),
        record_id: unit_id.clone(),
        start_addr: f.start,
        end_addr: f.end,
    });

    if !f.instructions.is_empty() {
        let dis_id = format!("{unit_id}:disassembly:00000000");
        records.push(EvidenceRecordItem {
            record_id: dis_id.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.to_string(),
            kind: "disassembly".to_string(),
            detail_file: Some("code-reconstruction.json".to_string()),
            json_pointer: Some(source.clone()),
            payload: serde_json::json!({
                "text": f.disassembly_text,
                "instructions": f.instructions,
                "execution_history": false,
            }),
        });
        code_reps.push(CodeRepRecord {
            representation_id: dis_id.clone(),
            unit_id: unit_id.clone(),
            kind: "disassembly".to_string(),
            producer: producer.to_string(),
            producer_version: producer_version.to_string(),
            status: status.to_string(),
            record_id: dis_id,
        });

        let cfg_id = format!("{unit_id}:control_flow:00000000");
        records.push(EvidenceRecordItem {
            record_id: cfg_id.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.to_string(),
            kind: "control_flow".to_string(),
            detail_file: Some("code-reconstruction.json".to_string()),
            json_pointer: Some(source.clone()),
            payload: serde_json::json!({
                "blocks": f.blocks,
                "edges": f.edges,
                "calls": f.calls,
                "cfg_closed": f.cfg_closed,
                "execution_history": false,
            }),
        });
        code_reps.push(CodeRepRecord {
            representation_id: cfg_id.clone(),
            unit_id: unit_id.clone(),
            kind: "control_flow".to_string(),
            producer: producer.to_string(),
            producer_version: producer_version.to_string(),
            status: status.to_string(),
            record_id: cfg_id,
        });
    }

    if let Some(ref pseudo) = f.pseudocode {
        let pid = format!("{unit_id}:pseudocode:00000000");
        records.push(EvidenceRecordItem {
            record_id: pid.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.to_string(),
            kind: "pseudocode".to_string(),
            detail_file: Some("code-reconstruction.json".to_string()),
            json_pointer: Some(source.clone()),
            payload: serde_json::json!({
                "text": pseudo.text,
                "line_map": pseudo.line_map,
                "mode": pseudo.mode,
                "status": { "complete": pseudo.complete, "issues": pseudo.issues },
                "literals": f.literals,
                "original_source": false,
                "generated_names": true,
                "executable_source": false,
                "execution_history": false,
            }),
        });
        code_reps.push(CodeRepRecord {
            representation_id: pid.clone(),
            unit_id: unit_id.clone(),
            kind: "pseudocode".to_string(),
            producer: producer.to_string(),
            producer_version: producer_version.to_string(),
            status: status.to_string(),
            record_id: pid,
        });
    }

    if let Some(ref view) = f.rust_view {
        let id = format!("{unit_id}:rust_like:00000000");
        records.push(EvidenceRecordItem {
            record_id: id.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.to_string(),
            kind: "rust_like".to_string(),
            detail_file: Some("code-reconstruction.json".to_string()),
            json_pointer: Some(source.clone()),
            payload: serde_json::json!({
                "text": view.text,
                "line_map": view.line_map,
                "language": "rust",
                "mode": view.mode,
                "unknown_value_representation": if view.mode == "uncertainty_aware_rust" { Some("Option::None") } else { None },
                "continuation_assumes_call_returns": view.mode == "uncertainty_aware_rust",
                "primary": true,
                "literals": f.literals,
                "status": {"complete": view.complete, "issues": view.issues},
                "modeled_instructions": view.modeled_instructions,
                "call_effects": view.call_effects,
                "total_instructions": view.total_instructions,
                "original_source": false,
                "original_types_recovered": false,
                "generated_names": true,
                "executable_source": false,
                "compilation_verified": false,
                "execution_history": false,
                "model": if view.mode == "uncertainty_aware_rust" {
                    "conditional_continuation_with_unknown_registers_flags_and_memory"
                } else { "entry_gpr_values_to_exit_rax_and_memory_effects" },
            }),
        });
        code_reps.push(CodeRepRecord {
            representation_id: id.clone(),
            unit_id: unit_id.clone(),
            kind: "rust_like".to_string(),
            producer: producer.to_string(),
            producer_version: producer_version.to_string(),
            status: if view.complete { "complete" } else { "partial" }.to_string(),
            record_id: id,
        });
    }

    const BLOB_CHUNK: usize = 1024 * 1024;
    for (frag_num, (va, file_off, data)) in f.fragments.iter().enumerate() {
        for (chunk_i, chunk) in data.chunks(BLOB_CHUNK).enumerate() {
            let offset = chunk_i * BLOB_CHUNK;
            let bid = format!("{unit_id}:bytes:{frag_num}:{offset}");
            blobs.push(CapturedBlobRecord {
                blob_id: bid.clone(),
                input_id: core_input_id.to_string(),
                address_space: "process_virtual".to_string(),
                start_addr: va + offset as u64,
                file_offset: file_off.map(|fo| fo + offset as u64),
                data: chunk.to_vec(),
            });
            records.push(EvidenceRecordItem {
                record_id: bid.clone(),
                target_id: target.target_id.clone(),
                input_id: core_input_id.to_string(),
                kind: "machine_code".to_string(),
                detail_file: Some("code-reconstruction.json".to_string()),
                json_pointer: Some(source.clone()),
                payload: serde_json::json!({ "blob_ids": [bid] }),
            });
            code_reps.push(CodeRepRecord {
                representation_id: bid.clone(),
                unit_id: unit_id.clone(),
                kind: "machine_code".to_string(),
                producer: producer.to_string(),
                producer_version: producer_version.to_string(),
                status: "captured".to_string(),
                record_id: bid,
            });
        }
    }
}

pub(crate) fn syscalls_name(nr: i64) -> String {
    match nr {
        0 => "read",
        1 => "write",
        3 => "close",
        7 => "poll",
        17 => "pread64",
        18 => "pwrite64",
        19 => "readv",
        20 => "writev",
        23 => "select",
        34 => "pause",
        35 => "nanosleep",
        42 => "connect",
        43 => "accept",
        44 => "sendto",
        45 => "recvfrom",
        46 => "sendmsg",
        47 => "recvmsg",
        56 => "clone",
        61 => "wait4",
        202 => "futex",
        230 => "clock_nanosleep",
        232 => "epoll_wait",
        247 => "waitid",
        270 => "pselect6",
        271 => "ppoll",
        281 => "epoll_pwait",
        288 => "accept4",
        435 => "clone3",
        441 => "epoll_pwait2",
        _ => return format!("syscall#{nr}"),
    }
    .to_string()
}
