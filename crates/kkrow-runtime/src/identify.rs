//! Runtime identification from captured ELF memory without touching host binaries.

use kkrow_core::elf_core::{ElfCore, MappingInfo};
use regex::bytes::Regex as BytesRegex;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{LazyLock, OnceLock};

const RUST_PROFILES_JSON: &str = include_str!("../data/rust_profiles.json");
const RUST_ADDITIONAL_PROFILES_JSON: &str = include_str!("../data/rust_profiles_additional.json");
const GO_BUILDINFO_MAGIC: &[u8] = b"\xff Go buildinf:";
const GO_SETTINGS_START: [u8; 16] = [
    0x30, 0x77, 0xaf, 0x0c, 0x92, 0x74, 0x08, 0x02, 0x41, 0xe1, 0xc1, 0x07, 0xe6, 0xd6, 0x18, 0xe6,
];
const GO_SETTINGS_END: [u8; 16] = [
    0xf9, 0x32, 0x43, 0x31, 0x86, 0x18, 0x20, 0x72, 0x00, 0x82, 0x42, 0x10, 0x41, 0x16, 0xd8, 0xf2,
];

#[derive(Debug, Clone, Deserialize)]
pub struct RustProfileData {
    pub commit: String,
    pub release: String,
    pub layouts: HashMap<String, usize>,
    #[serde(default)]
    pub layout_sources: HashMap<String, String>,
    #[serde(default)]
    pub sizes: HashMap<String, usize>,
    #[serde(default)]
    pub signatures: HashMap<String, String>,
    #[serde(default)]
    pub missing: Vec<String>,
}

fn rust_profiles() -> &'static BTreeMap<String, RustProfileData> {
    static PROFILES: OnceLock<BTreeMap<String, RustProfileData>> = OnceLock::new();
    PROFILES.get_or_init(|| {
        let mut profiles =
            serde_json::from_str::<BTreeMap<String, RustProfileData>>(RUST_PROFILES_JSON)
                .expect("invalid embedded Rust profiles");
        let additional = serde_json::from_str::<BTreeMap<String, RustProfileData>>(
            RUST_ADDITIONAL_PROFILES_JSON,
        )
        .expect("invalid additional Rust profiles");
        for (key, profile) in additional {
            assert!(
                !profiles.contains_key(&key),
                "duplicate Rust profile: {key}"
            );
            profiles.insert(key, profile);
        }
        profiles
    })
}

pub fn lookup_rust_profile(
    release: Option<&str>,
    commit: Option<&str>,
) -> Option<(&'static String, &'static RustProfileData)> {
    let map = rust_profiles();
    if let Some(c) = commit {
        if let Some(found) = map.iter().find(|(_, p)| p.commit.eq_ignore_ascii_case(c)) {
            return Some(found);
        }
    }
    if let Some(r) = release {
        let key = format!("rust-{r}-x86_64-unknown-linux-gnu");
        if let Some((k, v)) = map.get_key_value(&key) {
            return Some((k, v));
        }
        if let Some(found) = map.iter().find(|(_, p)| p.release == r) {
            return Some(found);
        }
    }
    None
}

pub fn lookup_rust_profile_for_libc(
    release: Option<&str>,
    commit: Option<&str>,
    libc_family: &str,
) -> Option<(&'static String, &'static RustProfileData)> {
    // Every embedded Rust profile currently describes x86_64-unknown-linux-gnu.
    // A compiler release alone does not make that layout or signature profile
    // applicable to a musl or otherwise unidentified executable.
    if libc_family != "glibc" {
        return None;
    }
    lookup_rust_profile(release, commit)
}

pub fn format_family_for_release(release: &str) -> &'static str {
    let parts: Vec<u32> = release
        .split('.')
        .filter_map(|p| p.parse::<u32>().ok())
        .collect();
    if parts.len() >= 2 && (parts[0] > 1 || (parts[0] == 1 && parts[1] >= 93)) {
        "template"
    } else {
        "pieces"
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolchainHit {
    pub commit_hash: String,
    pub release: Option<String>,
    pub occurrences: usize,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrateHit {
    pub name: String,
    pub version: String,
    pub occurrences: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeIdentity {
    pub kind: String,
    pub version: Option<String>,
    pub routing_status: String,
    pub basis: Vec<String>,
    pub language_hint: String,
    pub language_evidence: Vec<String>,
    pub libc_family: String,
    pub libc_paths: Vec<String>,
    pub rustc_commit: Option<String>,
    pub rustc_release: Option<String>,
    pub profile_key: Option<String>,
    pub toolchains: Vec<ToolchainHit>,
    pub crates: Vec<CrateHit>,
    pub markers: Vec<String>,
    pub go_settings: BTreeMap<String, String>,
    pub go_buildinfo_addr: Option<u64>,
    pub go_search: Option<String>,
    pub go_search_reasons: Vec<String>,
    pub go_module_path: Option<String>,
    pub go_main_module: Option<String>,
    pub go_dependencies: Vec<String>,
}

pub fn identify_runtime(core: &ElfCore) -> RuntimeIdentity {
    let (libc_family, libc_paths) = detect_libc(core);
    let main_path = core.main_image_path().map(|s| s.to_string());
    let main_ranges = collect_image_ranges(core, main_path.as_deref());

    // 1. Go BuildInfo check inside the main executable (first priority per SDK policy).
    let (go_candidates, go_reasons) = scan_go_buildinfo(core, &main_ranges);
    if let Some(best) = go_candidates.first() {
        let (routing_status, extra_reasons) = evaluate_go_routing(best);
        let mut basis = vec![format!(
            "Go build information at {:#x}: {}",
            best.address, best.raw_version
        )];
        for r in &extra_reasons {
            basis.push(r.clone());
        }
        return RuntimeIdentity {
            kind: "go".to_string(),
            version: Some(best.raw_version.clone()),
            routing_status,
            basis,
            language_hint: "go".to_string(),
            language_evidence: vec![format!("BuildInfo {}", best.raw_version)],
            libc_family,
            libc_paths,
            rustc_commit: None,
            rustc_release: None,
            profile_key: if evaluate_go_routing(best).0 == "selected" {
                Some(best.release.clone())
            } else {
                None
            },
            toolchains: Vec::new(),
            crates: Vec::new(),
            markers: Vec::new(),
            go_settings: best.settings.clone(),
            go_buildinfo_addr: Some(best.address),
            go_search: Some("found".to_string()),
            go_search_reasons: go_reasons,
            go_module_path: best.module_path.clone(),
            go_main_module: best.main_module.clone(),
            go_dependencies: best.dependencies.clone(),
        };
    }

    // 2. Managed runtime libraries check (kept separate; returned after checking Rust).
    let managed = detect_managed_runtime(core);

    // 3. Rust toolchain paths & runtime markers inside the main executable.
    let mut rust_scan = scan_rust_evidence(core, &main_ranges);
    if rust_scan.toolchains.is_empty()
        && rust_scan
            .markers
            .iter()
            .filter(|m| !m.starts_with("alloc_"))
            .count()
            < 2
    {
        // Independent standard-library code fingerprints establish a language candidate,
        // never an exact compiler release. Optimized code may match several releases.
        static INDEX: OnceLock<HashMap<String, BTreeSet<String>>> = OnceLock::new();
        let index = INDEX.get_or_init(|| {
            let mut out: HashMap<String, BTreeSet<String>> = HashMap::new();
            for p in rust_profiles().values() {
                for (sig, name) in &p.signatures {
                    if name.starts_with("std::")
                        || name.starts_with("core::")
                        || name.starts_with("alloc::")
                    {
                        out.entry(sig.clone()).or_default().insert(name.clone());
                    }
                }
            }
            out
        });
        let mut ctx = kkrow_core::elf_image::ElfAnalysisContext::build(core);
        crate::code_recon::discover_eh_less_functions(core, &mut ctx);
        let mut matched = BTreeSet::new();
        for (start, end, _, path) in &ctx.functions {
            if Some(path.strip_suffix(" (deleted)").unwrap_or(path))
                != main_path
                    .as_deref()
                    .map(|p| p.strip_suffix(" (deleted)").unwrap_or(p))
                || end <= start
                || end - start > 65536
            {
                continue;
            }
            if let Some(bytes) = core.read_virt(*start, (end - start) as usize) {
                if let Some(sig) = crate::code_recon::masked_function_signature(&bytes) {
                    if index.contains_key(&sig) {
                        matched.insert(sig);
                    }
                }
            }
            if matched.len() >= 8 {
                break;
            }
        }
        if matched.len() >= 8 {
            rust_scan
                .markers
                .push("rust_std_code_fingerprint_candidate".into());
            rust_scan
                .markers
                .push(format!("rust_independent_fingerprints_{}", matched.len()));
        }
    }
    let non_alloc_markers: Vec<String> = rust_scan
        .markers
        .iter()
        .filter(|m| !m.starts_with("alloc_"))
        .cloned()
        .collect();
    if !rust_scan.toolchains.is_empty() || non_alloc_markers.len() >= 2 {
        let mut basis = Vec::new();
        for t in rust_scan.toolchains.iter().take(4) {
            let short = &t.commit_hash[..t.commit_hash.len().min(12)];
            let rel_txt = t
                .release
                .as_ref()
                .map(|r| format!(" (release {r})"))
                .unwrap_or_default();
            let origin = if t.source == "distro_path" {
                "distro Rust library path"
            } else {
                "rustc source path"
            };
            basis.push(format!(
                "{origin}, {short}{rel_txt}, seen {} times",
                t.occurrences
            ));
        }
        if !non_alloc_markers.is_empty() {
            basis.push(format!(
                "Rust runtime messages: {}",
                non_alloc_markers
                    .iter()
                    .take(8)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        let commits: BTreeSet<_> = rust_scan
            .toolchains
            .iter()
            .filter(|t| t.source == "rustc_path")
            .map(|t| t.commit_hash.as_str())
            .collect();
        let releases: BTreeSet<_> = rust_scan
            .toolchains
            .iter()
            .filter_map(|t| t.release.as_deref())
            .collect();
        let conflict = commits.len() > 1
            || releases.len() > 1
            || (commits.len() == 1
                && rust_scan
                    .toolchains
                    .iter()
                    .any(|t| t.source == "rustc_path" && t.release.is_none())
                && !releases.is_empty());
        let (primary_commit, primary_release) = if conflict {
            basis.push("conflicting Rust toolchain paths in the captured image".to_string());
            (None, None)
        } else {
            (
                commits.first().map(|s| (*s).to_string()),
                releases.first().map(|s| (*s).to_string()),
            )
        };
        let profile = lookup_rust_profile_for_libc(
            primary_release.as_deref(),
            primary_commit.as_deref(),
            &libc_family,
        );
        let profile_key = profile.map(|(k, _)| k.clone());
        let resolved_release = primary_release.or_else(|| profile.map(|(_, p)| p.release.clone()));
        let version = resolved_release.as_ref().map(|r| format!("rustc-{r}"));
        let routing_status = if profile_key.is_some() {
            "selected".to_string()
        } else {
            "partial".to_string()
        };
        return RuntimeIdentity {
            kind: "rust".to_string(),
            version,
            routing_status,
            basis,
            language_hint: "rust".to_string(),
            language_evidence: rust_scan.markers.clone(),
            libc_family,
            libc_paths,
            rustc_commit: primary_commit,
            rustc_release: resolved_release,
            profile_key,
            toolchains: rust_scan.toolchains,
            crates: rust_scan.crates,
            markers: rust_scan.markers,
            go_settings: BTreeMap::new(),
            go_buildinfo_addr: None,
            go_search: Some("unknown".to_string()),
            go_search_reasons: go_reasons,
            go_module_path: None,
            go_main_module: None,
            go_dependencies: Vec::new(),
        };
    }

    // 4. Managed runtimes (Python, JVM, Node.js, .NET, PyPy) -> unsupported.
    if let Some((kind, reason)) = managed {
        return RuntimeIdentity {
            kind: kind.clone(),
            version: None,
            routing_status: "unsupported".to_string(),
            basis: vec![reason.clone()],
            language_hint: kind,
            language_evidence: vec![reason],
            libc_family,
            libc_paths,
            rustc_commit: None,
            rustc_release: None,
            profile_key: None,
            toolchains: Vec::new(),
            crates: Vec::new(),
            markers: Vec::new(),
            go_settings: BTreeMap::new(),
            go_buildinfo_addr: None,
            go_search: Some("unknown".to_string()),
            go_search_reasons: go_reasons,
            go_module_path: None,
            go_main_module: None,
            go_dependencies: Vec::new(),
        };
    }

    // 5. Native C / C++ fallback.
    let (language_hint, language_evidence) = detect_cpp_hint(core, &main_ranges);
    RuntimeIdentity {
        kind: "native".to_string(),
        version: None,
        routing_status: "native_selected".to_string(),
        basis: vec![
            "no Go or Rust toolchain evidence in the program image".to_string(),
            format!("C library: {libc_family}"),
        ],
        language_hint,
        language_evidence,
        libc_family,
        libc_paths,
        rustc_commit: None,
        rustc_release: None,
        profile_key: None,
        toolchains: Vec::new(),
        crates: Vec::new(),
        markers: rust_scan.markers,
        go_settings: BTreeMap::new(),
        go_buildinfo_addr: None,
        go_search: Some("unknown".to_string()),
        go_search_reasons: go_reasons,
        go_module_path: None,
        go_main_module: None,
        go_dependencies: Vec::new(),
    }
}

fn clean_image_name(path: &str) -> String {
    let base = path.strip_suffix(" (deleted)").unwrap_or(path);
    base.rsplit('/').next().unwrap_or(base).to_lowercase()
}

pub fn detect_libc(core: &ElfCore) -> (String, Vec<String>) {
    let mut glibc = BTreeSet::new();
    let mut musl = BTreeSet::new();
    for m in &core.mappings {
        if m.path.is_empty() || m.path.starts_with('[') {
            continue;
        }
        let name = clean_image_name(&m.path);
        if name == "libc.so.6" || name == "ld-linux-x86-64.so.2" {
            glibc.insert(m.path.clone());
        } else if name.starts_with("ld-musl-") || name == "libc.musl-x86_64.so.1" {
            musl.insert(m.path.clone());
        }
    }
    match (!glibc.is_empty(), !musl.is_empty()) {
        (true, true) => (
            "conflict".to_string(),
            glibc.into_iter().chain(musl).collect(),
        ),
        (true, false) => ("glibc".to_string(), glibc.into_iter().collect()),
        (false, true) => ("musl".to_string(), musl.into_iter().collect()),
        (false, false) => (
            "unidentified".to_string(),
            vec!["no resident libc or dynamic loader image".to_string()],
        ),
    }
}

fn detect_managed_runtime(core: &ElfCore) -> Option<(String, String)> {
    let rules: &[(&[&str], &str, &str)] = &[
        (
            &["libpython3", "libpython2", "python3", "python"],
            "python",
            "Python runtime (unsupported)",
        ),
        (&["libjvm.so"], "jvm", "Java Virtual Machine (libjvm.so)"),
        (&["libnode.so", "node"], "nodejs", "Node.js / V8 runtime"),
        (&["libcoreclr.so", "libclrjit.so"], "dotnet", ".NET CoreCLR"),
        (
            &["libpypy3-c.so", "libpypy-c.so", "pypy3"],
            "pypy",
            "PyPy runtime",
        ),
    ];
    let names: Vec<String> = core
        .mappings
        .iter()
        .filter(|m| !m.path.is_empty() && !m.path.starts_with('['))
        .map(|m| clean_image_name(&m.path))
        .collect();
    for &(libs, kind, label) in rules {
        for name in &names {
            if libs
                .iter()
                .any(|lib| name == lib || name.starts_with(&format!("{lib}.")))
            {
                return Some((
                    kind.to_string(),
                    format!("resident managed runtime image: {name} ({label})"),
                ));
            }
        }
    }
    None
}

fn collect_image_ranges<'a>(core: &'a ElfCore, main_path: Option<&str>) -> Vec<&'a MappingInfo> {
    if let Some(mp) = main_path {
        let base = mp.strip_suffix(" (deleted)").unwrap_or(mp);
        let hits: Vec<&MappingInfo> = core
            .mappings
            .iter()
            .filter(|m| {
                let p = m.path.strip_suffix(" (deleted)").unwrap_or(&m.path);
                p == base
            })
            .collect();
        if !hits.is_empty() {
            return hits;
        }
    }
    // Static binary or missing NT_FILE match: return non-anonymous readable ranges.
    core.mappings
        .iter()
        .filter(|m| !m.path.starts_with('[') && m.start < 0x7000_0000_0000)
        .collect()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GoBuildInfoHit {
    pub address: u64,
    pub raw_version: String,
    pub release: String,
    pub experiment_suffix: Option<String>,
    pub settings: BTreeMap<String, String>,
    pub module_path: Option<String>,
    pub main_module: Option<String>,
    pub dependencies: Vec<String>,
}

fn read_uvarint_slice(buf: &[u8]) -> Option<(u64, usize)> {
    let mut x: u64 = 0;
    for (i, &b) in buf.iter().take(10).enumerate() {
        if i == 9 && b > 1 {
            return None;
        }
        x |= ((b & 0x7f) as u64) << (7 * i);
        if b < 0x80 {
            return Some((x, i + 1));
        }
    }
    None
}

pub fn scan_go_buildinfo_bytes(base_va: u64, data: &[u8]) -> (Vec<GoBuildInfoHit>, Vec<String>) {
    let mut hits = Vec::new();
    let mut reasons = Vec::new();
    let re = regex::Regex::new(r"^(go\d+\.\d+\.\d+)(?: X:([^\r\n]+))?$").unwrap();

    let mut off = 0usize;
    while off + 32 <= data.len() {
        if let Some(pos) = memmem(&data[off..], GO_BUILDINFO_MAGIC) {
            let abs_off = off + pos;
            let addr = base_va + abs_off as u64;
            off = abs_off + 16;
            if addr % 16 != 0 {
                continue;
            }
            if abs_off + 32 > data.len() {
                continue;
            }
            if data[abs_off + 14] != 8 || data[abs_off + 15] != 2 {
                reasons.push(format!(
                    "BuildInfo at {addr:#x} has unsupported ptrSize/flags ({}, {})",
                    data[abs_off + 14],
                    data[abs_off + 15]
                ));
                continue;
            }
            let mut cur = abs_off + 32;
            let Some((vlen, nread)) = read_uvarint_slice(&data[cur..]) else {
                continue;
            };
            cur += nread;
            let vlen = vlen as usize;
            if vlen == 0 || vlen > 256 || cur + vlen > data.len() {
                continue;
            }
            let Ok(ver_str) = std::str::from_utf8(&data[cur..cur + vlen]) else {
                continue;
            };
            let Some(caps) = re.captures(ver_str) else {
                continue;
            };
            cur += vlen;
            let mut settings = BTreeMap::new();
            let mut module_path = None;
            let mut main_module = None;
            let mut dependencies = Vec::new();
            if let Some((slen, snread)) = read_uvarint_slice(&data[cur..]) {
                cur += snread;
                let slen = slen as usize;
                if (33..=(1 << 20)).contains(&slen)
                    && cur + slen <= data.len()
                    && data[cur..cur + 16] == GO_SETTINGS_START
                    && data[cur + slen - 16..cur + slen] == GO_SETTINGS_END
                {
                    if let Ok(stxt) = std::str::from_utf8(&data[cur + 16..cur + slen - 16]) {
                        for line in stxt.lines() {
                            if let Some(rest) = line.strip_prefix("path\t") {
                                let p = rest.trim();
                                if !p.is_empty() {
                                    module_path = Some(p.to_string());
                                }
                            } else if let Some(rest) = line.strip_prefix("mod\t") {
                                let m = rest.trim();
                                if !m.is_empty() {
                                    main_module = Some(m.to_string());
                                }
                            } else if let Some(rest) = line.strip_prefix("dep\t") {
                                let d = rest.trim();
                                if !d.is_empty() && dependencies.len() < 64 {
                                    dependencies.push(d.to_string());
                                }
                            } else if let Some(rest) = line.strip_prefix("build\t") {
                                if let Some((k, v)) = rest.split_once('=') {
                                    settings.insert(k.to_string(), v.to_string());
                                }
                            }
                        }
                    }
                }
            }
            hits.push(GoBuildInfoHit {
                address: addr,
                raw_version: ver_str.to_string(),
                release: caps[1].to_string(),
                experiment_suffix: caps.get(2).map(|m| m.as_str().to_string()),
                settings,
                module_path,
                main_module,
                dependencies,
            });
        } else {
            break;
        }
    }
    (hits, reasons)
}

fn scan_go_buildinfo(
    core: &ElfCore,
    main_ranges: &[&MappingInfo],
) -> (Vec<GoBuildInfoHit>, Vec<String>) {
    let mut hits = Vec::new();
    let mut reasons = Vec::new();

    for m in main_ranges {
        let end = m.end.min(m.start.saturating_add(384 << 20));
        for (piece_va, data) in core.pieces(m.start, end) {
            let (h, r) = scan_go_buildinfo_bytes(piece_va, data);
            hits.extend(h);
            reasons.extend(r);
        }
    }
    (hits, reasons)
}

fn is_supported_go_release(release: &str) -> bool {
    let Some(rest) = release.strip_prefix("go1.") else {
        return false;
    };
    let minor_str = rest.split('.').next().unwrap_or("");
    matches!(minor_str.parse::<u32>(), Ok(24..=27))
}

fn evaluate_go_routing(hit: &GoBuildInfoHit) -> (String, Vec<String>) {
    if hit.experiment_suffix.is_some() {
        return (
            "unsupported".to_string(),
            vec![
                "runtime-private decoding requires baseline build without experiments".to_string(),
            ],
        );
    }
    let supported = is_supported_go_release(&hit.release);
    if !supported {
        return (
            "unsupported".to_string(),
            vec![format!(
                "Go release '{}' has no validated runtime layout profile in this release",
                hit.raw_version
            )],
        );
    }
    if let Some(buildmode) = hit.settings.get("-buildmode") {
        if !matches!(buildmode.as_str(), "exe" | "pie") {
            return (
                "unsupported".to_string(),
                vec![format!(
                    "BuildInfo setting -buildmode={buildmode} outside supported policy (exe, pie)"
                )],
            );
        }
    }
    if let Some(cgo) = hit.settings.get("CGO_ENABLED") {
        if !matches!(cgo.as_str(), "0" | "1") {
            return (
                "unsupported".to_string(),
                vec![format!(
                    "BuildInfo setting CGO_ENABLED={cgo} outside supported policy (0, 1)"
                )],
            );
        }
    }
    let required = [("-compiler", "gc"), ("GOOS", "linux"), ("GOARCH", "amd64")];
    for &(k, expected) in &required {
        if let Some(actual) = hit.settings.get(k) {
            if actual != expected {
                return (
                    "unsupported".to_string(),
                    vec![format!(
                        "BuildInfo setting {k}={actual} outside supported policy ({expected})"
                    )],
                );
            }
        }
    }
    if let Some(goamd64) = hit.settings.get("GOAMD64") {
        if !matches!(goamd64.as_str(), "v1" | "v2" | "v3" | "v4") {
            return (
                "unsupported".to_string(),
                vec![format!(
                    "BuildInfo setting GOAMD64={goamd64} outside supported policy (v1, v2, v3, v4)"
                )],
            );
        }
    }
    if hit
        .settings
        .get("GOEXPERIMENT")
        .map(|s| !s.is_empty())
        .unwrap_or(false)
    {
        return (
            "unsupported".to_string(),
            vec!["nondefault GOEXPERIMENT outside validated policy".to_string()],
        );
    }
    (
        "selected".to_string(),
        vec!["registered release; Go runtime layout profile selected".to_string()],
    )
}

struct RustScan {
    toolchains: Vec<ToolchainHit>,
    crates: Vec<CrateHit>,
    markers: Vec<String>,
}

fn scan_rust_evidence(core: &ElfCore, main_ranges: &[&MappingInfo]) -> RustScan {
    static RUSTC_RE: LazyLock<BytesRegex> =
        LazyLock::new(|| BytesRegex::new(r"/rustc/([0-9a-f]{40})/library/").unwrap());
    static DISTRO_RE: LazyLock<BytesRegex> = LazyLock::new(|| {
        BytesRegex::new(
            r"/rustc-(\d{1,3}\.\d{1,3}\.\d{1,3})((?:[+~][0-9A-Za-z.~+-]{1,64})?)/library/",
        )
        .unwrap()
    });
    static REGISTRY_RE: LazyLock<BytesRegex> = LazyLock::new(|| {
        BytesRegex::new(r"/registry/src/([A-Za-z0-9._-]{1,128})/([A-Za-z0-9_-]{1,64}?)-(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)/").unwrap()
    });

    let re_rustc = &*RUSTC_RE;
    let re_distro = &*DISTRO_RE;
    let re_reg = &*REGISTRY_RE;

    let known_commits: HashMap<&str, &str> = [
        ("6b00bc3880198600130e1cf62b8f8a93494488cc", "1.88.0"),
        ("1159e78c4747b02ef996e55082b704c09b970588", "1.90.0"),
        ("f8297e351a40c1439a467bbbb6879088047f50b3", "1.91.0"),
        ("ed61e7d7e242494fb7057f2657300d9e77bb4fcb", "1.91.1"),
        ("ded5c06cf21d2b93bffd5d884aa6e96934ee4234", "1.92.0"),
        ("01f6ddf7588f42ae2d7eb0a2f21d44e8e96674cf", "1.93.1"),
        ("4a4ef493e3a1488c6e321570238084b38948f6db", "1.94.0"),
        ("e408947bfd200af42db322daf0fadfe7e26d3bd1", "1.94.1"),
        ("59807616e1fa2540724bfbac14d7976d7e4a3860", "1.95.0"),
        ("2d8144b7880597b6e6d3dfd63a9a9efae3f533d3", "1.97.0"),
        ("8bab26f4f68e0e26f0bb7960be334d5b520ea452", "1.97.1"),
        ("88d9e12ae178fab0fb5cc050a94da85685d449ea", "1.98.0"),
        ("b940084d7eb6a299eb4bfeb8e34901bc051e7ac4", "1.99.0"),
        ("58cf8f9c35b355199727627d07ae34a4e2846d67", "1.99.1"),
    ]
    .into_iter()
    .collect();

    let marker_needles: &[(&str, &[u8])] = &[
        (
            "core_unwrap_none",
            b"called `Option::unwrap()` on a `None` value",
        ),
        (
            "core_result_unwrap",
            b"called `Result::unwrap()` on an `Err` value",
        ),
        ("std_panicked_at", b"panicked at "),
        ("std_rust_backtrace", b"RUST_BACKTRACE"),
        ("std_library_path", b"library/std/src/"),
        ("alloc_jemalloc", b"_RJEM_MALLOC_CONF"),
        ("alloc_jemalloc_plain", b"<jemalloc>: "),
        ("alloc_mimalloc", b"mimalloc: "),
    ];

    let mut tc_counts: BTreeMap<String, (Option<String>, usize, String)> = BTreeMap::new();
    let mut crate_counts: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut markers = BTreeSet::new();

    // A partly captured mapping can contain intact evidence in a later segment.
    // Large commercial Rust binaries (e.g., Qdrant, Vector) place `.rodata`
    // `/rustc/<commit>/` strings well past 16 MiB into the main image.
    let captured = main_ranges.iter().flat_map(|m| {
        let end = m.end.min(m.start.saturating_add(256 << 20));
        let mut runs: Vec<(u64, Cow<'_, [u8]>)> = Vec::new();
        for (start, piece) in core.pieces(m.start, end) {
            let end = start + piece.len() as u64;
            if let Some(previous) = runs.last_mut().filter(|r| r.0 == start) {
                previous.1.to_mut().extend_from_slice(piece);
                previous.0 = end;
            } else {
                runs.push((end, Cow::Borrowed(piece)));
            }
        }
        runs
    });
    for (_, data) in captured {
        let data = data.as_ref();
        for caps in re_rustc.captures_iter(data) {
            if let Ok(commit) = std::str::from_utf8(&caps[1]) {
                let rel = known_commits
                    .get(commit)
                    .map(|s| (*s).to_string())
                    .or_else(|| {
                        rust_profiles()
                            .values()
                            .find(|p| p.commit.eq_ignore_ascii_case(commit))
                            .map(|p| p.release.clone())
                    });
                let entry = tc_counts
                    .entry(commit.to_string())
                    .or_insert_with(|| (rel, 0, "rustc_path".to_string()));
                entry.1 += 1;
            }
        }
        for caps in re_distro.captures_iter(data) {
            if let Ok(rel) = std::str::from_utf8(&caps[1]) {
                let entry = tc_counts
                    .entry(format!("distro-{rel}"))
                    .or_insert_with(|| (Some(rel.to_string()), 0, "distro_path".to_string()));
                entry.1 += 1;
            }
        }
        for caps in re_reg.captures_iter(data) {
            if let (Ok(name), Ok(ver)) =
                (std::str::from_utf8(&caps[2]), std::str::from_utf8(&caps[3]))
            {
                *crate_counts
                    .entry((name.to_string(), ver.to_string()))
                    .or_insert(0) += 1;
            }
        }
        for &(label, needle) in marker_needles {
            if memmem(data, needle).is_some() {
                markers.insert(label.to_string());
            }
        }
    }

    let mut toolchains: Vec<ToolchainHit> = tc_counts
        .into_iter()
        .map(
            |(commit_hash, (release, occurrences, source))| ToolchainHit {
                commit_hash,
                release,
                occurrences,
                source,
            },
        )
        .collect();
    toolchains.sort_by_key(|b| std::cmp::Reverse(b.occurrences));

    let mut crates: Vec<CrateHit> = crate_counts
        .into_iter()
        .map(|((name, version), occurrences)| CrateHit {
            name,
            version,
            occurrences,
        })
        .collect();
    crates.sort_by_key(|b| std::cmp::Reverse(b.occurrences));

    RustScan {
        toolchains,
        crates,
        markers: markers.into_iter().collect(),
    }
}

fn detect_cpp_hint(core: &ElfCore, main_ranges: &[&MappingInfo]) -> (String, Vec<String>) {
    let mut evidence = Vec::new();
    for m in &core.mappings {
        let lower = clean_image_name(&m.path);
        if lower.contains("libstdc++") || lower.contains("libc++.so") {
            let msg = format!("mapped C++ runtime library: {}", m.path);
            if !evidence.contains(&msg) {
                evidence.push(msg);
            }
        }
    }
    let cpp_needles: &[&[u8]] = &[
        b"__gxx_personality_v0",
        b"_ZTVN10__cxxabiv1",
        b"_Znwm",
        b"_ZdlPv",
        b"__cxa_throw",
    ];
    for m in main_ranges {
        let span = (m.end - m.start).min(4 << 20);
        if let Some(data) = core.read_virt(m.start, span as usize) {
            for &needle in cpp_needles {
                if memmem(&data, needle).is_some() {
                    let s = format!(
                        "resident C++ runtime symbol evidence: {}",
                        String::from_utf8_lossy(needle)
                    );
                    if !evidence.contains(&s) {
                        evidence.push(s);
                    }
                }
            }
        }
    }
    if !evidence.is_empty() {
        return ("cpp_runtime_import_evidence".to_string(), evidence);
    }
    (
        "c_or_unidentified".to_string(),
        vec!["no C++ runtime library or ABI symbol evidence in main image".to_string()],
    )
}

pub fn memmem(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Generic check for structured environment-style `KEY=VALUE` assignments or HTTP/auth headers
/// in writable runtime memory, with no scenario or test-specific prefixes.
pub fn is_generic_kv_or_auth_string(raw: &[u8]) -> bool {
    if raw.len() < 6 || raw.len() > 1024 {
        return false;
    }
    if memmem(raw, b"Authorization:").is_some()
        || memmem(raw, b"Bearer ").is_some()
        || memmem(raw, b"Basic ").is_some()
    {
        return true;
    }
    if let Some(eq) = raw.iter().position(|&b| b == b'=') {
        if (3..=64).contains(&eq) && raw.len() > eq + 1 {
            let key = &raw[..eq];
            if (key[0].is_ascii_uppercase() || key[0] == b'_')
                && key
                    .iter()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
                && key.contains(&b'_')
            {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_uvarint(out: &mut Vec<u8>, mut v: usize) {
        while v >= 0x80 {
            out.push(((v as u8) & 0x7f) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }

    #[test]
    fn parses_go_buildinfo_module_path_main_mod_deps_and_settings() {
        let mut blob = vec![0u8; 32];
        blob[..14].copy_from_slice(GO_BUILDINFO_MAGIC);
        blob[14] = 8;
        blob[15] = 2;
        let ver = b"go1.26.8";
        push_uvarint(&mut blob, ver.len());
        blob.extend_from_slice(ver);
        let info = concat!(
            "path\texample.com/cmd/fake-agent\n",
            "mod\texample.com/cmd/fake-agent\t(devel)\t\n",
            "dep\tk8s.io/cri-api\tv0.31.0\th1:abc=\n",
            "build\t-compiler=gc\n",
            "build\tCGO_ENABLED=0\n",
        );
        let mut sblk = Vec::new();
        sblk.extend_from_slice(&GO_SETTINGS_START);
        sblk.extend_from_slice(info.as_bytes());
        sblk.extend_from_slice(&GO_SETTINGS_END);
        push_uvarint(&mut blob, sblk.len());
        blob.extend_from_slice(&sblk);

        let (hits, reasons) = scan_go_buildinfo_bytes(0x400000, &blob);
        assert!(reasons.is_empty());
        assert_eq!(hits.len(), 1);
        let h = &hits[0];
        assert_eq!(h.raw_version, "go1.26.8");
        assert_eq!(h.module_path.as_deref(), Some("example.com/cmd/fake-agent"));
        assert_eq!(
            h.main_module.as_deref(),
            Some("example.com/cmd/fake-agent\t(devel)")
        );
        assert_eq!(
            h.dependencies,
            vec!["k8s.io/cri-api\tv0.31.0\th1:abc=".to_string()]
        );
        assert_eq!(h.settings.get("-compiler").map(String::as_str), Some("gc"));
        assert_eq!(h.settings.get("CGO_ENABLED").map(String::as_str), Some("0"));
    }
}
