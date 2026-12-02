//! Generic ELF PT_LOAD byte/stack scanner for unmasked credentials, JWTs, and session buffers.

use regex::bytes::Regex as BytesRegex;
use rrudrok_core::elf_core::ElfCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashSet;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CoreEnvVar {
    pub name: String,
    pub value: String,
    pub va: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CoreJwtHit {
    pub raw_token: String,
    pub sha256_prefix: String,
    pub source_kind: String,
    pub va: Option<u64>,
    pub mapping_path: String,
    pub iss: Option<String>,
    pub sub: Option<String>,
    pub exp: Option<i64>,
    pub k8s_namespace: Option<String>,
    pub k8s_pod_name: Option<String>,
    pub k8s_pod_uid: Option<String>,
    pub k8s_serviceaccount: Option<String>,
    pub claims_json: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CoreSecretKvHit {
    pub key: String,
    pub value: String,
    pub sha256_prefix: String,
    pub source_kind: String,
    pub va: Option<u64>,
    pub mapping_path: String,
    pub raw_line: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CoreSessionHit {
    pub protocol: String,
    pub direction: String,
    pub summary: String,
    pub method_or_status: Option<String>,
    pub path_or_uri: Option<String>,
    pub host_header: Option<String>,
    pub correlation_ids: Vec<String>,
    pub preview_utf8: String,
    pub preview_hex: String,
    pub byte_length: usize,
    pub va: u64,
    pub mapping_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CoreGenericScan {
    pub basis: String,
    pub cmdline: Option<String>,
    pub env_vars: Vec<CoreEnvVar>,
    pub jwts: Vec<CoreJwtHit>,
    pub secret_kvs: Vec<CoreSecretKvHit>,
    pub session_hits: Vec<CoreSessionHit>,
}

/// Decode standard or URL-safe Base64 without padding or external crate dependencies.
pub fn decode_base64_flex(input: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b'=')
        .collect();
    if clean.is_empty() {
        return None;
    }
    let val_of = |b: u8| -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((clean.len() * 3) / 4);
    let mut i = 0usize;
    while i < clean.len() {
        let rem = clean.len() - i;
        if rem == 1 {
            return None;
        }
        let v0 = val_of(clean[i])?;
        let v1 = val_of(clean[i + 1])?;
        let v2 = if rem > 2 { val_of(clean[i + 2])? } else { 0 };
        let v3 = if rem > 3 { val_of(clean[i + 3])? } else { 0 };
        let triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out.push(((triple >> 16) & 0xff) as u8);
        if rem > 2 {
            out.push(((triple >> 8) & 0xff) as u8);
        }
        if rem > 3 {
            out.push((triple & 0xff) as u8);
        }
        i += 4;
    }
    Some(out)
}

pub fn try_decode_jwt(
    token: &str,
    source_kind: &str,
    va: Option<u64>,
    mapping_path: &str,
) -> Option<CoreJwtHit> {
    let mut parts = token.split('.');
    let h_b64 = parts.next()?;
    let p_b64 = parts.next()?;
    let sig_b64 = parts.next()?;
    if parts.next().is_some() || h_b64.len() < 8 || p_b64.len() < 8 || sig_b64.len() < 8 {
        return None;
    }
    let h_bytes = decode_base64_flex(h_b64)?;
    let p_bytes = decode_base64_flex(p_b64)?;
    let h_val: Value = serde_json::from_slice(&h_bytes).ok()?;
    let p_val: Value = serde_json::from_slice(&p_bytes).ok()?;
    if !h_val.is_object() || !p_val.is_object() {
        return None;
    }
    h_val.get("alg")?.as_str()?;

    let iss = p_val
        .get("iss")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let sub = p_val
        .get("sub")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let exp = p_val.get("exp").and_then(|v| v.as_i64());

    let kio = p_val.get("kubernetes.io");
    let k8s_namespace = kio
        .and_then(|v| v.get("namespace"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let k8s_pod_name = kio
        .and_then(|v| v.get("pod"))
        .and_then(|v| v.get("name"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let k8s_pod_uid = kio
        .and_then(|v| v.get("pod"))
        .and_then(|v| v.get("uid"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let k8s_serviceaccount = kio
        .and_then(|v| v.get("serviceaccount"))
        .and_then(|v| v.get("name"))
        .and_then(|v| v.as_str())
        .map(str::to_string);

    let sha = hex::encode(&Sha256::digest(token.as_bytes())[..8]);
    Some(CoreJwtHit {
        raw_token: token.to_string(),
        sha256_prefix: sha,
        source_kind: source_kind.to_string(),
        va,
        mapping_path: mapping_path.to_string(),
        iss,
        sub,
        exp,
        k8s_namespace,
        k8s_pod_name,
        k8s_pod_uid,
        k8s_serviceaccount,
        claims_json: Some(p_val.to_string()),
    })
}

pub fn is_noisy_env_or_build_key(key: &str) -> bool {
    let upper = key.trim().to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "GPG_KEY"
            | "PYTHON_VERSION"
            | "PYTHON_SHA256"
            | "PYTHON_PIP_VERSION"
            | "PYTHON_GET_PIP_URL"
            | "PYTHON_GET_PIP_SHA256"
            | "GOLANG_VERSION"
            | "RUSTUP_HOME"
            | "CARGO_HOME"
            | "RUST_VERSION"
            | "PATH"
            | "HOME"
            | "TERM"
            | "HOSTNAME"
            | "LANG"
            | "LC_ALL"
            | "PWD"
            | "SHLVL"
            | "_"
            | "KUBERNETES_PORT"
            | "KUBERNETES_SERVICE_HOST"
            | "KUBERNETES_SERVICE_PORT"
            | "KUBERNETES_SERVICE_PORT_HTTPS"
    ) {
        return true;
    }
    upper.starts_with("KUBERNETES_PORT_")
        || upper.starts_with("SERVICE_PORT_")
        || upper.contains("_SERVICE_HOST")
        || upper.contains("_SERVICE_PORT")
        || upper.starts_with("npm_")
        || upper.starts_with("DEBIAN_")
}

pub fn is_secret_key_name(key: &str) -> bool {
    if is_noisy_env_or_build_key(key) {
        return false;
    }
    let upper = key.trim().to_ascii_uppercase();
    [
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "API_KEY",
        "ACCESS_KEY",
        "PRIVATE_KEY",
        "CREDENTIAL",
        "AUTH_KEY",
        "CLIENT_SECRET",
        "DB_PASS",
        "BEARER",
        "COOKIE",
        "ENCRYPTION_KEY",
        "MASTER_KEY",
        "AES_KEY",
        "CIPHER_KEY",
        "HMAC_KEY",
        "SIGNING_KEY",
    ]
    .iter()
    .any(|pat| upper.contains(pat))
}

pub fn sha256_prefix_8(text: &str) -> String {
    hex::encode(&Sha256::digest(text.as_bytes())[..8])
}

pub fn extract_correlation_ids(text: &str) -> Vec<String> {
    // These are matching-text candidates, not proof of a request ID or transmission.
    static FIELD: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    static TOKEN: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let field = FIELD.get_or_init(|| regex::Regex::new(r#"(?i)(?:\b(?:x[-_])?(?:request|correlation|trace|order)[-_]id)["']?\s*[:=]\s*["']?([A-Za-z0-9_.:-]{4,160})"#).unwrap());
    let token = TOKEN.get_or_init(|| {
        regex::Regex::new(r"\b[A-Za-z][A-Za-z0-9]*(?:[-_][A-Za-z0-9]+)+\b").unwrap()
    });
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let explicit = field
        .captures_iter(text)
        .filter_map(|m| m.get(1).map(|v| v.as_str()));
    let candidates = token
        .find_iter(text)
        .filter(|m| {
            let tail = text[m.end()..].trim_start_matches(['"', '\'']).trim_start();
            !tail.starts_with(['=', ':'])
        })
        .map(|m| m.as_str())
        .filter(|v| {
            v.len() >= 12 && v.len() <= 160 && v.bytes().filter(|b| b.is_ascii_digit()).count() >= 4
        });
    for value in explicit.chain(candidates) {
        let s = value.to_string();
        if seen.insert(s.clone()) {
            out.push(s);
            if out.len() >= 12 {
                break;
            }
        }
    }
    out
}

fn trim_http_message(slice: &[u8]) -> &[u8] {
    // Capture up to header terminator + optional bounded body
    let nul_pos = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    let header_bytes = &slice[..nul_pos];
    let hdr_end = header_bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| (p + 4, true))
        .or_else(|| {
            header_bytes
                .windows(2)
                .position(|w| w == b"\n\n")
                .map(|p| (p + 2, false))
        });
    let limit = if let Some((he, _)) = hdr_end {
        let hdr_str = String::from_utf8_lossy(&slice[..he]);
        let content_len = hdr_str
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.trim().eq_ignore_ascii_case("content-length") {
                    v.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0)
            .min(1024);
        if content_len > 0 {
            (he + content_len).min(slice.len()).min(nul_pos)
        } else {
            // Check if immediate trailing single body line exists before NUL
            let rest = &slice[he..nul_pos];
            let extra = rest
                .iter()
                .position(|&b| b == b'\n')
                .map(|p| p + 1)
                .filter(|&p| {
                    p <= 256
                        && rest[..p]
                            .iter()
                            .all(|&b| matches!(b, b'\r' | b'\n' | b'\t' | 0x20..=0x7e))
                })
                .unwrap_or(0);
            (he + extra).min(slice.len())
        }
    } else {
        nul_pos.min(512)
    };
    &slice[..limit]
}

fn looks_like_real_http_block(text: &str, is_request: bool) -> bool {
    let (first_line, rest) = text.split_once('\n').unwrap_or((text, ""));
    let first = first_line.trim_end_matches('\r');
    if is_request {
        let mut parts = first.split_whitespace();
        let Some(method) = parts.next() else {
            return false;
        };
        let Some(uri) = parts.next() else {
            return false;
        };
        let Some(ver) = parts.next() else {
            return false;
        };
        if parts.next().is_some()
            || !matches!(
                method,
                "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS"
            )
            || uri.bytes().any(|b| !b.is_ascii_graphic() || b == b'\\')
            || uri.split('%').skip(1).any(|tail| {
                !tail
                    .as_bytes()
                    .get(..2)
                    .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit))
            })
            || !uri.starts_with('/')
            || uri.len() > 512
            || !matches!(ver, "HTTP/1.0" | "HTTP/1.1")
        {
            return false;
        }
        if rest.trim().is_empty() {
            return true;
        }
    } else {
        if rest.is_empty() {
            return false;
        }
        // Must look like `HTTP/1.x NNN Reason`
        if !(first.starts_with("HTTP/1.0 ") || first.starts_with("HTTP/1.1 ")) {
            return false;
        }
        let code_ok = first[9..]
            .split_whitespace()
            .next()
            .and_then(|c| c.parse::<u16>().ok())
            .is_some_and(|c| (100..=599).contains(&c));
        if !code_ok {
            return false;
        }
    }
    // Additional material must contain a header before the end of the header block.
    let has_header = rest
        .lines()
        .take_while(|l| !l.trim_end_matches('\r').is_empty())
        .any(|line| {
            let l = line.trim_end_matches('\r');
            if let Some((k, _)) = l.split_once(':') {
                !k.is_empty()
                    && k.len() <= 40
                    && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            } else {
                false
            }
        });
    has_header
}

fn collect_nonzero_writable_runs(
    core: &ElfCore,
    max_total_bytes: usize,
) -> Vec<(u64, String, Vec<u8>)> {
    let mut regions: Vec<(u64, String, Vec<u8>)> = Vec::new();
    let mut budget = max_total_bytes;

    for m in &core.mappings {
        if budget == 0 {
            break;
        }
        if m.is_executable() || !m.is_writable() || !m.is_readable() {
            continue;
        }
        if m.path.contains(".so") && !m.path.contains("anon") {
            continue;
        }
        let span_total = (m.end.saturating_sub(m.start)).min(64 << 20);
        if span_total < 16 {
            continue;
        }

        let page = 4096usize;
        let mut cur_va: Option<u64> = None;
        let mut cur_buf: Vec<u8> = Vec::new();
        let mut off = 0u64;

        while off < span_total && budget > 0 {
            let va = m.start + off;
            let len = ((span_total - off) as usize).min(page).min(budget);
            let is_nz = if let Some(s) = core.slice_virt(va, len) {
                if s.iter().any(|&b| b != 0) {
                    if cur_va.is_none() {
                        cur_va = Some(va);
                    }
                    cur_buf.extend_from_slice(s);
                    budget = budget.saturating_sub(s.len());
                    true
                } else {
                    false
                }
            } else {
                false
            };
            if !is_nz || cur_buf.len() >= (2 << 20) {
                if let Some(start_va) = cur_va.take() {
                    if !cur_buf.is_empty() {
                        regions.push((start_va, m.path.clone(), std::mem::take(&mut cur_buf)));
                    }
                }
            }
            off += page as u64;
        }
        if let Some(start_va) = cur_va.take() {
            if !cur_buf.is_empty() {
                regions.push((start_va, m.path.clone(), cur_buf));
            }
        }
    }
    regions
}

/// Scan a PodDump ELF Core conservatively for env vars, JWTs, secrets, and HTTP/wire session buffers.
pub fn scan_elf_core_generic(core: &ElfCore) -> CoreGenericScan {
    let mut scan = CoreGenericScan {
        basis: "elf_core_pt_load_bytes".to_string(),
        cmdline: core
            .prpsinfo
            .as_ref()
            .map(|p| p.psargs.trim().to_string())
            .filter(|s| !s.is_empty()),
        ..Default::default()
    };

    let mut seen_env = HashSet::new();
    let mut seen_jwt = HashSet::new();
    let mut seen_kv = HashSet::new();
    let mut seen_sess = HashSet::new();

    // 1. Stack environ & cmdline
    let env_re = BytesRegex::new(r"([A-Za-z_][A-Za-z0-9_]{0,127})=([^\x00]{1,4096})\x00").unwrap();
    if let Some(stack) = core.mappings.iter().find(|m| m.path == "[stack]") {
        let tail_start = stack.start.max(stack.end.saturating_sub(256 << 10));
        let tail_len = (stack.end - tail_start) as usize;
        if let Some(bytes) = core.read_virt(tail_start, tail_len) {
            for caps in env_re.captures_iter(&bytes) {
                let m = caps.get(0).unwrap();
                let va = tail_start + m.start() as u64;
                let name = String::from_utf8_lossy(&caps[1]).to_string();
                let value = String::from_utf8_lossy(&caps[2])
                    .trim_end_matches(['\r', '\n'])
                    .to_string();
                if seen_env.insert((name.clone(), value.clone())) {
                    scan.env_vars.push(CoreEnvVar {
                        name: name.clone(),
                        value: value.clone(),
                        va,
                    });
                    if is_secret_key_name(&name) && value.len() >= 4 {
                        let k_norm = name.clone();
                        if seen_kv.insert((k_norm.clone(), value.clone())) {
                            scan.secret_kvs.push(CoreSecretKvHit {
                                key: k_norm.clone(),
                                sha256_prefix: sha256_prefix_8(&value),
                                value: value.clone(),
                                source_kind: "process_environ".to_string(),
                                va: Some(va),
                                mapping_path: "[stack]".to_string(),
                                raw_line: format!("{k_norm}={value}"),
                            });
                        }
                    }
                    if value.starts_with("eyJ") {
                        if let Some(jwt) = try_decode_jwt(
                            &value,
                            "process_environ",
                            Some(tail_start + caps.get(2).unwrap().start() as u64),
                            "[stack]",
                        ) {
                            if seen_jwt.insert(jwt.raw_token.clone()) {
                                scan.jwts.push(jwt);
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Sparse-aware scan of writable PT_LOAD mappings (caps at 24 MiB non-zero bytes per core)
    let regions = collect_nonzero_writable_runs(core, 24 << 20);
    let jwt_re =
        BytesRegex::new(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}").unwrap();
    let kv_re =
        BytesRegex::new(r"(?-u)([A-Za-z][A-Za-z0-9_]{2,64})(=|: )([^\x00\r\n]{4,240})").unwrap();
    let http_req_re = BytesRegex::new(
        r"(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS) /[^\s\x00]{0,511} HTTP/1\.[01](?:\r?\n|\x00|$)",
    )
    .unwrap();
    let http_resp_re =
        BytesRegex::new(r"HTTP/1\.[01] [1-5][0-9]{2} [^\r\n\x00]{2,48}\r?\n").unwrap();
    let rbac_json_re = BytesRegex::new(
        r#"(?:"allowed"\s*:|"role"\s*:|"roles"\s*:|"permissions"\s*:|"privileges"\s*:|"is_?[aA]dmin"\s*:|"serviceAccountName"\s*:|"roleRef"\s*:|"subjects"\s*:|"kind"\s*:\s*"(?:ClusterRoleBinding|RoleBinding|ClusterRole|Role|SelfSubjectRulesReview|SubjectAccessReview|TokenReview|PodList|NodeList|Secret|SecretList|ServiceAccount)")"#,
    )
    .unwrap();
    let wire_marker_re = BytesRegex::new(r"(?-u)[ -~]{12,512}").unwrap();

    for (base_va, map_path, bytes) in &regions {
        for mat in jwt_re.find_iter(bytes) {
            let tok = String::from_utf8_lossy(mat.as_bytes()).to_string();
            let va = base_va + mat.start() as u64;
            if let Some(jwt) = try_decode_jwt(&tok, "core_rw_buffer", Some(va), map_path) {
                if seen_jwt.insert(jwt.raw_token.clone()) {
                    scan.jwts.push(jwt);
                }
            }
        }

        for caps in kv_re.captures_iter(bytes) {
            if scan.secret_kvs.len() >= 128 {
                break;
            }
            let key = String::from_utf8_lossy(&caps[1]).to_string();
            let val_raw = String::from_utf8_lossy(&caps[3]);
            let val = val_raw
                .trim_start_matches(['"', '\''])
                .split(['"', '\'', ';', '&', ' ', '\t', ',', '}', ']'])
                .next()
                .unwrap_or("")
                .trim_end_matches(['\r', '\n'])
                .trim()
                .to_string();
            let is_special = is_secret_key_name(&key);
            if !is_special
                || val.len() < 4
                || val.contains('%')
                || val.contains("()")
                || !val.bytes().all(|b| (0x21..=0x7e).contains(&b))
            {
                continue;
            }
            let va = base_va + caps.get(0).unwrap().start() as u64;
            if seen_kv.insert((key.clone(), val.clone())) {
                let raw_line = format!("{}{}{}", key, String::from_utf8_lossy(&caps[2]), val);
                scan.secret_kvs.push(CoreSecretKvHit {
                    key,
                    sha256_prefix: sha256_prefix_8(&val),
                    value: val,
                    source_kind: "core_rw_buffer".to_string(),
                    va: Some(va),
                    mapping_path: map_path.clone(),
                    raw_line,
                });
            }
        }

        // HTTP Requests
        for mat in http_req_re.find_iter(bytes) {
            if mat
                .start()
                .checked_sub(1)
                .is_some_and(|i| bytes[i].is_ascii_alphanumeric())
            {
                continue;
            }
            if scan.session_hits.len() >= 256 {
                break;
            }
            let end_clip = (mat.start() + 2048).min(bytes.len());
            let raw = trim_http_message(&bytes[mat.start()..end_clip]);
            let text = String::from_utf8_lossy(raw).to_string();
            if !looks_like_real_http_block(&text, true) {
                continue;
            }
            if !seen_sess.insert(text.clone()) {
                continue;
            }
            let first = text.lines().next().unwrap_or("").trim_end_matches('\r');
            let mut toks = first.split_whitespace();
            let method = toks.next().map(str::to_string);
            let uri = toks.next().map(str::to_string);
            let host = text.lines().find_map(|l| {
                let (k, v) = l.trim_end_matches('\r').split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("host")
                    .then(|| v.trim().to_string())
            });
            let corr = extract_correlation_ids(&text);
            let va = base_va + mat.start() as u64;
            let preview_bytes = &raw[..raw.len().min(96)];
            scan.session_hits.push(CoreSessionHit {
                protocol: "http".to_string(),
                direction: if text.lines().skip(1).all(|line| line.trim().is_empty()) {
                    "request_line"
                } else {
                    "request"
                }
                .to_string(),
                summary: first.to_string(),
                method_or_status: method,
                path_or_uri: uri,
                host_header: host,
                correlation_ids: corr,
                preview_utf8: text.chars().take(1024).collect(),
                preview_hex: hex::encode(preview_bytes),
                byte_length: raw.len(),
                va,
                mapping_path: map_path.clone(),
            });
        }

        // HTTP Responses
        for mat in http_resp_re.find_iter(bytes) {
            if scan.session_hits.len() >= 256 {
                break;
            }
            let end_clip = (mat.start() + 2048).min(bytes.len());
            let raw = trim_http_message(&bytes[mat.start()..end_clip]);
            let text = String::from_utf8_lossy(raw).to_string();
            if !looks_like_real_http_block(&text, false) {
                continue;
            }
            if !seen_sess.insert(text.clone()) {
                continue;
            }
            let first = text.lines().next().unwrap_or("").trim_end_matches('\r');
            let body = text
                .split_once("\r\n\r\n")
                .or_else(|| text.split_once("\n\n"))
                .map(|(_, b)| b.trim())
                .filter(|b| !b.is_empty());
            let summary = match body {
                Some(b) => format!("{} | {}", first, b.chars().take(120).collect::<String>()),
                None => first.to_string(),
            };
            let corr = extract_correlation_ids(&text);
            let va = base_va + mat.start() as u64;
            let preview_bytes = &raw[..raw.len().min(96)];
            scan.session_hits.push(CoreSessionHit {
                protocol: "http".to_string(),
                direction: "response".to_string(),
                summary,
                method_or_status: Some(first.to_string()),
                path_or_uri: None,
                host_header: None,
                correlation_ids: corr,
                preview_utf8: text.chars().take(1024).collect(),
                preview_hex: hex::encode(preview_bytes),
                byte_length: raw.len(),
                va,
                mapping_path: map_path.clone(),
            });
        }

        // Structured RBAC / auth / K8s API JSON payloads up to 4096 bytes
        for mat in rbac_json_re.find_iter(bytes) {
            if scan.session_hits.len() >= 256 {
                break;
            }
            let back_start = mat.start().saturating_sub(2048);
            let mut extracted: Option<&[u8]> = None;
            let mut tries = 0usize;
            for idx in (back_start..=mat.start()).rev() {
                if bytes[idx] == b'{' {
                    tries += 1;
                    if let Some(js) = extract_balanced_core_json(&bytes[idx..], 4096) {
                        if idx + js.len() > mat.start() {
                            extracted = Some(js);
                            break;
                        }
                    }
                    if tries >= 8 {
                        break;
                    }
                }
            }
            let Some(json_bytes) = extracted else {
                continue;
            };
            let Ok(text) = std::str::from_utf8(json_bytes) else {
                continue;
            };
            if text.contains("openAPIV3Schema")
                || text.contains("x-kubernetes-group-version-kind")
                || text.contains("\"singularName\"")
            {
                continue;
            }
            let Ok(v) = serde_json::from_str::<Value>(text) else {
                continue;
            };
            let Some(obj) = v.as_object() else {
                continue;
            };
            let is_rbac_json = [
                "allowed",
                "role",
                "roles",
                "permissions",
                "privileges",
                "isAdmin",
                "is_admin",
                "serviceAccountName",
                "roleRef",
                "subjects",
            ]
            .iter()
            .any(|k| obj.contains_key(*k))
                || obj.get("kind").and_then(Value::as_str).is_some_and(|k| {
                    matches!(
                        k,
                        "ClusterRoleBinding"
                            | "RoleBinding"
                            | "ClusterRole"
                            | "Role"
                            | "SelfSubjectRulesReview"
                            | "SubjectAccessReview"
                            | "TokenReview"
                            | "PodList"
                            | "NodeList"
                            | "Secret"
                            | "SecretList"
                            | "ServiceAccount"
                    )
                });
            if !is_rbac_json {
                continue;
            }
            if !seen_sess.insert(text.to_string()) {
                continue;
            }
            let rel_start = json_bytes.as_ptr() as usize - bytes.as_ptr() as usize;
            let va = base_va + rel_start as u64;
            let preview_bytes = &json_bytes[..json_bytes.len().min(96)];
            scan.session_hits.push(CoreSessionHit {
                protocol: "json".to_string(),
                direction: "buffer".to_string(),
                summary: text.chars().take(160).collect(),
                method_or_status: obj.get("kind").and_then(Value::as_str).map(str::to_string),
                path_or_uri: None,
                host_header: None,
                correlation_ids: extract_correlation_ids(text),
                preview_utf8: text.chars().take(1024).collect(),
                preview_hex: hex::encode(preview_bytes),
                byte_length: json_bytes.len(),
                va,
                mapping_path: map_path.clone(),
            });
        }

        // Structured wire/JSON/correlation payloads
        for mat in wire_marker_re.find_iter(bytes) {
            if scan.session_hits.len() >= 256 {
                break;
            }
            let raw = mat.as_bytes();
            let s = String::from_utf8_lossy(raw).trim().to_string();
            if s.starts_with('{') {
                continue;
            }
            let corr = extract_correlation_ids(&s);
            let is_mountinfo_line = s.contains(" - ")
                && s.split_whitespace()
                    .take(3)
                    .enumerate()
                    .all(|(idx, tok)| match idx {
                        0 | 1 => tok.chars().all(|c| c.is_ascii_digit()),
                        2 => tok.contains(':'),
                        _ => false,
                    });
            if is_mountinfo_line {
                continue;
            }
            let has_kv_marker =
                !corr.is_empty() && (s.contains('=') || s.contains('|') || s.contains(':'));
            if !has_kv_marker {
                continue;
            }
            if !seen_sess.insert(s.clone()) {
                continue;
            }
            let va = base_va + mat.start() as u64;
            let preview_bytes = &raw[..raw.len().min(96)];
            scan.session_hits.push(CoreSessionHit {
                protocol: "wire_payload".into(),
                direction: "buffer".to_string(),
                summary: s.chars().take(140).collect(),
                method_or_status: None,
                path_or_uri: None,
                host_header: None,
                correlation_ids: corr,
                preview_utf8: s.chars().take(1024).collect(),
                preview_hex: hex::encode(preview_bytes),
                byte_length: raw.len(),
                va,
                mapping_path: map_path.clone(),
            });
        }
    }

    // Standalone JSON has no transport context. Fill the remaining budget after wire evidence.
    let object_start = BytesRegex::new(r#"\{[ \t\r\n]*""#).unwrap();
    for (base, mapping, bytes) in &regions {
        let mut offset = 0;
        while scan.session_hits.len() < 256 {
            let Some(start) = object_start.find_at(bytes, offset) else {
                break;
            };
            offset = start.end();
            let Some(raw) = extract_balanced_core_json(&bytes[start.start()..], 4096) else {
                continue;
            };
            let Ok(text) = std::str::from_utf8(raw) else {
                continue;
            };
            if serde_json::from_str::<serde_json::Map<String, Value>>(text).is_err() {
                continue;
            }
            offset = start.start() + raw.len();
            if !seen_sess.insert(text.to_owned()) {
                continue;
            }
            scan.session_hits.push(CoreSessionHit {
                protocol: "json".into(),
                direction: "buffer".into(),
                summary: text.chars().take(140).collect(),
                method_or_status: None,
                path_or_uri: None,
                host_header: None,
                correlation_ids: extract_correlation_ids(text),
                preview_utf8: text.chars().take(1024).collect(),
                preview_hex: hex::encode(&raw[..raw.len().min(96)]),
                byte_length: raw.len(),
                va: base + start.start() as u64,
                mapping_path: mapping.clone(),
            });
        }
    }
    scan
}

fn extract_balanced_core_json(slice: &[u8], max_len: usize) -> Option<&[u8]> {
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
        match b {
            b'"' => in_str = true,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&slice[..=i]);
                }
                if depth < 0 {
                    return None;
                }
            }
            b'\0' => return None,
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod api_capture_regressions {
    #[test]
    fn nul_before_header_terminator_does_not_cross_memory_string_boundary() {
        let input = b"GET /api/v1/pods HTTP/1.1\r\nHost: kubernetes\0unrelated\r\n\r\n";
        assert_eq!(
            super::trim_http_message(input),
            b"GET /api/v1/pods HTTP/1.1\r\nHost: kubernetes"
        );
    }
}
