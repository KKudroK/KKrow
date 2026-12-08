//! Direct Schema v13 Kubernetes API & HTTP request recovery from Pod Core memory.
//! Persists recovered token-bearing API requests straight into `sessions` + `content_blobs`.

use crate::blob_store::BlobWriter;
use crate::credentials::{hash_id, CredentialRegistry};
use anyhow::Result;
use kkrow_core::api_usage::*;
use kkrow_core::control_socket::CaptureScope;
use kkrow_core::elf_core::{ElfCore, PodTarget};
use kkrow_runtime::TargetAnalysisResult;
use rayon::prelude::*;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;

pub use crate::credentials::{ApiLocation, ApiTokenRecord};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ApiRequestRecord {
    pub id: String,
    pub scope: CaptureScope,
    pub holder: ApiLocation,
    pub token_id: String,
    pub artifact: RequestArtifact,
    pub api: Option<ApiTarget>,
    pub server_identity: String,
}

struct Builder<'a> {
    credentials: &'a mut CredentialRegistry,
    requests: BTreeMap<String, ApiRequestRecord>,
}

impl Builder<'_> {
    fn request(&mut self, artifact: RequestArtifact, mut holder: ApiLocation) {
        let Some(raw) = bearer_token(&artifact).map(str::to_string) else {
            return;
        };
        let Some(claims) = decode_token(&raw) else {
            return;
        };
        if claims.service_account.is_none() || claims.namespace.is_none() {
            return;
        }
        let token_id = format!("api:token:{}", fingerprint(&raw));
        let api = classify_target(&artifact.method, &artifact.url);
        let id = hash_id(
            "api:request",
            (
                &holder.scope,
                &holder.process_key,
                &artifact.source,
                artifact.request_address,
                &artifact.method,
                &artifact.url,
                &token_id,
            ),
        );
        holder.source = artifact.source.clone();
        holder.evidence = artifact.evidence.clone();
        holder.request_ids = vec![id.clone()];
        self.credentials.token(&raw, holder.clone());
        self.requests.entry(id.clone()).or_insert(ApiRequestRecord {
            id,
            scope: holder.scope.clone(),
            holder,
            token_id,
            server_identity: if api.is_some() {
                "candidate"
            } else {
                "unclassified"
            }
            .into(),
            artifact,
            api,
        });
    }
}

/// Recover token-bearing HTTP/1.1 & HTTP/2 API requests from runtime records & Core RW segments
/// and write them directly into v13 `sessions` + `content_blobs`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn recover_and_store_requests_v13(
    db: &Connection,
    blobs: &mut BlobWriter,
    node_id: &str,
    pod_targets: &[PodTarget],
    runtime_results: &[TargetAnalysisResult],
    scope: &CaptureScope,
    capture_time: Option<i64>,
    credentials: &mut CredentialRegistry,
) -> Result<(Vec<ApiRequestRecord>, Vec<String>)> {
    let mut b = Builder {
        credentials,
        requests: BTreeMap::new(),
    };
    let mut reasons = Vec::new();

    let work_items: Vec<(&TargetAnalysisResult, &PodTarget, ApiLocation)> = runtime_results
        .iter()
        .filter_map(|rt| {
            let target = pod_targets.iter().find(|t| t.target_id == rt.target_id)?;
            let holder =
                crate::credentials::runtime_location(db, node_id, rt, target, scope, capture_time);
            Some((rt, target, holder))
        })
        .collect();

    let scanned: Vec<(ApiLocation, Vec<RequestArtifact>, Vec<String>)> = work_items
        .into_par_iter()
        .map(|(rt, target, holder)| {
            let mut found = Vec::new();
            let mut local_reasons = Vec::new();
            for record in rt.records.iter().filter(|r| r.kind == "go_api_request") {
                match serde_json::from_value::<RequestArtifact>(record.payload.clone()) {
                    Ok(a) => found.push(a),
                    Err(_) => local_reasons.push("typed_request_record_invalid".into()),
                }
            }
            match ElfCore::open(&target.core_path) {
                Ok(core) => {
                    let mut budget = 64usize << 20;
                    let mut count = 0usize;
                    let input_id = format!("core:{}", rt.target_id);
                    for seg in core
                        .segments
                        .iter()
                        .filter(|s| s.p_flags & 2 != 0 && s.p_flags & 4 != 0)
                    {
                        if budget == 0 || count >= 1024 {
                            local_reasons.push("raw_scan_budget_exceeded".into());
                            break;
                        }
                        let start = seg.p_offset as usize;
                        let length = (seg.p_filesz as usize).min(budget);
                        let Some(bytes) = start
                            .checked_add(length)
                            .and_then(|e| core.map.get(start..e))
                        else {
                            continue;
                        };
                        budget -= length;
                        let step = (16usize << 20) - (64 << 10);
                        for offset in (0..bytes.len()).step_by(step) {
                            let chunk = &bytes[offset..bytes.len().min(offset + (16 << 20))];
                            let base = seg.p_vaddr + offset as u64;
                            let artifacts = if chunk.windows(4).any(|w| w == b"HTTP") {
                                parse_http1_requests(chunk, base)
                            } else {
                                vec![]
                            };
                            for mut a in artifacts
                                .into_iter()
                                .chain(parse_http2_requests(chunk, base))
                            {
                                if count >= 1024 {
                                    local_reasons.push("raw_request_budget_exceeded".into());
                                    break;
                                }
                                for e in &mut a.evidence {
                                    e.input_id = input_id.clone();
                                }
                                found.push(a);
                                count += 1;
                            }
                            if count >= 1024 {
                                break;
                            }
                        }
                    }
                }
                Err(_) => local_reasons.push("core_not_readable".into()),
            }
            (holder, found, local_reasons)
        })
        .collect();

    for (holder, artifacts, local_reasons) in scanned {
        reasons.extend(local_reasons);
        for a in artifacts {
            b.request(a, holder.clone());
        }
    }

    let reqs: Vec<ApiRequestRecord> = b.requests.into_values().collect();
    if !reqs.is_empty() {
        let mut ins_sess = db.prepare_cached(
            "INSERT OR REPLACE INTO sessions(
                session_id, node_id, process_key, target_id, pod_uid, pod_name, pod_namespace,
                host_pid, comm, source_kind, protocol, direction, temporal_state,
                fd, sock_addr_be, local_endpoint, remote_endpoint, method, host_header,
                path_or_uri, status_code, tls_sni, tls_cipher, decrypted,
                byte_length, content_sha256, preview_text, detail_json
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7,
                ?8, ?9, 'k8s_api_request', ?10, 'request', 'retained',
                NULL, NULL, NULL, ?11, ?12, ?13,
                ?14, ?15, NULL, NULL, 0,
                ?16, ?17, ?18, ?19
             )",
        )?;
        for req in &reqs {
            let host_hdr = req
                .artifact
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                .and_then(|(_, v)| v.first())
                .cloned()
                .or_else(|| {
                    req.artifact
                        .url
                        .strip_prefix("https://")
                        .or_else(|| req.artifact.url.strip_prefix("http://"))
                        .and_then(|rest| rest.split('/').next())
                        .map(str::to_string)
                });
            let status_code = req.artifact.response.as_ref().map(|r| i64::from(r.status));
            let proto = if req.api.is_some() { "k8s_api" } else { "http" };
            let preview = format!(
                "{} {} (token={})",
                req.artifact.method, req.artifact.url, req.token_id
            );
            let detail = json!({
                "token_id": req.token_id,
                "server_identity": req.server_identity,
                "api": req.api,
                "source": req.artifact.source,
                "headers": req.artifact.headers,
                "response": req.artifact.response,
                "evidence": req.artifact.evidence,
            });
            let detail_str = detail.to_string();
            let sha = blobs.put_bytes(db, detail_str.as_bytes())?;
            let sid = format!("{node_id}:{}", req.id);
            let pkey =
                (!req.holder.process_key.is_empty()).then_some(req.holder.process_key.as_str());
            let comm = (!req.holder.comm.is_empty()).then_some(req.holder.comm.as_str());
            ins_sess.execute(params![
                sid,
                node_id,
                pkey,
                req.holder.target_id.as_deref(),
                req.holder.pod_uid.as_deref(),
                req.holder.pod_name.as_deref(),
                req.holder.namespace.as_deref(),
                (req.holder.host_pid != 0).then_some(req.holder.host_pid),
                comm,
                proto,
                host_hdr.as_deref(),
                req.artifact.method.as_str(),
                host_hdr.as_deref(),
                req.artifact.url.as_str(),
                status_code,
                detail_str.len() as i64,
                &sha[..],
                preview,
                detail_str,
            ])?;
        }
    }

    Ok((reqs, reasons))
}
