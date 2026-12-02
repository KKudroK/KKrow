//! Direct Schema v13 credential registry, ServiceAccount token projection, and
//! cluster-wide secret spread & holder-mismatch finalizer.

use crate::api_usage;
use crate::blob_store::{deterministic_capture_id, BlobWriter};
use anyhow::Result;
use rrudrok_core::api_usage::*;
use rrudrok_core::control_socket::CaptureScope;
use rrudrok_core::elf_core::PodTarget;
use rrudrok_kernel::KernelAnalysisReport;
use rrudrok_runtime::TargetAnalysisResult;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ApiLocation {
    pub id: String,
    pub scope: CaptureScope,
    pub host_pid: i64,
    pub process_key: String,
    pub target_id: Option<String>,
    pub pod_uid: Option<String>,
    pub pod_name: Option<String>,
    pub namespace: Option<String>,
    pub container_id: Option<String>,
    pub comm: String,
    pub source: String,
    pub address_or_path: Option<String>,
    pub capture_time: Option<i64>,
    pub claim_time_state: String,
    pub evidence: Vec<ApiEvidence>,
    pub request_ids: Vec<String>,
    pub findings: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ApiTokenRecord {
    pub id: String,
    pub fingerprint: String,
    pub claims: TokenClaims,
    pub signature: String,
    pub locations: Vec<ApiLocation>,
    pub request_ids: Vec<String>,
    pub findings: Vec<String>,
    pub also_observed_in: Vec<String>,
}

#[derive(Default)]
pub(crate) struct CredentialRegistry {
    pub(crate) tokens: BTreeMap<String, ApiTokenRecord>,
    pub(crate) raw_values: BTreeMap<String, String>,
}

pub(crate) fn hash_id(prefix: &str, value: impl Serialize) -> String {
    format!(
        "{prefix}:{}",
        fingerprint(&serde_json::to_string(&value).expect("serializable identity"))
    )
}

impl CredentialRegistry {
    pub(crate) fn token(&mut self, raw: &str, mut location: ApiLocation) -> Option<String> {
        let claims = decode_token(raw)?;
        if claims.service_account.is_none() || claims.namespace.is_none() {
            return None;
        }
        location.claim_time_state = match location.capture_time {
            Some(t) if claims.expires_at.is_some_and(|exp| t >= exp) => "expired_at_capture",
            Some(t) if claims.not_before.is_some_and(|nbf| t < nbf) => {
                "before_claim_validity_at_capture"
            }
            Some(_) if claims.expires_at.is_some() => "within_claim_time_window_at_capture",
            _ => "unknown",
        }
        .into();
        let digest = fingerprint(raw);
        let id = format!("api:token:{digest}");
        self.raw_values.insert(id.clone(), raw.into());
        location.id = hash_id(
            "api:location",
            (
                &id,
                &location.scope,
                &location.process_key,
                &location.source,
                &location.address_or_path,
                &location.evidence,
            ),
        );
        location.pod_uid = crate::net::normalize_pod_uid(location.pod_uid.as_deref());
        if let (Some(bound), Some(holder)) = (
            crate::net::normalize_pod_uid(claims.bound_pod_uid.as_deref()),
            &location.pod_uid,
        ) {
            if &bound != holder {
                location.findings.push("bound_pod_uid_mismatch".into());
            }
        }
        let token = self
            .tokens
            .entry(id.clone())
            .or_insert_with(|| ApiTokenRecord {
                id: id.clone(),
                fingerprint: digest,
                claims,
                signature: "not_verified".into(),
                ..Default::default()
            });
        if let Some(existing) = token.locations.iter_mut().find(|l| l.id == location.id) {
            existing.request_ids.extend(location.request_ids);
            existing.request_ids.sort();
            existing.request_ids.dedup();
        } else {
            token.locations.push(location);
        }
        Some(id)
    }

    pub(crate) fn candidate(&mut self, raw: &str, location: ApiLocation) -> bool {
        if !self
            .tokens
            .contains_key(&format!("api:token:{}", fingerprint(raw)))
        {
            return false;
        }
        self.token(raw, location).is_some()
    }

    pub(crate) fn refresh(&mut self) {
        for token in self.tokens.values_mut() {
            token.locations.sort_by(|a, b| {
                (
                    &a.scope.node_name,
                    a.host_pid,
                    &a.process_key,
                    &a.source,
                    &a.address_or_path,
                    &a.id,
                )
                    .cmp(&(
                        &b.scope.node_name,
                        b.host_pid,
                        &b.process_key,
                        &b.source,
                        &b.address_or_path,
                        &b.id,
                    ))
            });
            token.request_ids = token
                .locations
                .iter()
                .flat_map(|l| l.request_ids.clone())
                .collect();
            token.request_ids.sort();
            token.request_ids.dedup();
            token.findings = token
                .locations
                .iter()
                .flat_map(|l| l.findings.clone())
                .collect();
            let pods: BTreeSet<_> = token
                .locations
                .iter()
                .filter_map(|l| l.pod_uid.as_ref())
                .collect();
            if pods.len() > 1 {
                token.findings.push("same_token_in_multiple_pods".into());
            }
            token.findings.sort();
            token.findings.dedup();
        }
    }
}

pub(crate) fn runtime_location(
    db: &Connection,
    node_id: &str,
    rt: &TargetAnalysisResult,
    target: &PodTarget,
    scope: &CaptureScope,
    capture_time: Option<i64>,
) -> ApiLocation {
    let base = ApiLocation {
        scope: scope.clone(),
        capture_time,
        host_pid: target.host_pid,
        process_key: format!("{}:{}", target.host_pid, target.starttime_ticks),
        target_id: Some(rt.target_id.clone()),
        pod_uid: target.pod_uid.clone(),
        pod_name: target.pod_name.clone(),
        namespace: target.pod_namespace.clone(),
        container_id: target.container_id.clone(),
        comm: target.executable.clone().unwrap_or_default(),
        ..Default::default()
    };
    db.query_row(
        "SELECT process_key, pod_uid, pod_name, pod_namespace, comm
         FROM processes WHERE node_id = ?1 AND target_id = ?2 AND host_pid = ?3",
        params![node_id, rt.target_id, target.host_pid],
        |r| {
            Ok(ApiLocation {
                process_key: r.get(0)?,
                pod_uid: r.get(1)?,
                pod_name: r.get(2)?,
                namespace: r.get(3)?,
                comm: r.get(4)?,
                ..base.clone()
            })
        },
    )
    .unwrap_or(base)
}

/// Populate per-node credentials, K8s API requests, and general secrets directly into v13
/// `secrets`, `secret_sightings`, and `sessions`.
pub(crate) fn populate_credentials_v13(
    db: &Connection,
    blobs: &mut BlobWriter,
    node_id: &str,
    kernel_report: &KernelAnalysisReport,
    pod_targets: &[PodTarget],
    runtime_results: &[TargetAnalysisResult],
) -> Result<usize> {
    let capture_id = if !kernel_report.isolation.scope.capture_id.is_empty() {
        kernel_report.isolation.scope.capture_id.clone()
    } else if !kernel_report.control_trace.scope.capture_id.is_empty() {
        kernel_report.control_trace.scope.capture_id.clone()
    } else {
        deterministic_capture_id(
            &kernel_report.node_name,
            &kernel_report.boot_id,
            &kernel_report.kernel.case.manifest_sha256,
            kernel_report.kernel.case.image_size,
        )
    };
    let scope = CaptureScope {
        capture_id,
        node_name: kernel_report.node_name.clone(),
        boot_id: kernel_report.boot_id.clone(),
    };
    let capture_time = kernel_report
        .kernel
        .case
        .started_at()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map(|t| t.timestamp());

    let mut reg = CredentialRegistry::default();
    let mut candidates = Vec::new();

    for rt in runtime_results {
        let Some(target) = pod_targets.iter().find(|t| t.target_id == rt.target_id) else {
            continue;
        };
        let holder = runtime_location(db, node_id, rt, target, &scope, capture_time);
        if let Some(scan) = &rt.core_scan {
            for jwt in &scan.jwts {
                let mut l = holder.clone();
                l.source = jwt.source_kind.clone();
                if let Some(address) = jwt.va {
                    l.evidence.push(ApiEvidence {
                        input_id: format!("core:{}", rt.target_id),
                        address,
                        length: jwt.raw_token.len() as u64,
                        kind: "jwt_bytes".into(),
                    });
                }
                if jwt.source_kind == "process_environ" {
                    reg.token(&jwt.raw_token, l);
                } else {
                    candidates.push((jwt.raw_token.clone(), l));
                }
            }
        }
        for record in rt.records.iter().filter(|r| r.kind == "go_api_token") {
            if let Some(raw) = record.payload["token"].as_str() {
                let mut l = holder.clone();
                l.source = "go_typed_string".into();
                if let Ok(e) =
                    serde_json::from_value::<Vec<ApiEvidence>>(record.payload["evidence"].clone())
                {
                    l.evidence = e;
                    reg.token(raw, l);
                }
            }
        }
    }

    let mut file_budget = 8usize << 20;
    for file in kernel_report.dcache_files.iter().filter(|f| {
        f.path.to_ascii_lowercase().contains("token")
            && f.size_bytes > 0
            && f.size_bytes <= 128 * 1024
    }) {
        if file.size_bytes as usize > file_budget {
            break;
        }
        file_budget -= file.size_bytes as usize;
        let Ok(bytes) = rrudrok_kernel::page_cache::recover_file_bytes(
            &kernel_report.kernel.case,
            file.size_bytes as u64,
            &file.extents,
        ) else {
            continue;
        };
        let Ok(raw) = std::str::from_utf8(&bytes) else {
            continue;
        };
        let l = ApiLocation {
            scope: scope.clone(),
            capture_time,
            source: format!("kernel_token_file:{}", file.path),
            address_or_path: Some(file.path.clone()),
            evidence: file
                .extents
                .iter()
                .map(|e| ApiEvidence {
                    input_id: "lime:primary".into(),
                    address: e.phys_addr,
                    length: e
                        .length
                        .min(file.size_bytes as u64 - e.file_offset.min(file.size_bytes as u64)),
                    kind: "physical_file_bytes".into(),
                })
                .collect(),
            ..Default::default()
        };
        reg.token(raw.trim(), l);
    }

    let (requests, _reasons) = api_usage::recover_and_store_requests_v13(
        db,
        blobs,
        node_id,
        pod_targets,
        runtime_results,
        &scope,
        capture_time,
        &mut reg,
    )?;

    crate::lineage::populate_secret_lineage_v13(
        db,
        node_id,
        kernel_report,
        runtime_results,
        &mut reg,
        &scope,
        capture_time,
    )?;

    for (raw, l) in candidates {
        reg.candidate(&raw, l);
    }
    reg.refresh();
    project_tokens_v13(db, node_id, &reg)?;
    Ok(reg.tokens.len() + requests.len())
}

pub(crate) fn project_tokens_v13(
    db: &Connection,
    node_id: &str,
    registry: &CredentialRegistry,
) -> Result<()> {
    let mut ins_sec = db.prepare_cached(
        "INSERT OR IGNORE INTO secrets(
            secret_id, secret_kind, key_or_label, sha256_prefix, raw_value,
            jwt_namespace, jwt_service_account, jwt_pod_name, jwt_pod_uid, jwt_issuer,
            jwt_exp, jwt_nbf, origin_node_id, origin_pod_uid, origin_pod_name,
            sighting_count, cross_pod_spread, cross_node_spread, holder_mismatch,
            findings_json, basis_json
         ) VALUES (
            ?1, 'k8s_sa_jwt', ?2, ?3, ?4,
            ?5, ?6, ?7, ?8, ?9,
            ?10, ?11, ?12, ?8, ?7,
            0, 0, 0, 0,
            ?13, ?14
         )",
    )?;
    let mut ins_sight = db.prepare_cached(
        "INSERT INTO secret_sightings(
            secret_id, node_id, pod_uid, pod_name, pod_namespace, process_key, host_pid, comm,
            location_kind, address_or_path, is_origin_pod, claim_time_state, context_preview, findings_json
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
    )?;

    for token in registry.tokens.values() {
        let Some(raw) = registry.raw_values.get(&token.id) else {
            continue;
        };
        let c = &token.claims;
        let claim_uid = crate::net::normalize_pod_uid(c.bound_pod_uid.as_deref());
        let origin_on_node = token
            .locations
            .iter()
            .any(|l| claim_uid.is_some() && l.pod_uid == claim_uid);
        ins_sec.execute(params![
            token.id,
            format!(
                "sa:{}/{}",
                c.namespace.as_deref().unwrap_or(""),
                c.service_account.as_deref().unwrap_or("")
            ),
            &token.fingerprint[..token.fingerprint.len().min(16)],
            raw,
            c.namespace,
            c.service_account,
            c.bound_pod_name,
            claim_uid,
            c.issuer,
            c.expires_at,
            c.not_before,
            origin_on_node.then_some(node_id),
            serde_json::to_string(&token.findings)?,
            json!({
                "identity_state": "bounded_token",
                "token_id": token.id,
                "signature": token.signature,
                "request_ids": token.request_ids,
            })
            .to_string(),
        ])?;

        // Remove any weaker candidate row with identical raw_value now superseded by bounded token.
        db.execute(
            "DELETE FROM secrets WHERE raw_value = ?1 AND secret_id != ?2 AND secret_kind = 'k8s_sa_jwt_candidate'",
            params![raw, token.id],
        )?;

        for l in &token.locations {
            let address = l.address_or_path.clone().or_else(|| {
                l.evidence
                    .first()
                    .map(|e| format!("{}:{:#x}", e.input_id, e.address))
            });
            let is_origin = i64::from(claim_uid.is_some() && l.pod_uid == claim_uid);
            let pkey = (!l.process_key.is_empty()).then_some(l.process_key.as_str());
            let comm = (!l.comm.is_empty()).then_some(l.comm.as_str());
            ins_sight.execute(params![
                token.id,
                node_id,
                l.pod_uid,
                l.pod_name,
                l.namespace,
                pkey,
                (l.host_pid != 0).then_some(l.host_pid),
                comm,
                l.source,
                address,
                is_origin,
                (!l.claim_time_state.is_empty()).then_some(l.claim_time_state.as_str()),
                format!("token={} signature={}", token.id, token.signature),
                serde_json::to_string(&l.findings)?,
            ])?;
        }
    }
    Ok(())
}

/// Finalize cluster-wide `secrets` summary counters (`sighting_count`, `cross_pod_spread`,
/// `cross_node_spread`, `holder_mismatch`, `origin_node_id`) across ALL nodes in ONE pass.
pub(crate) fn finalize_secrets_v13(db: &Connection) -> Result<()> {
    struct SecMeta {
        secret_id: String,
        secret_kind: String,
        jwt_pod_uid: Option<String>,
        origin_pod_uid: Option<String>,
        origin_node_id: Option<String>,
    }
    let secrets: Vec<SecMeta> = {
        let mut stmt = db.prepare(
            "SELECT secret_id, secret_kind, jwt_pod_uid, origin_pod_uid, origin_node_id FROM secrets",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(SecMeta {
                    secret_id: r.get(0)?,
                    secret_kind: r.get(1)?,
                    jwt_pod_uid: r.get(2)?,
                    origin_pod_uid: r.get(3)?,
                    origin_node_id: r.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows
    };

    // Map pod_uid -> node_id across the entire cluster.
    let mut pod_node: HashMap<String, String> = HashMap::new();
    {
        let mut stmt = db.prepare("SELECT pod_uid, node_id FROM pods")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            pod_node.insert(r.get(0)?, r.get(1)?);
        }
    }

    let mut stmt_sight = db.prepare(
        "SELECT node_id, pod_uid, findings_json FROM secret_sightings WHERE secret_id = ?1",
    )?;
    let mut upd = db.prepare(
        "UPDATE secrets
         SET origin_node_id = COALESCE(origin_node_id, ?1),
             sighting_count = ?2,
             cross_pod_spread = ?3,
             cross_node_spread = ?4,
             holder_mismatch = ?5,
             findings_json = ?6,
             basis_json = json_set(
                 COALESCE(basis_json, '{}'),
                 '$.distinct_pods', ?7,
                 '$.distinct_nodes', ?8,
                 '$.holder_mismatch', json(?9)
             )
         WHERE secret_id = ?10",
    )?;

    for sec in secrets {
        let mut count = 0i64;
        let mut pods = BTreeSet::new();
        let mut nodes = BTreeSet::new();
        let mut findings = BTreeSet::new();
        let mut mismatched_pods = BTreeSet::new();
        let mut rows = stmt_sight.query([&sec.secret_id])?;
        while let Some(r) = rows.next()? {
            count += 1;
            let nid: String = r.get(0)?;
            let puid: Option<String> = r.get(1)?;
            let fjson: Option<String> = r.get(2)?;
            nodes.insert(nid);
            if let Some(ref u) = puid {
                pods.insert(u.clone());
                if sec.secret_kind == "k8s_sa_jwt" {
                    if let Some(ref bound) = sec.jwt_pod_uid {
                        if bound != u {
                            mismatched_pods.insert(u.clone());
                        }
                    }
                }
            }
            if let Some(fj) = fjson {
                if let Ok(arr) = serde_json::from_str::<Vec<String>>(&fj) {
                    for f in arr {
                        findings.insert(f);
                    }
                }
            }
        }
        let is_candidate = sec.secret_kind == "k8s_sa_jwt_candidate";
        let holder_mismatch = !is_candidate && !mismatched_pods.is_empty();
        if holder_mismatch {
            findings.insert("bound_pod_uid_mismatch".into());
        }
        let outside_origin = sec
            .origin_pod_uid
            .as_deref()
            .is_some_and(|orig| pods.iter().any(|p| p != orig));
        let cross_pod = !is_candidate && (pods.len() > 1 || outside_origin || holder_mismatch);
        let cross_node = !is_candidate && nodes.len() > 1;
        if cross_pod {
            findings.insert("same_token_in_multiple_pods".into());
        }
        if cross_node {
            findings.insert("same_secret_across_nodes".into());
        }
        let origin_node = sec.origin_node_id.or_else(|| {
            sec.jwt_pod_uid
                .as_deref()
                .or(sec.origin_pod_uid.as_deref())
                .and_then(|u| pod_node.get(u).cloned())
                .or_else(|| nodes.iter().next().cloned())
        });
        let findings_vec: Vec<String> = findings.into_iter().collect();
        upd.execute(params![
            origin_node,
            count,
            i64::from(cross_pod),
            i64::from(cross_node),
            i64::from(holder_mismatch),
            serde_json::to_string(&findings_vec)?,
            pods.len() as i64,
            nodes.len() as i64,
            if holder_mismatch { "true" } else { "false" },
            sec.secret_id,
        ])?;
    }
    Ok(())
}
