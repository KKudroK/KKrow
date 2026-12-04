//! Precomputed Kubernetes replica baseline comparison materialized during `analyze`
//! into Schema v13 `replica_differences` (`show diff` performs pure read-only SQL queries).

use anyhow::Result;
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

use crate::net::{normalize_ip, normalize_pod_uid, parse_pod_path};

/// Strip Kubernetes ReplicaSet/Deployment or StatefulSet suffixes to group replicas.
pub fn derive_workload_stem(pod_name: &str) -> Option<String> {
    let parts: Vec<&str> = pod_name.split('-').collect();
    if parts.len() >= 3 {
        let pod_hash = parts[parts.len() - 1];
        let rs_hash = parts[parts.len() - 2];
        let is_rs_hash =
            (6..=12).contains(&rs_hash.len()) && rs_hash.chars().all(|c| c.is_ascii_alphanumeric());
        let is_5char_hash_with_digit = (5..=12).contains(&rs_hash.len())
            && rs_hash.chars().all(|c| c.is_ascii_alphanumeric())
            && rs_hash.chars().any(|c| c.is_ascii_digit());
        if ((4..=6).contains(&pod_hash.len())
            && pod_hash.chars().all(|c| c.is_ascii_alphanumeric())
            && is_rs_hash)
            || (is_5char_hash_with_digit
                && !pod_hash.is_empty()
                && pod_hash.chars().all(|c| c.is_ascii_alphanumeric()))
        {
            return Some(parts[..parts.len() - 2].join("-"));
        }
    }
    if parts.len() >= 2 {
        let tail = parts[parts.len() - 1];
        if (!tail.is_empty() && tail.chars().all(|c| c.is_ascii_digit()))
            || (tail.len() == 5 && tail.chars().all(|c| c.is_ascii_alphanumeric()))
        {
            return Some(parts[..parts.len() - 1].join("-"));
        }
    }
    None
}

fn is_dead_state(state: &str) -> bool {
    let low = state.to_ascii_lowercase();
    low.contains("dead") || low.contains("terminat") || low.contains("exit")
}

fn is_encrypted_or_locked_path(path: &str) -> bool {
    let low = path.to_ascii_lowercase();
    low.ends_with(".locked")
        || low.ends_with(".enc")
        || low.ends_with(".crypt")
        || low.ends_with(".encrypted")
        || low.ends_with(".ransom")
}

fn normalized_exe_for_comparison(path: Option<&str>, pod_uid: Option<&str>) -> String {
    let Some(path) = path else {
        return String::new();
    };
    let Some(path_uid) = parse_pod_path(path).and_then(|p| p.pod_uid) else {
        return path.to_string();
    };
    if normalize_pod_uid(Some(&path_uid)) != normalize_pod_uid(pod_uid) {
        return path.to_string();
    }
    for marker in ["/var/lib/kubelet/pods/", "/kubelet/pods/"] {
        if let Some((prefix, rest)) = path.split_once(marker) {
            if let Some((_, suffix)) = rest.split_once('/') {
                return format!("{prefix}{marker}<own-pod-uid>/{suffix}");
            }
        }
    }
    path.to_string()
}

fn is_ephemeral_field_or_ptr(field_path: &str, val_str: &str) -> bool {
    let tail = field_path
        .rsplit('.')
        .next()
        .unwrap_or(field_path)
        .to_ascii_lowercase();
    if matches!(
        tail.as_str(),
        "address"
            | "pointer"
            | "ptr"
            | "sysfd"
            | "fd"
            | "goid"
            | "conn"
            | "pfd"
            | "mu"
            | "mutex"
            | "seed"
    ) || field_path.contains("canonMap.root")
    {
        return true;
    }
    if val_str.starts_with("<depth-limit:") {
        return true;
    }
    if let Some(hex) = val_str.strip_prefix("0x") {
        if hex.len() >= 8 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return true;
        }
    }
    false
}

fn normalize_diff_string(s: &str) -> String {
    if s.starts_with("func(") {
        if let Some((head, hex_part)) = s.rsplit_once(":0x") {
            if hex_part.len() >= 6 && hex_part.chars().all(|c| c.is_ascii_hexdigit()) {
                return head.to_string();
            }
        }
    }
    s.to_string()
}

fn collect_leaf_fields(prefix: &str, v: &Value, out: &mut BTreeMap<String, String>) {
    match v {
        Value::Null => {}
        Value::Bool(b) => {
            if !is_ephemeral_field_or_ptr(prefix, "") {
                out.insert(prefix.to_string(), b.to_string());
            }
        }
        Value::Number(n) => {
            if !is_ephemeral_field_or_ptr(prefix, &n.to_string()) {
                out.insert(prefix.to_string(), n.to_string());
            }
        }
        Value::String(s) => {
            if !is_ephemeral_field_or_ptr(prefix, s) {
                out.insert(prefix.to_string(), normalize_diff_string(s));
            }
        }
        Value::Array(arr) => {
            let mut items = arr.clone();
            if items.iter().all(|x| x.get("key").is_some()) {
                items.sort_by(|a, b| {
                    let ka = a.get("key").map(Value::to_string).unwrap_or_default();
                    let kb = b.get("key").map(Value::to_string).unwrap_or_default();
                    ka.cmp(&kb)
                });
            }
            let s = serde_json::to_string(&items).unwrap_or_default();
            if !is_ephemeral_field_or_ptr(prefix, &s) {
                out.insert(prefix.to_string(), s);
            }
        }
        Value::Object(map) => {
            for (k, sub) in map {
                let next = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                collect_leaf_fields(&next, sub, out);
            }
        }
    }
}

fn clean_type_name(raw: &str) -> String {
    raw.trim_start_matches('*').trim().to_string()
}

fn is_diff_noise_type(tname: &str) -> bool {
    tname.starts_with("unique.uniqueMap[")
        || tname.starts_with("asn1.")
        || tname.starts_with("bisect.")
        || tname.starts_with("flate.")
        || tname.starts_with("chan ")
        || tname.starts_with("map.group[")
        || matches!(
            tname,
            "[32768]uint8"
                | "map[string]int"
                | "os.unixDirent"
                | "context.cancelCtx"
                | "context.timerCtx"
                | "http.bodyEOFSignal"
                | "http.contextKey"
                | "http.headerSorter"
                | "tls.atLeastReader"
                | "tls.finishedMsg"
        )
}

type GoObjectGroupMap = BTreeMap<String, Vec<(String, BTreeMap<String, String>)>>;
type PodReplicaRow = (String, String, String, String, String);

#[derive(Clone)]
struct PodProfile {
    node_id: String,
    pod_uid: String,
    pod_name: String,
    #[allow(dead_code)]
    pod_namespace: String,
    #[allow(dead_code)]
    workload_stem: String,
    anomaly_score: usize,
    procs: Vec<ProcSig>,
    drifts: Vec<DriftSig>,
    net_sigs: BTreeMap<(String, String), String>,
    go_objs: GoObjectGroupMap,
    goroutine_count: usize,
    goroutine_funcs: BTreeSet<String>,
    secrets: BTreeMap<String, SecretSig>,
}

#[derive(Clone)]
struct ProcSig {
    process_key: String,
    host_pid: i64,
    comm: String,
    exe_path: Option<String>,
    argv0: Option<String>,
    is_shim_exec_child: bool,
    exe_unlinked: bool,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct DriftSig {
    drift_kind: String,
    path: String,
    sha256: Option<String>,
    decrypted: bool,
    backing_source: String,
    preview_text: Option<String>,
}

#[derive(Clone)]
struct SecretSig {
    secret_id: String,
    secret_kind: String,
    key_or_label: String,
    holder_mismatch: bool,
    cross_pod_spread: bool,
    sighting_count: i64,
}

/// Precompute replica differences across all live replica groups in `pods` and store them
/// in `replica_differences`.
pub(crate) fn materialize_replica_differences_v13(db: &Connection) -> Result<usize> {
    db.execute("DELETE FROM replica_differences", [])?;

    let mut known_pod_ips: BTreeSet<String> = BTreeSet::new();
    let mut live_pods: Vec<(String, String, String, String, String)> = Vec::new();
    {
        let mut s = db.prepare(
            "SELECT node_id, pod_uid, pod_name, pod_namespace, pod_ip, state
             FROM pods
             ORDER BY node_id, pod_uid",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let nid: String = r.get(0)?;
            let uid: String = r.get(1)?;
            let pname: Option<String> = r.get(2)?;
            let pns: Option<String> = r.get(3)?;
            let pip: Option<String> = r.get(4)?;
            let state: String = r.get(5)?;
            if let Some(ip) = normalize_ip(pip.as_deref()) {
                known_pod_ips.insert(ip);
            }
            if is_dead_state(&state) {
                continue;
            }
            let Some(name) = pname.filter(|s| !s.is_empty()) else {
                continue;
            };
            let Some(stem) = derive_workload_stem(&name) else {
                continue;
            };
            let ns = pns.unwrap_or_else(|| "default".to_string());
            live_pods.push((nid, uid, name, ns, stem));
        }
    }

    // Group live pods by (namespace, workload_stem); skip singletons immediately
    let mut grouped: BTreeMap<(String, String), Vec<PodReplicaRow>> = BTreeMap::new();
    for item in live_pods {
        grouped
            .entry((item.3.clone(), item.4.clone()))
            .or_default()
            .push(item);
    }
    let multi_groups: Vec<((String, String), Vec<PodReplicaRow>)> =
        grouped.into_iter().filter(|(_, v)| v.len() >= 2).collect();
    if multi_groups.is_empty() {
        return Ok(0);
    }

    let mut ins = db.prepare_cached(
        "INSERT INTO replica_differences(
            workload_stem, baseline_node_id, baseline_pod_uid, baseline_pod_name,
            candidate_node_id, candidate_pod_uid, candidate_pod_name,
            diff_category, severity, summary, detail_json
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
    )?;

    let mut inserted = 0usize;
    for ((ns, stem), pods) in multi_groups {
        let full_stem = format!("{ns}/{stem}");
        let mut profiles: Vec<PodProfile> = Vec::with_capacity(pods.len());
        for (nid, uid, pname, pns, wstem) in pods {
            profiles.push(load_pod_profile(
                db,
                &nid,
                &uid,
                &pname,
                &pns,
                &wstem,
                &known_pod_ips,
            )?);
        }
        profiles.sort_by(|a, b| {
            a.anomaly_score
                .cmp(&b.anomaly_score)
                .then_with(|| a.pod_name.cmp(&b.pod_name))
                .then_with(|| a.pod_uid.cmp(&b.pod_uid))
        });
        let baseline = profiles.remove(0);

        for cand in &profiles {
            // 1. Process differences + pod path UID conflicts
            let proc_key = |p: &ProcSig, uid: &str| {
                (
                    p.comm.clone(),
                    normalized_exe_for_comparison(p.exe_path.as_deref(), Some(uid)),
                    p.is_shim_exec_child,
                )
            };
            let mut matched = vec![false; cand.procs.len()];
            for bp in &baseline.procs {
                let bk = proc_key(bp, &baseline.pod_uid);
                if let Some((idx, _)) = cand
                    .procs
                    .iter()
                    .enumerate()
                    .find(|(i, cp)| !matched[*i] && proc_key(cp, &cand.pod_uid) == bk)
                {
                    matched[idx] = true;
                } else {
                    ins.execute(params![
                        full_stem,
                        baseline.node_id,
                        baseline.pod_uid,
                        baseline.pod_name,
                        cand.node_id,
                        cand.pod_uid,
                        cand.pod_name,
                        "process",
                        "medium",
                        format!("baseline_only process {} (pid={})", bp.comm, bp.host_pid),
                        json!({
                            "side": "baseline_only",
                            "process_key": bp.process_key,
                            "host_pid": bp.host_pid,
                            "comm": bp.comm,
                            "exe_path": bp.exe_path,
                            "argv0": bp.argv0,
                        })
                        .to_string(),
                    ])?;
                    inserted += 1;
                }
            }
            for (idx, cp) in cand.procs.iter().enumerate() {
                if !matched[idx] {
                    let sev = if cp.is_shim_exec_child
                        || cp.exe_unlinked
                        || cp.comm.starts_with("memfd:")
                    {
                        "high"
                    } else {
                        "medium"
                    };
                    let kind = if cp.is_shim_exec_child {
                        "shim_exec_child"
                    } else if cp.exe_unlinked {
                        "unlinked_process"
                    } else {
                        "extra_process"
                    };
                    ins.execute(params![
                        full_stem,
                        baseline.node_id,
                        baseline.pod_uid,
                        baseline.pod_name,
                        cand.node_id,
                        cand.pod_uid,
                        cand.pod_name,
                        "process",
                        sev,
                        format!("candidate_only {kind} {} (pid={})", cp.comm, cp.host_pid),
                        json!({
                            "side": "candidate_only",
                            "kind": kind,
                            "process_key": cp.process_key,
                            "host_pid": cp.host_pid,
                            "comm": cp.comm,
                            "exe_path": cp.exe_path,
                            "argv0": cp.argv0,
                            "is_shim_exec_child": cp.is_shim_exec_child,
                            "exe_unlinked": cp.exe_unlinked,
                        })
                        .to_string(),
                    ])?;
                    inserted += 1;
                }
            }

            // 2. Drift differences
            let bset: BTreeSet<(&str, &str, Option<&str>)> = baseline
                .drifts
                .iter()
                .map(|d| (d.drift_kind.as_str(), d.path.as_str(), d.sha256.as_deref()))
                .collect();
            let cset: BTreeSet<(&str, &str, Option<&str>)> = cand
                .drifts
                .iter()
                .map(|d| (d.drift_kind.as_str(), d.path.as_str(), d.sha256.as_deref()))
                .collect();
            for d in &cand.drifts {
                let sig = (d.drift_kind.as_str(), d.path.as_str(), d.sha256.as_deref());
                if !bset.contains(&sig) {
                    let sev = if matches!(
                        d.drift_kind.as_str(),
                        "memfd_fileless" | "modified_exec_vma" | "identity_mismatch"
                    ) || d.decrypted
                    {
                        "high"
                    } else {
                        "medium"
                    };
                    ins.execute(params![
                        full_stem,
                        baseline.node_id,
                        baseline.pod_uid,
                        baseline.pod_name,
                        cand.node_id,
                        cand.pod_uid,
                        cand.pod_name,
                        "drift",
                        sev,
                        format!("candidate_only {} {}", d.drift_kind, d.path),
                        json!({
                            "side": "candidate_only",
                            "drift_kind": d.drift_kind,
                            "path": d.path,
                            "sha256": d.sha256,
                            "decrypted": d.decrypted,
                            "backing_source": d.backing_source,
                            "preview_text": d.preview_text,
                        })
                        .to_string(),
                    ])?;
                    inserted += 1;
                }
            }
            for d in &baseline.drifts {
                let sig = (d.drift_kind.as_str(), d.path.as_str(), d.sha256.as_deref());
                if !cset.contains(&sig) {
                    ins.execute(params![
                        full_stem,
                        baseline.node_id,
                        baseline.pod_uid,
                        baseline.pod_name,
                        cand.node_id,
                        cand.pod_uid,
                        cand.pod_name,
                        "drift",
                        "low",
                        format!("baseline_only {} {}", d.drift_kind, d.path),
                        json!({
                            "side": "baseline_only",
                            "drift_kind": d.drift_kind,
                            "path": d.path,
                            "sha256": d.sha256,
                        })
                        .to_string(),
                    ])?;
                    inserted += 1;
                }
            }

            // 3. Network differences
            for (k, v) in &cand.net_sigs {
                if !baseline.net_sigs.contains_key(k) {
                    ins.execute(params![
                        full_stem,
                        baseline.node_id,
                        baseline.pod_uid,
                        baseline.pod_name,
                        cand.node_id,
                        cand.pod_uid,
                        cand.pod_name,
                        "network",
                        "medium",
                        format!("candidate_only {}: {}", k.0, v),
                        json!({
                            "side": "candidate_only",
                            "kind": k.0,
                            "key": k.1,
                            "summary": v,
                        })
                        .to_string(),
                    ])?;
                    inserted += 1;
                }
            }
            for (k, v) in &baseline.net_sigs {
                if !cand.net_sigs.contains_key(k) {
                    ins.execute(params![
                        full_stem,
                        baseline.node_id,
                        baseline.pod_uid,
                        baseline.pod_name,
                        cand.node_id,
                        cand.pod_uid,
                        cand.pod_name,
                        "network",
                        "low",
                        format!("baseline_only {}: {}", k.0, v),
                        json!({
                            "side": "baseline_only",
                            "kind": k.0,
                            "key": k.1,
                            "summary": v,
                        })
                        .to_string(),
                    ])?;
                    inserted += 1;
                }
            }

            // 4. Runtime object differences (capped per pair to stay concise and high-signal)
            let mut all_types: BTreeSet<&str> =
                baseline.go_objs.keys().map(String::as_str).collect();
            all_types.extend(cand.go_objs.keys().map(String::as_str));
            let mut obj_diff_count = 0usize;
            'obj_loop: for tname in all_types {
                let lvec = baseline
                    .go_objs
                    .get(tname)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let rvec = cand.go_objs.get(tname).map(Vec::as_slice).unwrap_or(&[]);
                let pair_n = lvec.len().min(rvec.len());
                for idx in 0..pair_n {
                    let (ref cat, ref lf) = lvec[idx];
                    let (_, ref rf) = rvec[idx];
                    let mut keys: BTreeSet<&String> = lf.keys().collect();
                    keys.extend(rf.keys());
                    for k in keys {
                        let lv = lf.get(k);
                        let rv = rf.get(k);
                        if lv != rv {
                            let side = match (lv, rv) {
                                (Some(_), Some(_)) => "changed",
                                (Some(_), None) => "baseline_only",
                                (None, Some(_)) => "candidate_only",
                                (None, None) => unreachable!(),
                            };
                            ins.execute(params![
                                full_stem,
                                baseline.node_id,
                                baseline.pod_uid,
                                baseline.pod_name,
                                cand.node_id,
                                cand.pod_uid,
                                cand.pod_name,
                                "runtime_object",
                                "medium",
                                format!("{tname}.{k} ({side})"),
                                json!({
                                    "side": side,
                                    "type_name": tname,
                                    "category": cat,
                                    "field_path": k,
                                    "baseline_value": lv,
                                    "candidate_value": rv,
                                })
                                .to_string(),
                            ])?;
                            inserted += 1;
                            obj_diff_count += 1;
                            if obj_diff_count >= 128 {
                                break 'obj_loop;
                            }
                        }
                    }
                }
                if rvec.len() > pair_n {
                    ins.execute(params![
                        full_stem,
                        baseline.node_id,
                        baseline.pod_uid,
                        baseline.pod_name,
                        cand.node_id,
                        cand.pod_uid,
                        cand.pod_name,
                        "runtime_object",
                        "medium",
                        format!(
                            "candidate_only {} extra {tname} object(s)",
                            rvec.len() - pair_n
                        ),
                        json!({
                            "side": "candidate_only",
                            "type_name": tname,
                            "baseline_count": lvec.len(),
                            "candidate_count": rvec.len(),
                        })
                        .to_string(),
                    ])?;
                    inserted += 1;
                    obj_diff_count += 1;
                } else if lvec.len() > pair_n {
                    ins.execute(params![
                        full_stem,
                        baseline.node_id,
                        baseline.pod_uid,
                        baseline.pod_name,
                        cand.node_id,
                        cand.pod_uid,
                        cand.pod_name,
                        "runtime_object",
                        "low",
                        format!(
                            "baseline_only {} extra {tname} object(s)",
                            lvec.len() - pair_n
                        ),
                        json!({
                            "side": "baseline_only",
                            "type_name": tname,
                            "baseline_count": lvec.len(),
                            "candidate_count": rvec.len(),
                        })
                        .to_string(),
                    ])?;
                    inserted += 1;
                    obj_diff_count += 1;
                }
            }

            // 5. Goroutine differences
            let cand_only_g: Vec<String> = cand
                .goroutine_funcs
                .difference(&baseline.goroutine_funcs)
                .cloned()
                .collect();
            let base_only_g: Vec<String> = baseline
                .goroutine_funcs
                .difference(&cand.goroutine_funcs)
                .cloned()
                .collect();
            if !cand_only_g.is_empty() || !base_only_g.is_empty() {
                ins.execute(params![
                    full_stem,
                    baseline.node_id,
                    baseline.pod_uid,
                    baseline.pod_name,
                    cand.node_id,
                    cand.pod_uid,
                    cand.pod_name,
                    "goroutine",
                    if !cand_only_g.is_empty() {
                        "medium"
                    } else {
                        "low"
                    },
                    format!(
                        "goroutines baseline={} candidate={} (+{} / -{} unique top funcs)",
                        baseline.goroutine_count,
                        cand.goroutine_count,
                        cand_only_g.len(),
                        base_only_g.len()
                    ),
                    json!({
                        "baseline_count": baseline.goroutine_count,
                        "candidate_count": cand.goroutine_count,
                        "baseline_only_funcs": base_only_g,
                        "candidate_only_funcs": cand_only_g,
                    })
                    .to_string(),
                ])?;
                inserted += 1;
            }

            // 6. Secret differences
            for (sig, s) in &cand.secrets {
                if !baseline.secrets.contains_key(sig) {
                    ins.execute(params![
                        full_stem,
                        baseline.node_id,
                        baseline.pod_uid,
                        baseline.pod_name,
                        cand.node_id,
                        cand.pod_uid,
                        cand.pod_name,
                        "secret",
                        if s.holder_mismatch || s.cross_pod_spread {
                            "high"
                        } else {
                            "medium"
                        },
                        format!(
                            "candidate_only {} {} (sightings={})",
                            s.secret_kind, s.key_or_label, s.sighting_count
                        ),
                        json!({
                            "side": "candidate_only",
                            "secret_id": s.secret_id,
                            "secret_kind": s.secret_kind,
                            "key_or_label": s.key_or_label,
                            "holder_mismatch": s.holder_mismatch,
                            "cross_pod_spread": s.cross_pod_spread,
                            "sighting_count": s.sighting_count,
                        })
                        .to_string(),
                    ])?;
                    inserted += 1;
                }
            }
            for (sig, s) in &baseline.secrets {
                if !cand.secrets.contains_key(sig) {
                    ins.execute(params![
                        full_stem,
                        baseline.node_id,
                        baseline.pod_uid,
                        baseline.pod_name,
                        cand.node_id,
                        cand.pod_uid,
                        cand.pod_name,
                        "secret",
                        "low",
                        format!(
                            "baseline_only {} {} (sightings={})",
                            s.secret_kind, s.key_or_label, s.sighting_count
                        ),
                        json!({
                            "side": "baseline_only",
                            "secret_id": s.secret_id,
                            "secret_kind": s.secret_kind,
                            "key_or_label": s.key_or_label,
                            "sighting_count": s.sighting_count,
                        })
                        .to_string(),
                    ])?;
                    inserted += 1;
                }
            }
        }
    }

    Ok(inserted)
}

fn load_pod_profile(
    db: &Connection,
    node_id: &str,
    pod_uid: &str,
    pod_name: &str,
    pod_namespace: &str,
    workload_stem: &str,
    known_pod_ips: &BTreeSet<String>,
) -> Result<PodProfile> {
    let mut score = 0usize;
    let mut procs = Vec::new();
    let mut target_ids: Vec<String> = Vec::new();
    let mut pids: Vec<i64> = Vec::new();
    {
        let mut s = db.prepare_cached(
            "SELECT process_key, host_pid, comm, exe_path, argv_json,
                    is_shim_exec_child, exe_unlinked, target_id
             FROM processes
             WHERE node_id = ?1 AND pod_uid = ?2 AND lifecycle IN ('live', 'core_only')",
        )?;
        let mut rows = s.query(params![node_id, pod_uid])?;
        while let Some(r) = rows.next()? {
            let pkey: String = r.get(0)?;
            let pid: i64 = r.get(1)?;
            let comm: String = r.get(2)?;
            let exe_path: Option<String> = r.get(3)?;
            let argv_json: String = r.get(4)?;
            let is_shim = r.get::<_, i64>(5)? != 0;
            let unlinked = r.get::<_, i64>(6)? != 0;
            let tid: Option<String> = r.get(7)?;
            pids.push(pid);
            if let Some(t) = tid {
                target_ids.push(t);
            }
            if comm.eq_ignore_ascii_case("pause") {
                continue;
            }
            score += 5;
            if is_shim || unlinked || comm.starts_with("memfd:") {
                score += 80;
            }
            if exe_path.as_deref().is_some_and(|e| e.contains("memfd:")) {
                score += 80;
            }
            let argv0 = serde_json::from_str::<Vec<String>>(&argv_json)
                .ok()
                .and_then(|v| v.into_iter().next());
            procs.push(ProcSig {
                process_key: pkey,
                host_pid: pid,
                comm,
                exe_path,
                argv0,
                is_shim_exec_child: is_shim,
                exe_unlinked: unlinked,
            });
        }
    }

    let mut drifts = Vec::new();
    {
        let mut s = db.prepare_cached(
            "SELECT drift_kind, path, sha256, decrypted_sha256 IS NOT NULL, backing_source, preview_text
             FROM drift_files
             WHERE node_id = ?1 AND pod_uid = ?2",
        )?;
        let mut rows = s.query(params![node_id, pod_uid])?;
        while let Some(r) = rows.next()? {
            let dk: String = r.get(0)?;
            let path: String = r.get(1)?;
            if dk == "modified_exec_vma" && path.starts_with("anon_exec:0x") {
                continue;
            }
            let sha: Option<String> = r.get(2)?;
            let dec = r.get::<_, i64>(3)? != 0;
            let backing: String = r.get(4)?;
            let preview: Option<String> = r.get(5)?;
            if !(backing == "vfs_residual" && !dec && !is_encrypted_or_locked_path(&path)) {
                score += match dk.as_str() {
                    "memfd_fileless" => 100,
                    "modified_exec_vma" => 80,
                    "identity_mismatch" => 60,
                    "host_socket_mount" => 50,
                    _ if dec || is_encrypted_or_locked_path(&path) => 80,
                    _ => 30,
                };
            }
            drifts.push(DriftSig {
                drift_kind: dk,
                path,
                sha256: sha,
                decrypted: dec,
                backing_source: backing,
                preview_text: preview,
            });
        }
    }

    let mut net_sigs: BTreeMap<(String, String), String> = BTreeMap::new();
    {
        let mut s = db.prepare_cached(
            "SELECT so.host_pid, sk.protocol, sk.dst_ip, sk.dst_port
             FROM socket_owners so
             JOIN sockets sk ON sk.node_id = so.node_id AND sk.sock_addr_be = so.sock_addr_be
             WHERE so.node_id = ?1 AND so.pod_uid = ?2
               AND sk.dst_ip IS NOT NULL AND sk.dst_port IS NOT NULL AND sk.dst_port > 0",
        )?;
        let mut rows = s.query(params![node_id, pod_uid])?;
        while let Some(r) = rows.next()? {
            let pid: i64 = r.get(0)?;
            let proto: String = r.get(1)?;
            let dip = normalize_ip(r.get::<_, Option<String>>(2)?.as_deref());
            let dp: i64 = r.get(3)?;
            if let Some(ip) = dip {
                if !ip.starts_with("127.") && ip != "::1" && !known_pod_ips.contains(&ip) {
                    let ep = format!("{ip}:{dp}");
                    net_sigs.insert(
                        ("external_socket".to_string(), ep.clone()),
                        format!("pid={pid} {proto} -> {ep}"),
                    );
                }
            }
        }
    }
    {
        let mut s = db.prepare_cached(
            "SELECT source_kind, method, host_header, path_or_uri, remote_endpoint
             FROM sessions
             WHERE node_id = ?1 AND pod_uid = ?2 AND source_kind = 'go_http_client'",
        )?;
        let mut rows = s.query(params![node_id, pod_uid])?;
        while let Some(r) = rows.next()? {
            let method: Option<String> = r.get(1)?;
            let host: Option<String> = r.get(2)?;
            let uri: Option<String> = r.get(3)?;
            let rem: Option<String> = r.get(4)?;
            let dest = host.or(uri).or(rem).unwrap_or_else(|| "-".to_string());
            net_sigs.insert(
                ("outbound_http_client".to_string(), dest.clone()),
                format!("{} {dest}", method.as_deref().unwrap_or("CLIENT")),
            );
        }
    }

    let mut go_objs: GoObjectGroupMap = BTreeMap::new();
    let mut goroutine_count = 0usize;
    let mut goroutine_funcs = BTreeSet::new();
    let mut crypto_objs = 0usize;
    for tid in &target_ids {
        {
            let mut s = db.prepare_cached(
                "SELECT type_name, category, fields_json
                 FROM runtime_objects
                 WHERE node_id = ?1 AND target_id = ?2 AND is_boilerplate = 0",
            )?;
            let mut rows = s.query(params![node_id, tid])?;
            while let Some(r) = rows.next()? {
                let raw_t: String = r.get(0)?;
                let cat: String = r.get(1)?;
                let fjson: Option<String> = r.get(2)?;
                if raw_t.contains("aes.")
                    || raw_t.contains("gcm.")
                    || raw_t.contains("crypto.key_schedule")
                    || raw_t.contains("ChaCha20")
                {
                    crypto_objs += 1;
                }
                let tname = clean_type_name(&raw_t);
                if is_diff_noise_type(&tname) {
                    continue;
                }
                let Some(fj) = fjson else { continue };
                let Ok(val) = serde_json::from_str::<Value>(&fj) else {
                    continue;
                };
                let mut fields = BTreeMap::new();
                if let Some(f) = val.get("fields") {
                    collect_leaf_fields("", f, &mut fields);
                } else if let Some(e) = val.get("entries") {
                    collect_leaf_fields("entries", e, &mut fields);
                } else if let Some(v) = val.get("value") {
                    collect_leaf_fields("value", v, &mut fields);
                } else {
                    collect_leaf_fields("", &val, &mut fields);
                }
                if !fields.is_empty() {
                    go_objs.entry(tname).or_default().push((cat, fields));
                }
            }
        }
        {
            let mut s = db.prepare_cached(
                "SELECT top_func_name FROM goroutines WHERE node_id = ?1 AND target_id = ?2",
            )?;
            let mut rows = s.query(params![node_id, tid])?;
            while let Some(r) = rows.next()? {
                goroutine_count += 1;
                if let Some(f) = r.get::<_, Option<String>>(0)? {
                    if !f.is_empty() {
                        goroutine_funcs.insert(f);
                    }
                }
            }
        }
    }
    score += (crypto_objs * 25).min(75);

    let mut secrets: BTreeMap<String, SecretSig> = BTreeMap::new();
    {
        let mut s = db.prepare_cached(
            "SELECT DISTINCT s.secret_id, s.secret_kind, s.key_or_label,
                    s.holder_mismatch, s.cross_pod_spread, s.sighting_count
             FROM secrets s
             JOIN secret_sightings ss ON ss.secret_id = s.secret_id
             WHERE ss.node_id = ?1 AND ss.pod_uid = ?2
               AND (s.holder_mismatch = 1 OR s.cross_pod_spread = 1 OR s.secret_kind = 'symmetric_key')",
        )?;
        let mut rows = s.query(params![node_id, pod_uid])?;
        while let Some(r) = rows.next()? {
            let sid: String = r.get(0)?;
            let skind: String = r.get(1)?;
            let label: String = r.get(2)?;
            let hm = r.get::<_, i64>(3)? != 0;
            let cps = r.get::<_, i64>(4)? != 0;
            let sc: i64 = r.get(5)?;
            if hm {
                score += 50;
            }
            secrets.insert(
                format!("{skind}:{label}:{hm}"),
                SecretSig {
                    secret_id: sid,
                    secret_kind: skind,
                    key_or_label: label,
                    holder_mismatch: hm,
                    cross_pod_spread: cps,
                    sighting_count: sc,
                },
            );
        }
    }

    Ok(PodProfile {
        node_id: node_id.to_string(),
        pod_uid: pod_uid.to_string(),
        pod_name: pod_name.to_string(),
        pod_namespace: pod_namespace.to_string(),
        workload_stem: workload_stem.to_string(),
        anomaly_score: score,
        procs,
        drifts,
        net_sigs,
        go_objs,
        goroutine_count,
        goroutine_funcs,
        secrets,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blob_store::SCHEMA_V13;

    #[test]
    fn workload_stem_strips_deployment_and_statefulset_suffixes() {
        assert_eq!(
            derive_workload_stem("web-frontend-6b9d8f4c7-abcde").as_deref(),
            Some("web-frontend")
        );
        assert_eq!(derive_workload_stem("db-0").as_deref(), Some("db"));
        assert_eq!(derive_workload_stem("singleton"), None);
    }

    #[test]
    fn materialize_replica_differences_detects_extra_process_and_drift() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA_V13).unwrap();
        db.execute_batch(
            "INSERT INTO analysis_runs(run_id, schema_version, tool_version, mode, started_at, finished_at, overall_status, view_state)
             VALUES ('r1', 13, '0.1', 'single', 't0', 't1', 'complete', 'building');
             INSERT INTO capture_nodes(node_id, run_id, node_name, boot_id, capture_id, kernel_release, capture_policy, policy_status, overall_status, isf_path)
             VALUES ('n1', 'r1', 'node1', 'b1', 'c1', '6.8', 'full', 'ok', 'complete', 'k.isf');
             INSERT INTO pods(node_id, pod_uid, pod_name, pod_namespace, state, confidence) VALUES
               ('n1', 'uid-clean', 'api-7c9f8b7d6-aaaa1', 'prod', 'running', 'HIGH'),
               ('n1', 'uid-dirty', 'api-7c9f8b7d6-bbbb2', 'prod', 'running', 'HIGH');
             INSERT INTO processes(node_id, process_key, lifecycle, host_pid, comm, exe_path, pod_uid, pod_name, pod_namespace) VALUES
               ('n1', 'p1', 'live', 100, 'server', '/app/server', 'uid-clean', 'api-7c9f8b7d6-aaaa1', 'prod'),
               ('n1', 'p2', 'live', 200, 'server', '/app/server', 'uid-dirty', 'api-7c9f8b7d6-bbbb2', 'prod'),
               ('n1', 'p3', 'live', 201, 'sh', '/bin/sh', 'uid-dirty', 'api-7c9f8b7d6-bbbb2', 'prod');
             INSERT INTO drift_files(drift_id, node_id, pod_uid, drift_kind, backing_source, path)
             VALUES ('d1', 'n1', 'uid-dirty', 'memfd_fileless', 'kernel_vma', '/memfd:payload');",
        )
        .unwrap();

        let n = materialize_replica_differences_v13(&db).unwrap();
        assert!(n >= 2);
        let cats: Vec<String> = db
            .prepare("SELECT diff_category FROM replica_differences ORDER BY diff_category")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert!(cats.contains(&"process".to_string()));
        assert!(cats.contains(&"drift".to_string()));
    }
}
