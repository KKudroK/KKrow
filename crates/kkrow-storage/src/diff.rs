//! Precomputed Kubernetes replica baseline comparison materialized during `analyze`
//! into Schema v13 `replica_differences` (`show diff` performs pure read-only SQL queries).

use anyhow::Result;
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

use crate::blob_store::{blob_to_hex, read_blob_bytes};
use crate::net::{is_loopback_or_unspecified, normalize_ip, normalize_pod_uid, parse_pod_path};

/// Strip familiar Pod suffixes for the legacy display label and `--stem` filter.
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

struct ReplicaPod {
    node_id: String,
    uid: String,
    name: String,
    namespace: String,
}

#[derive(PartialEq, Eq)]
struct ReplicaController {
    uid: String,
    name: String,
    kind: String,
}

#[derive(Clone)]
struct PodProfile {
    node_id: String,
    pod_uid: String,
    pod_name: String,
    anomaly_score: usize,
    procs: Vec<ProcSig>,
    drifts: Vec<DriftSig>,
    net_sigs: NetworkObservations,
    go_objs: GoObjectGroupMap,
    goroutine_count: usize,
    goroutine_funcs: BTreeSet<String>,
    secrets: BTreeMap<String, SecretSig>,
}

type NetworkObservations = BTreeMap<(String, String), NetworkObservation>;

#[derive(Clone, PartialEq, Eq, serde::Serialize)]
struct NetworkPeer {
    node_id: String,
    pod_uid: String,
    pod_name: Option<String>,
}

struct ServiceConnection {
    relation_id: String,
    protocol: String,
    service_endpoint: String,
    backend_endpoint: String,
    peer: NetworkPeer,
}

#[derive(Clone, serde::Serialize)]
struct InternalConnection {
    peer: NetworkPeer,
    service_endpoint: Option<String>,
    sockets: BTreeMap<String, Value>,
}

#[derive(Clone)]
struct NetworkObservation {
    summary: String,
    internal: Option<InternalConnection>,
}

impl NetworkObservation {
    fn detail(&self, side: &str, kind: &str, key: &str) -> String {
        let mut detail = json!({
            "side": side,
            "kind": kind,
            "key": key,
            "summary": self.summary,
        });
        if let Some(internal) = &self.internal {
            detail["scope"] = json!("cluster");
            detail["internal"] = json!(internal);
        }
        detail.to_string()
    }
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

fn has_identity(value: &str) -> bool {
    !value.is_empty() && value != "-" && value.trim() == value
}

fn replica_controller(metadata: &Value) -> Option<ReplicaController> {
    let mut controller = None;
    for reference in metadata.get("ownerReferences")?.as_array()? {
        let reference = reference.as_object()?;
        match reference.get("controller") {
            None | Some(Value::Bool(false) | Value::Null) => {}
            Some(Value::Bool(true)) if controller.is_none() => controller = Some(reference),
            _ => return None,
        }
    }
    let controller = controller?;
    let api_version = controller.get("apiVersion")?.as_str()?;
    let kind = controller.get("kind")?.as_str()?;
    match (api_version.rsplit_once('/'), kind) {
        (Some(("apps", version)), "DaemonSet" | "ReplicaSet" | "StatefulSet")
            if has_identity(version) => {}
        (None, "ReplicationController") if api_version == "v1" => {}
        _ => return None,
    }
    let uid = controller.get("uid")?.as_str()?;
    let name = controller.get("name")?.as_str()?;
    if !has_identity(uid) || !has_identity(name) {
        return None;
    }
    Some(ReplicaController {
        uid: uid.to_string(),
        name: name.to_string(),
        kind: kind.to_string(),
    })
}

fn observed_controllers(
    db: &Connection,
    pods: &BTreeMap<String, Option<ReplicaPod>>,
) -> Result<BTreeMap<String, Option<ReplicaController>>> {
    let mut stmt = db.prepare(
        "SELECT DISTINCT pod_uid, content_sha256 FROM carved_artifacts
         WHERE artifact_kind IN ('k8s_pod_json', 'cached_pod_status')
           AND pod_uid IS NOT NULL AND content_sha256 IS NOT NULL",
    )?;
    let mut rows = stmt.query([])?;
    let mut controllers: BTreeMap<String, Option<ReplicaController>> = BTreeMap::new();
    while let Some(row) = rows.next()? {
        let uid: String = row.get(0)?;
        let Some(Some(pod)) = pods.get(&uid) else {
            continue;
        };
        let sha: Vec<u8> = row.get(1)?;
        let Some(raw) = read_blob_bytes(db, &sha)? else {
            continue;
        };
        let Ok(object) = serde_json::from_slice::<Value>(&raw) else {
            continue;
        };
        if object["apiVersion"] != "v1" || object["kind"] != "Pod" {
            continue;
        }
        let metadata = &object["metadata"];
        if metadata["uid"].as_str() != Some(&uid) {
            continue;
        }

        // Once an observation for this UID disagrees, later duplicates cannot restore proof.
        let observed = if metadata["name"].as_str() == Some(&pod.name)
            && metadata["namespace"].as_str() == Some(&pod.namespace)
        {
            replica_controller(metadata)
        } else {
            None
        };
        controllers
            .entry(uid)
            .and_modify(|previous| {
                if *previous != observed {
                    *previous = None;
                }
            })
            .or_insert(observed);
    }
    Ok(controllers)
}

/// Precompute replica differences across all live replica groups in `pods` and store them
/// in `replica_differences`.
pub(crate) fn materialize_replica_differences_v13(db: &Connection) -> Result<usize> {
    db.execute("DELETE FROM replica_differences", [])?;

    // Keep ambiguous, historical and host-network IPs in the inventory for the existing
    // external comparison, but require a unique live Pod before attributing a direct peer.
    let mut pod_ips: BTreeMap<String, Option<NetworkPeer>> = BTreeMap::new();
    let mut live_pods: BTreeMap<String, Option<ReplicaPod>> = BTreeMap::new();
    let mut live_names = BTreeMap::<_, usize>::new();
    {
        let mut s = db.prepare(
            "SELECT p.node_id, p.pod_uid, p.pod_name, p.pod_namespace, p.pod_ip, p.state,
                    EXISTS(SELECT 1 FROM namespaces n
                           WHERE n.node_id = p.node_id AND n.ns_kind = 'net'
                             AND n.ns_inum = p.netns_inum AND n.is_host_init = 1),
                    EXISTS(SELECT 1 FROM processes pr
                           WHERE pr.node_id = p.node_id AND pr.pod_uid = p.pod_uid
                             AND pr.lifecycle = 'live')
             FROM pods p
             ORDER BY p.node_id, p.pod_uid",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let nid: String = r.get(0)?;
            let uid: String = r.get(1)?;
            let pname: Option<String> = r.get(2)?;
            let pns: Option<String> = r.get(3)?;
            let pip: Option<String> = r.get(4)?;
            let state: String = r.get(5)?;
            let dead = is_dead_state(&state);
            if let Some(ip) = normalize_ip(pip.as_deref()) {
                let host_network: bool = r.get(6)?;
                let peer =
                    (!dead && !host_network && !uid.trim().is_empty()).then(|| NetworkPeer {
                        node_id: nid.clone(),
                        pod_uid: uid.clone(),
                        pod_name: pname.clone(),
                    });
                pod_ips
                    .entry(ip)
                    .and_modify(|entry| *entry = None)
                    .or_insert(peer);
            }
            // The PodDump target label can persist after the Pod's processes have exited.
            if dead || !r.get::<_, bool>(7)? || !has_identity(&uid) {
                continue;
            }
            let pod = pname
                .zip(pns)
                .filter(|(name, ns)| has_identity(name) && has_identity(ns))
                .map(|(name, namespace)| ReplicaPod {
                    node_id: nid,
                    uid: uid.clone(),
                    name,
                    namespace,
                });
            if let Some(pod) = &pod {
                *live_names
                    .entry((pod.namespace.clone(), pod.name.clone()))
                    .or_default() += 1;
            }
            // Multiple live observations of one UID have no unique node profile to compare.
            live_pods
                .entry(uid)
                .and_modify(|saved| *saved = None)
                .or_insert(pod);
        }
    }

    // A namespace/name can belong to only one current Pod, even across captures.
    live_pods.retain(|_, pod| {
        pod.as_ref()
            .is_some_and(|pod| live_names[&(pod.namespace.clone(), pod.name.clone())] == 1)
    });
    if live_pods.len() < 2 {
        return Ok(0);
    }
    let mut controllers = observed_controllers(db, &live_pods)?;
    let mut grouped: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for pod in live_pods.into_values().flatten() {
        if let Some(Some(controller)) = controllers.remove(&pod.uid) {
            grouped
                .entry(controller.uid.clone())
                .or_default()
                .push((pod, controller));
        }
    }

    let mut ins = db.prepare_cached(
        "INSERT INTO replica_differences(
            workload_stem, baseline_node_id, baseline_pod_uid, baseline_pod_name,
            candidate_node_id, candidate_pod_uid, candidate_pod_name,
            diff_category, severity, summary, detail_json
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
    )?;

    let mut inserted = 0usize;
    for pods in grouped.into_values().filter(|pods| pods.len() >= 2) {
        let (first, controller) = &pods[0];
        let ns = &first.namespace;
        if pods
            .iter()
            .skip(1)
            .any(|(pod, other)| &pod.namespace != ns || other != controller)
        {
            continue;
        }
        let stem = derive_workload_stem(&first.name)
            .filter(|stem| {
                pods.iter()
                    .skip(1)
                    .all(|(pod, _)| derive_workload_stem(&pod.name).as_ref() == Some(stem))
            })
            .unwrap_or_else(|| controller.name.clone());
        let full_stem = format!("{ns}/{stem}");
        let mut profiles: Vec<PodProfile> = Vec::with_capacity(pods.len());
        for (pod, _) in pods {
            profiles.push(load_pod_profile(
                db,
                &pod.node_id,
                &pod.uid,
                &pod.name,
                &pod_ips,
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
            for (k, observation) in &cand.net_sigs {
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
                        format!("candidate_only {}: {}", k.0, observation.summary),
                        observation.detail("candidate_only", &k.0, &k.1),
                    ])?;
                    inserted += 1;
                }
            }
            for (k, observation) in &baseline.net_sigs {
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
                        format!("baseline_only {}: {}", k.0, observation.summary),
                        observation.detail("baseline_only", &k.0, &k.1),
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

fn socket_endpoint(ip: &str, port: i64) -> String {
    if ip.contains(':') && !ip.starts_with('[') {
        format!("[{ip}]:{port}")
    } else {
        format!("{ip}:{port}")
    }
}

// v13 peer_relations may store an IPv6 address and port without brackets.
fn relation_endpoint(raw: String) -> String {
    let Some((host, port)) = raw.rsplit_once(':') else {
        return raw;
    };
    let host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    match (host.parse::<std::net::IpAddr>(), port.parse::<u16>()) {
        (Ok(ip), Ok(port)) => std::net::SocketAddr::new(ip.to_canonical(), port).to_string(),
        _ => raw,
    }
}

fn load_network_observations(
    db: &Connection,
    node_id: &str,
    pod_uid: &str,
    pod_ips: &BTreeMap<String, Option<NetworkPeer>>,
) -> Result<NetworkObservations> {
    let mut service_connections: BTreeMap<String, Vec<ServiceConnection>> = BTreeMap::new();
    {
        let mut s = db.prepare_cached(
            "SELECT r.src_endpoint, r.relation_id, r.protocol, r.service_vip, r.dst_endpoint,
                    p.node_id, p.pod_uid, p.pod_name
             FROM peer_relations r JOIN pods p
               ON p.node_id = r.dst_node_id AND p.pod_uid = r.dst_pod_uid
             WHERE r.src_node_id = ?1 AND r.src_pod_uid = ?2
               AND r.service_vip IS NOT NULL AND r.confidence = 'HIGH'
               AND r.relation_kind IN ('conntrack_dnat', 'conntrack_dnat_timewait')
             ORDER BY r.relation_id",
        )?;
        let mut rows = s.query(params![node_id, pod_uid])?;
        while let Some(row) = rows.next()? {
            service_connections
                .entry(relation_endpoint(row.get(0)?))
                .or_default()
                .push(ServiceConnection {
                    relation_id: row.get(1)?,
                    protocol: row.get(2)?,
                    service_endpoint: relation_endpoint(row.get(3)?),
                    backend_endpoint: relation_endpoint(row.get(4)?),
                    peer: NetworkPeer {
                        node_id: row.get(5)?,
                        pod_uid: row.get(6)?,
                        pod_name: row.get(7)?,
                    },
                });
        }
    }

    let mut net_sigs = NetworkObservations::new();
    {
        let mut s = db.prepare_cached(
            "SELECT so.host_pid, sk.protocol, sk.dst_ip, sk.dst_port,
                    sk.src_ip, sk.src_port, sk.sock_addr_be
             FROM socket_owners so
             JOIN sockets sk ON sk.node_id = so.node_id AND sk.sock_addr_be = so.sock_addr_be
             WHERE so.node_id = ?1 AND so.pod_uid = ?2
               AND sk.dst_ip IS NOT NULL AND sk.dst_port IS NOT NULL AND sk.dst_port > 0",
        )?;
        let mut rows = s.query(params![node_id, pod_uid])?;
        while let Some(r) = rows.next()? {
            let pid: i64 = r.get(0)?;
            let protocol = r.get::<_, String>(1)?.to_ascii_uppercase();
            let Some(ip) = normalize_ip(r.get::<_, Option<String>>(2)?.as_deref()) else {
                continue;
            };
            let dp: i64 = r.get(3)?;
            if ip.starts_with("127.") || ip == "::1" {
                continue;
            }
            let endpoint = socket_endpoint(&ip, dp);
            let local_ip = normalize_ip(r.get::<_, Option<String>>(4)?.as_deref());
            let local_port: Option<i64> = r.get(5)?;
            let local_endpoint = local_ip
                .zip(local_port)
                .map(|(ip, port)| socket_endpoint(&ip, port));
            // A Service IP alone does not attribute this socket. Require its local endpoint,
            // protocol and peer endpoint to match the existing same-Pod DNAT evidence.
            let mut matches = local_endpoint
                .as_ref()
                .and_then(|ep| service_connections.get(ep))
                .into_iter()
                .flatten()
                .filter(|relation| {
                    relation.protocol.eq_ignore_ascii_case(&protocol)
                        && (relation.service_endpoint == endpoint
                            || relation.backend_endpoint == endpoint)
                });
            let service = matches.next().filter(|first| {
                matches.all(|other| {
                    first.peer == other.peer && first.service_endpoint == other.service_endpoint
                })
            });
            let peer = service
                .map(|relation| &relation.peer)
                .or_else(|| pod_ips.get(&ip).and_then(Option::as_ref));
            if let Some(peer) = peer {
                if (peer.node_id == node_id && peer.pod_uid == pod_uid)
                    || is_loopback_or_unspecified(Some(&ip))
                {
                    continue;
                }
                let Some(socket_address) = blob_to_hex(&r.get::<_, Vec<u8>>(6)?) else {
                    continue;
                };
                let target =
                    service.map_or(endpoint.as_str(), |relation| &relation.service_endpoint);
                let key = format!("{protocol} {target} ({}/{})", peer.node_id, peer.pod_uid);
                let observation = net_sigs
                    .entry(("internal_socket".to_string(), key))
                    .or_insert_with(|| NetworkObservation {
                        summary: format!(
                            "{protocol} {target} ↔ {}",
                            peer.pod_name.as_deref().unwrap_or(&peer.pod_uid)
                        ),
                        internal: Some(InternalConnection {
                            peer: peer.clone(),
                            service_endpoint: service
                                .map(|relation| relation.service_endpoint.clone()),
                            sockets: BTreeMap::new(),
                        }),
                    });
                if let Some(internal) = &mut observation.internal {
                    internal.sockets.entry(socket_address).or_insert_with(|| {
                        json!({
                            "peer_ip": ip,
                            "peer_port": dp,
                            "relation_id": service.map(|relation| &relation.relation_id),
                        })
                    });
                }
            } else if !pod_ips.contains_key(&ip) {
                net_sigs.insert(
                    (
                        "external_socket".to_string(),
                        format!("{protocol} {endpoint}"),
                    ),
                    NetworkObservation {
                        summary: format!("pid={pid} {protocol} -> {endpoint}"),
                        internal: None,
                    },
                );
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
                NetworkObservation {
                    summary: format!("{} {dest}", method.as_deref().unwrap_or("CLIENT")),
                    internal: None,
                },
            );
        }
    }
    Ok(net_sigs)
}

fn load_pod_profile(
    db: &Connection,
    node_id: &str,
    pod_uid: &str,
    pod_name: &str,
    pod_ips: &BTreeMap<String, Option<NetworkPeer>>,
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

    let net_sigs = load_network_observations(db, node_id, pod_uid, pod_ips)?;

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
    use crate::blob_store::{BlobWriter, SCHEMA_V13};

    fn controller(uid: &str, name: &str, kind: &str) -> Value {
        json!({"apiVersion": "apps/v1", "kind": kind, "name": name,
               "uid": uid, "controller": true})
    }

    fn pod_object(uid: &str, name: &str, namespace: &str, owners: Value) -> Value {
        json!({"apiVersion": "v1", "kind": "Pod", "metadata": {
            "uid": uid, "name": name, "namespace": namespace, "ownerReferences": owners
        }})
    }

    fn store_pod_evidence(
        db: &Connection,
        node: &str,
        artifact_kind: &str,
        artifact_uid: &str,
        pod: &Value,
    ) {
        let sha = BlobWriter::new().put_json(db, pod).unwrap();
        db.execute(
            "INSERT INTO carved_artifacts(node_id, artifact_kind, pod_uid, content_sha256)
             VALUES (?1, ?2, ?3, ?4)",
            params![node, artifact_kind, artifact_uid, &sha[..]],
        )
        .unwrap();
    }

    fn worker_pair() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA_V13).unwrap();
        db.execute_batch(
            "INSERT INTO analysis_runs(run_id, schema_version, tool_version, mode, started_at, finished_at, overall_status, view_state)
             VALUES ('run', 13, '1.0', 'cluster', 't0', 't1', 'complete', 'building');
             INSERT INTO capture_nodes(node_id, run_id, node_name, boot_id, capture_id, kernel_release, capture_policy, policy_status, overall_status, isf_path)
             VALUES ('n1', 'run', 'worker-node', 'b1', 'c1', '6.8', 'full', 'ok', 'complete', 'k.isf'),
                    ('n2', 'run', 'control-node', 'b2', 'c2', '6.8', 'full', 'ok', 'complete', 'k.isf');
             INSERT INTO pods(node_id, pod_uid, pod_name, pod_namespace, state, confidence) VALUES
               ('n1', 'uid-a', 'worker-0', 'prod', 'active', 'HIGH'),
               ('n1', 'uid-b', 'worker-1', 'prod', 'target', 'HIGH');
             INSERT INTO processes(node_id, process_key, lifecycle, host_pid, comm, exe_path, pod_uid) VALUES
               ('n1', 'p1', 'live', 100, 'server', '/app/server', 'uid-a'),
               ('n1', 'p2', 'live', 200, 'server', '/app/server', 'uid-b'),
               ('n1', 'p3', 'live', 201, 'replica-mark', '/app/replica-mark', 'uid-b');",
        )
        .unwrap();
        db
    }

    #[test]
    fn unrelated_worker_names_do_not_supply_controller_evidence() {
        let db = worker_pair();
        assert_eq!(materialize_replica_differences_v13(&db).unwrap(), 0);
    }

    #[test]
    fn common_direct_controller_compares_different_names_using_cross_node_evidence() {
        let db = worker_pair();
        db.execute_batch(
            "UPDATE pods SET node_id = 'n2', pod_name = 'ledger' WHERE pod_uid = 'uid-b';
             UPDATE processes SET node_id = 'n2' WHERE pod_uid = 'uid-b';",
        )
        .unwrap();
        let owner = controller("worker-set", "worker", "StatefulSet");
        let non_controller = json!({"apiVersion": "batch/v1", "kind": "Job", "name": "job",
                                    "uid": "job-uid", "controller": false});
        let a = pod_object("uid-a", "worker-0", "prod", json!([non_controller, owner]));
        let b = pod_object("uid-b", "ledger", "prod", json!([owner]));
        store_pod_evidence(&db, "n2", "k8s_pod_json", "uid-a", &a);
        store_pod_evidence(&db, "n1", "k8s_pod_json", "uid-a", &a);
        store_pod_evidence(&db, "n1", "cached_pod_status", "uid-b", &b);

        assert_eq!(materialize_replica_differences_v13(&db).unwrap(), 1);
        let diff: (String, String, String, String, String, String) = db
            .query_row(
                "SELECT workload_stem, baseline_node_id, baseline_pod_uid,
                        candidate_node_id, candidate_pod_uid, summary FROM replica_differences",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(
            diff,
            (
                "prod/worker".into(),
                "n1".into(),
                "uid-a".into(),
                "n2".into(),
                "uid-b".into(),
                "candidate_only extra_process replica-mark (pid=201)".into()
            )
        );
    }

    #[test]
    fn ambiguous_or_unqualified_controller_evidence_does_not_compare_workers() {
        let owner = controller("worker-set", "worker", "StatefulSet");
        let other_uid = controller("other-set", "worker", "StatefulSet");
        let other_kind = controller("worker-set", "worker", "DaemonSet");
        let other_name = controller("worker-set", "other", "StatefulSet");
        let custom_owner = json!({"apiVersion": "example.com/v1", "kind": "StatefulSet",
                                  "controller": true, "uid": "worker-set", "name": "worker"});
        let node_owner = json!({"apiVersion": "v1", "kind": "Node", "controller": true,
                                "uid": "worker-set", "name": "worker"});
        let unchecked_owner = json!({"apiVersion": "apps/v1", "kind": "StatefulSet",
                                     "uid": "worker-set", "name": "worker"});
        let fake_flag = json!({"apiVersion": "apps/v1", "kind": "StatefulSet", "controller": "true",
                               "uid": "worker-set", "name": "worker"});
        for (case, owners) in [
            ("different UID", json!([other_uid])),
            ("different kind", json!([other_kind])),
            ("different name", json!([other_name])),
            ("custom StatefulSet", json!([custom_owner])),
            ("Node controller", json!([node_owner])),
            ("missing controller flag", json!([unchecked_owner])),
            ("non-boolean controller flag", json!([fake_flag])),
            (
                "two controller references with the same UID",
                json!([owner, owner]),
            ),
            (
                "two controller references with different UIDs",
                json!([owner, other_uid]),
            ),
        ] {
            let db = worker_pair();
            let a = pod_object("uid-a", "worker-0", "prod", json!([owner]));
            let b = pod_object("uid-b", "worker-1", "prod", owners);
            store_pod_evidence(&db, "n1", "k8s_pod_json", "uid-a", &a);
            store_pod_evidence(&db, "n1", "k8s_pod_json", "uid-b", &b);
            assert_eq!(
                materialize_replica_differences_v13(&db).unwrap(),
                0,
                "{case}"
            );
        }
    }

    #[test]
    fn a_second_observation_can_invalidate_otherwise_matching_controller_evidence() {
        let owner = controller("worker-set", "worker", "StatefulSet");
        let a = pod_object("uid-a", "worker-0", "prod", json!([owner]));
        let b = pod_object("uid-b", "worker-1", "prod", json!([owner]));
        let changed = controller("other-set", "worker", "StatefulSet");
        for (case, conflict) in [
            (
                "other controller UID",
                pod_object("uid-b", "worker-1", "prod", json!([changed])),
            ),
            (
                "no controller",
                pod_object("uid-b", "worker-1", "prod", json!([])),
            ),
            (
                "different namespace",
                pod_object("uid-b", "worker-1", "stage", json!([owner])),
            ),
            (
                "different name",
                pod_object("uid-b", "other", "prod", json!([owner])),
            ),
        ] {
            let db = worker_pair();
            store_pod_evidence(&db, "n1", "k8s_pod_json", "uid-a", &a);
            store_pod_evidence(&db, "n1", "k8s_pod_json", "uid-b", &b);
            store_pod_evidence(&db, "n2", "cached_pod_status", "uid-b", &conflict);
            assert_eq!(
                materialize_replica_differences_v13(&db).unwrap(),
                0,
                "{case}"
            );
        }
    }

    #[test]
    fn controller_uid_in_two_namespaces_invalidates_only_that_controller() {
        let db = worker_pair();
        db.execute_batch(
            "INSERT INTO pods(node_id, pod_uid, pod_name, pod_namespace, state, confidence) VALUES
               ('n2', 'uid-c', 'worker-1', 'stage', 'active', 'HIGH'),
               ('n2', 'uid-d', 'queue-0', 'prod', 'active', 'HIGH'),
               ('n2', 'uid-e', 'queue-1', 'prod', 'active', 'HIGH');
             INSERT INTO processes(node_id, process_key, lifecycle, host_pid, comm, exe_path, pod_uid) VALUES
               ('n2', 'p4', 'live', 300, 'server', '/app/server', 'uid-c'),
               ('n2', 'p5', 'live', 400, 'queue', '/app/queue', 'uid-d'),
               ('n2', 'p6', 'live', 500, 'queue', '/app/queue', 'uid-e'),
               ('n2', 'p7', 'live', 501, 'queue-mark', '/app/queue-mark', 'uid-e');",
        )
        .unwrap();
        let workers = controller("worker-set", "worker", "StatefulSet");
        let queues = controller("queue-set", "queue", "StatefulSet");
        for (node, uid, name, namespace, owner) in [
            ("n1", "uid-a", "worker-0", "prod", &workers),
            ("n1", "uid-b", "worker-1", "prod", &workers),
            ("n2", "uid-c", "worker-1", "stage", &workers),
            ("n2", "uid-d", "queue-0", "prod", &queues),
            ("n2", "uid-e", "queue-1", "prod", &queues),
        ] {
            let pod = pod_object(uid, name, namespace, json!([owner]));
            store_pod_evidence(&db, node, "k8s_pod_json", uid, &pod);
        }

        assert_eq!(materialize_replica_differences_v13(&db).unwrap(), 1);
        let pair: (String, String) = db
            .query_row(
                "SELECT baseline_pod_uid, candidate_pod_uid FROM replica_differences",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(pair, ("uid-d".into(), "uid-e".into()));
    }

    #[test]
    fn controller_evidence_must_match_the_pod_and_both_pods_must_be_live() {
        let owner = controller("worker-set", "worker", "StatefulSet");
        let a = pod_object("uid-a", "worker-0", "prod", json!([owner]));
        let b = pod_object("uid-b", "worker-1", "prod", json!([owner]));
        let mut wrong_type = b.clone();
        wrong_type["apiVersion"] = json!("example.com/v1");
        let mut wrong_kind = b.clone();
        wrong_kind["kind"] = json!("Job");
        for (case, pod, update) in [
            (
                "mismatched blob UID",
                pod_object("uid-other", "worker-1", "prod", json!([owner])),
                None,
            ),
            (
                "mismatched blob name",
                pod_object("uid-b", "other", "prod", json!([owner])),
                None,
            ),
            (
                "mismatched blob namespace",
                pod_object("uid-b", "worker-1", "stage", json!([owner])),
                None,
            ),
            ("other API version", wrong_type, None),
            ("other object kind", wrong_kind, None),
            (
                "same controller UID across namespaces",
                pod_object("uid-b", "worker-1", "stage", json!([owner])),
                Some("pod_namespace = 'stage'"),
            ),
            ("historical pod", b, Some("state = 'dead'")),
        ] {
            let db = worker_pair();
            if let Some(update) = update {
                db.execute(
                    &format!("UPDATE pods SET {update} WHERE pod_uid = 'uid-b'"),
                    [],
                )
                .unwrap();
            }
            store_pod_evidence(&db, "n1", "k8s_pod_json", "uid-a", &a);
            store_pod_evidence(&db, "n1", "k8s_pod_json", "uid-b", &pod);
            assert_eq!(
                materialize_replica_differences_v13(&db).unwrap(),
                0,
                "{case}"
            );
        }
    }

    #[test]
    fn live_observations_of_one_uid_on_multiple_nodes_are_not_replicas() {
        let db = worker_pair();
        db.execute_batch(
            "DELETE FROM pods WHERE pod_uid = 'uid-a';
             INSERT INTO pods(node_id, pod_uid, pod_name, pod_namespace, state, confidence)
             VALUES ('n2', 'uid-b', 'worker-1', 'prod', 'active', 'HIGH');
             UPDATE processes SET node_id = 'n2', pod_uid = 'uid-b' WHERE process_key = 'p1';",
        )
        .unwrap();
        let owner = controller("worker-set", "worker", "StatefulSet");
        let b = pod_object("uid-b", "worker-1", "prod", json!([owner]));
        store_pod_evidence(&db, "n1", "k8s_pod_json", "uid-b", &b);
        store_pod_evidence(&db, "n2", "k8s_pod_json", "uid-b", &b);
        assert_eq!(materialize_replica_differences_v13(&db).unwrap(), 0);
    }

    #[test]
    fn a_dump_target_with_only_historical_core_processes_is_not_a_live_replica() {
        let db = worker_pair();
        db.execute(
            "UPDATE processes SET lifecycle = 'core_only' WHERE pod_uid = 'uid-b'",
            [],
        )
        .unwrap();
        let owner = controller("worker-set", "worker", "StatefulSet");
        let a = pod_object("uid-a", "worker-0", "prod", json!([owner]));
        let b = pod_object("uid-b", "worker-1", "prod", json!([owner]));
        store_pod_evidence(&db, "n1", "k8s_pod_json", "uid-a", &a);
        store_pod_evidence(&db, "n1", "k8s_pod_json", "uid-b", &b);
        assert_eq!(materialize_replica_differences_v13(&db).unwrap(), 0);
    }

    #[test]
    fn replaced_instances_with_one_namespace_and_name_are_not_live_replicas() {
        let db = worker_pair();
        db.execute_batch(
            "UPDATE pods SET node_id = 'n2', pod_name = 'worker-0' WHERE pod_uid = 'uid-b';
             UPDATE processes SET node_id = 'n2' WHERE pod_uid = 'uid-b';",
        )
        .unwrap();
        let owner = controller("worker-set", "worker", "StatefulSet");
        let old = pod_object("uid-a", "worker-0", "prod", json!([owner]));
        let new = pod_object("uid-b", "worker-0", "prod", json!([owner]));
        store_pod_evidence(&db, "n1", "k8s_pod_json", "uid-a", &old);
        store_pod_evidence(&db, "n2", "k8s_pod_json", "uid-b", &new);
        assert_eq!(materialize_replica_differences_v13(&db).unwrap(), 0);
    }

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
               ('n1', 'uid-clean', 'api-7c9f8b7d6-aaaa1', 'prod', 'active', 'HIGH'),
               ('n1', 'uid-dirty', 'api-7c9f8b7d6-bbbb2', 'prod', 'active', 'HIGH');
             INSERT INTO processes(node_id, process_key, lifecycle, host_pid, comm, exe_path, pod_uid, pod_name, pod_namespace) VALUES
               ('n1', 'p1', 'live', 100, 'server', '/app/server', 'uid-clean', 'api-7c9f8b7d6-aaaa1', 'prod'),
               ('n1', 'p2', 'live', 200, 'server', '/app/server', 'uid-dirty', 'api-7c9f8b7d6-bbbb2', 'prod'),
               ('n1', 'p3', 'live', 201, 'sh', '/bin/sh', 'uid-dirty', 'api-7c9f8b7d6-bbbb2', 'prod');
             INSERT INTO drift_files(drift_id, node_id, pod_uid, drift_kind, backing_source, path)
             VALUES ('d1', 'n1', 'uid-dirty', 'memfd_fileless', 'kernel_vma', '/memfd:payload');",
        )
        .unwrap();

        let kinds = [
            "overlay_upper_artifact",
            "tmpfs_artifact",
            "volume_artifact",
            "encrypted_artifact",
        ];
        for kind in kinds {
            db.execute(
                "INSERT INTO drift_files(drift_id,node_id,pod_uid,drift_kind,backing_source,path)
                        VALUES (?1,'n1','uid-dirty',?1,'task_vma','/data/tool')",
                [kind],
            )
            .unwrap();
        }

        let owner = controller("api-rs", "api-7c9f8b7d6", "ReplicaSet");
        for (uid, name) in [
            ("uid-clean", "api-7c9f8b7d6-aaaa1"),
            ("uid-dirty", "api-7c9f8b7d6-bbbb2"),
        ] {
            let pod = pod_object(uid, name, "prod", json!([owner]));
            store_pod_evidence(&db, "n1", "k8s_pod_json", uid, &pod);
        }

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
        for kind in kinds {
            let count: i64 = db.query_row("SELECT count(*) FROM replica_differences
                WHERE diff_category='drift' AND json_extract(detail_json, '$.drift_kind')=?1 AND candidate_pod_uid='uid-dirty'",
                [kind], |r|r.get(0)).unwrap();
            assert_eq!(count, 1, "{kind}");
        }
    }

    #[test]
    fn analyze_finalization_records_internal_socket_differences_with_evidence() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA_V13).unwrap();
        db.execute_batch(
            "INSERT INTO analysis_runs(run_id, schema_version, tool_version, mode, started_at, finished_at, overall_status, view_state)
             VALUES ('run', 13, '1.0', 'cluster', 't0', 't1', 'complete', 'building');
             INSERT INTO capture_nodes(node_id, run_id, node_name, boot_id, capture_id, kernel_release, capture_policy, policy_status, overall_status, isf_path)
             VALUES ('app', 'run', 'app', 'b1', 'c1', '6.8', 'full', 'ok', 'complete', 'k.isf'),
                    ('db', 'run', 'db', 'b2', 'c2', '6.8', 'full', 'ok', 'complete', 'k.isf');
             INSERT INTO pods(node_id, pod_uid, pod_name, pod_namespace, pod_ip, state, confidence) VALUES
               ('app', 'web-a', 'web-abcdef-aaaaa', 'prod', '10.244.0.2', 'active', 'HIGH'),
               ('app', 'web-b', 'web-abcdef-bbbbb', 'prod', '10.244.0.3', 'active', 'HIGH'),
               ('db', 'database', 'database-0', 'prod', '10.244.1.5', 'active', 'HIGH'),
               ('db', 'database-v6', 'db-v6', 'prod', 'fd00::5', 'active', 'HIGH'),
               ('db', 'cache', 'cache-0', 'prod', '10.244.1.6', 'active', 'HIGH'),
               ('db', 'other', 'other-0', 'prod', '10.244.1.6', 'dead', 'HIGH');
             INSERT INTO processes(node_id, process_key, lifecycle, host_pid, comm, exe_path, pod_uid) VALUES
               ('app', 'p1', 'live', 100, 'server', '/app/server', 'web-a'),
               ('app', 'p2', 'live', 200, 'server', '/app/server', 'web-b');
             INSERT INTO sockets(node_id, sock_addr_be, family, protocol, state, src_ip, src_port, dst_ip, dst_port) VALUES
               ('app', X'0000000000000001', 'AF_INET', 'TCP', 'ESTABLISHED', '10.244.0.2', 40100, '198.51.100.8', 443),
               ('app', X'0000000000000002', 'AF_INET', 'TCP', 'ESTABLISHED', '10.244.0.3', 40200, '198.51.100.10', 443),
               ('app', X'0000000000000003', 'AF_INET', 'TCP', 'ESTABLISHED', '10.244.0.3', 40300, '10.244.1.5', 5432),
               ('app', X'0000000000000004', 'AF_INET', 'TCP', 'ESTABLISHED', '10.244.0.3', 40400, '10.244.1.5', 5432),
               ('app', X'0000000000000005', 'AF_INET', 'TCP', 'ESTABLISHED', '10.244.0.3', 40500, '10.96.0.15', 443),
               ('app', X'0000000000000006', 'AF_INET', 'TCP', 'ESTABLISHED', '10.244.0.3', 40600, '10.244.1.6', 8080),
               ('app', X'0000000000000007', 'AF_INET', 'TCP', 'ESTABLISHED', '10.244.0.2', 40700, '10.244.1.5', 8080),
               ('app', X'0000000000000008', 'AF_INET', 'TCP', 'ESTABLISHED', '10.244.0.3', 40800, '10.244.1.5', 8080),
               ('app', X'0000000000000009', 'AF_INET', 'TCP', 'ESTABLISHED', '10.244.0.3', 40900, '10.96.0.15', 443),
               ('app', X'000000000000000A', 'AF_INET', 'udp', 'CLOSE', '10.244.0.3', 41000, '198.51.100.10', 443),
               ('app', X'000000000000000B', 'AF_INET6', 'tcp', 'ESTABLISHED', 'fd00::3', 41100, 'fd00::5', 5432),
               ('app', X'000000000000000C', 'AF_INET6', 'tcp', 'ESTABLISHED', 'fd00::3', 41200, 'fd00::5', 8443),
               ('app', X'000000000000000D', 'AF_INET6', 'tcp', 'ESTABLISHED', 'fd00::3', 41300, '2001:db8::1', 443);
             INSERT INTO socket_owners(node_id, sock_addr_be, process_key, fd, host_pid, pod_uid)
             SELECT node_id, sock_addr_be,
                    IIF(src_ip = '10.244.0.2', 'p1', 'p2'), src_port,
                    IIF(src_ip = '10.244.0.2', 100, 200), IIF(src_ip = '10.244.0.2', 'web-a', 'web-b')
             FROM sockets;
             INSERT INTO peer_relations(relation_id, relation_kind, tier, src_node_id, src_pod_uid, src_endpoint,
                         dst_node_id, dst_pod_uid, dst_endpoint, service_vip, protocol, confidence)
             VALUES ('service-relation', 'conntrack_dnat', 'tier1', 'app', 'web-b', '10.244.0.3:40500',
                     'db', 'database', '10.244.1.5:8443', '10.96.0.15:443', 'tcp', 'HIGH'),
                    ('v6-relation', 'conntrack_dnat', 'tier1', 'app', 'web-b', 'fd00::3:41200',
                     'db', 'database-v6', '[fd00::5]:8443', 'fd01::15:443', 'TCP', 'HIGH');",
        ).unwrap();

        let owner = controller("web-rs", "web-abcdef", "ReplicaSet");
        for (uid, name) in [("web-a", "web-abcdef-aaaaa"), ("web-b", "web-abcdef-bbbbb")] {
            let pod = pod_object(uid, name, "prod", json!([owner]));
            store_pod_evidence(&db, "db", "k8s_pod_json", uid, &pod);
        }

        crate::writer::finalize_v13_database(
            &db,
            &mut crate::blob_store::BlobWriter::new(),
            "run",
            "t1",
            "complete",
            &kkrow_core::progress::Reporter::default(),
        )
        .unwrap();

        let mut query = db.prepare(
            "SELECT detail_json FROM replica_differences
             WHERE diff_category = 'network' AND baseline_pod_uid = 'web-a' AND candidate_pod_uid = 'web-b'
             ORDER BY summary",
        ).unwrap();
        let rows: Vec<Value> = query
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .map(|row| serde_json::from_str(&row.unwrap()).unwrap())
            .collect();
        let external_keys: Vec<_> = rows
            .iter()
            .filter(|row| row["kind"] == "external_socket")
            .map(|row| row["key"].as_str().unwrap())
            .collect();
        assert_eq!(
            external_keys,
            [
                "TCP 198.51.100.8:443",
                "TCP 10.96.0.15:443",
                "TCP 198.51.100.10:443",
                "TCP [2001:db8::1]:443",
                "UDP 198.51.100.10:443"
            ]
        );

        let internal: Vec<_> = rows
            .iter()
            .filter(|row| row["kind"] == "internal_socket")
            .collect();
        assert_eq!(internal.len(), 4);
        assert!(internal
            .iter()
            .all(|row| row["scope"] == "cluster" && row["side"] == "candidate_only"));
        let direct = &internal
            .iter()
            .find(|row| row["key"] == "TCP 10.244.1.5:5432 (db/database)")
            .unwrap()["internal"];
        assert_eq!(direct["peer"]["pod_uid"], "database");
        assert_eq!(direct["sockets"].as_object().unwrap().len(), 2);
        assert_eq!(direct["sockets"]["0x3"]["peer_port"], 5432);
        assert_eq!(direct["sockets"]["0x4"]["peer_ip"], "10.244.1.5");
        let service = &internal
            .iter()
            .find(|row| row["internal"]["service_endpoint"] == "10.96.0.15:443")
            .unwrap()["internal"];
        assert_eq!(service["peer"]["node_id"], "db");
        assert_eq!(service["sockets"]["0x5"]["relation_id"], "service-relation");
        assert_eq!(service["sockets"].as_object().unwrap().len(), 1);
        let direct_v6 = internal
            .iter()
            .find(|row| row["key"] == "TCP [fd00::5]:5432 (db/database-v6)")
            .unwrap();
        assert_eq!(
            direct_v6["internal"]["sockets"]["0xb"]["peer_ip"],
            "fd00::5"
        );
        let service_v6 = internal
            .iter()
            .find(|row| row["key"] == "TCP [fd01::15]:443 (db/database-v6)")
            .unwrap();
        assert_eq!(service_v6["internal"]["service_endpoint"], "[fd01::15]:443");
        assert_eq!(
            service_v6["internal"]["sockets"]["0xc"]["relation_id"],
            "v6-relation"
        );
    }
}
