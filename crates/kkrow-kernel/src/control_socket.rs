//! AF_UNIX peer graph and bounded queue evidence, independent of text previews.
use kkrow_core::control_socket::*;
use std::collections::{BTreeMap, BTreeSet};

pub fn build_control_connections(
    scope: &CaptureScope,
    endpoints: &[UnixEndpointRecord],
    holders: &[SocketHolder],
    options: &ControlSocketOptions,
) -> Vec<ControlConnection> {
    let index: BTreeMap<_, _> = endpoints.iter().map(|e| (e.socket, e)).collect();
    let candidate = |e: &UnixEndpointRecord| {
        if options.endpoint_rules.is_empty() {
            e.name.kind == "pathname" || e.name.kind == "abstract"
        } else {
            e.name
                .pathname()
                .is_some_and(|p| options.endpoint_rules.iter().any(|r| r.as_bytes() == p))
        }
    };
    let mut pairs = BTreeSet::new();
    for e in endpoints {
        if e.socket_type != Some(1) {
            continue;
        }
        let peer = e.peer.and_then(|p| index.get(&p));
        if !candidate(e) && !peer.is_some_and(|p| candidate(p)) {
            continue;
        }
        let p = e.peer.filter(|p| *p != e.socket);
        let pair = match p {
            Some(p) => (e.socket.min(p), Some(e.socket.max(p))),
            None => (e.socket, None),
        };
        pairs.insert(pair);
    }
    pairs
        .into_iter()
        .map(|(a, b)| {
            let endpoints: Vec<_> = [Some(a), b]
                .into_iter()
                .flatten()
                .filter_map(|s| index.get(&s).map(|e| (*e).clone()))
                .collect();
            let candidates: Vec<_> = endpoints.iter().filter(|e| candidate(e)).collect();
            let mut server_socket = (candidates.len() == 1).then(|| candidates[0].socket);
            let candidate_paths = candidates.iter().map(|e| e.name.display()).collect();
            let mut facts = vec!["endpoint_candidate".into()];
            let mut reasons: Vec<String> =
                endpoints.iter().flat_map(|e| e.reasons.clone()).collect();
            if b.is_some() {
                if endpoints.len() == 2 {
                    facts.push("peer_link_observed".into());
                    if endpoints
                        .iter()
                        .any(|e| e.peer.is_some_and(|peer| peer != a && Some(peer) != b))
                    {
                        reasons.push("peer_conflict".into());
                        server_socket = None;
                    }
                    if endpoints[0].peer == Some(endpoints[1].socket)
                        && endpoints[1].peer == Some(endpoints[0].socket)
                    {
                        facts.push("bidirectional_peer_observed".into());
                    }
                } else {
                    reasons.push("peer_unreadable".into());
                }
            }
            let mut selected: BTreeMap<(u64, String), SocketHolder> = BTreeMap::new();
            for h in holders
                .iter()
                .filter(|h| h.socket == a || Some(h.socket) == b)
            {
                let item = selected
                    .entry((h.socket, h.process_key.clone()))
                    .or_insert_with(|| h.clone());
                item.fds.extend(&h.fds);
                item.fds.sort_unstable();
                item.fds.dedup();
                item.caller_role = if item.pod_uid.is_some() {
                    "workload"
                } else {
                    "host_process"
                }
                .into();
            }
            // Even a single FD holder is not proof of which process sent residual bytes.
            reasons.push("sender_ambiguous".into());
            reasons.sort();
            reasons.dedup();
            ControlConnection {
                id: scope.connection_id(a, b),
                scope: scope.clone(),
                endpoints,
                holders: selected.into_values().collect(),
                server_socket,
                candidate_paths,
                facts,
                status: if reasons.iter().any(|r| r != "sender_ambiguous") {
                    "partial"
                } else {
                    "complete"
                }
                .into(),
                reasons,
            }
        })
        .collect()
}

use crate::{
    network::KernelSocketRecord,
    processes::{KernelFdRecord, ProcessRecord},
};
use kkrow_core::{isf::Isf, linux::LinuxKernel};
fn pointer(v: u64) -> bool {
    (0xffff800000000000..0xfffffffffffff000).contains(&v)
}
fn address(s: &str) -> Option<u64> {
    u64::from_str_radix(s.trim_start_matches("0x"), 16).ok()
}

/// ISF-only reader; also used by sparse-memory tests. Missing pages never become zeroes.
pub fn scan_unix_endpoints(
    isf: &Isf,
    seeds: &[u64],
    read: impl Fn(u64, usize) -> Option<Vec<u8>>,
) -> Vec<UnixEndpointRecord> {
    let number = |a: u64, n: usize| -> Option<u64> {
        let b = read(a, n)?;
        if b.len() != n || n > 8 {
            return None;
        }
        let mut out = [0; 8];
        out[..n].copy_from_slice(&b);
        Some(u64::from_le_bytes(out))
    };
    let field = |a: u64, t: &str, f: &str, n: usize| -> Result<u64, &str> {
        let o = isf.field_offset(t, f).ok_or("missing_isf_field")?;
        number(a.checked_add(o).ok_or("malformed_input")?, n).ok_or("capture_gap")
    };
    let mut todo: Vec<_> = seeds.iter().copied().map(|s| (s, 0)).collect();
    todo.sort_unstable();
    todo.dedup();
    let mut found = BTreeMap::new();
    let initial = todo.len();
    let mut seen = BTreeSet::new();
    while let Some((sk, depth)) = todo.pop() {
        if !pointer(sk) || !seen.insert(sk) {
            continue;
        }
        let common = isf
            .field_offset("sock", "__sk_common")
            .and_then(|o| sk.checked_add(o));
        let family = common.and_then(|a| field(a, "sock_common", "skc_family", 2).ok());
        if family != Some(1) {
            continue;
        }
        let mut e = UnixEndpointRecord {
            socket: sk,
            socket_type: field(sk, "sock", "sk_type", 2).ok().map(|n| n as u16),
            state: common
                .and_then(|a| field(a, "sock_common", "skc_state", 1).ok())
                .map(|n| n as u8),
            ..Default::default()
        };
        match field(sk, "unix_sock", "peer", 8) {
            Ok(0) => {}
            Ok(p) if pointer(p) && p != sk => {
                e.peer = Some(p);
                if depth < 2 && seen.len() + todo.len() < initial + 4096 {
                    todo.push((p, depth + 1));
                } else if !seen.contains(&p) {
                    e.reasons.push("peer_budget_exceeded".into());
                }
            }
            Ok(_) => e.reasons.push("invalid_peer".into()),
            Err(r) => e.reasons.push(r.into()),
        }
        let name = (|| -> Result<UnixName, &str> {
            let a = field(sk, "unix_sock", "addr", 8)?;
            if a == 0 {
                return Ok(UnixName::from_bytes(vec![]));
            }
            if !pointer(a) {
                return Err("malformed_input");
            }
            let len = field(a, "unix_address", "len", 4)?;
            let path = isf
                .field_offset("sockaddr_un", "sun_path")
                .ok_or("missing_isf_field")?;
            let size = isf
                .user_types
                .get("sockaddr_un")
                .ok_or("missing_isf_field")?
                .size;
            if len < path || len > size || size > 4096 {
                return Err("malformed_address_length");
            }
            let name = isf
                .field_offset("unix_address", "name")
                .ok_or("missing_isf_field")?;
            let start = a
                .checked_add(name)
                .and_then(|a| a.checked_add(path))
                .ok_or("malformed_input")?;
            Ok(UnixName::from_bytes(
                read(start, (len - path) as usize).ok_or("capture_gap")?,
            ))
        })();
        match name {
            Ok(n) => e.name = n,
            Err(r) => {
                e.name.kind = "unreadable".into();
                e.reasons.push(r.into());
            }
        }
        found.insert(sk, e);
    }
    found.into_values().collect()
}
pub fn scan_control_endpoints(
    kernel: &LinuxKernel,
    _processes: &[ProcessRecord],
    fds: &[KernelFdRecord],
    sockets: &[KernelSocketRecord],
    _options: &ControlSocketOptions,
) -> Vec<UnixEndpointRecord> {
    let seeds: Vec<_> = fds
        .iter()
        .filter_map(|f| f.sk_address.as_deref().and_then(address))
        .chain(
            sockets
                .iter()
                .filter(|s| s.family == "AF_UNIX")
                .filter_map(|s| address(&s.sock_address)),
        )
        .collect();
    scan_unix_endpoints(&kernel.isf, &seeds, |a, n| kernel.layer.read(a, n).ok())
}
pub fn socket_holders(processes: &[ProcessRecord], fds: &[KernelFdRecord]) -> Vec<SocketHolder> {
    let index: BTreeMap<_, _> = processes.iter().map(|p| (&p.process_key, p)).collect();
    fds.iter()
        .filter_map(|f| {
            let socket = address(f.sk_address.as_deref()?)?;
            let p = index.get(&f.process_key)?;
            Some(SocketHolder {
                socket,
                process_key: p.process_key.clone(),
                task_address: p.task_address.clone(),
                host_pid: p.host_pid,
                starttime_ticks: u64::try_from(p.starttime_ticks).ok(),
                fds: vec![f.fd],
                comm: p.comm.clone(),
                pod_uid: p.pod_uid.clone(),
                container_id: p.container_id.clone(),
                ..Default::default()
            })
        })
        .collect()
}

struct MemoryFields<'a, F> {
    isf: &'a Isf,
    read: F,
}
impl<F: Fn(u64, usize) -> Option<Vec<u8>>> MemoryFields<'_, F> {
    fn number(&self, a: u64, n: usize) -> Option<u64> {
        let b = (self.read)(a, n)?;
        if b.len() != n || n > 8 {
            return None;
        }
        let mut out = [0; 8];
        out[..n].copy_from_slice(&b);
        Some(u64::from_le_bytes(out))
    }
    fn field(&self, a: u64, t: &str, f: &str, n: usize) -> Option<u64> {
        self.number(a.checked_add(self.isf.field_offset(t, f)?)?, n)
    }
    fn span(
        &self,
        e: &mut ControlEvidenceChunk,
        offset: usize,
        address: Option<u64>,
        length: usize,
        kind: &str,
        budget: &mut usize,
    ) {
        if length == 0 {
            return;
        }
        let allowed = length.min(*budget);
        let mut recovered = 0;
        // Page boundaries are explicit: one omitted page cannot hide later recovered spans.
        while recovered < allowed {
            let a = address.and_then(|a| a.checked_add(recovered as u64));
            let n =
                (allowed - recovered).min(a.map(|a| 4096 - (a as usize & 4095)).unwrap_or(4096));
            let bytes = a.and_then(|a| (self.read)(a, n));
            if let Some(bytes) = bytes.filter(|b| b.len() == n) {
                e.spans.push(SourceSpan {
                    logical_offset: offset + recovered,
                    length: n,
                    address: a,
                    kind: kind.into(),
                    bytes,
                    ..Default::default()
                });
                *budget -= n;
            } else {
                e.spans.push(SourceSpan {
                    logical_offset: offset + recovered,
                    length: n,
                    address: a,
                    kind: "gap".into(),
                    ..Default::default()
                });
                e.reasons.push("capture_gap".into());
            }
            recovered += n;
        }
        if allowed < length {
            e.spans.push(SourceSpan {
                logical_offset: offset + allowed,
                length: length - allowed,
                kind: "gap".into(),
                ..Default::default()
            });
            e.reasons.push("budget_exceeded".into());
        }
    }
}
/// Retains only receive queues: UNIX write queues are not an outbound call log.
pub fn scan_control_queues(
    isf: &Isf,
    connections: &[ControlConnection],
    options: &ControlSocketOptions,
    page_bases: Option<(u64, u64)>,
    read: impl Fn(u64, usize) -> Option<Vec<u8>>,
) -> Vec<ControlEvidenceChunk> {
    let m = MemoryFields { isf, read };
    let mut result = vec![];
    let mut node_left = options.max_node_bytes;
    for c in connections {
        if c.reasons.iter().any(|r| r == "peer_conflict") {
            continue;
        }
        let mut connection_left = options.max_connection_bytes.min(node_left);
        let before = connection_left;
        for endpoint in &c.endpoints {
            let sk = endpoint.socket;
            let mut diagnostic = ControlEvidenceChunk {
                id: format!("{}:queue:{sk:x}", c.id),
                connection_id: c.id.clone(),
                socket: sk,
                queue: "receive".into(),
                status: "unavailable".into(),
                ..Default::default()
            };
            let Some(head) = isf
                .field_offset("sock", "sk_receive_queue")
                .and_then(|o| sk.checked_add(o))
            else {
                diagnostic.reasons.push("missing_isf_field".into());
                result.push(diagnostic);
                continue;
            };
            let (Some(qlen), Some(mut skb)) = (
                m.field(head, "sk_buff_head", "qlen", 4),
                m.field(head, "sk_buff_head", "next", 8),
            ) else {
                diagnostic.reasons.push("queue_unreadable".into());
                result.push(diagnostic);
                continue;
            };
            if qlen == 0 {
                continue;
            }
            let mut visited = BTreeSet::new();
            let mut ordinal = 0;
            while skb != head
                && pointer(skb)
                && ordinal < options.max_queue_skbs
                && visited.insert(skb)
            {
                let mut e = ControlEvidenceChunk {
                    id: format!("{}:e:{sk:x}:{ordinal}:{skb:x}", c.id),
                    connection_id: c.id.clone(),
                    socket: sk,
                    skb,
                    queue: "receive".into(),
                    ordinal,
                    status: "complete".into(),
                    ..Default::default()
                };
                let fields = (
                    m.field(skb, "sk_buff", "len", 4),
                    m.field(skb, "sk_buff", "data_len", 4),
                    m.field(skb, "sk_buff", "data", 8),
                    m.field(skb, "sk_buff", "head", 8),
                    m.field(skb, "sk_buff", "tail", 4),
                    m.field(skb, "sk_buff", "end", 4),
                );
                if let (Some(len), Some(nonlin), Some(data), Some(base), Some(tail), Some(end)) =
                    fields
                {
                    e.original_length = len as usize;
                    e.consumed_offset = isf
                        .field_offset("sk_buff", "cb")
                        .and_then(|o| skb.checked_add(o))
                        .and_then(|cb| m.field(cb, "unix_skb_parms", "consumed", 4))
                        .and_then(|n| (n <= len).then_some(n as usize));
                    if e.consumed_offset.is_none() {
                        e.reasons.push("consumed_offset_unknown".into());
                    }
                    if nonlin > len
                        || !pointer(data)
                        || !pointer(base)
                        || data < base
                        || tail > end
                        || data - base > tail
                        || len - nonlin > tail - (data - base)
                    {
                        e.reasons.push("malformed_input".into());
                    } else {
                        let linear = (len - nonlin) as usize;
                        m.span(
                            &mut e,
                            0,
                            Some(data),
                            linear,
                            "linear",
                            &mut connection_left,
                        );
                        if nonlin > 0 {
                            let mut position = linear;
                            let shared = base.checked_add(end);
                            let frag_type = if isf.type_size("skb_frag_t").is_some() {
                                "skb_frag_t"
                            } else {
                                "bio_vec"
                            };
                            let layout = (
                                isf.field_offset("skb_shared_info", "frags"),
                                isf.type_size(frag_type),
                                isf.type_size("page"),
                                page_bases,
                            );
                            if let (
                                Some(shared),
                                (
                                    Some(frags),
                                    Some(stride),
                                    Some(page_size),
                                    Some((direct, vmemmap)),
                                ),
                            ) = (shared, layout)
                            {
                                let nr = m.field(shared, "skb_shared_info", "nr_frags", 1);
                                if let Some(nr) =
                                    nr.filter(|n| *n <= 17 && stride > 0 && page_size > 0)
                                {
                                    for f in 0..nr {
                                        let fa = shared.checked_add(frags).and_then(|a| {
                                            f.checked_mul(stride)
                                                .and_then(|delta| a.checked_add(delta))
                                        });
                                        let frag = fa.and_then(|fa| {
                                            let p = m
                                                .field(fa, frag_type, "bv_page", 8)
                                                .or_else(|| m.field(fa, frag_type, "page", 8))?;
                                            let o =
                                                m.field(fa, frag_type, "bv_offset", 4).or_else(
                                                    || m.field(fa, frag_type, "page_offset", 4),
                                                )?;
                                            let l = m
                                                .field(fa, frag_type, "bv_len", 4)
                                                .or_else(|| m.field(fa, frag_type, "size", 4))?;
                                            Some((p, o, l))
                                        });
                                        let Some((page, offset, n)) = frag else {
                                            e.reasons.push("capture_gap".into());
                                            break;
                                        };
                                        if n as usize > len as usize - position
                                            || page < vmemmap
                                            || (page - vmemmap) % page_size != 0
                                        {
                                            e.reasons.push("malformed_input".into());
                                            break;
                                        }
                                        let va = ((page - vmemmap) / page_size)
                                            .checked_mul(4096)
                                            .and_then(|p| p.checked_add(direct))
                                            .and_then(|p| p.checked_add(offset));
                                        m.span(
                                            &mut e,
                                            position,
                                            va,
                                            n as usize,
                                            "fragment",
                                            &mut connection_left,
                                        );
                                        position += n as usize;
                                    }
                                }
                            } else {
                                e.reasons.push("nonlinear_layout_unavailable".into());
                            }
                            if position < len as usize {
                                e.spans.push(SourceSpan {
                                    logical_offset: position,
                                    length: len as usize - position,
                                    kind: "gap".into(),
                                    ..Default::default()
                                });
                                e.reasons.push("capture_gap".into());
                            }
                        }
                    }
                } else {
                    e.reasons.push("missing_skb_metadata".into());
                }
                if !e.reasons.is_empty() {
                    e.status = "partial".into();
                }
                e.reasons.sort();
                e.reasons.dedup();
                result.push(e);
                ordinal += 1;
                let Some(next) = m.field(skb, "sk_buff", "next", 8) else {
                    break;
                };
                skb = next;
            }
            if skb != head || ordinal != qlen as usize {
                diagnostic.ordinal = ordinal;
                diagnostic.status = "partial".into();
                diagnostic.reasons.push(
                    if ordinal == options.max_queue_skbs {
                        "budget_exceeded"
                    } else {
                        "queue_changed_or_incomplete"
                    }
                    .into(),
                );
                result.push(diagnostic);
            }
        }
        node_left -= before - connection_left;
    }
    result
}
pub fn scan_control_queue_evidence(
    kernel: &LinuxKernel,
    connections: &[ControlConnection],
    options: &ControlSocketOptions,
) -> Vec<ControlEvidenceChunk> {
    let bases = kernel
        .symbol_va("vmemmap_base")
        .and_then(|a| kernel.layer.read_u64(a).ok())
        .or_else(|| (kernel.vmemmap_base != 0).then_some(kernel.vmemmap_base))
        .map(|v| (kernel.direct_base, v));
    scan_control_queues(&kernel.isf, connections, options, bases, |a, n| {
        kernel.layer.read(a, n).ok()
    })
}

/// FD provenance must not shrink to PodDump targets: the peer can be a host daemon.
pub fn all_control_fds(
    kernel: &LinuxKernel,
    processes: &[ProcessRecord],
    existing: &[KernelFdRecord],
) -> Vec<KernelFdRecord> {
    use crate::processes::{FdBudget, MAX_TOTAL_LIVE_FDS, PROCESS_FD_LIMIT};
    let mut fds = existing.to_vec();
    let known: BTreeSet<_> = existing.iter().map(|f| f.process_key.as_str()).collect();
    let Some(offset) = kernel.isf.field_offset("task_struct", "files") else {
        return fds;
    };
    for p in processes
        .iter()
        .filter(|p| !known.contains(p.process_key.as_str()))
    {
        if fds.len() >= MAX_TOTAL_LIVE_FDS {
            break;
        }
        let Some(task) = address(&p.task_address) else {
            continue;
        };
        let files = task
            .checked_add(offset)
            .and_then(|a| kernel.layer.read_u64(a).ok())
            .filter(|a| pointer(*a));
        if let Some(files) = files {
            crate::processes::collect_process_fds(
                kernel,
                &p.process_key,
                p.host_pid,
                files,
                FdBudget {
                    per_process: PROCESS_FD_LIMIT,
                    remaining: MAX_TOTAL_LIVE_FDS - fds.len(),
                },
                &mut fds,
            );
        }
    }
    fds
}
pub fn control_layout_diagnostics(isf: &Isf) -> Vec<String> {
    [
        ("sock", "__sk_common"),
        ("sock", "sk_type"),
        ("sock_common", "skc_family"),
        ("unix_sock", "peer"),
        ("unix_sock", "addr"),
        ("unix_address", "len"),
        ("unix_address", "name"),
        ("sockaddr_un", "sun_path"),
        ("task_struct", "files"),
        ("files_struct", "fdt"),
        ("fdtable", "fd"),
        ("fdtable", "max_fds"),
    ]
    .into_iter()
    .filter(|(t, f)| isf.field_offset(t, f).is_none())
    .map(|(t, f)| format!("missing_isf_field:{t}.{f}"))
    .collect()
}
