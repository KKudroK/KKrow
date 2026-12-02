use rrudrok_core::control_socket::*;
use rrudrok_kernel::control_socket::build_control_connections;
fn scope(id: &str) -> CaptureScope {
    CaptureScope {
        capture_id: id.into(),
        node_name: "node".into(),
        boot_id: "boot".into(),
    }
}
fn endpoint(sk: u64, peer: Option<u64>, name: &[u8]) -> UnixEndpointRecord {
    UnixEndpointRecord {
        socket: sk,
        peer,
        socket_type: Some(1),
        name: UnixName::from_bytes(name.to_vec()),
        ..Default::default()
    }
}
fn holder(pid: i64, socket: u64) -> SocketHolder {
    SocketHolder {
        socket,
        host_pid: pid,
        process_key: format!("p{pid}"),
        fds: vec![3],
        pod_uid: Some("pod1".into()),
        ..Default::default()
    }
}
#[test]
fn nameless_client_resolves_via_peer() {
    let c = build_control_connections(
        &scope("one"),
        &[
            endpoint(1, Some(2), b""),
            endpoint(2, Some(1), b"/run/containerd/containerd.sock\0"),
        ],
        &[holder(5, 1)],
        &Default::default(),
    );
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].holders[0].host_pid, 5);
    assert!(c[0].facts.contains(&"bidirectional_peer_observed".into()));
    assert_eq!(c[0].server_socket, Some(2));
}
#[test]
fn same_path_is_not_same_connection() {
    let c = build_control_connections(
        &scope("one"),
        &[
            endpoint(1, None, b"/run/containerd/containerd.sock"),
            endpoint(2, None, b"/run/containerd/containerd.sock"),
        ],
        &[],
        &Default::default(),
    );
    assert_eq!(c.len(), 2);
    assert_ne!(c[0].id, c[1].id);
}
#[test]
fn shared_fd_preserves_all_holders() {
    let c = build_control_connections(
        &scope("one"),
        &[
            endpoint(1, Some(2), b""),
            endpoint(2, Some(1), b"/run/containerd/containerd.sock"),
        ],
        &[holder(5, 1), holder(6, 1)],
        &Default::default(),
    );
    assert_eq!(c[0].holders.len(), 2);
    assert!(c[0].reasons.contains(&"sender_ambiguous".into()));
}
#[test]
fn cross_capture_addresses_never_merge() {
    let e = [endpoint(1, None, b"/run/containerd/containerd.sock")];
    let a = build_control_connections(&scope("one"), &e, &[], &Default::default());
    let b = build_control_connections(&scope("two"), &e, &[], &Default::default());
    assert_ne!(a[0].id, b[0].id);
}
#[test]
fn comm_alone_does_not_trust_daemon() {
    let mut h = holder(5, 1);
    h.comm = "kubelet".into();
    let c = build_control_connections(
        &scope("one"),
        &[endpoint(1, None, b"/run/containerd/containerd.sock")],
        &[h],
        &Default::default(),
    );
    assert_eq!(c[0].holders[0].caller_role, "workload");
}
#[test]
fn abstract_name_preserves_embedded_nul() {
    let n = UnixName::from_bytes(vec![0, b'a', 0, 255]);
    assert_eq!(n.kind, "abstract");
    assert_eq!(n.bytes, vec![0, b'a', 0, 255]);
    let j = serde_json::to_string(&n).unwrap();
    assert_eq!(serde_json::from_str::<UnixName>(&j).unwrap(), n);
}
fn fake_isf() -> rrudrok_core::isf::Isf {
    use rrudrok_core::isf::*;
    let types = [
        ("sock", vec![("__sk_common", 0), ("sk_type", 4)]),
        ("sock_common", vec![("skc_family", 0), ("skc_state", 2)]),
        ("unix_sock", vec![("peer", 8), ("addr", 16)]),
        ("unix_address", vec![("len", 0), ("name", 4)]),
        ("sockaddr_un", vec![("sun_path", 2)]),
    ];
    Isf {
        symbols: Default::default(),
        sorted_symbols: vec![],
        base_types: Default::default(),
        enums: Default::default(),
        user_types: types
            .into_iter()
            .map(|(n, fields)| {
                (
                    n.into(),
                    IsfUserType {
                        kind: "struct".into(),
                        size: if n == "sockaddr_un" { 110 } else { 32 },
                        fields: fields
                            .into_iter()
                            .map(|(n, o)| {
                                (
                                    n.into(),
                                    IsfField {
                                        offset: o,
                                        type_info: serde_json::Value::Null,
                                        anonymous: false,
                                    },
                                )
                            })
                            .collect(),
                    },
                )
            })
            .collect(),
    }
}
fn mem_fixture() -> std::collections::BTreeMap<u64, u8> {
    let mut m = std::collections::BTreeMap::new();
    for (s, p, a) in [
        (0xffff800000001000u64, 0xffff800000002000u64, 0u64),
        (0xffff800000002000, 0xffff800000001000, 0xffff800000003000),
    ] {
        let mut bytes = vec![0; 24];
        bytes[0] = 1;
        bytes[2] = 1;
        bytes[4] = 1;
        bytes[8..16].copy_from_slice(&p.to_le_bytes());
        bytes[16..24].copy_from_slice(&a.to_le_bytes());
        for (i, b) in bytes.into_iter().enumerate() {
            m.insert(s + i as u64, b);
        }
    }
    let path = b"/run/containerd/containerd.sock\0";
    let mut bytes = (path.len() as u32 + 2).to_le_bytes().to_vec();
    bytes.extend([1, 0]);
    bytes.extend(path);
    for (i, b) in bytes.into_iter().enumerate() {
        m.insert(0xffff800000003000 + i as u64, b);
    }
    m
}
#[test]
fn unnamed_client_peer_not_in_fd_list_and_cyclic_peer_stops() {
    let m = mem_fixture();
    let e = rrudrok_kernel::control_socket::scan_unix_endpoints(
        &fake_isf(),
        &[0xffff800000001000],
        |a, n| (0..n).map(|i| m.get(&(a + i as u64)).copied()).collect(),
    );
    assert_eq!(e.len(), 2);
    assert_eq!(
        e[1].name.pathname(),
        Some(b"/run/containerd/containerd.sock".as_slice())
    );
}
#[test]
fn missing_layout_is_unavailable() {
    let mut i = fake_isf();
    i.user_types.remove("unix_address");
    let m = mem_fixture();
    let e =
        rrudrok_kernel::control_socket::scan_unix_endpoints(&i, &[0xffff800000002000], |a, n| {
            (0..n).map(|i| m.get(&(a + i as u64)).copied()).collect()
        });
    assert!(e[1].reasons.contains(&"missing_isf_field".into()));
}
#[test]
fn unix_address_length_bounds() {
    let mut m = mem_fixture();
    for (i, b) in 1000u32.to_le_bytes().into_iter().enumerate() {
        m.insert(0xffff800000003000 + i as u64, b);
    }
    let e = rrudrok_kernel::control_socket::scan_unix_endpoints(
        &fake_isf(),
        &[0xffff800000002000],
        |a, n| (0..n).map(|i| m.get(&(a + i as u64)).copied()).collect(),
    );
    assert!(e
        .iter()
        .any(|e| e.reasons.contains(&"malformed_address_length".into())));
}
#[test]
fn unreadable_peer_is_partial() {
    let c = build_control_connections(
        &scope("one"),
        &[endpoint(1, Some(2), b"/run/containerd/containerd.sock")],
        &[],
        &Default::default(),
    );
    assert_eq!(c[0].status, "partial");
    assert!(c[0].reasons.contains(&"peer_unreadable".into()));
}
fn queue_fixture() -> (rrudrok_core::isf::Isf, std::collections::BTreeMap<u64, u8>) {
    use rrudrok_core::isf::*;
    let mut i = fake_isf();
    for (t, size, fields) in [
        ("sk_buff_head", 24, vec![("next", 0), ("qlen", 16)]),
        (
            "sk_buff",
            96,
            vec![
                ("next", 0),
                ("len", 8),
                ("data_len", 12),
                ("head", 16),
                ("data", 24),
                ("tail", 32),
                ("end", 36),
                ("cb", 40),
            ],
        ),
        ("unix_skb_parms", 32, vec![("consumed", 4)]),
    ] {
        i.user_types.insert(
            t.into(),
            IsfUserType {
                kind: "struct".into(),
                size,
                fields: fields
                    .into_iter()
                    .map(|(n, o)| {
                        (
                            n.into(),
                            IsfField {
                                offset: o,
                                type_info: serde_json::Value::Null,
                                anonymous: false,
                            },
                        )
                    })
                    .collect(),
            },
        );
    }
    i.user_types.get_mut("sock").unwrap().fields.insert(
        "sk_receive_queue".into(),
        IsfField {
            offset: 64,
            type_info: serde_json::Value::Null,
            anonymous: false,
        },
    );
    let mut m = std::collections::BTreeMap::new();
    let sk = 0xffff800000001000u64;
    let skb = sk + 0x1000;
    let data = sk + 0x2000;
    for (a, b) in [
        (sk + 64, skb.to_le_bytes().to_vec()),
        (sk + 80, 1u32.to_le_bytes().to_vec()),
        (skb, (sk + 64).to_le_bytes().to_vec()),
        (skb + 8, 10u32.to_le_bytes().to_vec()),
        (skb + 12, 0u32.to_le_bytes().to_vec()),
        (skb + 16, data.to_le_bytes().to_vec()),
        (skb + 24, data.to_le_bytes().to_vec()),
        (skb + 32, 10u32.to_le_bytes().to_vec()),
        (skb + 36, 10u32.to_le_bytes().to_vec()),
        (skb + 44, 3u32.to_le_bytes().to_vec()),
        (data, b"0123456789".to_vec()),
    ] {
        for (off, b) in b.into_iter().enumerate() {
            m.insert(a + off as u64, b);
        }
    }
    (i, m)
}
fn read_queue(
    i: &rrudrok_core::isf::Isf,
    m: &std::collections::BTreeMap<u64, u8>,
    o: &ControlSocketOptions,
) -> Vec<ControlEvidenceChunk> {
    let c = ControlConnection {
        id: "c".into(),
        endpoints: vec![endpoint(0xffff800000001000, None, b"")],
        ..Default::default()
    };
    rrudrok_kernel::control_socket::scan_control_queues(i, &[c], o, None, |a, n| {
        (0..n).map(|i| m.get(&(a + i as u64)).copied()).collect()
    })
}
#[test]
fn consumed_prefix_not_unread_and_receive_queue_direction_is_local() {
    let (i, m) = queue_fixture();
    let e = read_queue(&i, &m, &Default::default());
    assert_eq!(e[0].consumed_offset, Some(3));
    assert_eq!(e[0].spans[0].bytes, b"0123456789");
    assert_eq!(e[0].socket, 0xffff800000001000);
    assert_eq!(e[0].queue, "receive");
}
#[test]
fn unknown_consumed_offset_stays_unknown() {
    let (mut i, m) = queue_fixture();
    i.user_types.remove("unix_skb_parms");
    let e = read_queue(&i, &m, &Default::default());
    assert_eq!(e[0].consumed_offset, None);
    assert!(e[0].reasons.contains(&"consumed_offset_unknown".into()));
}
#[test]
fn missing_middle_fragment_is_gap() {
    let (i, mut m) = queue_fixture();
    m.remove(&0xffff800000003005);
    let e = read_queue(&i, &m, &Default::default());
    assert_eq!(e[0].status, "partial");
    assert!(e[0].spans.iter().any(|s| s.kind == "gap"));
}
#[test]
fn nonlinear_layout_unavailable() {
    let (i, mut m) = queue_fixture();
    m.insert(0xffff80000000200c, 4);
    m.insert(0xffff800000002020, 6);
    let e = read_queue(&i, &m, &Default::default());
    assert!(e[0]
        .reasons
        .contains(&"nonlinear_layout_unavailable".into()));
    assert!(e[0]
        .spans
        .iter()
        .any(|s| s.kind == "gap" && s.logical_offset == 6));
}
#[test]
fn deterministic_budget_cutoff() {
    let (i, m) = queue_fixture();
    let o = ControlSocketOptions {
        max_connection_bytes: 4,
        ..Default::default()
    };
    let e = read_queue(&i, &m, &o);
    assert_eq!(e[0].spans.iter().map(|s| s.bytes.len()).sum::<usize>(), 4);
    assert!(e[0].reasons.contains(&"budget_exceeded".into()));
}

#[test]
fn conflicting_peers_are_unresolved_and_never_pair_calls() {
    let e = [
        endpoint(1, Some(2), b""),
        endpoint(2, Some(3), b"/run/containerd/containerd.sock"),
        endpoint(3, Some(2), b""),
    ];
    let c = build_control_connections(&scope("one"), &e, &[], &Default::default());
    assert_eq!(c.len(), 2);
    let bad = c
        .iter()
        .find(|c| c.endpoints.iter().any(|e| e.socket == 1))
        .unwrap();
    assert_eq!(bad.status, "partial");
    assert!(bad.reasons.contains(&"peer_conflict".into()));
    assert_eq!(bad.server_socket, None);
}
#[test]
fn missing_layout_survives_empty_candidate_scan() {
    let mut i = fake_isf();
    i.user_types.remove("unix_address");
    let reasons = rrudrok_kernel::control_socket::control_layout_diagnostics(&i);
    assert!(reasons.iter().any(|r| r.contains("unix_address")));
}
