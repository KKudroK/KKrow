use kkrow_storage::{correlate_nodes, ConntrackRow, NodeNetworkEvidence, PodRow, SocketRow};
use serde_json::Value;

fn endpoints() -> [NodeNetworkEvidence; 2] {
    let translation = ConntrackRow {
        protocol: "tcp".into(),
        netns_inum: Some(77),
        zone_id: Some(1),
        orig_src_ip: "10.42.0.5".into(),
        orig_src_port: 37601,
        orig_dst_ip: "10.43.204.197".into(),
        orig_dst_port: 19081,
        reply_src_ip: "10.42.1.2".into(),
        reply_src_port: 19080,
        reply_dst_ip: "10.42.0.5".into(),
        reply_dst_port: 37601,
        ..Default::default()
    };
    let source = NodeNetworkEvidence {
        node_id: "z-client".into(),
        node_name: "client".into(),
        capture_started_utc: Some("2026-12-08T10:00:00Z".into()),
        pods: vec![PodRow {
            pod_uid: "client-pod".into(),
            pod_ip: Some(translation.orig_src_ip.clone()),
            ..Default::default()
        }],
        conntracks: vec![translation.clone()],
        sockets: vec![SocketRow {
            protocol: "TCP".into(),
            state: "ESTABLISHED".into(),
            src_ip: translation.orig_src_ip.clone(),
            src_port: translation.orig_src_port,
            dst_ip: translation.orig_dst_ip.clone(),
            dst_port: translation.orig_dst_port,
            first_owner_pid: Some(123),
            first_owner_pod_uid: Some("client-pod".into()),
            ..Default::default()
        }],
        ..Default::default()
    };
    let server = NodeNetworkEvidence {
        node_id: "a-backend".into(),
        node_name: "backend".into(),
        capture_started_utc: Some("2026-12-08T10:00:04Z".into()),
        pods: vec![PodRow {
            pod_uid: "backend-pod".into(),
            pod_ip: Some(translation.reply_src_ip.clone()),
            ..Default::default()
        }],
        conntracks: vec![ConntrackRow {
            zone_id: Some(0),
            orig_dst_ip: translation.reply_src_ip.clone(),
            orig_dst_port: translation.reply_src_port,
            ..translation.clone()
        }],
        sockets: vec![SocketRow {
            protocol: "tcp".into(),
            state: "ESTABLISHED".into(),
            src_ip: translation.reply_src_ip,
            src_port: translation.reply_src_port,
            dst_ip: translation.reply_dst_ip,
            dst_port: translation.reply_dst_port,
            first_owner_pid: Some(456),
            first_owner_pod_uid: Some("backend-pod".into()),
            ..Default::default()
        }],
        ..Default::default()
    };
    [server, source]
}

#[test]
fn native_and_dnat_conntrack_observations_recover_both_owners_in_either_order() {
    let mut nodes = endpoints();
    for _ in 0..2 {
        let relations = correlate_nodes(&nodes);
        assert_eq!(relations.len(), 1, "{relations:?}");
        let rel = &relations[0];
        assert_eq!(rel.service_vip.as_deref(), Some("10.43.204.197:19081"));
        assert_eq!((rel.src_pid, rel.dst_pid), (Some(123), Some(456)));
        assert_eq!(rel.relation_kind, "conntrack_dnat");
        assert_eq!(rel.observed_at.as_deref(), Some("2026-12-08T10:00:00Z"));
        let basis: Value = serde_json::from_str(&rel.basis_json).unwrap();
        let observations = basis["conntrack_observations"].as_array().unwrap();
        assert_eq!(observations.len(), 2);
        assert_eq!(observations[0]["node_id"], "a-backend");
        assert_eq!(observations[1]["node_id"], "z-client");
        assert_eq!(basis["time_kind"], "capture_start");
        nodes.reverse();
    }
}

#[test]
fn closed_endpoint_has_no_pid_or_timewait_suffix_without_socket_evidence() {
    let mut nodes = endpoints();
    nodes[0].sockets.clear();
    let relations = correlate_nodes(&nodes);
    assert_eq!(relations.len(), 1);
    let rel = &relations[0];
    assert_eq!(rel.dst_pod_uid, "backend-pod");
    assert_eq!((rel.src_pid, rel.dst_pid), (Some(123), None));
    assert_eq!(rel.relation_kind, "conntrack_dnat");
    assert_eq!(rel.service_vip.as_deref(), Some("10.43.204.197:19081"));
}

#[test]
fn overlapping_tcp_and_udp_tuples_keep_protocol_specific_socket_owners() {
    let mut nodes = endpoints();
    for (node, udp_pid) in nodes.iter_mut().zip([654, 321]) {
        let mut udp = node.conntracks[0].clone();
        udp.protocol = "udp".into();
        node.conntracks.push(udp);
        let mut socket = node.sockets[0].clone();
        socket.protocol = "UDP".into();
        socket.first_owner_pid = Some(udp_pid);
        node.sockets.push(socket);
    }
    let relations = correlate_nodes(&nodes);
    assert_eq!(relations.len(), 2, "{relations:?}");
    let owners: Vec<_> = relations
        .iter()
        .map(|rel| (rel.src_pid, rel.dst_pid))
        .collect();
    assert!(owners.contains(&(Some(123), Some(456))));
    assert!(owners.contains(&(Some(321), Some(654))));
}

#[test]
fn conflicting_service_translations_do_not_pick_the_first_vip() {
    let mut nodes = endpoints();
    let mut conflict = nodes[1].conntracks[0].clone();
    conflict.orig_dst_ip = "10.43.204.198".into();
    nodes[1].conntracks.push(conflict);
    assert!(correlate_nodes(&nodes).is_empty());
    nodes.reverse();
    assert!(correlate_nodes(&nodes).is_empty());
}

#[test]
fn conflicting_sockets_do_not_pick_the_last_owner_for_a_tuple() {
    let mut nodes = endpoints();
    let mut conflict = nodes[0].sockets[0].clone();
    conflict.first_owner_pid = Some(999);
    nodes[0].sockets.push(conflict);
    let relations = correlate_nodes(&nodes);
    assert_eq!(relations.len(), 1);
    assert_eq!(
        (relations[0].src_pid, relations[0].dst_pid),
        (Some(123), None)
    );
}

#[test]
fn conflicting_zones_on_one_node_do_not_produce_a_single_flow() {
    let mut nodes = endpoints();
    let mut other_zone = nodes[1].conntracks[0].clone();
    other_zone.zone_id = Some(2);
    nodes[1].conntracks.push(other_zone);
    assert!(correlate_nodes(&nodes).is_empty());
}

#[test]
fn socket_owned_by_a_different_pod_does_not_supply_its_pid() {
    let mut nodes = endpoints();
    nodes[0].sockets[0].first_owner_pod_uid = Some("some-other-pod".into());
    let relations = correlate_nodes(&nodes);
    assert_eq!(relations.len(), 1);
    assert_eq!(
        (relations[0].src_pid, relations[0].dst_pid),
        (Some(123), None)
    );
}

#[test]
fn one_original_dnat_tuple_cannot_choose_between_two_backend_pods() {
    let mut nodes = endpoints();
    let mut conflict = nodes[1].conntracks[0].clone();
    conflict.reply_src_ip = "10.42.1.3".into();
    nodes[0].pods.push(PodRow {
        pod_uid: "other-backend".into(),
        pod_ip: Some(conflict.reply_src_ip.clone()),
        ..Default::default()
    });
    nodes[1].conntracks.push(conflict);
    assert!(correlate_nodes(&nodes).is_empty());
}

#[test]
fn namespace_socket_fallback_cannot_override_conflicting_pod_ips() {
    let mut nodes = endpoints();
    nodes[0].pods[0].netns_inum = Some(10);
    nodes[0].pods.push(PodRow {
        pod_uid: "other-backend".into(),
        pod_ip: nodes[0].pods[0].pod_ip.clone(),
        netns_inum: Some(11),
        ..Default::default()
    });
    let unrelated = &mut nodes[0].sockets[0];
    unrelated.netns_inum = Some(10);
    unrelated.src_port = 9001;
    unrelated.dst_port = 42300;
    assert!(correlate_nodes(&nodes).is_empty());
}
