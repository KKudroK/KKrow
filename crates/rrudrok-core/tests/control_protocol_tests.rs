use rrudrok_core::{control_protocol::decode_grpc_streams, control_socket::*};
fn frame(ty: u8, flags: u8, stream: u32, data: &[u8]) -> Vec<u8> {
    let mut b = vec![
        (data.len() >> 16) as u8,
        (data.len() >> 8) as u8,
        data.len() as u8,
        ty,
        flags,
    ];
    b.extend(stream.to_be_bytes());
    b.extend(data);
    b
}
fn literal(name: &str, value: &str) -> Vec<u8> {
    let mut b = vec![0, name.len() as u8];
    b.extend(name.as_bytes());
    b.push(value.len() as u8);
    b.extend(value.as_bytes());
    b
}
fn headers(method: &str) -> Vec<u8> {
    let mut h = vec![0x83, 0x86];
    h.extend(literal(
        ":path",
        &format!("/runtime.v1.RuntimeService/{method}"),
    ));
    h.extend(literal("content-type", "application/grpc"));
    h
}
fn grpc(data: &[u8]) -> Vec<u8> {
    let mut b = vec![0];
    b.extend((data.len() as u32).to_be_bytes());
    b.extend(data);
    b
}
fn chunk(socket: u64, ordinal: usize, bytes: Vec<u8>) -> ControlEvidenceChunk {
    ControlEvidenceChunk {
        id: format!("e{socket}-{ordinal}"),
        connection_id: "c".into(),
        socket,
        queue: "receive".into(),
        ordinal,
        original_length: bytes.len(),
        consumed_offset: Some(0),
        spans: vec![SourceSpan {
            length: bytes.len(),
            bytes,
            kind: "linear".into(),
            ..Default::default()
        }],
        status: "complete".into(),
        ..Default::default()
    }
}
fn decode(req: Vec<u8>, resp: Vec<u8>) -> Vec<rrudrok_core::control_protocol::DecodedGrpcStream> {
    let c = ControlConnection {
        id: "c".into(),
        server_socket: Some(2),
        ..Default::default()
    };
    decode_grpc_streams(
        &ControlConnectionInput {
            connection: &c,
            evidence: &[chunk(2, 0, req), chunk(1, 0, resp)],
        },
        &Default::default(),
    )
}
fn preface() -> Vec<u8> {
    b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec()
}
#[test]
fn fragmented_headers_and_data() {
    let h = headers("ExecSync");
    let mut req = preface();
    req.extend(frame(1, 0, 1, &h[..8]));
    req.extend(frame(9, 4, 1, &h[8..]));
    let message = grpc(&[10, 1, b'x']);
    req.extend(frame(0, 0, 1, &message[..3]));
    req.extend(frame(0, 1, 1, &message[3..]));
    let s = decode(req, vec![]);
    assert_eq!(
        s[0].method.as_deref(),
        Some("/runtime.v1.RuntimeService/ExecSync")
    );
    assert_eq!(s[0].request_messages, vec![vec![10, 1, b'x']]);
}
#[test]
fn interleaved_streams_do_not_mix() {
    let mut r = preface();
    for id in [1, 3] {
        r.extend(frame(1, 4, id, &headers("ExecSync")));
    }
    for id in [3, 1] {
        r.extend(frame(0, 1, id, &grpc(&[id as u8])));
    }
    let s = decode(r, vec![]);
    assert_eq!(s.len(), 2);
    assert_eq!(s[0].request_messages, vec![vec![1]]);
    assert_eq!(s[1].request_messages, vec![vec![3]]);
}
#[test]
fn trailers_only_response() {
    let mut r = preface();
    r.extend(frame(1, 4, 1, &headers("Status")));
    r.extend(frame(0, 1, 1, &grpc(&[])));
    let mut p = frame(4, 0, 0, &[]);
    let mut h = vec![0x88];
    h.extend(literal("content-type", "application/grpc"));
    h.extend(literal("grpc-status", "7"));
    p.extend(frame(1, 5, 1, &h));
    let s = decode(r, p);
    assert_eq!(s[0].grpc_status, Some(7));
    assert!(s[0].response_messages.is_empty());
}
#[test]
fn missing_hpack_history_is_partial() {
    let r = frame(1, 4, 1, &[0xbe]);
    let s = decode(r, vec![]);
    assert_eq!(s[0].method, None);
    assert!(s[0].reasons.contains(&"hpack_context_missing".into()));
}
#[test]
fn compressed_message_is_unsupported() {
    let mut r = preface();
    r.extend(frame(1, 4, 1, &headers("ExecSync")));
    r.extend(frame(0, 1, 1, &[1, 0, 0, 0, 1, 42]));
    let s = decode(r, vec![]);
    assert!(s[0].reasons.contains(&"unsupported_encoding".into()));
    assert!(s[0].request_messages.is_empty());
}
#[test]
fn gap_never_yields_complete_rpc() {
    let mut r = preface();
    r.extend(frame(1, 4, 1, &headers("ExecSync")));
    r.extend(frame(0, 1, 1, &grpc(&[10, 1, b'x'])));
    let mut e = chunk(2, 0, r);
    e.spans.push(SourceSpan {
        logical_offset: e.original_length,
        length: 8,
        kind: "gap".into(),
        ..Default::default()
    });
    e.original_length += 8;
    e.status = "partial".into();
    let c = ControlConnection {
        id: "c".into(),
        server_socket: Some(2),
        ..Default::default()
    };
    let s = decode_grpc_streams(
        &ControlConnectionInput {
            connection: &c,
            evidence: &[e],
        },
        &Default::default(),
    );
    assert!(s[0].reasons.contains(&"capture_gap".into()));
}
#[test]
fn oversized_frame_and_header_stop() {
    let mut r = preface();
    r.extend([255, 255, 255, 0, 0, 0, 0, 0, 1]);
    let s = decode(r, vec![]);
    assert!(s
        .iter()
        .any(|s| s.reasons.contains(&"budget_exceeded".into())));
}
#[test]
fn malformed_hpack_inputs_never_panic() {
    for block in [
        vec![255],
        vec![0],
        vec![0, 255],
        vec![0, 1, b'x'],
        vec![0x3f, 255, 255, 255, 255],
        vec![0, 1, b'x', 10, 1],
    ] {
        let mut r = preface();
        r.extend(frame(1, 4, 1, &block));
        let s = decode(r, vec![]);
        assert!(!s[0].reasons.is_empty());
    }
}
fn pair(
    method: &str,
    request: &[u8],
    response: &[u8],
    status: &str,
) -> (ControlConnection, Vec<ControlEvidenceChunk>) {
    let mut r = preface();
    r.extend(frame(1, 4, 1, &headers(method)));
    r.extend(frame(0, 1, 1, &grpc(request)));
    let mut p = frame(4, 0, 0, &[]);
    let mut h = vec![0x88];
    h.extend(literal("content-type", "application/grpc"));
    p.extend(frame(1, 4, 1, &h));
    p.extend(frame(0, 0, 1, &grpc(response)));
    p.extend(frame(1, 5, 1, &literal("grpc-status", status)));
    (
        ControlConnection {
            id: "c".into(),
            server_socket: Some(2),
            ..Default::default()
        },
        vec![chunk(2, 0, r), chunk(1, 0, p)],
    )
}
#[test]
fn cri_execsync_preserves_command_and_exit() {
    let (c, e) = pair(
        "ExecSync",
        &[10, 1, b'x', 18, 2, b's', b'h'],
        &[10, 2, b'o', b'k', 24, 1],
        "0",
    );
    let s = rrudrok_core::control_protocol::decode_cri_calls(
        &ControlConnectionInput {
            connection: &c,
            evidence: &e,
        },
        &Default::default(),
    );
    assert_eq!(
        s[0].request.as_ref().unwrap()["cmd"],
        serde_json::json!(["sh"])
    );
    assert_eq!(s[0].exit_code, Some(1));
    assert_eq!(s[0].grpc_status, Some(0));
    assert_eq!(s[0].status, "complete");
    assert_eq!(s[0].response_semantics.as_deref(), Some("command_exited"));
}
#[test]
fn exec_url_is_prepared_not_executed() {
    let (c, e) = pair("Exec", &[10, 1, b'x'], &[10, 3, b'u', b'r', b'l'], "0");
    let s = rrudrok_core::control_protocol::decode_cri_calls(
        &ControlConnectionInput {
            connection: &c,
            evidence: &e,
        },
        &Default::default(),
    );
    assert_eq!(
        s[0].response_semantics.as_deref(),
        Some("streaming_endpoint_prepared")
    );
    assert_eq!(s[0].exit_code, None);
}
#[test]
fn request_without_response_stays_unknown() {
    let (c, mut e) = pair("ExecSync", &[10, 1, b'x'], &[], "0");
    e.pop();
    let s = rrudrok_core::control_protocol::decode_cri_calls(
        &ControlConnectionInput {
            connection: &c,
            evidence: &e,
        },
        &Default::default(),
    );
    assert_eq!(s[0].exit_code, None);
    assert_eq!(s[0].grpc_status, None);
    assert_eq!(s[0].status, "partial");
}
#[test]
fn same_stream_different_connection_not_paired() {
    let (c, mut e) = pair("ExecSync", &[10, 1, b'x'], &[], "0");
    e[1].connection_id = "other".into();
    let s = rrudrok_core::control_protocol::decode_cri_calls(
        &ControlConnectionInput {
            connection: &c,
            evidence: &e,
        },
        &Default::default(),
    );
    assert_eq!(s[0].grpc_status, None);
}
#[test]
fn untrusted_pod_metadata_not_caller_identity() {
    let (c, e) = pair(
        "RunPodSandbox",
        &[10, 5, 10, 3, 10, 1, b'x'],
        &[10, 1, b's'],
        "0",
    );
    let s = rrudrok_core::control_protocol::decode_cri_calls(
        &ControlConnectionInput {
            connection: &c,
            evidence: &e,
        },
        &Default::default(),
    );
    assert_eq!(
        s[0].request.as_ref().unwrap()["config"]["metadata"]["name"],
        "x"
    );
    assert_eq!(s[0].target_pod, None);
    assert_eq!(s[0].cross_pod_target, None);
}

#[test]
fn real_containerd_cri_v1_wire_pairs_match_expected_results() {
    for (index, method, exit) in [
        (0, "Version", None),
        (1, "Status", None),
        (2, "ExecSync", Some(0)),
        (3, "ExecSync", Some(7)),
        (4, "Exec", None),
    ] {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/control_protocol");
        let req = std::fs::read(base.join(format!("wire-{index}-request.bin"))).unwrap();
        let resp = std::fs::read(base.join(format!("wire-{index}-response.bin"))).unwrap();
        let c = ControlConnection {
            id: "captured-wire".into(),
            server_socket: Some(2),
            ..Default::default()
        };
        let mut e = vec![chunk(2, 0, req), chunk(1, 0, resp)];
        for e in &mut e {
            e.connection_id = c.id.clone();
        }
        let calls = rrudrok_core::control_protocol::decode_cri_calls(
            &ControlConnectionInput {
                connection: &c,
                evidence: &e,
            },
            &Default::default(),
        );
        assert_eq!(calls.len(), 1);
        let call = &calls[0];
        assert_eq!(
            call.method.as_deref(),
            Some(format!("/runtime.v1.RuntimeService/{method}").as_str())
        );
        assert_eq!(call.status, "complete", "{method}: {:?}", call.reasons);
        assert_eq!(call.grpc_status, Some(0));
        assert_eq!(call.exit_code, exit);
    }
}

#[test]
fn chunk_limitations_and_consumed_range_reach_calls() {
    let (c, mut e) = pair("ExecSync", &[10, 1, b'x'], &[], "0");
    for e in &mut e {
        e.status = "partial".into();
        e.reasons.push("consumed_offset_unknown".into());
        e.consumed_offset = None;
    }
    let calls = rrudrok_core::control_protocol::decode_cri_calls(
        &ControlConnectionInput {
            connection: &c,
            evidence: &e,
        },
        &Default::default(),
    );
    assert_eq!(calls[0].status, "partial");
    assert!(calls[0].reasons.contains(&"consumed_offset_unknown".into()));
    assert!(serde_json::to_value(&calls[0]).unwrap()["byte_coverage"]
        .as_array()
        .unwrap()
        .contains(&serde_json::json!("unknown")));
    for e in &mut e {
        e.status = "complete".into();
        e.reasons.clear();
        e.consumed_offset = Some(3);
    }
    let calls = rrudrok_core::control_protocol::decode_cri_calls(
        &ControlConnectionInput {
            connection: &c,
            evidence: &e,
        },
        &Default::default(),
    );
    let v = serde_json::to_value(&calls[0]).unwrap();
    assert_eq!(
        v["byte_coverage"],
        serde_json::json!(["queued", "residual"])
    );
}
#[test]
fn hpack_failure_cannot_fabricate_later_method() {
    let mut block = headers("ExecSync");
    block[2] = 0x40;
    block.push(0xbf);
    let mut skipped = literal(":path", "/runtime.v1.RuntimeService/Status");
    skipped[0] = 0x40;
    block.extend(skipped);
    let mut r = preface();
    r.extend(frame(1, 4, 1, &block));
    r.extend(frame(1, 4, 3, &[0xbe]));
    let s = decode(r, vec![]);
    assert!(!s.iter().any(|s| s.stream_id == 3 && s.method.is_some()));
}

#[test]
fn other_supported_cri_methods_preserve_selected_fields() {
    let cases = [
        ("StartContainer", vec![10, 1, b'x'], vec![]),
        ("StopContainer", vec![10, 1, b'x', 16, 5], vec![]),
        ("RemoveContainer", vec![10, 1, b'x'], vec![]),
        (
            "Attach",
            vec![10, 1, b'x', 16, 1, 24, 1, 32, 1],
            vec![10, 3, b'u', b'r', b'l'],
        ),
        (
            "PortForward",
            vec![10, 1, b's', 18, 3, 0x90, 0x3f, 0x50],
            vec![10, 3, b'u', b'r', b'l'],
        ),
        (
            "ListContainers",
            vec![10, 3, 10, 1, b'x'],
            vec![10, 6, 10, 1, b'x', 18, 1, b's'],
        ),
    ];
    for (method, req, resp) in cases {
        let (c, e) = pair(method, &req, &resp, "0");
        let calls = rrudrok_core::control_protocol::decode_cri_calls(
            &ControlConnectionInput {
                connection: &c,
                evidence: &e,
            },
            &Default::default(),
        );
        assert_eq!(calls[0].status, "complete", "{method}");
        assert!(calls[0].request.is_some());
        assert!(calls[0].response.is_some());
        if method == "PortForward" {
            assert_eq!(
                calls[0].request.as_ref().unwrap()["port"],
                serde_json::json!([8080, 80])
            );
        }
        if method == "StopContainer" {
            assert_eq!(calls[0].request.as_ref().unwrap()["timeout"], 5);
        }
    }
    let config = vec![
        10, 3, 10, 1, b'n', 18, 3, 10, 1, b'i', 58, 8, 10, 1, b'c', 18, 1, b'h', 24, 1, 122, 8, 18,
        6, 16, 1, 26, 2, 8, 2,
    ];
    let mut request = vec![10, 1, b's', 18, config.len() as u8];
    request.extend(config);
    let (c, e) = pair("CreateContainer", &request, &[10, 1, b'x'], "0");
    let calls = rrudrok_core::control_protocol::decode_cri_calls(
        &ControlConnectionInput {
            connection: &c,
            evidence: &e,
        },
        &Default::default(),
    );
    let r = calls[0].request.as_ref().unwrap();
    assert_eq!(r["config"]["image"]["image"], "i");
    assert_eq!(r["config"]["mounts"][0]["host_path"], "h");
    assert_eq!(r["config"]["linux"]["security_context"]["privileged"], true);
    assert_eq!(
        r["config"]["linux"]["security_context"]["namespace_options"]["network"],
        2
    );
}
#[test]
fn connection_frame_and_raw_budgets_apply_across_both_directions() {
    let (c, e) = pair("ExecSync", &[10, 1, b'x'], &[], "0");
    for o in [
        ControlSocketOptions {
            max_frames: 4,
            ..Default::default()
        },
        ControlSocketOptions {
            max_connection_bytes: e.iter().map(|e| e.original_length).sum::<usize>() - 1,
            ..Default::default()
        },
    ] {
        let calls = rrudrok_core::control_protocol::decode_cri_calls(
            &ControlConnectionInput {
                connection: &c,
                evidence: &e,
            },
            &o,
        );
        assert!(calls
            .iter()
            .any(|c| c.reasons.contains(&"budget_exceeded".into())));
        assert!(calls.iter().all(|c| c.status != "complete"));
    }
}
#[test]
fn data_after_end_stream_is_not_a_complete_rpc() {
    let (c, mut e) = pair("ExecSync", &[10, 1, b'x'], &[], "0");
    let trailing = frame(0, 0, 1, &[]);
    e[0].spans[0].bytes.extend(&trailing);
    e[0].spans[0].length += trailing.len();
    e[0].original_length += trailing.len();
    let calls = rrudrok_core::control_protocol::decode_cri_calls(
        &ControlConnectionInput {
            connection: &c,
            evidence: &e,
        },
        &Default::default(),
    );
    assert!(calls[0].reasons.contains(&"malformed_input".into()));
    assert_ne!(calls[0].status, "complete");
}
#[test]
fn header_expansion_is_bounded() {
    let mut req = preface();
    req.extend(frame(1, 4, 1, &vec![0x82; 65536]));
    let s = decode(req, vec![]);
    assert!(s[0].reasons.contains(&"budget_exceeded".into()));
}
