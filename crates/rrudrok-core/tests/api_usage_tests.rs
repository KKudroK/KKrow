use httlib_hpack::Encoder;
use rrudrok_core::api_usage::*;
use serde_json::json;

fn b64(bytes: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let n = ((c[0] as u32) << 16)
            | ((c.get(1).copied().unwrap_or(0) as u32) << 8)
            | c.get(2).copied().unwrap_or(0) as u32;
        for i in 0..c.len() + 1 {
            out.push(TABLE[((n >> (18 - i * 6)) & 63) as usize] as char);
        }
    }
    out
}
fn jwt(claims: serde_json::Value) -> String {
    format!(
        "{}.{}.c2lnbmF0dXJl",
        b64(br#"{"alg":"RS256","typ":"JWT"}"#),
        b64(claims.to_string().as_bytes())
    )
}
fn frame(ty: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut b = vec![
        (payload.len() >> 16) as u8,
        (payload.len() >> 8) as u8,
        payload.len() as u8,
        ty,
        flags,
    ];
    b.extend(stream.to_be_bytes());
    b.extend(payload);
    b
}
fn hpack(enc: &mut Encoder<'_>, fields: &[(&str, &str)], indexed: bool) -> Vec<u8> {
    let mut b = vec![];
    for (k, v) in fields {
        enc.encode(
            (
                k.as_bytes().to_vec(),
                v.as_bytes().to_vec(),
                if indexed { 0x4 | 0x10 } else { 0 },
            ),
            &mut b,
        )
        .unwrap();
    }
    b
}
#[test]
fn claims_preserve_full_bound_and_legacy_tokens() {
    let token = jwt(
        json!({"iss":"issuer","sub":"system:serviceaccount:ns:reader","aud":["api","other"],"iat":1,"nbf":2,"exp":3,"jti":"id","padding":"x".repeat(2000),"kubernetes.io":{"namespace":"ns","serviceaccount":{"name":"reader","uid":"sa-uid"},"pod":{"name":"pod","uid":"pod-uid"}}}),
    );
    let c = decode_token(&token).unwrap();
    assert_eq!(c.service_account.as_deref(), Some("reader"));
    assert_eq!(c.bound_pod_uid.as_deref(), Some("pod-uid"));
    assert_eq!(c.service_account_uid.as_deref(), Some("sa-uid"));
    assert_eq!(c.audiences, vec!["api", "other"]);
    assert_eq!(c.expires_at, Some(3));
    assert_eq!(
        fingerprint("abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_ne!(fingerprint(&token), fingerprint(&token[..token.len() - 1]));
    let c=decode_token(&jwt(json!({"sub":"system:serviceaccount:old:legacy","kubernetes.io/serviceaccount/namespace":"old","kubernetes.io/serviceaccount/service-account.name":"legacy","kubernetes.io/serviceaccount/service-account.uid":"uid","aud":"single"}))).unwrap();
    assert_eq!(c.namespace.as_deref(), Some("old"));
    assert_eq!(c.service_account.as_deref(), Some("legacy"));
    assert_eq!(c.audiences, vec!["single"]);
    assert!(c.bound_pod_uid.is_none());
    for bad in ["a.b.c", "e30.e30.", "e30.e30.c2ln.extra", "e30.e30.c2ln\n"] {
        assert!(decode_token(bad).is_none(), "{bad}");
    }
}
#[test]
fn http1_long_headers_use_exact_bearer_and_evidence_addresses() {
    let token = jwt(json!({"sub":"system:serviceaccount:ns:sa","padding":"a".repeat(2000)}));
    let bytes=format!("noise\0GET /api/v1/namespaces/ns/pods/p HTTP/1.1\r\nHost: api\r\naUtHoRiZaTiOn: bEaReR {token}\r\n\r\nHTTP/1.1 200 OK\r\n\r\n");
    let r = parse_http1_requests(bytes.as_bytes(), 0x1000);
    assert_eq!(r.len(), 1);
    assert_eq!(bearer_token(&r[0]), Some(token.as_str()));
    assert_eq!(r[0].request_address, Some(0x1006));
    assert_eq!(r[0].evidence[0].address, 0x1006);
    assert!(r[0].response.is_none());
    for header in [
        "Authorization: Bearer x\r\nauthorization: Bearer y\r\n\r\n",
        "Authorization: Bearer x,y\r\n\r\n",
        "Authorization: Bearer =\r\n\r\n",
        "Authorization: Bearer x trailing\r\n\r\n",
        "Authorization: Bearer x\r\n",
        "Authorization: Bearer x",
    ] {
        let r = parse_http1_requests(
            format!("GET /api/v1/pods HTTP/1.1\r\n{header}").as_bytes(),
            0,
        );
        assert_eq!(r.len(), 1);
        assert!(bearer_token(&r[0]).is_none(), "{header}");
    }
}

#[test]
fn complete_json_create_request_keeps_only_object_identity() {
    let body = r#"{"kind":"ServiceAccount","metadata":{"name":"new-sa","namespace":"team"},"secrets":[{"name":"private-value"}]}"#;
    let request = format!(
        "POST /api/v1/namespaces/team/serviceaccounts HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        body.len(), body
    );
    let rows = parse_http1_requests(request.as_bytes(), 0x1000);
    assert_eq!(rows.len(), 1);
    let identity = rows[0].body_object.as_ref().unwrap();
    assert_eq!(identity.kind.as_deref(), Some("ServiceAccount"));
    assert_eq!(identity.name.as_deref(), Some("new-sa"));
    assert_eq!(identity.namespace.as_deref(), Some("team"));
    assert_eq!(rows[0].evidence.len(), 2);
    assert!(!serde_json::to_string(&rows[0])
        .unwrap()
        .contains("private-value"));

    let truncated = &request.as_bytes()[..request.len() - 1];
    assert!(parse_http1_requests(truncated, 0x1000)[0]
        .body_object
        .is_none());
}
#[test]
fn http1_body_boundaries_prevent_embedded_request_false_positives() {
    let body = "GET /api/v1/secrets HTTP/1.1\r\nAuthorization: Bearer decoy\r\n\r\n";
    let input = format!(
        "POST /api/v1/pods HTTP/1.1\r\nContent-Length: {}\r\n\r\n{}GET /version HTTP/1.1\r\n\r\n",
        body.len(),
        body
    );
    let r = parse_http1_requests(input.as_bytes(), 0);
    assert_eq!(r.len(), 2);
    assert_eq!(r[1].url, "/version");
    assert!(r.iter().all(|r| bearer_token(r).is_none()));
    let input=format!("POST /api/v1/pods HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\nGET /version HTTP/1.1\r\n\r\n",body.len(),body);
    assert_eq!(parse_http1_requests(input.as_bytes(), 0).len(), 2);
    let r = parse_http1_requests(
        b"POST /api/v1/pods HTTP/1.1\r\nContent-Length: 100\r\n\r\nshort",
        0,
    );
    assert!(r[0].reasons.iter().any(|r| r == "body_incomplete"));
}
#[test]
fn classifies_kubernetes_operations_and_rejects_lookalikes() {
    for (m, u, op, resource, name, sub) in [
        (
            "GET",
            "/api/v1/namespaces/ns/pods",
            "list",
            "pods",
            None,
            None,
        ),
        (
            "GET",
            "https://api/apis/apps/v1/namespaces/ns/deployments/x",
            "get",
            "deployments",
            Some("x"),
            None,
        ),
        (
            "GET",
            "/api/v1/pods?watch=true",
            "watch",
            "pods",
            None,
            None,
        ),
        (
            "POST",
            "/api/v1/namespaces/ns/pods/p/exec?command=sh&command=-c&command=echo%20hi",
            "exec",
            "pods",
            Some("p"),
            Some("exec"),
        ),
        (
            "DELETE",
            "/api/v1/namespaces/ns/secrets",
            "deletecollection",
            "secrets",
            None,
            None,
        ),
        (
            "PATCH",
            "/api/v1/namespaces/ns/pods/p/status",
            "patch",
            "pods",
            Some("p"),
            Some("status"),
        ),
        (
            "GET",
            "/api/v1/namespaces/ns",
            "get",
            "namespaces",
            Some("ns"),
            None,
        ),
    ] {
        let t = classify_target(m, u).unwrap();
        assert_eq!(t.operation, op);
        assert_eq!(t.resource.as_deref(), Some(resource));
        assert_eq!(t.name.as_deref(), name);
        assert_eq!(t.subresource.as_deref(), sub);
    }
    let t = classify_target(
        "POST",
        "/api/v1/namespaces/ns/pods/p/exec?command=sh&command=-c&command=echo%20hi",
    )
    .unwrap();
    assert_eq!(t.command, vec!["sh", "-c", "echo hi"]);
    for u in [
        "/apisnoop/v1/pods",
        "/healthz",
        "/api/v1/pods/x/exec/extra",
        "/api/v1/namespaces//pods",
        "/api/v1/pods/%2fsecrets",
    ] {
        assert!(classify_target("GET", u).is_none(), "{u}");
    }
}
#[test]
fn http2_recovers_long_header_continuations_and_connection_scoped_hpack() {
    let token = jwt(json!({"sub":"system:serviceaccount:ns:sa","padding":"b".repeat(2000)}));
    let auth = format!("Bearer {token}");
    let mut enc = Encoder::default();
    let block = hpack(
        &mut enc,
        &[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "api"),
            (":path", "/api/v1/pods"),
            ("authorization", &auth),
        ],
        true,
    );
    let mut input = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    input.extend(frame(4, 0, 0, &[]));
    input.extend(frame(1, 1, 1, &block[..100]));
    input.extend(frame(9, 4, 1, &block[100..]));
    let b2 = hpack(
        &mut enc,
        &[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "api"),
            (":path", "/api/v1/pods"),
            ("authorization", &auth),
        ],
        true,
    );
    input.extend(frame(1, 5, 3, &b2));
    let r = parse_http2_requests(&input, 0x2000);
    assert_eq!(r.len(), 2);
    assert_eq!(bearer_token(&r[0]), Some(token.as_str()));
    assert_eq!(bearer_token(&r[1]), Some(token.as_str()));
    assert_eq!(r[0].url, "https://api/api/v1/pods");
    assert!(r.iter().all(|r| r.response.is_none()));
    let unknown = parse_http2_requests(&frame(1, 5, 3, &b2), 0);
    assert!(unknown.iter().all(|r| bearer_token(r).is_none()));
    let incomplete = parse_http2_requests(&input[..input.len() - 1], 0);
    assert!(incomplete
        .iter()
        .any(|r| r.reasons.iter().any(|r| r == "capture_gap")));
}
#[test]
fn http2_rejects_missing_continuation_and_truncated_hpack_without_panicking() {
    for block in [
        vec![0xff],
        vec![0x00, 0x7f],
        vec![0x40, 0x03, b'a'],
        vec![0x20, 0xff],
        vec![0x82, 0x84, 0xbf],
    ] {
        let mut input = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        input.extend(frame(1, 5, 1, &block));
        let r = parse_http2_requests(&input, 0);
        assert!(r.iter().all(|r| bearer_token(r).is_none()));
    }
    let mut enc = Encoder::default();
    let block = hpack(
        &mut enc,
        &[
            (":method", "GET"),
            (":path", "/api/v1/pods"),
            ("authorization", "Bearer decoy"),
        ],
        false,
    );
    let mut input = frame(1, 0, 1, &block);
    input.extend(frame(1, 4, 3, &block));
    assert!(parse_http2_requests(&input, 0)
        .iter()
        .all(|r| bearer_token(r).is_none()));
}

#[test]
fn namespace_subresources_and_legacy_watch_have_correct_targets() {
    let t = classify_target("PUT", "/api/v1/namespaces/ns/finalize").unwrap();
    assert_eq!(t.resource.as_deref(), Some("namespaces"));
    assert_eq!(t.name.as_deref(), Some("ns"));
    assert_eq!(t.subresource.as_deref(), Some("finalize"));
    assert!(t.namespace.is_none());
    let t = classify_target("GET", "/api/v1/watch/namespaces/ns/pods").unwrap();
    assert_eq!(t.operation, "watch");
    assert_eq!(t.namespace.as_deref(), Some("ns"));
    assert_eq!(t.resource.as_deref(), Some("pods"));
    assert!(classify_target("GET", "/api/v1/namespaces/%2e%2e/pods").is_none());
}

#[test]
fn hpack_huffman_headers_and_size_reset_recover_without_assuming_prior_context() {
    let auth = format!("Bearer {}", "abcDEF012_-".repeat(200));
    let mut encoder = Encoder::default();
    let mut block = vec![];
    for (k, v) in [
        (":method", "GET"),
        (":path", "/api/v1/pods"),
        ("authorization", auth.as_str()),
    ] {
        encoder
            .encode(
                (k.as_bytes().to_vec(), v.as_bytes().to_vec(), 0x1 | 0x2),
                &mut block,
            )
            .unwrap();
    }
    let r = parse_http2_requests(&frame(1, 5, 1, &block), 0);
    assert_eq!(r.len(), 1);
    assert_eq!(bearer_token(&r[0]), Some(&auth[7..]));
    assert!(r[0].reasons.iter().any(|r| r == "request_boundary_unknown"));
    // The table is provably reset here, even if the connection preface was not captured.
    let mut encoder = Encoder::default();
    let mut reset = vec![0x20];
    let fields = [
        (":method", "GET"),
        (":path", "/api/v1/pods"),
        ("authorization", "Bearer reset"),
    ];
    reset.extend(hpack(&mut encoder, &fields, true));
    let mut bytes = frame(1, 5, 1, &reset);
    let second = hpack(&mut encoder, &fields, true);
    bytes.extend(frame(1, 5, 3, &second));
    // Reset to zero prevents inserting dynamic entries; the second block's indexes cannot be reconstructed.
    let result = parse_http2_requests(&bytes, 0);
    assert_eq!(bearer_token(&result[0]), Some("reset"));
    assert!(result.get(1).is_none_or(|r| bearer_token(r).is_none()));
}

#[test]
fn adversarial_chunk_sizes_and_incomplete_framing_never_panic_or_join_decoys() {
    let prefix = "POST /api/v1/pods HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
    // Make the declared end exactly usize::MAX, so even checking the next CRLF must be bounded.
    let cursor = prefix.len() + std::mem::size_of::<usize>() * 2 + 2;
    let input = format!("{prefix}{:016x}\r\nx", usize::MAX - cursor);
    let r = parse_http1_requests(input.as_bytes(), 0);
    assert_eq!(r.len(), 1);
    assert!(r[0].reasons.iter().any(|r| r == "body_incomplete"));
    let input=b"POST /api/v1/pods HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\nGET /api/v1/secrets HTTP/1.1\r\nAuthorization: Bearer decoy\r\n\r\n";
    assert_eq!(parse_http1_requests(input, 0).len(), 1);
}

#[test]
fn http2_preface_inside_data_is_not_a_new_connection() {
    let preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    let mut encoder = Encoder::default();
    let block = hpack(
        &mut encoder,
        &[(":method", "POST"), (":path", "/api/v1/pods")],
        false,
    );
    let mut bytes = preface.to_vec();
    bytes.extend(frame(1, 4, 1, &block));
    let mut fake = preface.to_vec();
    fake.extend(frame(
        1,
        5,
        1,
        &hpack(
            &mut Encoder::default(),
            &[
                (":method", "GET"),
                (":path", "/api/v1/secrets"),
                ("authorization", "Bearer decoy"),
            ],
            false,
        ),
    ));
    bytes.extend(frame(0, 1, 1, &fake));
    let r = parse_http2_requests(&bytes, 0);
    assert_eq!(r.len(), 1);
    assert!(r.iter().all(|r| bearer_token(r).is_none()));
}

#[test]
fn http2_carves_complete_literal_headers_at_heap_offsets_without_borrowing_context() {
    let fields = [
        (":method", "GET"),
        (":path", "/api/v1/pods"),
        ("authorization", "Bearer heap_token"),
    ];
    let block = hpack(&mut Encoder::default(), &fields, false);
    let wire = frame(1, 5, 1, &block);
    let mut heap = vec![0; 64];
    heap.extend(&wire);
    heap.extend([0; 33]);
    heap.extend(&wire);
    let result = parse_http2_requests(&heap, 0x7000);
    assert_eq!(result.len(), 2);
    assert_eq!(result[0].request_address, Some(0x7040));
    assert_eq!(
        result[1].request_address,
        Some(0x7040 + wire.len() as u64 + 33)
    );
    assert!(result.iter().all(|r| bearer_token(r) == Some("heap_token")
        && r.response.is_none()
        && r.source == "raw_http2"
        && r.reasons.iter().any(|r| r == "request_boundary_unknown")));
    let mut encoder = Encoder::default();
    let _ = hpack(&mut encoder, &fields, true);
    let dependent = hpack(&mut encoder, &fields, true);
    let mut unknown = vec![0; 64];
    unknown.extend(frame(1, 5, 3, &dependent));
    assert!(parse_http2_requests(&unknown, 0)
        .iter()
        .all(|r| bearer_token(r).is_none()));
    let mut truncated = vec![0; 64];
    truncated.extend(&wire[..wire.len() - 1]);
    assert!(parse_http2_requests(&truncated, 0).is_empty());
}

#[test]
fn http2_carving_skips_existing_data_payloads_even_without_a_preface() {
    let real = hpack(
        &mut Encoder::default(),
        &[(":method", "POST"), (":path", "/api/v1/pods")],
        false,
    );
    let fake = hpack(
        &mut Encoder::default(),
        &[
            (":method", "GET"),
            (":path", "/api/v1/secrets"),
            ("authorization", "Bearer decoy"),
        ],
        false,
    );
    let mut heap = vec![0; 64];
    heap.extend(frame(1, 4, 1, &real));
    heap.extend(frame(0, 1, 1, &frame(1, 5, 3, &fake)));
    let result = parse_http2_requests(&heap, 0);
    assert_eq!(result.len(), 1);
    assert_eq!(result[0].method, "POST");
    assert!(bearer_token(&result[0]).is_none());
}

fn assert_standalone_data_payload_is_not_carved(padding: usize) {
    let fields = [
        (":method", "GET"),
        (":path", "/api/v1/secrets"),
        ("authorization", "Bearer decoy"),
    ];
    let fake = frame(1, 5, 3, &hpack(&mut Encoder::default(), &fields, false));
    for with_preface in [false, true] {
        let mut payload = if with_preface {
            b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec()
        } else {
            vec![]
        };
        payload.extend(&fake);
        let mut bytes = vec![0; padding];
        bytes.extend(frame(0, 1, 1, &payload));
        assert!(
            parse_http2_requests(&bytes, 0).is_empty(),
            "padding={padding}, preface={with_preface}"
        );
        let real = frame(
            1,
            5,
            5,
            &hpack(
                &mut Encoder::default(),
                &[
                    (":method", "GET"),
                    (":path", "/api/v1/pods"),
                    ("authorization", "Bearer real"),
                ],
                false,
            ),
        );
        bytes.extend(&real);
        let result = parse_http2_requests(&bytes, 0);
        assert_eq!(result.len(), 1);
        assert_eq!(bearer_token(&result[0]), Some("real"));
    }
}
#[test]
fn standalone_data_at_buffer_start_does_not_yield_embedded_requests() {
    assert_standalone_data_payload_is_not_carved(0);
}
#[test]
fn standalone_data_at_heap_offset_does_not_yield_embedded_requests() {
    assert_standalone_data_payload_is_not_carved(64);
}
