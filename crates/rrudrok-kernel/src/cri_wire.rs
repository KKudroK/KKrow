//! Bounded pure-Rust HTTP/2, HPACK (RFC 7541), and gRPC/Protobuf CRI wire decoder
//! for kernel `sk_buff` socket queue payloads.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::sync::OnceLock;

const HTTP2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const MAX_FRAME_LEN: usize = 262_144;
const MAX_DYNAMIC_ENTRIES: usize = 128;

/// Decoded CRI gRPC message recovered from a kernel socket queue buffer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CriWireMessage {
    pub stream_id: u32,
    pub direction_hint: String,
    pub service: Option<String>,
    pub method: Option<String>,
    pub method_basis: String,
    pub http2_path: Option<String>,
    pub user_agent: Option<String>,
    pub content_type: Option<String>,
    pub grpc_status: Option<String>,
    pub grpc_compressed: bool,
    pub decode_status: String,
    pub container_id: Option<String>,
    pub pod_sandbox_id: Option<String>,
    pub pod_uid: Option<String>,
    pub pod_name: Option<String>,
    pub pod_namespace: Option<String>,
    pub container_name: Option<String>,
    pub image: Option<String>,
    pub cmd: Vec<String>,
    pub timeout_sec: Option<i64>,
    pub stdout_len: Option<usize>,
    pub stdout_preview: Option<String>,
    pub stderr_len: Option<usize>,
    pub stderr_preview: Option<String>,
    pub exit_code: Option<i32>,
    pub exit_code_wire_present: bool,
    pub exec_url: Option<String>,
    pub present_fields: Vec<u32>,
}

impl Default for CriWireMessage {
    fn default() -> Self {
        Self {
            stream_id: 0,
            direction_hint: "unknown".to_string(),
            service: None,
            method: None,
            method_basis: "unknown".to_string(),
            http2_path: None,
            user_agent: None,
            content_type: None,
            grpc_status: None,
            grpc_compressed: false,
            decode_status: "decoded".to_string(),
            container_id: None,
            pod_sandbox_id: None,
            pod_uid: None,
            pod_name: None,
            pod_namespace: None,
            container_name: None,
            image: None,
            cmd: Vec::new(),
            timeout_sec: None,
            stdout_len: None,
            stdout_preview: None,
            stderr_len: None,
            stderr_preview: None,
            exit_code: None,
            exit_code_wire_present: false,
            exec_url: None,
            present_fields: Vec::new(),
        }
    }
}

/// Returns `true` when `unix_path` matches a known Kubernetes CRI socket path.
pub fn is_cri_socket_path(unix_path: Option<&str>) -> bool {
    let Some(p) = unix_path else {
        return false;
    };
    let lower = p.to_ascii_lowercase();
    lower.contains("containerd.sock")
        || lower.contains("crio.sock")
        || lower.contains("cri-dockerd.sock")
        || lower.contains("dockershim.sock")
        || lower.contains("runtime.sock")
}

/// Decode HTTP/2 + HPACK + gRPC Protobuf CRI messages from a kernel `sk_buff` slice.
pub fn decode_cri_wire_messages(data: &[u8], unix_path: Option<&str>) -> Vec<CriWireMessage> {
    if data.is_empty() {
        return Vec::new();
    }

    if let Some(msgs) = decode_http2_stream(data) {
        if !msgs.is_empty() {
            return msgs;
        }
    }

    // Also probe if a sub-slice starts at the HTTP/2 preface.
    if let Some(pos) = find_subslice(data, HTTP2_PREFACE) {
        if let Some(msgs) = decode_http2_stream(&data[pos..]) {
            if !msgs.is_empty() {
                return msgs;
            }
        }
    }

    // Fallback for standalone gRPC length-prefixed frames without headers in this queue.
    if is_cri_socket_path(unix_path) {
        return decode_standalone_grpc_frames(data);
    }

    Vec::new()
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Generic decoded plaintext HTTP/2 stream (used e.g. for decrypted ALPN `h2` TLS records).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Http2PlainStream {
    pub stream_id: u32,
    pub method: Option<String>,
    pub path: Option<String>,
    pub authority: Option<String>,
    pub status: Option<String>,
    pub headers: Vec<(String, String)>,
    pub data: Vec<u8>,
}

/// Decodes plaintext HTTP/2 + HPACK streams from a decrypted buffer or socket slice.
pub fn decode_http2_plain_streams(raw: &[u8]) -> Vec<Http2PlainStream> {
    if raw.is_empty() {
        return Vec::new();
    }
    parse_http2_raw_streams(raw)
        .or_else(|| {
            find_subslice(raw, HTTP2_PREFACE).and_then(|pos| parse_http2_raw_streams(&raw[pos..]))
        })
        .unwrap_or_default()
}

fn decode_http2_stream(raw: &[u8]) -> Option<Vec<CriWireMessage>> {
    let streams = parse_http2_raw_streams(raw)?;
    let mut out = Vec::new();
    for st in streams {
        let mut base = CriWireMessage {
            stream_id: st.stream_id,
            ..Default::default()
        };
        apply_headers(&mut base, &st.headers);

        let is_cri_header = base.http2_path.as_deref().is_some_and(|p| {
            p.contains("runtime.v1.") || p.contains("RuntimeService") || p.contains("ImageService")
        }) || base
            .content_type
            .as_deref()
            .is_some_and(|c| c.starts_with("application/grpc"));

        if !st.headers.is_empty() && !is_cri_header && st.data.is_empty() {
            continue;
        }

        if st.data.is_empty() {
            if is_cri_header {
                base.decode_status = "headers_only".to_string();
                out.push(base);
            }
            continue;
        }

        let grpc_msgs = decode_grpc_frames_with_context(&st.data, &base);
        if grpc_msgs.is_empty() && is_cri_header {
            base.decode_status = "headers_only".to_string();
            out.push(base);
        } else {
            out.extend(grpc_msgs);
        }
    }

    Some(out)
}

fn parse_http2_raw_streams(raw: &[u8]) -> Option<Vec<Http2PlainStream>> {
    let mut cur = if raw.starts_with(HTTP2_PREFACE) {
        HTTP2_PREFACE.len()
    } else {
        0
    };

    let mut headers_by_stream: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
    let mut data_by_stream: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
    let mut stream_order: Vec<u32> = Vec::new();
    let mut frame_count = 0usize;
    let mut saw_relevant_frame = false;

    while cur + 9 <= raw.len() && frame_count < 128 {
        let len =
            ((raw[cur] as usize) << 16) | ((raw[cur + 1] as usize) << 8) | (raw[cur + 2] as usize);
        let ftype = raw[cur + 3];
        let flags = raw[cur + 4];
        let sid = u32::from_be_bytes([
            raw[cur + 5] & 0x7f,
            raw[cur + 6],
            raw[cur + 7],
            raw[cur + 8],
        ]);
        if len > MAX_FRAME_LEN || cur + 9 + len > raw.len() {
            break;
        }
        // Validate standard HTTP/2 frame type domain (DATA=0..CONTINUATION=9) and basic structural constraints.
        if ftype > 9 {
            return None;
        }
        if ftype == 4 && (len % 6 != 0 && (flags & 0x01) == 0) {
            return None;
        }
        if ftype == 8 && len != 4 {
            return None;
        }

        let payload = &raw[cur + 9..cur + 9 + len];
        cur += 9 + len;
        frame_count += 1;

        match ftype {
            // DATA (0x0)
            0 if sid > 0 => {
                saw_relevant_frame = true;
                if let Some(stripped) = strip_padded(payload, flags) {
                    if !headers_by_stream.contains_key(&sid) && !data_by_stream.contains_key(&sid) {
                        stream_order.push(sid);
                    }
                    let buf = data_by_stream.entry(sid).or_default();
                    let remain = MAX_FRAME_LEN.saturating_sub(buf.len());
                    if remain > 0 {
                        buf.extend_from_slice(&stripped[..stripped.len().min(remain)]);
                    }
                }
            }
            // HEADERS (0x1)
            1 if sid > 0 => {
                saw_relevant_frame = true;
                if let Some(frag) = strip_headers_padding_priority(payload, flags) {
                    if !headers_by_stream.contains_key(&sid) && !data_by_stream.contains_key(&sid) {
                        stream_order.push(sid);
                    }
                    let buf = headers_by_stream.entry(sid).or_default();
                    let remain = MAX_FRAME_LEN.saturating_sub(buf.len());
                    if remain > 0 {
                        buf.extend_from_slice(&frag[..frag.len().min(remain)]);
                    }
                }
            }
            // CONTINUATION (0x9)
            9 if sid > 0 => {
                if let Some(buf) = headers_by_stream.get_mut(&sid) {
                    let remain = MAX_FRAME_LEN.saturating_sub(buf.len());
                    if remain > 0 {
                        buf.extend_from_slice(&payload[..payload.len().min(remain)]);
                    }
                }
            }
            _ => {}
        }
    }

    if !saw_relevant_frame || stream_order.is_empty() {
        return None;
    }

    let mut hpack = HpackDecoder::new();
    let mut out = Vec::with_capacity(stream_order.len());
    for sid in stream_order {
        let headers = headers_by_stream
            .get(&sid)
            .map(|b| hpack.decode_block(b))
            .unwrap_or_default();
        let data = data_by_stream.remove(&sid).unwrap_or_default();
        let mut s = Http2PlainStream {
            stream_id: sid,
            data,
            ..Default::default()
        };
        for (k, v) in &headers {
            match k.as_str() {
                ":method" => s.method = Some(v.clone()),
                ":path" => s.path = Some(v.clone()),
                ":authority" => s.authority = Some(v.clone()),
                ":status" => s.status = Some(v.clone()),
                _ => {}
            }
        }
        s.headers = headers;
        out.push(s);
    }

    Some(out)
}

fn decode_standalone_grpc_frames(data: &[u8]) -> Vec<CriWireMessage> {
    let base = CriWireMessage::default();
    decode_grpc_frames_with_context(data, &base)
        .into_iter()
        .filter(|m| {
            m.grpc_compressed
                || m.method.is_some()
                || m.container_id.is_some()
                || m.pod_uid.is_some()
                || !m.cmd.is_empty()
        })
        .collect()
}

fn strip_padded(payload: &[u8], flags: u8) -> Option<&[u8]> {
    if (flags & 0x08) == 0 {
        return Some(payload);
    }
    let pad = *payload.first()? as usize;
    if 1 + pad > payload.len() {
        return None;
    }
    Some(&payload[1..payload.len() - pad])
}

fn strip_headers_padding_priority(payload: &[u8], flags: u8) -> Option<&[u8]> {
    let mut start = 0usize;
    let mut end = payload.len();
    if (flags & 0x08) != 0 {
        let pad = *payload.first()? as usize;
        start += 1;
        end = end.checked_sub(pad)?;
    }
    if (flags & 0x20) != 0 {
        start += 5;
    }
    if start > end || end > payload.len() {
        return None;
    }
    Some(&payload[start..end])
}

fn apply_headers(msg: &mut CriWireMessage, headers: &[(String, String)]) {
    for (k, v) in headers {
        match k.as_str() {
            ":method" => {
                if v.eq_ignore_ascii_case("POST") {
                    msg.direction_hint = "request".to_string();
                }
            }
            ":status" => {
                msg.direction_hint = "response".to_string();
            }
            ":path" => {
                msg.http2_path = Some(v.clone());
                let trimmed = v.trim_start_matches('/');
                if let Some((svc, meth)) = trimmed.split_once('/') {
                    msg.service = Some(svc.to_string());
                    msg.method = Some(meth.to_string());
                    msg.method_basis = "hpack_path".to_string();
                }
            }
            "content-type" => msg.content_type = Some(v.clone()),
            "user-agent" => msg.user_agent = Some(v.clone()),
            "grpc-status" => msg.grpc_status = Some(v.clone()),
            _ => {}
        }
    }
}

fn decode_grpc_frames_with_context(data: &[u8], base: &CriWireMessage) -> Vec<CriWireMessage> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 5 <= data.len() && out.len() < 32 {
        let compressed = data[pos];
        let msg_len =
            u32::from_be_bytes([data[pos + 1], data[pos + 2], data[pos + 3], data[pos + 4]])
                as usize;
        if compressed > 1 || msg_len > MAX_FRAME_LEN || pos + 5 + msg_len > data.len() {
            break;
        }
        pos += 5;
        let msg_bytes = &data[pos..pos + msg_len];
        pos += msg_len;

        let mut msg = base.clone();
        if compressed == 1 {
            msg.grpc_compressed = true;
            msg.decode_status = "compressed_unsupported".to_string();
            out.push(msg);
            continue;
        }

        if let Some(fields) = parse_protobuf_fields(msg_bytes) {
            msg.present_fields = fields.iter().map(|f| f.field_num).collect();
            msg.present_fields.sort_unstable();
            msg.present_fields.dedup();
            populate_protobuf_message(&mut msg, &fields);
            out.push(msg);
        } else {
            msg.decode_status = "partial".to_string();
            out.push(msg);
        }
    }
    out
}

fn populate_protobuf_message(msg: &mut CriWireMessage, fields: &[ProtoField<'_>]) {
    let known_method = msg.method.clone();
    match (known_method.as_deref(), msg.direction_hint.as_str()) {
        (Some("ExecSync"), "response") => decode_exec_sync_response(msg, fields),
        (Some("ExecSync"), "request") => decode_exec_sync_request(msg, fields),
        (Some("ExecSync"), _) => {
            if looks_like_exec_sync_request(fields) {
                msg.direction_hint = "request".to_string();
                decode_exec_sync_request(msg, fields);
            } else {
                msg.direction_hint = "response".to_string();
                decode_exec_sync_response(msg, fields);
            }
        }
        (Some("Exec"), "request" | "unknown") => {
            msg.direction_hint = "request".to_string();
            decode_exec_sync_request(msg, fields);
        }
        (Some("Exec"), "response") => {
            msg.exec_url = find_string(fields, 1);
        }
        (Some("RunPodSandbox"), "request" | "unknown") => {
            msg.direction_hint = "request".to_string();
            decode_run_pod_sandbox_request(msg, fields);
        }
        (Some("CreateContainer"), "request" | "unknown") => {
            msg.direction_hint = "request".to_string();
            decode_create_container_request(msg, fields);
        }
        (
            Some("StopContainer") | Some("RemoveContainer") | Some("StartContainer"),
            "request" | "unknown",
        ) => {
            msg.direction_hint = "request".to_string();
            msg.container_id = find_string(fields, 1);
        }
        _ => infer_cri_protobuf_shape(msg, fields),
    }
}

fn looks_like_hex_id(s: &str) -> bool {
    (12..=64).contains(&s.len()) && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn looks_like_exec_sync_request(fields: &[ProtoField<'_>]) -> bool {
    let Some(cid) = find_string(fields, 1) else {
        return false;
    };
    if !looks_like_hex_id(&cid) {
        return false;
    }
    let cmds = find_strings(fields, 2);
    !cmds.is_empty()
        && cmds
            .iter()
            .all(|c| !c.is_empty() && !c.chars().any(char::is_control))
}

fn decode_exec_sync_request(msg: &mut CriWireMessage, fields: &[ProtoField<'_>]) {
    msg.container_id = find_string(fields, 1);
    msg.cmd = find_strings(fields, 2);
    msg.timeout_sec = find_varint(fields, 3).map(|v| v as i64);
}

fn decode_exec_sync_response(msg: &mut CriWireMessage, fields: &[ProtoField<'_>]) {
    if let Some(b) = find_bytes(fields, 1) {
        msg.stdout_len = Some(b.len());
        msg.stdout_preview = bytes_preview(b, 256);
    }
    if let Some(b) = find_bytes(fields, 2) {
        msg.stderr_len = Some(b.len());
        msg.stderr_preview = bytes_preview(b, 256);
    }
    if let Some(code) = find_varint(fields, 3) {
        msg.exit_code = Some(code as i32);
        msg.exit_code_wire_present = true;
    } else {
        msg.exit_code = None;
        msg.exit_code_wire_present = false;
    }
}

fn decode_run_pod_sandbox_request(msg: &mut CriWireMessage, fields: &[ProtoField<'_>]) {
    if let Some(cfg_bytes) = find_bytes(fields, 1) {
        if let Some(cfg_fields) = parse_protobuf_fields(cfg_bytes) {
            if let Some(meta_bytes) = find_bytes(&cfg_fields, 1) {
                if let Some(meta_fields) = parse_protobuf_fields(meta_bytes) {
                    msg.pod_name = find_string(&meta_fields, 1);
                    msg.pod_uid = find_string(&meta_fields, 2);
                    msg.pod_namespace = find_string(&meta_fields, 3);
                }
            }
        }
    }
}

fn decode_create_container_request(msg: &mut CriWireMessage, fields: &[ProtoField<'_>]) {
    msg.pod_sandbox_id = find_string(fields, 1);
    if let Some(cfg_bytes) = find_bytes(fields, 2) {
        if let Some(cfg_fields) = parse_protobuf_fields(cfg_bytes) {
            if let Some(meta_bytes) = find_bytes(&cfg_fields, 1) {
                if let Some(meta_fields) = parse_protobuf_fields(meta_bytes) {
                    msg.container_name = find_string(&meta_fields, 1);
                }
            }
            if let Some(img_bytes) = find_bytes(&cfg_fields, 2) {
                if let Some(img_fields) = parse_protobuf_fields(img_bytes) {
                    msg.image = find_string(&img_fields, 1);
                }
            }
            let mut full_cmd = find_strings(&cfg_fields, 3);
            full_cmd.extend(find_strings(&cfg_fields, 4));
            msg.cmd = full_cmd;
        }
    }
}

fn looks_like_exec_sync_response(fields: &[ProtoField<'_>]) -> bool {
    if fields.is_empty() {
        return false;
    }
    let valid_wire = fields.iter().all(|f| match f.field_num {
        1 | 2 => f.bytes.is_some(),
        3 => f.varint.is_some(),
        _ => false,
    });
    if !valid_wire {
        return false;
    }
    if fields.len() == 1 && fields[0].field_num == 1 {
        if let Some(b) = fields[0].bytes {
            if let Ok(s) = std::str::from_utf8(b) {
                if looks_like_hex_id(s) {
                    return false;
                }
            }
        }
    }
    true
}

fn infer_cri_protobuf_shape(msg: &mut CriWireMessage, fields: &[ProtoField<'_>]) {
    if looks_like_exec_sync_request(fields) {
        msg.service
            .get_or_insert_with(|| "runtime.v1.RuntimeService".to_string());
        msg.method = Some("ExecSync".to_string());
        msg.method_basis = "protobuf_shape".to_string();
        msg.direction_hint = "request".to_string();
        decode_exec_sync_request(msg, fields);
        return;
    }
    if msg.direction_hint == "response" && looks_like_exec_sync_response(fields) {
        msg.service
            .get_or_insert_with(|| "runtime.v1.RuntimeService".to_string());
        msg.method = Some("ExecSync".to_string());
        msg.method_basis = "protobuf_shape".to_string();
        decode_exec_sync_response(msg, fields);
        return;
    }
    if let Some(cfg_bytes) = find_bytes(fields, 1) {
        if let Some(cfg_fields) = parse_protobuf_fields(cfg_bytes) {
            if let Some(meta_bytes) = find_bytes(&cfg_fields, 1) {
                if let Some(meta_fields) = parse_protobuf_fields(meta_bytes) {
                    if find_string(&meta_fields, 2)
                        .is_some_and(|u| u.len() == 36 && u.contains('-'))
                    {
                        msg.service
                            .get_or_insert_with(|| "runtime.v1.RuntimeService".to_string());
                        msg.method = Some("RunPodSandbox".to_string());
                        msg.method_basis = "protobuf_shape".to_string();
                        msg.direction_hint = "request".to_string();
                        decode_run_pod_sandbox_request(msg, fields);
                    }
                }
            }
        }
    }
}

fn bytes_preview(b: &[u8], max_chars: usize) -> Option<String> {
    if b.is_empty() {
        return None;
    }
    let s: String = String::from_utf8_lossy(b)
        .chars()
        .take(max_chars)
        .map(|ch| {
            if ch == '\n' || ch == '\r' || ch == '\t' {
                ' '
            } else if ch.is_control() {
                '.'
            } else {
                ch
            }
        })
        .collect();
    Some(s)
}

#[derive(Debug, Clone)]
struct ProtoField<'a> {
    field_num: u32,
    varint: Option<u64>,
    bytes: Option<&'a [u8]>,
}

fn parse_protobuf_fields(mut data: &[u8]) -> Option<Vec<ProtoField<'_>>> {
    let mut out = Vec::new();
    while !data.is_empty() && out.len() < 128 {
        let (tag, adv) = read_varint(data)?;
        data = &data[adv..];
        let wire_type = (tag & 0x7) as u8;
        let field_num = u32::try_from(tag >> 3).ok().filter(|&n| n > 0)?;
        match wire_type {
            0 => {
                let (val, vadv) = read_varint(data)?;
                data = &data[vadv..];
                out.push(ProtoField {
                    field_num,
                    varint: Some(val),
                    bytes: None,
                });
            }
            1 => {
                if data.len() < 8 {
                    return None;
                }
                data = &data[8..];
                out.push(ProtoField {
                    field_num,
                    varint: None,
                    bytes: None,
                });
            }
            2 => {
                let (len, ladv) = read_varint(data)?;
                data = &data[ladv..];
                let len = usize::try_from(len).ok()?;
                if len > data.len() {
                    return None;
                }
                let slice = &data[..len];
                data = &data[len..];
                out.push(ProtoField {
                    field_num,
                    varint: None,
                    bytes: Some(slice),
                });
            }
            5 => {
                if data.len() < 4 {
                    return None;
                }
                data = &data[4..];
                out.push(ProtoField {
                    field_num,
                    varint: None,
                    bytes: None,
                });
            }
            _ => return None,
        }
    }
    Some(out)
}

fn read_varint(data: &[u8]) -> Option<(u64, usize)> {
    let mut val = 0u64;
    for (idx, &b) in data.iter().take(10).enumerate() {
        val |= ((b & 0x7f) as u64) << (idx * 7);
        if (b & 0x80) == 0 {
            return Some((val, idx + 1));
        }
    }
    None
}

fn find_bytes<'a>(fields: &[ProtoField<'a>], num: u32) -> Option<&'a [u8]> {
    fields.iter().find(|f| f.field_num == num)?.bytes
}

fn find_string(fields: &[ProtoField<'_>], num: u32) -> Option<String> {
    let b = find_bytes(fields, num)?;
    let s = std::str::from_utf8(b).ok()?;
    Some(s.to_string())
}

fn find_strings(fields: &[ProtoField<'_>], num: u32) -> Vec<String> {
    fields
        .iter()
        .filter(|f| f.field_num == num)
        .filter_map(|f| {
            f.bytes
                .and_then(|b| std::str::from_utf8(b).ok())
                .map(str::to_string)
        })
        .collect()
}

fn find_varint(fields: &[ProtoField<'_>], num: u32) -> Option<u64> {
    fields.iter().find(|f| f.field_num == num)?.varint
}

struct HpackDecoder {
    dynamic: VecDeque<(String, String)>,
}

impl HpackDecoder {
    fn new() -> Self {
        Self {
            dynamic: VecDeque::with_capacity(MAX_DYNAMIC_ENTRIES),
        }
    }

    fn get(&self, idx: usize) -> Option<(String, String)> {
        if idx == 0 {
            return None;
        }
        if idx <= STATIC_TABLE.len() {
            let (k, v) = STATIC_TABLE[idx - 1];
            return Some((k.to_string(), v.to_string()));
        }
        self.dynamic.get(idx - STATIC_TABLE.len() - 1).cloned()
    }

    fn push_dynamic(&mut self, name: String, value: String) {
        if self.dynamic.len() >= MAX_DYNAMIC_ENTRIES {
            self.dynamic.pop_back();
        }
        self.dynamic.push_front((name, value));
    }

    fn decode_block(&mut self, mut buf: &[u8]) -> Vec<(String, String)> {
        let mut out = Vec::new();
        while !buf.is_empty() && out.len() < 128 {
            let b = buf[0];
            if (b & 0x80) != 0 {
                let Some((idx, adv)) = decode_prefixed_int(buf, 7) else {
                    break;
                };
                buf = &buf[adv..];
                if let Some((k, v)) = self.get(idx) {
                    out.push((k, v));
                }
            } else if (b & 0xc0) == 0x40 {
                let Some((name, val, adv)) = self.read_name_value(buf, 6) else {
                    break;
                };
                buf = &buf[adv..];
                self.push_dynamic(name.clone(), val.clone());
                out.push((name, val));
            } else if (b & 0xe0) == 0x20 {
                let Some((new_size, adv)) = decode_prefixed_int(buf, 5) else {
                    break;
                };
                buf = &buf[adv..];
                if new_size == 0 {
                    self.dynamic.clear();
                }
            } else {
                let Some((name, val, adv)) = self.read_name_value(buf, 4) else {
                    break;
                };
                buf = &buf[adv..];
                out.push((name, val));
            }
        }
        out
    }

    fn read_name_value(&self, buf: &[u8], prefix_bits: u8) -> Option<(String, String, usize)> {
        let (idx, mut pos) = decode_prefixed_int(buf, prefix_bits)?;
        let name = if idx == 0 {
            let (n, adv) = decode_hpack_string(&buf[pos..])?;
            pos += adv;
            n
        } else {
            self.get(idx)?.0
        };
        let (val, adv) = decode_hpack_string(&buf[pos..])?;
        pos += adv;
        Some((name, val, pos))
    }
}

fn decode_prefixed_int(buf: &[u8], prefix_bits: u8) -> Option<(usize, usize)> {
    let mask = ((1u16 << prefix_bits) - 1) as usize;
    let first = *buf.first()? as usize & mask;
    if first < mask {
        return Some((first, 1));
    }
    let mut val = first;
    let mut m = 0usize;
    for (i, &b) in buf[1..].iter().take(4).enumerate() {
        val += ((b & 0x7f) as usize) << m;
        m += 7;
        if (b & 0x80) == 0 {
            return Some((val, i + 2));
        }
    }
    None
}

fn decode_hpack_string(buf: &[u8]) -> Option<(String, usize)> {
    let first = *buf.first()?;
    let huffman = (first & 0x80) != 0;
    let (len, hdr) = decode_prefixed_int(buf, 7)?;
    if hdr + len > buf.len() || len > MAX_FRAME_LEN {
        return None;
    }
    let slice = &buf[hdr..hdr + len];
    let text = if huffman {
        decode_huffman(slice)?
    } else {
        String::from_utf8_lossy(slice).into_owned()
    };
    Some((text, hdr + len))
}

#[derive(Clone, Default)]
struct HuffNode {
    sym: Option<u16>,
    left: Option<usize>,
    right: Option<usize>,
}

fn huffman_trie() -> &'static Vec<HuffNode> {
    static TRIE: OnceLock<Vec<HuffNode>> = OnceLock::new();
    TRIE.get_or_init(|| {
        let mut entries: Vec<(u8, u16)> = HUFFMAN_BITS
            .iter()
            .enumerate()
            .map(|(sym, &bits)| (bits, sym as u16))
            .collect();
        entries.sort_unstable();
        let mut nodes = vec![HuffNode::default()];
        let mut code = 0u32;
        let mut prev_len = 0u8;
        for (bit_len, sym) in entries {
            code <<= bit_len - prev_len;
            let mut cur = 0usize;
            for shift in (0..bit_len).rev() {
                let bit = (code >> shift) & 1;
                let next = if bit == 0 {
                    nodes[cur].left
                } else {
                    nodes[cur].right
                };
                cur = if let Some(idx) = next {
                    idx
                } else {
                    let idx = nodes.len();
                    nodes.push(HuffNode::default());
                    if bit == 0 {
                        nodes[cur].left = Some(idx);
                    } else {
                        nodes[cur].right = Some(idx);
                    }
                    idx
                };
            }
            nodes[cur].sym = Some(sym);
            code += 1;
            prev_len = bit_len;
        }
        nodes
    })
}

fn decode_huffman(input: &[u8]) -> Option<String> {
    let trie = huffman_trie();
    let mut out = Vec::with_capacity(input.len() * 2);
    let mut node = 0usize;
    let mut cur_bits = 0u8;
    let mut all_ones = true;

    for &byte in input {
        for shift in (0..8).rev() {
            let bit = (byte >> shift) & 1;
            if bit == 0 {
                all_ones = false;
            }
            cur_bits += 1;
            node = if bit == 0 {
                trie[node].left?
            } else {
                trie[node].right?
            };
            if let Some(sym) = trie[node].sym {
                if sym == 256 {
                    return None;
                }
                out.push(sym as u8);
                node = 0;
                cur_bits = 0;
                all_ones = true;
            }
        }
    }
    // RFC 7541 Section 5.2: trailing padding > 7 bits or non-EOS-prefix padding is invalid.
    if node != 0 && (cur_bits > 7 || !all_ones) {
        return None;
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

const STATIC_TABLE: &[(&str, &str)] = &[
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

// Canonical RFC 7541 Appendix B bit lengths for symbols 0..=256 (EOS = index 256).
const HUFFMAN_BITS: [u8; 257] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26, 30,
];

#[cfg(test)]
mod tests {
    use super::*;

    fn push_h2_frame(out: &mut Vec<u8>, ftype: u8, flags: u8, sid: u32, payload: &[u8]) {
        let l = payload.len();
        out.push(((l >> 16) & 0xff) as u8);
        out.push(((l >> 8) & 0xff) as u8);
        out.push((l & 0xff) as u8);
        out.push(ftype);
        out.push(flags);
        out.extend_from_slice(&(sid & 0x7fff_ffff).to_be_bytes());
        out.extend_from_slice(payload);
    }

    fn pb_bytes(field: u32, val: &[u8]) -> Vec<u8> {
        let mut out = vec![((field << 3) | 2) as u8];
        let mut v = val.len();
        while v >= 0x80 {
            out.push(((v as u8) & 0x7f) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
        out.extend_from_slice(val);
        out
    }

    fn pb_varint(field: u32, mut v: u64) -> Vec<u8> {
        let mut out = vec![(field << 3) as u8];
        while v >= 0x80 {
            out.push(((v as u8) & 0x7f) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
        out
    }

    fn grpc_frame(compressed: u8, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + body.len());
        out.push(compressed);
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn hpack_huffman_matches_rfc7541_vectors() {
        let pairs = [
            ("www.example.com", "f1e3c2e5f23a6ba0ab90f4ff"),
            ("no-cache", "a8eb10649cbf"),
            ("custom-key", "25a849e95ba97d7f"),
            ("custom-value", "25a849e95bb8e8b4bf"),
            (
                "Mon, 21 Oct 2013 20:13:21 GMT",
                "d07abe941054d444a8200595040b8166e082a62d1bff",
            ),
            (
                "https://www.example.com",
                "9d29ad171863c78f0b97c8e9ae82ae43d3",
            ),
        ];
        for (expected, h) in pairs {
            let bytes = hex::decode(h).unwrap();
            assert_eq!(decode_huffman(&bytes).as_deref(), Some(expected));
        }
    }

    #[test]
    fn decodes_http2_hpack_exec_sync_request_and_response_wire_presence() {
        let mut hpack = Vec::new();
        // :method: POST (static idx 3)
        hpack.push(0x83);
        // literal header without indexing, name idx 4 (:path), plain string "/runtime.v1.RuntimeService/ExecSync"
        hpack.push(0x04);
        let path = b"/runtime.v1.RuntimeService/ExecSync";
        hpack.push(path.len() as u8);
        hpack.extend_from_slice(path);
        // literal with incremental indexing, name idx 31 (content-type), "application/grpc"
        hpack.push(0x40 | 31);
        let ct = b"application/grpc";
        hpack.push(ct.len() as u8);
        hpack.extend_from_slice(ct);

        let mut pb = Vec::new();
        pb.extend(pb_bytes(1, b"abcdef0123456789"));
        pb.extend(pb_bytes(2, b"/bin/sh"));
        pb.extend(pb_bytes(2, b"-c"));
        pb.extend(pb_bytes(2, b"id"));
        pb.extend(pb_varint(3, 5));

        let mut wire = HTTP2_PREFACE.to_vec();
        push_h2_frame(&mut wire, 4, 0, 0, &[]); // SETTINGS
        push_h2_frame(&mut wire, 1, 0x04, 1, &hpack); // HEADERS
        push_h2_frame(&mut wire, 0, 0x01, 1, &grpc_frame(0, &pb)); // DATA

        let msgs = decode_cri_wire_messages(&wire, Some("/run/containerd/containerd.sock"));
        assert_eq!(msgs.len(), 1);
        let m = &msgs[0];
        assert_eq!(m.stream_id, 1);
        assert_eq!(m.direction_hint, "request");
        assert_eq!(m.method.as_deref(), Some("ExecSync"));
        assert_eq!(m.method_basis, "hpack_path");
        assert_eq!(m.container_id.as_deref(), Some("abcdef0123456789"));
        assert_eq!(m.cmd, vec!["/bin/sh", "-c", "id"]);
        assert_eq!(m.timeout_sec, Some(5));

        // Response WITHOUT field 3 on wire vs WITH field 3 = 0 on wire
        let resp_hdr = [0x88u8]; // :status: 200
        let pb_omitted = pb_bytes(1, b"uid=0(root)\n");
        let mut pb_zero = pb_bytes(1, b"uid=0(root)\n");
        pb_zero.extend(pb_varint(3, 0));

        let mut w_omitted = Vec::new();
        push_h2_frame(&mut w_omitted, 1, 0x04, 3, &resp_hdr);
        push_h2_frame(&mut w_omitted, 0, 0x01, 3, &grpc_frame(0, &pb_omitted));
        let m_omit = decode_cri_wire_messages(&w_omitted, Some("/run/containerd/containerd.sock"));
        assert_eq!(m_omit[0].exit_code, None);
        assert!(!m_omit[0].exit_code_wire_present);
        assert_eq!(m_omit[0].stdout_preview.as_deref(), Some("uid=0(root) "));

        let mut w_zero = Vec::new();
        push_h2_frame(&mut w_zero, 1, 0x04, 5, &resp_hdr);
        push_h2_frame(&mut w_zero, 0, 0x01, 5, &grpc_frame(0, &pb_zero));
        let m_zero = decode_cri_wire_messages(&w_zero, Some("/run/containerd/containerd.sock"));
        assert_eq!(m_zero[0].exit_code, Some(0));
        assert!(m_zero[0].exit_code_wire_present);
    }

    #[test]
    fn decodes_run_pod_sandbox_and_flags_compressed_grpc() {
        let meta = [
            pb_bytes(1, b"report-api"),
            pb_bytes(2, b"11111111-2222-3333-4444-555555555555"),
            pb_bytes(3, b"prod"),
        ]
        .concat();
        let cfg = pb_bytes(1, &meta);
        let req = pb_bytes(1, &cfg);
        let raw_grpc = grpc_frame(0, &req);
        let msgs = decode_cri_wire_messages(&raw_grpc, Some("/run/k3s/containerd/containerd.sock"));
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].method.as_deref(), Some("RunPodSandbox"));
        assert_eq!(msgs[0].method_basis, "protobuf_shape");
        assert_eq!(msgs[0].pod_name.as_deref(), Some("report-api"));
        assert_eq!(
            msgs[0].pod_uid.as_deref(),
            Some("11111111-2222-3333-4444-555555555555")
        );
        assert_eq!(msgs[0].pod_namespace.as_deref(), Some("prod"));

        let comp = grpc_frame(1, b"\x1f\x8b\x08\x00");
        let comp_msgs = decode_cri_wire_messages(&comp, Some("/run/containerd/containerd.sock"));
        assert_eq!(comp_msgs.len(), 1);
        assert!(comp_msgs[0].grpc_compressed);
        assert_eq!(comp_msgs[0].decode_status, "compressed_unsupported");
    }
}
