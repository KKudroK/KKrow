use super::DecodedGrpcStream;
use crate::control_socket::*;
use httlib_hpack::Decoder;
use std::collections::{BTreeMap, BTreeSet};
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
#[derive(Default)]
struct Stream {
    result: DecodedGrpcStream,
    request: Vec<u8>,
    response: Vec<u8>,
    request_grpc: bool,
    response_grpc: bool,
}

// Check representation boundaries before handing data to httlib: 0.1.3 indexes
// truncated integer/string inputs unchecked. This checks lengths, not HPACK values.
fn integer(b: &[u8], pos: &mut usize, prefix: u8) -> Result<usize, &'static str> {
    let first = *b.get(*pos).ok_or("malformed_input")?;
    *pos += 1;
    let mask = (1usize << prefix) - 1;
    let mut n = first as usize & mask;
    if n < mask {
        return Ok(n);
    }
    for shift in (0..28).step_by(7) {
        let v = *b.get(*pos).ok_or("malformed_input")?;
        *pos += 1;
        n = n
            .checked_add(((v & 127) as usize) << shift)
            .ok_or("malformed_input")?;
        if v & 128 == 0 {
            return Ok(n);
        }
    }
    Err("malformed_input")
}
fn string_end(b: &[u8], pos: &mut usize, limit: usize) -> Result<(), &'static str> {
    let huffman = *b.get(*pos).ok_or("malformed_input")? & 128 != 0;
    let len = integer(b, pos, 7)?;
    let max = if huffman {
        len.saturating_mul(8) / 5 + 1
    } else {
        len
    };
    if max > limit {
        return Err("budget_exceeded");
    }
    *pos = pos
        .checked_add(len)
        .filter(|n| *n <= b.len())
        .ok_or("malformed_input")?;
    Ok(())
}
fn representation_end(b: &[u8], limit: usize) -> Result<usize, &'static str> {
    let first = *b.first().ok_or("malformed_input")?;
    let mut p = 0;
    if first & 128 != 0 {
        integer(b, &mut p, 7)?;
    } else if first & 0xe0 == 0x20 {
        if integer(b, &mut p, 5)? > limit {
            return Err("budget_exceeded");
        }
    } else {
        let prefix = if first & 64 != 0 { 6 } else { 4 };
        if integer(b, &mut p, prefix)? == 0 {
            string_end(b, &mut p, limit)?;
        }
        string_end(b, &mut p, limit)?;
    }
    Ok(p)
}
fn headers(
    decoder: &mut Decoder<'_>,
    block: &[u8],
    limit: usize,
) -> Result<Vec<(String, String)>, &'static str> {
    if block.len() > limit {
        return Err("budget_exceeded");
    }
    let mut result = vec![];
    let mut p = 0;
    let mut used = 0;
    while p < block.len() {
        let len = representation_end(&block[p..], limit.saturating_sub(used))?;
        let mut encoded = block[p..p + len].to_vec();
        let mut one = Vec::with_capacity(1);
        decoder
            .decode_exact(&mut encoded, &mut one)
            .map_err(|_| "hpack_context_missing")?;
        for (k, v, _) in one {
            used = used
                .checked_add(k.len() + v.len() + 32)
                .ok_or("budget_exceeded")?;
            if used > limit {
                return Err("budget_exceeded");
            }
            result.push((
                String::from_utf8(k).map_err(|_| "malformed_input")?,
                String::from_utf8(v).map_err(|_| "malformed_input")?,
            ));
        }
        p += len;
    }
    Ok(result)
}
fn body(payload: &[u8], flags: u8, priority: bool) -> Result<&[u8], &'static str> {
    let mut start = 0;
    let mut end = payload.len();
    if flags & 8 != 0 {
        let padding = *payload.first().ok_or("malformed_input")? as usize;
        start = 1;
        end = end.checked_sub(padding).ok_or("malformed_input")?;
    }
    if priority && flags & 32 != 0 {
        start += 5;
    }
    payload.get(start..end).ok_or("malformed_input")
}
fn mark(streams: &mut BTreeMap<u32, Stream>, reason: &str) {
    for s in streams.values_mut() {
        s.result.reasons.push(reason.into());
    }
}

pub fn decode_grpc_streams(
    input: &ControlConnectionInput<'_>,
    options: &ControlSocketOptions,
) -> Vec<DecodedGrpcStream> {
    let Some(server) = input.connection.server_socket else {
        return vec![];
    };
    let mut streams: BTreeMap<u32, Stream> = BTreeMap::new();
    let mut total_data = 0usize;
    let mut total_raw = 0usize;
    let mut frame_count = 0;
    let mut sockets: BTreeSet<u64> = input
        .evidence
        .iter()
        .filter(|e| e.connection_id == input.connection.id)
        .map(|e| e.socket)
        .collect();
    // Request headers must be available before interpreting corresponding response bodies.
    let mut ordered = vec![server];
    sockets.remove(&server);
    ordered.extend(sockets);
    let mut request_start = false;
    for socket in ordered {
        let request = socket == server;
        let mut chunks: Vec<_> = input
            .evidence
            .iter()
            .filter(|e| {
                e.connection_id == input.connection.id && e.socket == socket && e.queue == "receive"
            })
            .collect();
        chunks.sort_by_key(|e| e.ordinal);
        if chunks.is_empty() {
            continue;
        }
        let mut bytes = Vec::new();
        let mut ids = vec![];
        let mut gaps = false;
        let mut limitations = Vec::new();
        let mut coverage = BTreeSet::new();
        for (expected, e) in chunks.into_iter().enumerate() {
            if e.ordinal != expected {
                gaps = true;
                break;
            }
            ids.push(e.id.clone());
            limitations.extend(e.reasons.iter().cloned());
            if e.status != "complete" && e.reasons.is_empty() {
                limitations.push("partial_queue_evidence".into());
            }
            match e.consumed_offset {
                Some(n) if n <= e.original_length => {
                    if n > 0 {
                        coverage.insert("residual".to_string());
                    }
                    if n < e.original_length {
                        coverage.insert("queued".to_string());
                    }
                }
                _ => {
                    coverage.insert("unknown".to_string());
                    limitations.push("consumed_offset_unknown".into());
                }
            }
            let mut offset = 0;
            for span in &e.spans {
                if span.logical_offset != offset
                    || span.kind == "gap"
                    || span.bytes.len() != span.length
                {
                    gaps = true;
                    break;
                }
                if total_raw.saturating_add(span.length) > options.max_connection_bytes {
                    limitations.push("budget_exceeded".into());
                    gaps = true;
                    break;
                }
                total_raw += span.length;
                bytes.extend(&span.bytes);
                offset += span.length;
            }
            if offset != e.original_length || e.spans.is_empty() {
                gaps = true;
            }
            if gaps {
                break;
            }
        }
        for reason in &limitations {
            mark(&mut streams, reason);
        }
        let has_preface = request && bytes.starts_with(PREFACE);
        if has_preface {
            request_start = true;
        }
        let known = has_preface
            || (!request
                && request_start
                && bytes
                    .get(0..9)
                    .is_some_and(|b| b[3] == 4 && b[4] & 1 == 0 && b[5..9] == [0, 0, 0, 0]));
        let mut pos = if has_preface { PREFACE.len() } else { 0 };
        let mut decoder = Decoder::with_dynamic_size(4096);
        decoder.set_max_dynamic_size(options.max_header_bytes.min(65536) as u32);
        let mut pending: Option<(u32, Vec<u8>, bool)> = None;
        while pos < bytes.len() {
            if bytes.len() - pos < 9 {
                mark(&mut streams, "capture_gap");
                break;
            }
            let h = &bytes[pos..pos + 9];
            let len = ((h[0] as usize) << 16) | ((h[1] as usize) << 8) | h[2] as usize;
            let ty = h[3];
            let flags = h[4];
            let id = u32::from_be_bytes(h[5..9].try_into().unwrap()) & 0x7fffffff;
            if id > 0 && !streams.contains_key(&id) {
                if streams.len() >= options.max_streams {
                    mark(&mut streams, "budget_exceeded");
                    break;
                }
                streams.insert(
                    id,
                    Stream {
                        result: DecodedGrpcStream {
                            stream_id: id,
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                );
            }
            if len > options.max_connection_bytes || frame_count >= options.max_frames {
                mark(&mut streams, "budget_exceeded");
                break;
            }
            let Some(end) = pos
                .checked_add(9)
                .and_then(|p| p.checked_add(len))
                .filter(|p| *p <= bytes.len())
            else {
                mark(&mut streams, "capture_gap");
                break;
            };
            let payload = &bytes[pos + 9..end];
            pos = end;
            frame_count += 1;
            if let Some((pending_id, _, _)) = &pending {
                if ty != 9 || id != *pending_id {
                    mark(&mut streams, "malformed_input");
                    break;
                }
            }
            if let Some(s) = streams.get_mut(&id) {
                let ended = if request {
                    s.result.request_ended
                } else {
                    s.result.response_ended
                };
                if (ty == 0 || ty == 1) && ended {
                    s.result.reasons.push("malformed_input".into());
                    break;
                }
                s.result.evidence_ids.extend(ids.iter().cloned());
                s.result.reasons.extend(limitations.iter().cloned());
                s.result.byte_coverage.extend(coverage.iter().cloned());
                if !known {
                    s.result.reasons.push("boundary_unknown".into());
                }
                if gaps {
                    s.result.reasons.push("capture_gap".into());
                }
            }
            match ty {
                1 | 9 => {
                    if id == 0 {
                        mark(&mut streams, "malformed_input");
                        break;
                    }
                    let fragment = if ty == 1 {
                        body(payload, flags, true)
                    } else {
                        Ok(payload)
                    };
                    let Ok(fragment) = fragment else {
                        mark(&mut streams, "malformed_input");
                        break;
                    };
                    if ty == 1 {
                        pending = Some((id, vec![], flags & 1 != 0));
                    }
                    let Some((_, block, _)) = &mut pending else {
                        mark(&mut streams, "malformed_input");
                        break;
                    };
                    if block.len().saturating_add(fragment.len()) > options.max_header_bytes {
                        mark(&mut streams, "budget_exceeded");
                        break;
                    }
                    block.extend(fragment);
                    if flags & 4 != 0 {
                        let (_, block, ended) = pending.take().unwrap();
                        let s = streams.get_mut(&id).unwrap();
                        match headers(&mut decoder, &block, options.max_header_bytes) {
                            Ok(fields) => {
                                for (k, v) in fields {
                                    match k.as_str() {
                                        ":path" if request => {
                                            if s.result.method.is_some() {
                                                s.result.reasons.push("malformed_input".into());
                                            } else {
                                                s.result.method = Some(v);
                                            }
                                        }
                                        "content-type" => {
                                            let grpc = v == "application/grpc"
                                                || v.starts_with("application/grpc+");
                                            if request {
                                                s.request_grpc = grpc;
                                            } else {
                                                s.response_grpc = grpc;
                                            }
                                        }
                                        "grpc-status" if !request => match v.parse::<i32>() {
                                            Ok(n) if (0..=16).contains(&n) && ended => {
                                                s.result.grpc_status = Some(n)
                                            }
                                            _ => s.result.reasons.push("malformed_input".into()),
                                        },
                                        _ => {}
                                    }
                                }
                            }
                            Err(reason) => {
                                s.result.reasons.push(reason.into());
                                break;
                            }
                        }
                        if request {
                            s.result.request_ended |= ended;
                        } else {
                            s.result.response_ended |= ended;
                        }
                    }
                }
                0 => {
                    let Some(s) = streams.get_mut(&id) else {
                        mark(&mut streams, "malformed_input");
                        break;
                    };
                    let Ok(data) = body(payload, flags, false) else {
                        s.result.reasons.push("malformed_input".into());
                        break;
                    };
                    if total_data.saturating_add(data.len()) > options.max_connection_bytes {
                        s.result.reasons.push("budget_exceeded".into());
                        break;
                    }
                    total_data += data.len();
                    if request {
                        s.request.extend(data);
                        s.result.request_ended |= flags & 1 != 0;
                    } else {
                        s.response.extend(data);
                        s.result.response_ended |= flags & 1 != 0;
                    }
                }
                4 => {
                    if id != 0 || (flags & 1 != 0 && len != 0) || len % 6 != 0 {
                        mark(&mut streams, "malformed_input");
                        break;
                    }
                }
                3 => {
                    if let Some(s) = streams.get_mut(&id) {
                        s.result.reasons.push("stream_reset".into());
                    }
                }
                _ => {}
            }
        }
        if pending.is_some() {
            mark(&mut streams, "capture_gap");
        }
    }
    streams
        .into_values()
        .map(|mut s| {
            for (buf, grpc, messages) in [
                (&s.request, s.request_grpc, &mut s.result.request_messages),
                (
                    &s.response,
                    s.response_grpc,
                    &mut s.result.response_messages,
                ),
            ] {
                if buf.is_empty() {
                    continue;
                }
                if !grpc {
                    s.result.reasons.push("grpc_headers_missing".into());
                    continue;
                }
                let mut pos = 0;
                while pos < buf.len() {
                    if buf.len() - pos < 5 {
                        s.result.reasons.push("capture_gap".into());
                        break;
                    }
                    let len =
                        u32::from_be_bytes(buf[pos + 1..pos + 5].try_into().unwrap()) as usize;
                    if len > options.max_message_bytes {
                        s.result.reasons.push("budget_exceeded".into());
                        break;
                    }
                    let Some(end) = pos
                        .checked_add(5)
                        .and_then(|p| p.checked_add(len))
                        .filter(|p| *p <= buf.len())
                    else {
                        s.result.reasons.push("capture_gap".into());
                        break;
                    };
                    if buf[pos] != 0 {
                        s.result.reasons.push("unsupported_encoding".into());
                    } else {
                        messages.push(buf[pos + 5..end].to_vec());
                    }
                    pos = end;
                }
            }
            s.result.byte_coverage.sort();
            s.result.byte_coverage.dedup();
            s.result.reasons.sort();
            s.result.reasons.dedup();
            s.result.evidence_ids.sort();
            s.result.evidence_ids.dedup();
            s.result
        })
        .collect()
}
