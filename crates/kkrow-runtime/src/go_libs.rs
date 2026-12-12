//! Known Go library runtime structure extractors built strictly on `TypeCatalog` field layouts
//! and connection/FD unwrappers shared with `go_http` (never raw string proximity).

use super::http::{
    extract_aes_keys, extract_chacha_key, extract_conn_details, extract_swiss_map_str_entries,
    extract_swiss_map_u32_ptr, field, path, read_byte_slice, read_go_string_slice, resolve, string,
    ConnDetails, Cursor,
};
use super::*;

pub(super) fn recover_all(
    core: &ElfCore,
    cat: &TypeCatalog,
    objects: &[GoDecodedObject],
    seeds: &[MspanSlotSeed],
) -> Vec<(String, Value)> {
    let instances = collect_instances(core, cat, objects, seeds);
    let mut out: Vec<(String, Value)> = Vec::new();
    let mut seen_keys: HashSet<(String, u64)> = HashSet::new();

    let mut push_unique = |kind: &str, addr: u64, payload: Value| {
        if seen_keys.insert((kind.to_string(), addr)) {
            out.push((kind.to_string(), payload));
        }
    };

    recover_http2_and_grpc(core, cat, &instances, &mut push_unique);
    recover_hpack_decoders(core, cat, &instances, &mut push_unique);
    recover_bufio_buffers(core, cat, &instances, &mut push_unique);
    recover_exec_cmds(core, cat, &instances, &mut push_unique);
    recover_k8s_and_cloud(core, cat, &instances, &mut push_unique);
    recover_db_clients(core, cat, &instances, &mut push_unique);
    recover_ssh_and_websocket(core, cat, &instances, &mut push_unique);
    recover_cipher_contexts(core, cat, &instances, &mut push_unique);

    out
}

#[derive(Clone)]
struct TypedInstance {
    addr: u64,
    type_va: u64,
    type_name: String,
    holder: String,
}

fn collect_instances(
    core: &ElfCore,
    cat: &TypeCatalog,
    objects: &[GoDecodedObject],
    seeds: &[MspanSlotSeed],
) -> Vec<TypedInstance> {
    let mut by_addr_type: HashMap<(u64, u64), TypedInstance> = HashMap::new();
    let mut type_by_name: HashMap<&str, u64> = HashMap::new();
    for (&tva, ty) in &cat.types {
        if ty.kind == KIND_STRUCT {
            type_by_name.entry(ty.name.as_str()).or_insert(tva);
        }
    }

    for obj in objects {
        if let Some(&tva) = type_by_name.get(obj.type_name.as_str()) {
            by_addr_type
                .entry((obj.address, tva))
                .or_insert_with(|| TypedInstance {
                    addr: obj.address,
                    type_va: tva,
                    type_name: obj.type_name.clone(),
                    holder: obj.holder.clone(),
                });
        }
    }

    for seed in seeds {
        if seed.payload_addr == 0 {
            continue;
        }
        let Some(ty) = cat.types.get(&seed.type_va) else {
            continue;
        };
        let (target_ty, target_addr) = if ty.kind == KIND_PTR {
            let Some(ety) = cat.types.get(&ty.elem) else {
                continue;
            };
            let Some(pv) = core.read_u64(seed.payload_addr) else {
                continue;
            };
            if pv == 0 || pv % 8 != 0 {
                continue;
            }
            (ety, pv)
        } else {
            (ty, seed.payload_addr)
        };
        if target_ty.kind == KIND_STRUCT {
            by_addr_type
                .entry((target_addr, target_ty.addr))
                .or_insert_with(|| TypedInstance {
                    addr: target_addr,
                    type_va: target_ty.addr,
                    type_name: target_ty.name.clone(),
                    holder: format!("heap_span:{:#x}", seed.span_va),
                });
        }
    }

    let mut items: Vec<TypedInstance> = by_addr_type.into_values().collect();
    items.sort_by_key(|it| (it.addr, it.type_va));
    items
}

fn read_int_field(core: &ElfCore, cat: &TypeCatalog, c: Cursor, fname: &str) -> Option<i64> {
    let f = field(core, cat, c, fname)?;
    let fty = cat.types.get(&f.typ)?;
    match fty.size {
        1 => core.read_virt(f.addr, 1).map(|b| b[0] as i64),
        2 => read_u16(core, f.addr).map(|v| v as i64),
        4 => core.read_u32(f.addr).map(|v| v as i32 as i64),
        8 => core.read_u64(f.addr).map(|v| v as i64),
        _ => None,
    }
}

fn read_bool_field(core: &ElfCore, cat: &TypeCatalog, c: Cursor, fname: &str) -> Option<bool> {
    let f = field(core, cat, c, fname)?;
    read_u8(core, f.addr).map(|b| b != 0)
}

fn preview_bytes_utf8_or_hex(bytes: &[u8]) -> (Option<String>, String) {
    let trimmed = &bytes[..bytes.len().min(256)];
    let utf8_preview = std::str::from_utf8(trimmed)
        .ok()
        .filter(|s| {
            !s.is_empty()
                && s.chars()
                    .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
        })
        .map(str::to_string);
    let hex_preview = hex::encode(&bytes[..bytes.len().min(128)]);
    (utf8_preview, hex_preview)
}

type ConnJsonTuple<'a> = (
    Option<u64>,
    Option<&'a str>,
    Option<&'a str>,
    Option<&'a str>,
    Option<Value>,
);

fn conn_json<'a>(cd: &'a Option<ConnDetails>) -> ConnJsonTuple<'a> {
    match cd.as_ref() {
        Some(c) => (
            c.fd,
            Some(c.conn_kind.as_str()),
            c.local_endpoint.as_deref(),
            c.remote_endpoint.as_deref(),
            c.tls.clone(),
        ),
        None => (None, None, None, None, None),
    }
}

fn read_hpack_header_slice(
    core: &ElfCore,
    cat: &TypeCatalog,
    ents_cur: Cursor,
) -> Vec<(String, String, bool)> {
    let Some(slice_ty) = cat.types.get(&ents_cur.typ) else {
        return Vec::new();
    };
    if slice_ty.kind != KIND_SLICE {
        return Vec::new();
    }
    let Some(elem_ty) = cat.types.get(&slice_ty.elem) else {
        return Vec::new();
    };
    let stride = elem_ty.size.max(32);
    if elem_ty.kind != KIND_STRUCT || stride > 128 {
        return Vec::new();
    }
    let name_off = elem_ty
        .fields
        .iter()
        .find(|f| f.name == "Name")
        .map(|f| f.offset)
        .unwrap_or(0);
    let val_off = elem_ty
        .fields
        .iter()
        .find(|f| f.name == "Value")
        .map(|f| f.offset)
        .unwrap_or(16);
    let sens_off = elem_ty
        .fields
        .iter()
        .find(|f| f.name == "Sensitive")
        .map(|f| f.offset)
        .unwrap_or(32);

    let Some(ptr) = core.read_u64(ents_cur.addr) else {
        return Vec::new();
    };
    let Some(len) = core.read_u64(ents_cur.addr + 8) else {
        return Vec::new();
    };
    if ptr == 0 || len == 0 || len > 512 {
        return Vec::new();
    }
    let mut out = Vec::new();
    for idx in 0..len.min(128) {
        let base = ptr.saturating_add(idx * stride);
        let Some(name) = read_go_string(core, base + name_off) else {
            continue;
        };
        if name.is_empty() || name.len() > 256 {
            continue;
        }
        let value = read_go_string(core, base + val_off).unwrap_or_default();
        let sens = (sens_off < stride) && read_u8(core, base + sens_off).is_some_and(|b| b != 0);
        out.push((name, value, sens));
    }
    out
}

fn read_bufpipe_unread(core: &ElfCore, cat: &TypeCatalog, c: Cursor) -> Option<Vec<u8>> {
    let resolved = resolve(core, cat, c)?;
    let bcur = field(core, cat, resolved, "b").or(Some(resolved))?;
    if let Some(bytes) = read_byte_slice(core, cat, bcur, 4096) {
        return Some(bytes);
    }
    // Check ring buffer `buf []byte; r, w int` inside `pipe` / `pipeBuffer`
    let slice_f = field(core, cat, bcur, "buf")?;
    if cat.types.get(&slice_f.typ)?.kind != KIND_SLICE {
        return None;
    }
    let ptr = core.read_u64(slice_f.addr)?;
    let len = core.read_u64(slice_f.addr + 8)?;
    let r = read_int_field(core, cat, bcur, "r").unwrap_or(0).max(0) as u64;
    let w = read_int_field(core, cat, bcur, "w")
        .unwrap_or(len as i64)
        .max(0) as u64;
    if ptr == 0 || r >= w || w > len || len > 262_144 {
        return None;
    }
    core.read_virt(ptr + r, ((w - r) as usize).min(4096))
}

fn recover_http2_and_grpc<F>(
    core: &ElfCore,
    cat: &TypeCatalog,
    instances: &[TypedInstance],
    push: &mut F,
) where
    F: FnMut(&str, u64, Value),
{
    for inst in instances {
        let short = inst.type_name.rsplit('.').next().unwrap_or(&inst.type_name);
        let is_grpc_srv =
            inst.type_name.contains("grpc") && matches!(short, "http2Server" | "http2Client");
        let is_http2_conn = (inst.type_name.contains("http2")
            && matches!(
                short,
                "serverConn" | "http2serverConn" | "ClientConn" | "http2ClientConn"
            ))
            || inst.type_name == "net/http.http2serverConn"
            || inst.type_name == "net/http.http2ClientConn";
        if !is_grpc_srv && !is_http2_conn {
            continue;
        }
        let c = Cursor {
            addr: inst.addr,
            typ: inst.type_va,
        };
        let cd = field(core, cat, c, "conn")
            .or_else(|| field(core, cat, c, "tconn"))
            .or_else(|| field(core, cat, c, "cc"))
            .and_then(|cf| extract_conn_details(core, cat, cf));
        let (fd, conn_kind, local_ep, remote_ep, tls_info) = conn_json(&cd);

        // H2 / gRPC dynamic HPACK table attached to the connection decoder if present
        if let Some(hdec) = field(core, cat, c, "hpackDecoder")
            .or_else(|| field(core, cat, c, "hdec"))
            .and_then(|d| resolve(core, cat, d))
        {
            if let Some(dtab) = field(core, cat, hdec, "dynTab") {
                if let Some(ents) = field(core, cat, dtab, "ents") {
                    let entries = read_hpack_header_slice(core, cat, ents);
                    if !entries.is_empty() {
                        let headers: Vec<Value> = entries
                            .iter()
                            .map(|(n, v, s)| json!({ "name": n, "value": v, "sensitive": s }))
                            .collect();
                        push(
                            "go_http2_hpack_table",
                            hdec.addr,
                            json!({
                                "address": format!("{:#x}", hdec.addr),
                                "conn_address": format!("{:#x}", inst.addr),
                                "conn_type": inst.type_name,
                                "fd": fd,
                                "remote_endpoint": remote_ep,
                                "active": false,
                                "residual_kind": "hpack_dynamic_table_residual",
                                "entry_count": headers.len(),
                                "headers": headers,
                                "holder": inst.holder,
                                "basis": "hpack_decoder_dynTab",
                            }),
                        );
                    }
                }
            }
        }

        let Some(streams_map) =
            field(core, cat, c, "streams").or_else(|| field(core, cat, c, "activeStreams"))
        else {
            continue;
        };
        for (sid, sptr) in extract_swiss_map_u32_ptr(core, cat, streams_map) {
            let map_ty = cat.types.get(&streams_map.typ);
            let elem_tva = map_ty
                .and_then(|t| t.map_layout.as_ref())
                .and_then(|l| cat.types.get(&l.elem_type))
                .map(|et| {
                    if et.kind == KIND_PTR {
                        et.elem
                    } else {
                        et.addr
                    }
                })
                .unwrap_or(0);
            if elem_tva == 0 {
                continue;
            }
            let sc = Cursor {
                addr: sptr,
                typ: elem_tva,
            };
            let Some(sc) = resolve(core, cat, sc) else {
                continue;
            };
            let stream_id = read_int_field(core, cat, sc, "id")
                .map(|v| v as u64)
                .unwrap_or(sid as u64);
            let method =
                string(core, cat, sc, "method").or_else(|| string(core, cat, sc, "Method"));
            let host = string(core, cat, sc, "host").or_else(|| string(core, cat, sc, "authority"));
            let content_subtype = string(core, cat, sc, "contentSubtype");
            let state_num = read_int_field(core, cat, sc, "state");
            let buf_bytes =
                field(core, cat, sc, "buf").and_then(|bf| read_bufpipe_unread(core, cat, bf));
            let (utf8_prev, hex_prev) = buf_bytes
                .as_deref()
                .map(preview_bytes_utf8_or_hex)
                .unwrap_or((None, String::new()));

            let is_grpc = is_grpc_srv
                || inst.type_name.contains("grpc")
                || method.as_deref().is_some_and(|m| m.starts_with('/'))
                || content_subtype
                    .as_deref()
                    .is_some_and(|s| s.contains("proto"));
            let kind = if is_grpc {
                "go_grpc_stream"
            } else {
                "go_http2_stream"
            };
            let active = state_num.is_none_or(|st| st < 3);
            push(
                kind,
                sc.addr,
                json!({
                    "stream_address": format!("{:#x}", sc.addr),
                    "conn_address": format!("{:#x}", inst.addr),
                    "conn_type": inst.type_name,
                    "protocol": if is_grpc { "grpc" } else { "http2" },
                    "stream_id": stream_id,
                    "method": method,
                    "path": if is_grpc { method.clone() } else { None },
                    "host": host,
                    "content_subtype": content_subtype,
                    "state_code": state_num,
                    "active": active,
                    "request_state": if active { "active_stream" } else { "closing_or_closed" },
                    "fd": fd,
                    "conn_kind": conn_kind,
                    "local_endpoint": local_ep,
                    "remote_endpoint": remote_ep,
                    "tls": tls_info,
                    "unread_preview": utf8_prev,
                    "unread_hex": (!hex_prev.is_empty()).then_some(hex_prev),
                    "holder": inst.holder,
                    "basis": if is_grpc { "grpc_http2_activeStreams" } else { "http2_conn_streams" },
                }),
            );
        }
    }
}

fn recover_hpack_decoders<F>(
    core: &ElfCore,
    cat: &TypeCatalog,
    instances: &[TypedInstance],
    push: &mut F,
) where
    F: FnMut(&str, u64, Value),
{
    for inst in instances {
        if !inst.type_name.ends_with("hpack.Decoder")
            && !inst.type_name.ends_with("hpack.headerFieldTable")
        {
            continue;
        }
        let c = Cursor {
            addr: inst.addr,
            typ: inst.type_va,
        };
        let ents_cur = if inst.type_name.ends_with("headerFieldTable") {
            field(core, cat, c, "ents")
        } else {
            path(core, cat, c, &["dynTab", "ents"])
        };
        let Some(ents_cur) = ents_cur else {
            continue;
        };
        let entries = read_hpack_header_slice(core, cat, ents_cur);
        if entries.is_empty() {
            continue;
        }
        let headers: Vec<Value> = entries
            .iter()
            .map(|(n, v, s)| json!({ "name": n, "value": v, "sensitive": s }))
            .collect();
        push(
            "go_http2_hpack_table",
            inst.addr,
            json!({
                "address": format!("{:#x}", inst.addr),
                "type_name": inst.type_name,
                "active": false,
                "residual_kind": "hpack_dynamic_table_residual",
                "entry_count": headers.len(),
                "headers": headers,
                "holder": inst.holder,
                "basis": "hpack_headerFieldTable_ents",
            }),
        );
    }
}

fn recover_bufio_buffers<F>(
    core: &ElfCore,
    cat: &TypeCatalog,
    instances: &[TypedInstance],
    push: &mut F,
) where
    F: FnMut(&str, u64, Value),
{
    for inst in instances {
        let is_reader =
            inst.type_name == "bufio.Reader" || inst.type_name.ends_with("/bufio.Reader");
        let is_writer =
            inst.type_name == "bufio.Writer" || inst.type_name.ends_with("/bufio.Writer");
        if !is_reader && !is_writer {
            continue;
        }
        let c = Cursor {
            addr: inst.addr,
            typ: inst.type_va,
        };
        let Some(buf_f) = field(core, cat, c, "buf") else {
            continue;
        };
        let Some(ptr) = core.read_u64(buf_f.addr) else {
            continue;
        };
        let Some(len) = core.read_u64(buf_f.addr + 8) else {
            continue;
        };
        if ptr == 0 || len == 0 || len > (1 << 20) {
            continue;
        }

        if is_reader {
            let r = read_int_field(core, cat, c, "r").unwrap_or(-1);
            let w = read_int_field(core, cat, c, "w").unwrap_or(-1);
            if r < 0 || w < r || (w as u64) > len {
                continue;
            }
            let cd = field(core, cat, c, "rd").and_then(|rd| extract_conn_details(core, cat, rd));
            let (fd, conn_kind, local_ep, remote_ep, tls_info) = conn_json(&cd);
            let unread_len = (w - r) as usize;
            let consumed_len = r as usize;
            if unread_len == 0 && consumed_len == 0 {
                continue;
            }
            let unread = (unread_len > 0)
                .then(|| core.read_virt(ptr + r as u64, unread_len.min(4096)))
                .flatten();
            let consumed = (consumed_len > 0)
                .then(|| core.read_virt(ptr, consumed_len.min(4096)))
                .flatten();
            let (u_text, u_hex) = unread
                .as_deref()
                .map(preview_bytes_utf8_or_hex)
                .unwrap_or((None, String::new()));
            let (c_text, c_hex) = consumed
                .as_deref()
                .map(preview_bytes_utf8_or_hex)
                .unwrap_or((None, String::new()));
            push(
                "go_bufio_buffer",
                inst.addr,
                json!({
                    "address": format!("{:#x}", inst.addr),
                    "role": "bufio.Reader",
                    "buf_addr": format!("{ptr:#x}"),
                    "buf_len": len,
                    "r": r,
                    "w": w,
                    "unread_bytes": unread_len,
                    "consumed_residual_bytes": consumed_len,
                    "active": unread_len > 0,
                    "unread_text": u_text,
                    "unread_hex": (!u_hex.is_empty()).then_some(u_hex),
                    "consumed_residual_text": c_text,
                    "consumed_residual_hex": (!c_hex.is_empty()).then_some(c_hex),
                    "residual_kind": (consumed_len > 0).then_some("consumed_buffer_residual"),
                    "fd": fd,
                    "conn_kind": conn_kind,
                    "local_endpoint": local_ep,
                    "remote_endpoint": remote_ep,
                    "tls": tls_info,
                    "holder": inst.holder,
                    "basis": "bufio_Reader_slice_cursors",
                }),
            );
        } else {
            let n = read_int_field(core, cat, c, "n").unwrap_or(-1);
            if n <= 0 || (n as u64) > len {
                continue;
            }
            let cd = field(core, cat, c, "wr").and_then(|wr| extract_conn_details(core, cat, wr));
            let (fd, conn_kind, local_ep, remote_ep, tls_info) = conn_json(&cd);
            let pending = core.read_virt(ptr, (n as usize).min(4096));
            let (w_text, w_hex) = pending
                .as_deref()
                .map(preview_bytes_utf8_or_hex)
                .unwrap_or((None, String::new()));
            push(
                "go_bufio_buffer",
                inst.addr,
                json!({
                    "address": format!("{:#x}", inst.addr),
                    "role": "bufio.Writer",
                    "buf_addr": format!("{ptr:#x}"),
                    "buf_len": len,
                    "n": n,
                    "unflushed_bytes": n,
                    "active": true,
                    "unflushed_text": w_text,
                    "unflushed_hex": (!w_hex.is_empty()).then_some(w_hex),
                    "fd": fd,
                    "conn_kind": conn_kind,
                    "local_endpoint": local_ep,
                    "remote_endpoint": remote_ep,
                    "tls": tls_info,
                    "holder": inst.holder,
                    "basis": "bufio_Writer_unflushed_slice",
                }),
            );
        }
    }
}

fn recover_exec_cmds<F>(
    core: &ElfCore,
    cat: &TypeCatalog,
    instances: &[TypedInstance],
    push: &mut F,
) where
    F: FnMut(&str, u64, Value),
{
    for inst in instances {
        if inst.type_name != "os/exec.Cmd" && !inst.type_name.ends_with("exec.Cmd") {
            continue;
        }
        let c = Cursor {
            addr: inst.addr,
            typ: inst.type_va,
        };
        let cmd_path = string(core, cat, c, "Path").filter(|s| !s.is_empty());
        let args =
            field(core, cat, c, "Args").and_then(|af| read_go_string_slice(core, af.addr, 64));
        if cmd_path.is_none() && args.is_none() {
            continue;
        }
        let dir = string(core, cat, c, "Dir").filter(|s| !s.is_empty());
        let env = field(core, cat, c, "Env").and_then(|ef| read_go_string_slice(core, ef.addr, 64));
        let pid = field(core, cat, c, "Process")
            .and_then(|pf| read_int_field(core, cat, pf, "Pid"))
            .or_else(|| {
                field(core, cat, c, "ProcessState")
                    .and_then(|ps| read_int_field(core, cat, ps, "pid"))
            })
            .filter(|&p| p > 0);
        let status_code = field(core, cat, c, "ProcessState")
            .and_then(|ps| read_int_field(core, cat, ps, "status"));

        let mut pipe_fds = Vec::new();
        for stream_name in ["Stdin", "Stdout", "Stderr"] {
            if let Some(sf) = field(core, cat, c, stream_name) {
                if let Some(cd) = extract_conn_details(core, cat, sf) {
                    pipe_fds.push(json!({
                        "stream": stream_name.to_ascii_lowercase(),
                        "fd": cd.fd,
                        "kind": cd.conn_kind,
                        "name": cd.local_endpoint,
                    }));
                }
            }
        }
        push(
            "go_exec_cmd",
            inst.addr,
            json!({
                "address": format!("{:#x}", inst.addr),
                "category": "exec",
                "path": cmd_path,
                "args": args,
                "dir": dir,
                "env": env,
                "child_pid": pid,
                "process_status": status_code,
                "pipes": pipe_fds,
                "holder": inst.holder,
                "basis": "os_exec_Cmd",
            }),
        );
    }
}

fn recover_k8s_and_cloud<F>(
    core: &ElfCore,
    cat: &TypeCatalog,
    instances: &[TypedInstance],
    push: &mut F,
) where
    F: FnMut(&str, u64, Value),
{
    for inst in instances {
        let is_rest_cfg = inst.type_name.ends_with("rest.Config")
            || inst.type_name == "k8s.io/client-go/rest.Config";
        if is_rest_cfg {
            let c = Cursor {
                addr: inst.addr,
                typ: inst.type_va,
            };
            let host = string(core, cat, c, "Host").filter(|s| !s.is_empty());
            let api_path = string(core, cat, c, "APIPath").filter(|s| !s.is_empty());
            let username = string(core, cat, c, "Username").filter(|s| !s.is_empty());
            let password = string(core, cat, c, "Password").filter(|s| !s.is_empty());
            let bearer = string(core, cat, c, "BearerToken").filter(|s| !s.is_empty());
            let bearer_file = string(core, cat, c, "BearerTokenFile").filter(|s| !s.is_empty());
            let tls_c = field(core, cat, c, "TLSClientConfig");
            let server_name = tls_c
                .and_then(|tc| string(core, cat, tc, "ServerName"))
                .filter(|s| !s.is_empty());
            let cert_file = tls_c
                .and_then(|tc| string(core, cat, tc, "CertFile"))
                .filter(|s| !s.is_empty());
            let key_file = tls_c
                .and_then(|tc| string(core, cat, tc, "KeyFile"))
                .filter(|s| !s.is_empty());
            let ca_file = tls_c
                .and_then(|tc| string(core, cat, tc, "CAFile"))
                .filter(|s| !s.is_empty());
            let cert_pem = tls_c
                .and_then(|tc| field(core, cat, tc, "CertData"))
                .and_then(|bs| read_byte_slice(core, cat, bs, 16_384))
                .map(|b| String::from_utf8_lossy(&b).into_owned());
            let key_pem = tls_c
                .and_then(|tc| field(core, cat, tc, "KeyData"))
                .and_then(|bs| read_byte_slice(core, cat, bs, 16_384))
                .map(|b| String::from_utf8_lossy(&b).into_owned());
            let ca_pem = tls_c
                .and_then(|tc| field(core, cat, tc, "CAData"))
                .and_then(|bs| read_byte_slice(core, cat, bs, 16_384))
                .map(|b| String::from_utf8_lossy(&b).into_owned());
            if host.is_some() || bearer.is_some() || cert_pem.is_some() || key_pem.is_some() {
                push(
                    "go_k8s_config",
                    inst.addr,
                    json!({
                        "address": format!("{:#x}", inst.addr),
                        "category": "k8s",
                        "type_name": inst.type_name,
                        "host": host,
                        "api_path": api_path,
                        "username": username,
                        "password": password,
                        "bearer_token": bearer,
                        "bearer_token_file": bearer_file,
                        "server_name": server_name,
                        "cert_file": cert_file,
                        "key_file": key_file,
                        "ca_file": ca_file,
                        "cert_data": cert_pem,
                        "key_data": key_pem,
                        "ca_data": ca_pem,
                        "holder": inst.holder,
                        "basis": "k8s_client_go_rest_Config",
                    }),
                );
            }
            continue;
        }

        if inst.type_name.ends_with("cache.threadSafeMap") {
            let c = Cursor {
                addr: inst.addr,
                typ: inst.type_va,
            };
            if let Some(items_map) = field(core, cat, c, "items") {
                let keys: Vec<String> = extract_swiss_map_str_entries(core, cat, items_map)
                    .into_iter()
                    .take(64)
                    .map(|(k, _)| k)
                    .collect();
                if !keys.is_empty() {
                    push(
                        "go_k8s_config",
                        inst.addr,
                        json!({
                            "address": format!("{:#x}", inst.addr),
                            "category": "k8s",
                            "type_name": inst.type_name,
                            "informer_keys": keys,
                            "holder": inst.holder,
                            "basis": "k8s_client_go_informer_store",
                        }),
                    );
                }
            }
            continue;
        }

        if inst.type_name.ends_with("oauth2.Token") {
            let c = Cursor {
                addr: inst.addr,
                typ: inst.type_va,
            };
            let access = string(core, cat, c, "AccessToken").filter(|s| !s.is_empty());
            let token_type = string(core, cat, c, "TokenType").filter(|s| !s.is_empty());
            let refresh = string(core, cat, c, "RefreshToken").filter(|s| !s.is_empty());
            if access.is_some() || refresh.is_some() {
                push(
                    "go_cloud_credential",
                    inst.addr,
                    json!({
                        "address": format!("{:#x}", inst.addr),
                        "category": "k8s",
                        "provider": "oauth2",
                        "type_name": inst.type_name,
                        "access_token": access,
                        "token_type": token_type,
                        "refresh_token": refresh,
                        "holder": inst.holder,
                        "basis": "oauth2_Token",
                    }),
                );
            }
            continue;
        }

        if inst.type_name.ends_with("aws.Credentials")
            || inst.type_name.ends_with("credentials.Value")
        {
            let c = Cursor {
                addr: inst.addr,
                typ: inst.type_va,
            };
            let akid = string(core, cat, c, "AccessKeyID").filter(|s| !s.is_empty());
            let secret = string(core, cat, c, "SecretAccessKey").filter(|s| !s.is_empty());
            let sess_tok = string(core, cat, c, "SessionToken").filter(|s| !s.is_empty());
            let src = string(core, cat, c, "Source")
                .or_else(|| string(core, cat, c, "ProviderName"))
                .filter(|s| !s.is_empty());
            if akid.is_some() || secret.is_some() {
                push(
                    "go_cloud_credential",
                    inst.addr,
                    json!({
                        "address": format!("{:#x}", inst.addr),
                        "category": "k8s",
                        "provider": "aws",
                        "type_name": inst.type_name,
                        "access_key_id": akid,
                        "secret_access_key": secret,
                        "session_token": sess_tok,
                        "source": src,
                        "holder": inst.holder,
                        "basis": "aws_sdk_credentials",
                    }),
                );
            }
        }
    }
}

fn recover_db_clients<F>(
    core: &ElfCore,
    cat: &TypeCatalog,
    instances: &[TypedInstance],
    push: &mut F,
) where
    F: FnMut(&str, u64, Value),
{
    for inst in instances {
        let c = Cursor {
            addr: inst.addr,
            typ: inst.type_va,
        };
        if inst.type_name == "database/sql.DB" || inst.type_name.ends_with("sql.DB") {
            let dsn = string(core, cat, c, "dsn").filter(|s| !s.is_empty());
            let num_open = read_int_field(core, cat, c, "numOpen");
            if dsn.is_some() || num_open.is_some() {
                push(
                    "go_db_client",
                    inst.addr,
                    json!({
                        "address": format!("{:#x}", inst.addr),
                        "category": "db",
                        "driver": "database/sql",
                        "type_name": inst.type_name,
                        "dsn": dsn,
                        "num_open": num_open,
                        "holder": inst.holder,
                        "basis": "database_sql_DB",
                    }),
                );
            }
        } else if inst.type_name.ends_with("pgconn.PgConn") {
            let cd = field(core, cat, c, "conn").and_then(|cf| extract_conn_details(core, cat, cf));
            let (fd, conn_kind, local_ep, remote_ep, tls_info) = conn_json(&cd);
            let cfg = field(core, cat, c, "config");
            let host = cfg.and_then(|cc| string(core, cat, cc, "Host"));
            let port = cfg.and_then(|cc| read_int_field(core, cat, cc, "Port"));
            let database = cfg.and_then(|cc| string(core, cat, cc, "Database"));
            let user = cfg.and_then(|cc| string(core, cat, cc, "User"));
            let password = cfg
                .and_then(|cc| string(core, cat, cc, "Password"))
                .filter(|s| !s.is_empty());
            let pid = read_int_field(core, cat, c, "pid");
            let param_statuses = field(core, cat, c, "parameterStatuses")
                .map(|m| extract_swiss_map_str_entries(core, cat, m))
                .map(|entries| {
                    entries
                        .into_iter()
                        .take(32)
                        .filter_map(|(k, ev)| {
                            read_go_string(core, ev).map(|v| (k, Value::String(v)))
                        })
                        .collect::<Map<String, Value>>()
                });
            push(
                "go_db_client",
                inst.addr,
                json!({
                    "address": format!("{:#x}", inst.addr),
                    "category": "db",
                    "driver": "pgx/pgconn",
                    "type_name": inst.type_name,
                    "host": host,
                    "port": port,
                    "database": database,
                    "user": user,
                    "password": password,
                    "backend_pid": pid,
                    "parameter_statuses": param_statuses,
                    "fd": fd,
                    "conn_kind": conn_kind,
                    "local_endpoint": local_ep,
                    "remote_endpoint": remote_ep,
                    "tls": tls_info,
                    "holder": inst.holder,
                    "basis": "pgconn_PgConn",
                }),
            );
        } else if inst.type_name.ends_with("mysql.mysqlConn") {
            let cd =
                field(core, cat, c, "netConn").and_then(|cf| extract_conn_details(core, cat, cf));
            let (fd, conn_kind, local_ep, remote_ep, tls_info) = conn_json(&cd);
            let cfg = field(core, cat, c, "cfg");
            let user = cfg.and_then(|cc| string(core, cat, cc, "User"));
            let passwd = cfg
                .and_then(|cc| string(core, cat, cc, "Passwd"))
                .filter(|s| !s.is_empty());
            let addr = cfg.and_then(|cc| string(core, cat, cc, "Addr"));
            let dbname = cfg.and_then(|cc| string(core, cat, cc, "DBName"));
            push(
                "go_db_client",
                inst.addr,
                json!({
                    "address": format!("{:#x}", inst.addr),
                    "category": "db",
                    "driver": "mysql",
                    "type_name": inst.type_name,
                    "addr": addr,
                    "database": dbname,
                    "user": user,
                    "password": passwd,
                    "fd": fd,
                    "conn_kind": conn_kind,
                    "local_endpoint": local_ep,
                    "remote_endpoint": remote_ep,
                    "tls": tls_info,
                    "holder": inst.holder,
                    "basis": "mysql_mysqlConn",
                }),
            );
        } else if inst.type_name.ends_with("redis.Options")
            || inst.type_name.ends_with("redis.UniversalOptions")
        {
            let addr = string(core, cat, c, "Addr").filter(|s| !s.is_empty());
            let user = string(core, cat, c, "Username").filter(|s| !s.is_empty());
            let pass = string(core, cat, c, "Password").filter(|s| !s.is_empty());
            let db_num = read_int_field(core, cat, c, "DB");
            if addr.is_some() || pass.is_some() {
                push(
                    "go_db_client",
                    inst.addr,
                    json!({
                        "address": format!("{:#x}", inst.addr),
                        "category": "db",
                        "driver": "redis",
                        "type_name": inst.type_name,
                        "addr": addr,
                        "user": user,
                        "password": pass,
                        "db_index": db_num,
                        "holder": inst.holder,
                        "basis": "go_redis_Options",
                    }),
                );
            }
        } else if inst.type_name.ends_with("clientv3.Config") {
            let endpoints = field(core, cat, c, "Endpoints")
                .and_then(|ep| read_go_string_slice(core, ep.addr, 16));
            let user = string(core, cat, c, "Username").filter(|s| !s.is_empty());
            let pass = string(core, cat, c, "Password").filter(|s| !s.is_empty());
            if endpoints.is_some() || pass.is_some() {
                push(
                    "go_db_client",
                    inst.addr,
                    json!({
                        "address": format!("{:#x}", inst.addr),
                        "category": "db",
                        "driver": "etcd",
                        "type_name": inst.type_name,
                        "endpoints": endpoints,
                        "user": user,
                        "password": pass,
                        "holder": inst.holder,
                        "basis": "etcd_clientv3_Config",
                    }),
                );
            }
        }
    }
}

fn recover_ssh_and_websocket<F>(
    core: &ElfCore,
    cat: &TypeCatalog,
    instances: &[TypedInstance],
    push: &mut F,
) where
    F: FnMut(&str, u64, Value),
{
    for inst in instances {
        let c = Cursor {
            addr: inst.addr,
            typ: inst.type_va,
        };
        if inst.type_name.ends_with("ssh.connection")
            || inst.type_name.ends_with("ssh.handshakeTransport")
            || inst.type_name.ends_with("ssh.mux")
        {
            let cd = field(core, cat, c, "transport")
                .and_then(|t| extract_conn_details(core, cat, t))
                .or_else(|| {
                    field(core, cat, c, "conn").and_then(|cf| extract_conn_details(core, cat, cf))
                })
                .or_else(|| {
                    field(core, cat, c, "rwc").and_then(|cf| extract_conn_details(core, cat, cf))
                });
            let (fd, conn_kind, local_ep, remote_ep, _tls) = conn_json(&cd);
            let user = string(core, cat, c, "user").filter(|s| !s.is_empty());
            let session_id_hex = field(core, cat, c, "sessionID")
                .and_then(|s| read_byte_slice(core, cat, s, 64))
                .map(hex::encode);
            let client_ver = field(core, cat, c, "clientVersion")
                .and_then(|v| read_byte_slice(core, cat, v, 256))
                .map(|b| String::from_utf8_lossy(&b).trim().to_string());
            let server_ver = field(core, cat, c, "serverVersion")
                .and_then(|v| read_byte_slice(core, cat, v, 256))
                .map(|b| String::from_utf8_lossy(&b).trim().to_string());

            let mut ciphers = Vec::new();
            for dir_field in ["incoming", "outgoing"] {
                if let Some(df) = field(core, cat, c, dir_field) {
                    if let Some(k) = extract_chacha_key(core, cat, df, 0) {
                        ciphers.push(json!({ "direction": dir_field, "mode": "chacha20", "key_hex": hex::encode(k) }));
                    } else if let Some(ks) = extract_aes_keys(core, cat, df, 0) {
                        ciphers.push(json!({
                            "direction": dir_field,
                            "mode": "aes",
                            "keys_hex": ks.into_iter().map(hex::encode).collect::<Vec<_>>(),
                        }));
                    }
                }
            }
            if user.is_some() || session_id_hex.is_some() || fd.is_some() || !ciphers.is_empty() {
                push(
                    "go_ssh_session",
                    inst.addr,
                    json!({
                        "address": format!("{:#x}", inst.addr),
                        "category": "ssh",
                        "type_name": inst.type_name,
                        "user": user,
                        "session_id": session_id_hex,
                        "client_version": client_ver,
                        "server_version": server_ver,
                        "ciphers": ciphers,
                        "fd": fd,
                        "conn_kind": conn_kind,
                        "local_endpoint": local_ep,
                        "remote_endpoint": remote_ep,
                        "holder": inst.holder,
                        "basis": "golang_crypto_ssh",
                    }),
                );
            }
        } else if inst.type_name.ends_with("websocket.Conn") {
            let cd = field(core, cat, c, "conn")
                .or_else(|| field(core, cat, c, "rwc"))
                .and_then(|cf| extract_conn_details(core, cat, cf));
            let (fd, conn_kind, local_ep, remote_ep, tls_info) = conn_json(&cd);
            let subprotocol = string(core, cat, c, "subprotocol").filter(|s| !s.is_empty());
            let is_server = read_bool_field(core, cat, c, "isServer");
            let write_buf =
                field(core, cat, c, "writeBuf").and_then(|wb| read_byte_slice(core, cat, wb, 2048));
            let (wb_text, wb_hex) = write_buf
                .as_deref()
                .map(preview_bytes_utf8_or_hex)
                .unwrap_or((None, String::new()));
            if fd.is_some() || subprotocol.is_some() || write_buf.is_some() {
                push(
                    "go_websocket_conn",
                    inst.addr,
                    json!({
                        "address": format!("{:#x}", inst.addr),
                        "category": "net",
                        "type_name": inst.type_name,
                        "subprotocol": subprotocol,
                        "is_server": is_server,
                        "write_buf_text": wb_text,
                        "write_buf_hex": (!wb_hex.is_empty()).then_some(wb_hex),
                        "fd": fd,
                        "conn_kind": conn_kind,
                        "local_endpoint": local_ep,
                        "remote_endpoint": remote_ep,
                        "tls": tls_info,
                        "holder": inst.holder,
                        "basis": "websocket_Conn",
                    }),
                );
            }
        }
    }
}

fn recover_cipher_contexts<F>(
    core: &ElfCore,
    cat: &TypeCatalog,
    instances: &[TypedInstance],
    push: &mut F,
) where
    F: FnMut(&str, u64, Value),
{
    for inst in instances {
        let is_cbc = inst.type_name == "crypto/cipher.cbc"
            || inst.type_name == "crypto/cipher.cbcEncrypter"
            || inst.type_name == "crypto/cipher.cbcDecrypter"
            || inst.type_name.ends_with(".cbcEncrypter")
            || inst.type_name.ends_with(".cbcDecrypter");
        let is_ctr =
            inst.type_name == "crypto/cipher.ctr" || inst.type_name.ends_with("cipher.ctr");
        let is_cfb =
            inst.type_name == "crypto/cipher.cfb" || inst.type_name.ends_with("cipher.cfb");
        let is_ofb =
            inst.type_name == "crypto/cipher.ofb" || inst.type_name.ends_with("cipher.ofb");
        let is_xchacha = inst
            .type_name
            .ends_with("chacha20poly1305.chacha20poly1305")
            || inst
                .type_name
                .ends_with("chacha20poly1305.xchacha20poly1305");
        let c = Cursor {
            addr: inst.addr,
            typ: inst.type_va,
        };
        if is_xchacha {
            if let Some(key) = extract_chacha_key(core, cat, c, 0) {
                push(
                    "go_cipher_context",
                    inst.addr,
                    json!({
                        "address": format!("{:#x}", inst.addr),
                        "category": "crypto",
                        "mode": if inst.type_name.contains("xchacha") { "XChaCha20-Poly1305" } else { "ChaCha20-Poly1305" },
                        "type_name": inst.type_name,
                        "keys_hex": vec![hex::encode(key)],
                        "holder": inst.holder,
                        "basis": "go_chacha20poly1305",
                    }),
                );
            }
            continue;
        }
        if !is_cbc && !is_ctr && !is_cfb && !is_ofb {
            continue;
        }
        let keys = field(core, cat, c, "b")
            .or_else(|| field(core, cat, c, "block"))
            .and_then(|b| extract_aes_keys(core, cat, b, 0))
            .unwrap_or_default();
        let iv = field(core, cat, c, "iv")
            .or_else(|| field(core, cat, c, "ctr"))
            .or_else(|| field(core, cat, c, "next"))
            .and_then(|f| read_byte_slice(core, cat, f, 32))
            .filter(|b| b.len() == 16);
        if keys.is_empty() && iv.is_none() {
            continue;
        }
        let (mode, basis) = if is_cbc {
            ("AES-CBC", "go_crypto_cipher_cbc")
        } else if is_ctr {
            ("AES-CTR", "go_crypto_cipher_ctr")
        } else if is_cfb {
            ("AES-CFB", "go_crypto_cipher_cfb")
        } else {
            ("AES-OFB", "go_crypto_cipher_ofb")
        };
        push(
            "go_cipher_context",
            inst.addr,
            json!({
                "address": format!("{:#x}", inst.addr),
                "category": "crypto",
                "mode": mode,
                "type_name": inst.type_name,
                "keys_hex": keys.into_iter().map(hex::encode).collect::<Vec<_>>(),
                "iv_hex": iv.map(hex::encode),
                "holder": inst.holder,
                "basis": basis,
            }),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_go_libs_http2_hpack_bufio_exec_k8s_cloud_db_ssh() {
        let mut mem = vec![0u8; 0x10000];
        let write_word = |buf: &mut [u8], va: u64, val: u64| {
            let off = (va - 0x10000) as usize;
            buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
        };
        let write_u32 = |buf: &mut [u8], va: u64, val: u32| {
            let off = (va - 0x10000) as usize;
            buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
        };
        let write_str = |buf: &mut [u8], field_va: u64, data_va: u64, s: &str| {
            let doff = (data_va - 0x10000) as usize;
            buf[doff..doff + s.len()].copy_from_slice(s.as_bytes());
            write_word(buf, field_va, data_va);
            write_word(buf, field_va + 8, s.len() as u64);
        };
        let write_bytes = |buf: &mut [u8], slice_va: u64, data_va: u64, b: &[u8], cap: u64| {
            let doff = (data_va - 0x10000) as usize;
            buf[doff..doff + b.len()].copy_from_slice(b);
            write_word(buf, slice_va, data_va);
            write_word(buf, slice_va + 8, b.len() as u64);
            write_word(buf, slice_va + 16, cap);
        };

        let mut types = HashMap::new();
        let mut add =
            |addr: u64, name: &str, kind: u8, elem: u64, size: u64, flds: Vec<(&str, u64, u64)>| {
                types.insert(
                    addr,
                    AbiTypeInfo {
                        addr,
                        size,
                        ptr_bytes: size,
                        tflag: 0,
                        _align: 8,
                        kind_raw: kind,
                        kind,
                        name: name.into(),
                        elem,
                        array_len: 0,
                        fields: flds
                            .into_iter()
                            .map(|(n, typ, offset)| AbiStructField {
                                name: n.into(),
                                typ,
                                offset,
                            })
                            .collect(),
                        map_layout: None,
                    },
                );
            };
        add(1, "string", KIND_STRING, 0, 16, vec![]);
        add(2, "int", KIND_INT, 0, 8, vec![]);
        add(3, "uint32", KIND_UINT32, 0, 4, vec![]);
        add(4, "[]byte", KIND_SLICE, 5, 24, vec![]);
        add(5, "uint8", KIND_UINT8, 0, 1, vec![]);
        add(6, "[]string", KIND_SLICE, 1, 24, vec![]);
        add(7, "io.Reader", KIND_INTERFACE, 0, 16, vec![]);
        add(8, "os.File", KIND_STRUCT, 0, 8, vec![("file", 9, 0)]);
        add(9, "*os.file", KIND_PTR, 10, 8, vec![]);
        add(
            10,
            "os.file",
            KIND_STRUCT,
            0,
            32,
            vec![("pfd", 11, 0), ("name", 1, 8)],
        );
        add(11, "poll.FD", KIND_STRUCT, 0, 8, vec![("Sysfd", 2, 0)]);
        add(12, "*os.File", KIND_PTR, 8, 8, vec![]);
        add(
            13,
            "bufio.Reader",
            KIND_STRUCT,
            0,
            48,
            vec![("buf", 4, 0), ("rd", 7, 24), ("r", 2, 40), ("w", 2, 48)],
        );
        add(
            14,
            "hpack.HeaderField",
            KIND_STRUCT,
            0,
            40,
            vec![("Name", 1, 0), ("Value", 1, 16), ("Sensitive", 15, 32)],
        );
        add(15, "bool", KIND_BOOL, 0, 1, vec![]);
        add(16, "[]hpack.HeaderField", KIND_SLICE, 14, 24, vec![]);
        add(
            17,
            "hpack.headerFieldTable",
            KIND_STRUCT,
            0,
            24,
            vec![("ents", 16, 0)],
        );
        add(
            18,
            "hpack.Decoder",
            KIND_STRUCT,
            0,
            24,
            vec![("dynTab", 17, 0)],
        );
        add(19, "*os.Process", KIND_PTR, 20, 8, vec![]);
        add(20, "os.Process", KIND_STRUCT, 0, 8, vec![("Pid", 2, 0)]);
        add(
            21,
            "os/exec.Cmd",
            KIND_STRUCT,
            0,
            64,
            vec![
                ("Path", 1, 0),
                ("Args", 6, 16),
                ("Stdin", 7, 40),
                ("Process", 19, 56),
            ],
        );
        add(
            22,
            "tls.Config",
            KIND_STRUCT,
            0,
            48,
            vec![("ServerName", 1, 0), ("CertData", 4, 16)],
        );
        add(
            23,
            "k8s.io/client-go/rest.Config",
            KIND_STRUCT,
            0,
            96,
            vec![
                ("Host", 1, 0),
                ("BearerToken", 1, 16),
                ("TLSClientConfig", 22, 32),
            ],
        );
        add(
            24,
            "golang.org/x/oauth2.Token",
            KIND_STRUCT,
            0,
            32,
            vec![("AccessToken", 1, 0), ("TokenType", 1, 16)],
        );
        add(
            25,
            "redis.Options",
            KIND_STRUCT,
            0,
            48,
            vec![("Addr", 1, 0), ("Username", 1, 16), ("Password", 1, 32)],
        );

        // 1. bufio.Reader at 0x11000 wrapping *os.File at 0x11100
        let bufio_addr = 0x11000u64;
        write_bytes(&mut mem, bufio_addr, 0x18000, b"CONSUMED_UNREAD_HTTP", 20);
        write_word(&mut mem, bufio_addr + 24, 0x20000); // itab -> *os.File
        write_word(&mut mem, bufio_addr + 32, 0x11100);
        write_word(&mut mem, bufio_addr + 40, 8); // r=8 ("CONSUMED")
        write_word(&mut mem, bufio_addr + 48, 20); // w=20 ("_UNREAD_HTTP")
        write_word(&mut mem, 0x11100, 0x11120); // os.File.file -> *os.file
        write_word(&mut mem, 0x11120, 7); // Sysfd = 7
        write_str(&mut mem, 0x11128, 0x18100, "pipe:[777]");

        // 2. hpack.Decoder at 0x11200 with 1 header entry
        let hdec_addr = 0x11200u64;
        write_word(&mut mem, hdec_addr, 0x11240);
        write_word(&mut mem, hdec_addr + 8, 1);
        write_word(&mut mem, hdec_addr + 16, 4);
        write_str(&mut mem, 0x11240, 0x18200, "authorization");
        write_str(&mut mem, 0x11256, 0x18240, "Bearer tok-v7-test");
        mem[(0x11240 + 32 - 0x10000) as usize] = 1;

        // 3. os/exec.Cmd at 0x11300
        let cmd_addr = 0x11300u64;
        write_str(&mut mem, cmd_addr, 0x18300, "/bin/sh");
        write_word(&mut mem, cmd_addr + 16, 0x11380); // Args ptr
        write_word(&mut mem, cmd_addr + 24, 2);
        write_word(&mut mem, cmd_addr + 32, 2);
        write_str(&mut mem, 0x11380, 0x18320, "sh");
        write_str(&mut mem, 0x11396, 0x18340, "-c");
        write_word(&mut mem, cmd_addr + 40, 0x20000);
        write_word(&mut mem, cmd_addr + 48, 0x11100);
        write_word(&mut mem, cmd_addr + 56, 0x113c0);
        write_word(&mut mem, 0x113c0, 4242);

        // 4. k8s rest.Config at 0x11400, oauth2.Token at 0x11500, redis.Options at 0x11600
        let k8s_addr = 0x11400u64;
        write_str(&mut mem, k8s_addr, 0x18400, "https://10.96.0.1:443");
        write_str(&mut mem, k8s_addr + 16, 0x18440, "eyJhbGciOiJFUzI1NiJ9.k8s");
        write_str(&mut mem, k8s_addr + 32, 0x18480, "kubernetes.default.svc");
        write_bytes(
            &mut mem,
            k8s_addr + 48,
            0x18500,
            b"-----BEGIN CERTIFICATE-----\n",
            28,
        );

        let oauth_addr = 0x11500u64;
        write_str(&mut mem, oauth_addr, 0x18600, "ya29.test_access");
        write_str(&mut mem, oauth_addr + 16, 0x18640, "Bearer");

        let redis_addr = 0x11600u64;
        write_str(&mut mem, redis_addr, 0x18700, "10.0.0.9:6379");
        write_str(&mut mem, redis_addr + 16, 0x18740, "default");
        write_str(&mut mem, redis_addr + 32, 0x18780, "redis-pass-v7");

        // Build minimal ELF64 Core
        let mut elf = vec![0u8; 0x1000];
        elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        elf[16..18].copy_from_slice(&4u16.to_le_bytes());
        elf[18..20].copy_from_slice(&62u16.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[52..54].copy_from_slice(&64u16.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&1u16.to_le_bytes());
        elf[64..68].copy_from_slice(&1u32.to_le_bytes());
        elf[68..72].copy_from_slice(&6u32.to_le_bytes());
        for (off, val) in [
            (72, 0x1000u64),
            (80, 0x10000),
            (96, mem.len() as u64),
            (104, mem.len() as u64),
            (112, 0x1000),
        ] {
            elf[off..off + 8].copy_from_slice(&val.to_le_bytes());
        }
        elf.extend(mem);
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), &elf).unwrap();
        let core = ElfCore::open(file.path()).unwrap();

        let cat = TypeCatalog {
            go_minor: GoMinorAbi::Go126,
            types: types.into_iter().collect(),
            itabs: HashMap::from([(0x20000, (7, 12))]),
            secs: ModuleSections {
                data_start: 0,
                data_end: 0,
                bss_start: 0,
                bss_end: 0,
                noptrdata_start: 0,
                noptrdata_end: 0,
                noptrbss_start: 0,
                noptrbss_end: 0,
                types: 0,
                etypes: 0,
                rodata: 0,
                gofunc: 0,
                typedesclen: 0,
                itaboffset: 0,
                itabsize: 0,
                typelinks_ptr: 0,
                typelinks_len: 0,
                itablinks_ptr: 0,
                itablinks_len: 0,
            },
        };
        let mk = |address: u64, type_name: &str| GoDecodedObject {
            address,
            holder: "test".into(),
            kind: "struct".into(),
            type_name: type_name.into(),
            value: Value::Null,
            fields: None,
            entries: None,
            channel_state: None,
            semantic_summary: None,
            elem_count: None,
        };
        let objs = vec![
            mk(bufio_addr, "bufio.Reader"),
            mk(hdec_addr, "hpack.Decoder"),
            mk(cmd_addr, "os/exec.Cmd"),
            mk(k8s_addr, "k8s.io/client-go/rest.Config"),
            mk(oauth_addr, "golang.org/x/oauth2.Token"),
            mk(redis_addr, "redis.Options"),
        ];
        let items = recover_all(&core, &cat, &objs, &[]);
        let find_kind = |k: &str| items.iter().find(|(ik, _)| ik == k).map(|(_, v)| v);
        let bio = find_kind("go_bufio_buffer").expect("missing bufio.Reader");
        assert_eq!(bio["fd"], json!(7));
        assert_eq!(bio["unread_text"], json!("_UNREAD_HTTP"));
        assert_eq!(bio["consumed_residual_text"], json!("CONSUMED"));

        let hpack = find_kind("go_http2_hpack_table").expect("missing hpack table");
        assert_eq!(hpack["active"], json!(false));
        assert_eq!(
            hpack["residual_kind"],
            json!("hpack_dynamic_table_residual")
        );
        assert_eq!(hpack["headers"][0]["name"], json!("authorization"));

        let exec = find_kind("go_exec_cmd").expect("missing os/exec.Cmd");
        assert_eq!(exec["path"], json!("/bin/sh"));
        assert_eq!(exec["child_pid"], json!(4242));

        let k8s = find_kind("go_k8s_config").expect("missing k8s rest.Config");
        assert_eq!(k8s["host"], json!("https://10.96.0.1:443"));
        assert_eq!(k8s["bearer_token"], json!("eyJhbGciOiJFUzI1NiJ9.k8s"));

        let cloud = find_kind("go_cloud_credential").expect("missing oauth2.Token");
        assert_eq!(cloud["access_token"], json!("ya29.test_access"));

        let db = find_kind("go_db_client").expect("missing redis.Options");
        assert_eq!(db["driver"], json!("redis"));
        assert_eq!(db["password"], json!("redis-pass-v7"));
        let _ = write_u32;
    }
}
