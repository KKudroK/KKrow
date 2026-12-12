//! HTTP/1 and crypto/tls state relationships read from typed Go memory, never string proximity.
use super::*;
use crate::go_rt::GoGoroutineFrameSummary;
use kkrow_core::tls_crypto::{cipher_suite_name, tls_version_label, TlsAeadMode, TlsHalfConnState};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy)]
pub(super) struct Cursor {
    pub(super) addr: u64,
    pub(super) typ: u64,
}

pub(super) fn resolve(core: &ElfCore, cat: &TypeCatalog, mut c: Cursor) -> Option<Cursor> {
    for _ in 0..8 {
        let ty = cat.types.get(&c.typ)?;
        match ty.kind {
            KIND_PTR => {
                c = Cursor {
                    addr: core.read_u64(c.addr)?,
                    typ: ty.elem,
                };
            }
            KIND_INTERFACE => {
                let tab = core.read_u64(c.addr)?;
                let concrete = if let Some(&(_, concrete)) = cat.itabs.get(&tab) {
                    concrete
                } else if cat.types.contains_key(&tab) {
                    // Empty interface (`any` / eface) stores *abi.Type directly in word 0.
                    tab
                } else if let (Some(inter), Some(conc)) =
                    (core.read_u64(tab), core.read_u64(tab.saturating_add(8)))
                {
                    if cat
                        .types
                        .get(&inter)
                        .is_some_and(|it| it.kind == KIND_INTERFACE)
                        && cat.types.contains_key(&conc)
                    {
                        conc
                    } else {
                        return None;
                    }
                } else {
                    return None;
                };
                let t = cat.types.get(&concrete)?;
                if t.kind == KIND_PTR {
                    c = Cursor {
                        addr: core.read_u64(c.addr + 8)?,
                        typ: t.elem,
                    };
                } else if t.kind == KIND_STRUCT && !t.direct_iface() {
                    c = Cursor {
                        addr: core.read_u64(c.addr + 8)?,
                        typ: concrete,
                    };
                } else {
                    return None;
                }
            }
            _ => return (c.addr != 0 && core.find_mapping(c.addr)?.is_readable()).then_some(c),
        }
    }
    None
}

pub(super) fn field(core: &ElfCore, cat: &TypeCatalog, c: Cursor, name: &str) -> Option<Cursor> {
    let c = resolve(core, cat, c)?;
    let ty = cat.types.get(&c.typ)?;
    if ty.kind != KIND_STRUCT {
        return None;
    }
    let f = ty.fields.iter().find(|f| f.name == name)?;
    Some(Cursor {
        addr: c.addr.checked_add(f.offset)?,
        typ: f.typ,
    })
}

pub(super) fn path(
    core: &ElfCore,
    cat: &TypeCatalog,
    mut c: Cursor,
    names: &[&str],
) -> Option<Cursor> {
    for name in names {
        c = field(core, cat, c, name)?;
    }
    Some(c)
}

pub(super) fn string(core: &ElfCore, cat: &TypeCatalog, c: Cursor, name: &str) -> Option<String> {
    let f = field(core, cat, c, name)?;
    (cat.types.get(&f.typ)?.kind == KIND_STRING).then(|| read_go_string(core, f.addr))?
}

pub(super) fn endpoint(core: &ElfCore, cat: &TypeCatalog, c: Cursor) -> Option<String> {
    let c = resolve(core, cat, c)?;
    let tname = cat.types.get(&c.typ)?.name.as_str();
    match tname {
        "net.UnixAddr" => {
            let name = string(core, cat, c, "Name")?;
            if name.is_empty() {
                return None;
            }
            if name.starts_with('@') {
                return Some(format!("unix:{name}"));
            }
            let net = string(core, cat, c, "Net")
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "unix".to_string());
            Some(format!("{net}://{name}"))
        }
        "net.TCPAddr" | "net.UDPAddr" | "net.IPAddr" => {
            let ip = field(core, cat, c, "IP")?;
            let ptr = core.read_u64(ip.addr)?;
            let len = core.read_u64(ip.addr + 8)?;
            let ip = match len {
                4 => std::net::IpAddr::V4(std::net::Ipv4Addr::from(
                    <[u8; 4]>::try_from(core.read_virt(ptr, 4)?).ok()?,
                )),
                16 => {
                    let v = std::net::Ipv6Addr::from(
                        <[u8; 16]>::try_from(core.read_virt(ptr, 16)?).ok()?,
                    );
                    v.to_ipv4_mapped()
                        .map(std::net::IpAddr::V4)
                        .unwrap_or(std::net::IpAddr::V6(v))
                }
                _ => return None,
            };
            if tname == "net.IPAddr" {
                return Some(ip.to_string());
            }
            let port = core.read_u64(field(core, cat, c, "Port")?.addr)?;
            if !(1..=65535).contains(&port) {
                return None;
            }
            let sa = std::net::SocketAddr::new(ip, port as u16).to_string();
            if tname == "net.UDPAddr" {
                Some(format!("udp://{sa}"))
            } else {
                Some(sa)
            }
        }
        _ => None,
    }
}

pub(super) struct HttpAndCriRecovery {
    pub requests: Vec<Value>,
    pub clients: Vec<Value>,
    pub cri_objects: Vec<Value>,
    pub tls_sessions: Vec<Value>,
}

fn is_tls_conn_type_name(name: &str) -> bool {
    name == "tls.Conn" || name == "crypto/tls.Conn" || name.ends_with("/tls.Conn")
}

pub(super) fn read_byte_array(
    core: &ElfCore,
    cat: &TypeCatalog,
    c: Cursor,
    exact_len: usize,
) -> Option<Vec<u8>> {
    let ty = cat.types.get(&c.typ)?;
    if ty.kind != KIND_ARRAY || ty.size < exact_len as u64 {
        return None;
    }
    core.read_virt(c.addr, exact_len)
}

pub(super) fn read_byte_slice(
    core: &ElfCore,
    cat: &TypeCatalog,
    c: Cursor,
    max_len: usize,
) -> Option<Vec<u8>> {
    let ty = cat.types.get(&c.typ)?;
    if ty.kind != KIND_SLICE {
        return None;
    }
    let ptr = core.read_u64(c.addr)?;
    let len = core.read_u64(c.addr + 8)?;
    if len == 0 || ptr == 0 || len > 262_144 {
        return None;
    }
    core.read_virt(ptr, (len as usize).min(max_len))
}

fn read_u32_array_or_slice(
    core: &ElfCore,
    cat: &TypeCatalog,
    c: Cursor,
    min_bytes: usize,
) -> Option<Vec<u8>> {
    let ty = cat.types.get(&c.typ)?;
    match ty.kind {
        KIND_ARRAY => {
            if ty.size < min_bytes as u64 {
                return None;
            }
            core.read_virt(c.addr, min_bytes)
        }
        KIND_SLICE => {
            let ptr = core.read_u64(c.addr)?;
            let len = core.read_u64(c.addr + 8)?;
            if ptr == 0 || len > 4096 || len.saturating_mul(4) < min_bytes as u64 {
                return None;
            }
            core.read_virt(ptr, min_bytes)
        }
        _ => None,
    }
}

pub(super) fn extract_aes_keys(
    core: &ElfCore,
    cat: &TypeCatalog,
    c: Cursor,
    depth: usize,
) -> Option<Vec<Vec<u8>>> {
    if depth > 6 {
        return None;
    }
    let resolved = resolve(core, cat, c)?;
    let ty = cat.types.get(&resolved.typ)?;
    if ty.kind != KIND_STRUCT {
        return None;
    }

    if let (Some(rf), Some(ef)) = (
        field(core, cat, resolved, "rounds"),
        field(core, cat, resolved, "enc"),
    ) {
        let rounds = match cat.types.get(&rf.typ).map(|t| t.size) {
            Some(4) => core.read_u32(rf.addr).map(u64::from)?,
            _ => core.read_u64(rf.addr)?,
        };
        let key_len = match rounds {
            10 => 16usize,
            12 => 24usize,
            14 => 32usize,
            _ => return None,
        };
        let raw = read_u32_array_or_slice(core, cat, ef, key_len)?;
        if raw.len() != key_len || raw.iter().all(|&b| b == 0) {
            return None;
        }
        let mut swapped = Vec::with_capacity(key_len);
        for chunk in raw.chunks_exact(4) {
            swapped.extend_from_slice(&[chunk[3], chunk[2], chunk[1], chunk[0]]);
        }
        let mut candidates = vec![raw];
        if swapped != candidates[0] {
            candidates.push(swapped);
        }
        return Some(candidates);
    }

    for f in &ty.fields {
        let Some(fty) = cat.types.get(&f.typ) else {
            continue;
        };
        if !matches!(fty.kind, KIND_STRUCT | KIND_PTR | KIND_INTERFACE) {
            continue;
        }
        let sub = Cursor {
            addr: resolved.addr.checked_add(f.offset)?,
            typ: f.typ,
        };
        if let Some(found) = extract_aes_keys(core, cat, sub, depth + 1) {
            return Some(found);
        }
    }
    None
}

pub(super) fn extract_chacha_key(
    core: &ElfCore,
    cat: &TypeCatalog,
    c: Cursor,
    depth: usize,
) -> Option<Vec<u8>> {
    if depth > 4 {
        return None;
    }
    let resolved = resolve(core, cat, c)?;
    let ty = cat.types.get(&resolved.typ)?;
    if ty.kind != KIND_STRUCT {
        return None;
    }
    if ty.name.contains("chacha20poly1305") && !ty.name.contains("xchacha") {
        if let Some(kf) = field(core, cat, resolved, "key") {
            let key = read_byte_array(core, cat, kf, 32)?;
            if key.iter().any(|&b| b != 0) {
                return Some(key);
            }
        }
    }
    for f in &ty.fields {
        let Some(fty) = cat.types.get(&f.typ) else {
            continue;
        };
        if !matches!(fty.kind, KIND_STRUCT | KIND_PTR | KIND_INTERFACE) {
            continue;
        }
        let sub = Cursor {
            addr: resolved.addr.checked_add(f.offset)?,
            typ: f.typ,
        };
        if let Some(found) = extract_chacha_key(core, cat, sub, depth + 1) {
            return Some(found);
        }
    }
    None
}

fn extract_half_conn_state(
    core: &ElfCore,
    cat: &TypeCatalog,
    hc_cur: Cursor,
    fallback_vers: Option<u16>,
    cipher_suite: Option<u16>,
) -> Option<(TlsHalfConnState, Option<String>)> {
    let hc = resolve(core, cat, hc_cur)?;
    let version = field(core, cat, hc, "version")
        .and_then(|f| read_u16(core, f.addr))
        .filter(|&v| v != 0)
        .or(fallback_vers)?;
    let seq_bytes = field(core, cat, hc, "seq").and_then(|f| read_byte_array(core, cat, f, 8))?;
    let seq = u64::from_be_bytes(<[u8; 8]>::try_from(seq_bytes.as_slice()).ok()?);
    let traffic_secret_hex = field(core, cat, hc, "trafficSecret")
        .and_then(|f| read_byte_slice(core, cat, f, 128))
        .filter(|b| !b.is_empty())
        .map(hex::encode);

    let wrapper = field(core, cat, hc, "cipher").and_then(|c| resolve(core, cat, c))?;
    let wrapper_name = cat.types.get(&wrapper.typ)?.name.as_str();
    let short_name = wrapper_name.rsplit('.').next().unwrap_or(wrapper_name);

    let (mode, nonce_material, key_candidates) = match short_name {
        "prefixNonceAEAD" => {
            let nonce12 = field(core, cat, wrapper, "nonce")
                .and_then(|f| read_byte_array(core, cat, f, 12))?;
            let aead = field(core, cat, wrapper, "aead")?;
            let keys = extract_aes_keys(core, cat, aead, 0)?;
            (TlsAeadMode::PrefixNonceAesGcm, nonce12[..4].to_vec(), keys)
        }
        "xorNonceAEAD" => {
            let mask = field(core, cat, wrapper, "nonceMask")
                .and_then(|f| read_byte_array(core, cat, f, 12))?;
            let aead = field(core, cat, wrapper, "aead")?;
            if let Some(chacha_key) = extract_chacha_key(core, cat, aead, 0) {
                (
                    TlsAeadMode::XorNonceChaCha20Poly1305,
                    mask,
                    vec![chacha_key],
                )
            } else {
                let keys = extract_aes_keys(core, cat, aead, 0)?;
                (TlsAeadMode::XorNonceAesGcm, mask, keys)
            }
        }
        _ => return None,
    };

    Some((
        TlsHalfConnState {
            tls_version: version,
            cipher_suite,
            mode,
            key_candidates,
            nonce_material,
            seq,
        },
        traffic_secret_hex,
    ))
}

pub(super) fn read_bytes_buffer_unread(
    core: &ElfCore,
    cat: &TypeCatalog,
    buf_cur: Cursor,
) -> Option<Vec<u8>> {
    let resolved = resolve(core, cat, buf_cur)?;
    let slice_f = field(core, cat, resolved, "buf")?;
    if cat.types.get(&slice_f.typ)?.kind != KIND_SLICE {
        return None;
    }
    let ptr = core.read_u64(slice_f.addr)?;
    let len = core.read_u64(slice_f.addr + 8)?;
    let off = field(core, cat, resolved, "off")
        .and_then(|f| core.read_u64(f.addr))
        .unwrap_or(0);
    if ptr == 0 || (off as i64) < 0 || off >= len || len > 262_144 {
        return None;
    }
    let avail = ((len - off) as usize).min(65_536);
    let slice_va = ptr.checked_add(off)?;
    core.read_virt(slice_va, avail)
}

fn read_bytes_reader_unread(core: &ElfCore, cat: &TypeCatalog, rdr_cur: Cursor) -> Option<Vec<u8>> {
    let resolved = resolve(core, cat, rdr_cur)?;
    let slice_f = field(core, cat, resolved, "s")?;
    if cat.types.get(&slice_f.typ)?.kind != KIND_SLICE {
        return None;
    }
    let ptr = core.read_u64(slice_f.addr)?;
    let len = core.read_u64(slice_f.addr + 8)?;
    let idx = field(core, cat, resolved, "i")
        .and_then(|f| core.read_u64(f.addr))
        .unwrap_or(0);
    if ptr == 0 || (idx as i64) < 0 || idx >= len || len > 262_144 {
        return None;
    }
    let avail = ((len - idx) as usize).min(65_536);
    let slice_va = ptr.checked_add(idx)?;
    core.read_virt(slice_va, avail)
}

fn read_bytes_reader_consumed(
    core: &ElfCore,
    cat: &TypeCatalog,
    rdr_cur: Cursor,
) -> Option<Vec<u8>> {
    let resolved = resolve(core, cat, rdr_cur)?;
    let slice_f = field(core, cat, resolved, "s")?;
    if cat.types.get(&slice_f.typ)?.kind != KIND_SLICE {
        return None;
    }
    let ptr = core.read_u64(slice_f.addr)?;
    let len = core.read_u64(slice_f.addr + 8)?;
    let idx = field(core, cat, resolved, "i")
        .and_then(|f| core.read_u64(f.addr))
        .unwrap_or(0);
    if ptr == 0 || idx == 0 || idx > len || len > 262_144 {
        return None;
    }
    let take = (idx as usize).min(65_536);
    core.read_virt(ptr, take)
}

fn read_bytes_buffer_consumed(
    core: &ElfCore,
    cat: &TypeCatalog,
    buf_cur: Cursor,
) -> Option<Vec<u8>> {
    let resolved = resolve(core, cat, buf_cur)?;
    let slice_f = field(core, cat, resolved, "buf")?;
    if cat.types.get(&slice_f.typ)?.kind != KIND_SLICE {
        return None;
    }
    let ptr = core.read_u64(slice_f.addr)?;
    let cap = core.read_u64(slice_f.addr + 16)?;
    let off = field(core, cat, resolved, "off")
        .and_then(|f| core.read_u64(f.addr))
        .unwrap_or(0);
    if ptr == 0 || off == 0 || off > cap || cap > 262_144 {
        return None;
    }
    let take = (off as usize).min(65_536);
    core.read_virt(ptr, take)
}

pub(super) struct ConnDetails {
    pub(super) conn_kind: String,
    pub(super) fd: Option<u64>,
    pub(super) local_endpoint: Option<String>,
    pub(super) remote_endpoint: Option<String>,
    pub(super) tls: Option<Value>,
}

pub(super) fn extract_conn_details(
    core: &ElfCore,
    cat: &TypeCatalog,
    mut cur: Cursor,
) -> Option<ConnDetails> {
    let mut tls: Option<Value> = None;
    for _ in 0..8 {
        let resolved = resolve(core, cat, cur)?;
        let ty = cat.types.get(&resolved.typ)?;
        let tname = ty.name.as_str();
        if tname == "os.File" || tname == "os.file" {
            let osfile = if tname == "os.File" {
                field(core, cat, resolved, "file").and_then(|c| resolve(core, cat, c))?
            } else {
                resolved
            };
            let fd = path(core, cat, osfile, &["pfd", "Sysfd"])
                .and_then(|c| core.read_u64(c.addr))
                .filter(|&n| n < 1 << 20);
            let fname = string(core, cat, osfile, "name").filter(|s| !s.is_empty());
            return Some(ConnDetails {
                conn_kind: "os.File".to_string(),
                fd,
                local_endpoint: fname,
                remote_endpoint: None,
                tls,
            });
        }
        if tname == "tls.Conn" || tname.ends_with("/tls.Conn") {
            let is_client = field(core, cat, resolved, "isClient")
                .and_then(|f| read_u8(core, f.addr))
                .map(|b| b != 0);
            let server_name = string(core, cat, resolved, "serverName")
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    field(core, cat, resolved, "config")
                        .and_then(|cfg| string(core, cat, cfg, "ServerName"))
                        .filter(|s| !s.is_empty())
                });
            let vers = field(core, cat, resolved, "vers").and_then(|f| read_u16(core, f.addr));
            let cipher_suite =
                field(core, cat, resolved, "cipherSuite").and_then(|f| read_u16(core, f.addr));
            let handshakes = field(core, cat, resolved, "handshakes")
                .and_then(|f| core.read_u64(f.addr))
                .map(|v| v as i64);
            tls = Some(json!({
                "is_client": is_client,
                "server_name": server_name,
                "tls_version": vers.map(|v| format!("{v:#x}")),
                "cipher_suite": cipher_suite.map(|v| format!("{v:#x}")),
                "handshakes": handshakes,
                "tls_conn_address": format!("{:#x}", resolved.addr),
            }));
            if let Some(inner) = field(core, cat, resolved, "conn") {
                cur = inner;
                continue;
            }
            return Some(ConnDetails {
                conn_kind: tname.to_string(),
                fd: None,
                local_endpoint: None,
                remote_endpoint: None,
                tls,
            });
        }

        let is_net_conn = matches!(tname, "net.TCPConn" | "net.UnixConn" | "net.UDPConn");
        let netfd = if tname == "net.netFD" {
            Some(resolved)
        } else if is_net_conn {
            path(core, cat, resolved, &["conn", "fd"]).and_then(|c| resolve(core, cat, c))
        } else {
            // Unwrap wrapper structs (e.g. gRPC/containerd net.Conn wrappers) up to the depth limit.
            if let Some(inner) = ["conn", "Conn", "rwc", "netConn"]
                .into_iter()
                .find_map(|fname| field(core, cat, resolved, fname))
            {
                cur = inner;
                continue;
            }
            return tls.map(|t| ConnDetails {
                conn_kind: tname.to_string(),
                fd: None,
                local_endpoint: None,
                remote_endpoint: None,
                tls: Some(t),
            });
        };

        let fd = netfd
            .and_then(|c| path(core, cat, c, &["pfd", "Sysfd"]))
            .and_then(|c| core.read_u64(c.addr))
            .filter(|&n| n < 1 << 20);
        let local = netfd
            .and_then(|c| field(core, cat, c, "laddr"))
            .and_then(|c| endpoint(core, cat, c));
        let remote = netfd
            .and_then(|c| field(core, cat, c, "raddr"))
            .and_then(|c| endpoint(core, cat, c));
        let conn_kind = if tls.is_some() {
            format!("tls+{tname}")
        } else {
            tname.to_string()
        };
        return Some(ConnDetails {
            conn_kind,
            fd,
            local_endpoint: local,
            remote_endpoint: remote,
            tls,
        });
    }
    None
}

fn find_stack_refs(
    core: &ElfCore,
    stacks: &[(u64, u64, u64, u64)],
    needles: &[u64],
) -> Vec<(u64, Vec<u64>)> {
    let mut matched = Vec::new();
    for &(goid, lo, hi, sp) in stacks {
        if sp < lo || sp >= hi || hi - sp > 256 << 10 {
            continue;
        }
        let Some(bytes) = core.read_virt(sp, (hi - sp) as usize) else {
            continue;
        };
        let mut found_for_g = vec![Vec::new(); needles.len()];
        for (i, b) in bytes.chunks_exact(8).enumerate() {
            let word = u64::from_le_bytes(b.try_into().unwrap());
            for (ni, &target) in needles.iter().enumerate() {
                if word == target {
                    found_for_g[ni].push(sp + i as u64 * 8);
                }
            }
        }
        if found_for_g.iter().all(|v| !v.is_empty()) {
            let flat: Vec<u64> = found_for_g.into_iter().flatten().collect();
            matched.push((goid, flat));
        }
    }
    matched
}

fn decode_http_headers(core: &ElfCore, cat: &TypeCatalog, req: Cursor) -> Map<String, Value> {
    let mut out = Map::new();
    let Some(hdr_f) = field(core, cat, req, "Header") else {
        return out;
    };
    let Some(hdr_ty) = cat.types.get(&hdr_f.typ) else {
        return out;
    };
    if hdr_ty.kind != KIND_MAP {
        return out;
    }
    let Some(map_va) = core.read_u64(hdr_f.addr) else {
        return out;
    };
    if map_va == 0 {
        return out;
    }
    let mut guard = DecodeGuard::new();
    let entries = decode_swiss_map(core, cat, hdr_ty, map_va, 0, &mut guard);
    for entry in entries.into_iter().take(24) {
        let Some(k) = entry.get("key").and_then(|v| v.as_str()) else {
            continue;
        };
        let val = entry.get("value").cloned().unwrap_or(Value::Null);
        let joined = match &val {
            Value::Array(arr) => {
                let parts: Vec<&str> = arr
                    .iter()
                    .filter_map(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .collect();
                (!parts.is_empty()).then(|| parts.join(", "))
            }
            Value::String(s) if !s.is_empty() => Some(s.clone()),
            _ => None,
        };
        if let Some(sv) = joined {
            out.insert(k.to_string(), json!(sv));
        }
    }
    out
}

fn decode_http_body(
    core: &ElfCore,
    cat: &TypeCatalog,
    req: Cursor,
) -> Option<(String, String, usize)> {
    let mut cur = field(core, cat, req, "Body")?;
    for _ in 0..6 {
        let resolved = resolve(core, cat, cur)?;
        let ty = cat.types.get(&resolved.typ)?;
        let tname = ty.name.as_str();
        if tname == "bytes.Buffer" || tname.ends_with("/bytes.Buffer") {
            let slice_f = field(core, cat, resolved, "buf")?;
            if cat.types.get(&slice_f.typ)?.kind != KIND_SLICE {
                return None;
            }
            let ptr = core.read_u64(slice_f.addr)?;
            let len = core.read_u64(slice_f.addr + 8)?;
            let cap = core.read_u64(slice_f.addr + 16)?;
            let off = field(core, cat, resolved, "off")
                .and_then(|f| core.read_u64(f.addr))
                .unwrap_or(0);
            let total = len.max(off);
            if ptr == 0 || total == 0 || total > cap || cap > 262_144 {
                return None;
            }
            let bytes = core.read_virt(ptr, (total as usize).min(16_384))?;
            if bytes.iter().all(|&b| b == 0) {
                return None;
            }
            let text = String::from_utf8_lossy(&bytes[..bytes.len().min(4096)]).into_owned();
            return Some((text, tname.to_string(), total as usize));
        }
        if tname == "bytes.Reader" || tname.ends_with("/bytes.Reader") {
            let slice_f = field(core, cat, resolved, "s")?;
            if cat.types.get(&slice_f.typ)?.kind != KIND_SLICE {
                return None;
            }
            let ptr = core.read_u64(slice_f.addr)?;
            let len = core.read_u64(slice_f.addr + 8)?;
            if ptr == 0 || len == 0 || len > 262_144 {
                return None;
            }
            let bytes = core.read_virt(ptr, (len as usize).min(16_384))?;
            if bytes.iter().all(|&b| b == 0) {
                return None;
            }
            let text = String::from_utf8_lossy(&bytes[..bytes.len().min(4096)]).into_owned();
            return Some((text, tname.to_string(), len as usize));
        }
        if tname == "strings.Reader" || tname.ends_with("/strings.Reader") {
            let s = string(core, cat, resolved, "s").filter(|s| !s.is_empty())?;
            let total = s.len();
            let text = if total > 4096 {
                s.chars().take(4096).collect()
            } else {
                s
            };
            return Some((text, tname.to_string(), total));
        }
        if tname == "bufio.Reader" || tname.ends_with("/bufio.Reader") {
            let slice_f = field(core, cat, resolved, "buf")?;
            if cat.types.get(&slice_f.typ)?.kind != KIND_SLICE {
                return None;
            }
            let ptr = core.read_u64(slice_f.addr)?;
            let len = core.read_u64(slice_f.addr + 8)?;
            let r = field(core, cat, resolved, "r")
                .and_then(|f| core.read_u64(f.addr))
                .unwrap_or(0);
            let w = field(core, cat, resolved, "w")
                .and_then(|f| core.read_u64(f.addr))
                .unwrap_or(0);
            if ptr == 0 || w == 0 || r >= w || w > len || len > 262_144 {
                return None;
            }
            let avail = (w - r) as usize;
            let bytes = core.read_virt(ptr.checked_add(r)?, avail.min(16_384))?;
            if bytes.iter().all(|&b| b == 0) {
                return None;
            }
            let text = String::from_utf8_lossy(&bytes[..bytes.len().min(4096)]).into_owned();
            return Some((text, tname.to_string(), avail));
        }
        let next = ["Reader", "R", "src", "body", "r"]
            .iter()
            .find_map(|fname| field(core, cat, resolved, fname));
        cur = next?;
    }
    None
}

fn extract_request_url(core: &ElfCore, cat: &TypeCatalog, req: Cursor) -> Option<String> {
    let url_cur = field(core, cat, req, "URL").and_then(|c| resolve(core, cat, c))?;
    let scheme = string(core, cat, url_cur, "Scheme").unwrap_or_default();
    let host = string(core, cat, url_cur, "Host").unwrap_or_default();
    let path_str = string(core, cat, url_cur, "Path").unwrap_or_default();
    let query = string(core, cat, url_cur, "RawQuery").unwrap_or_default();
    if scheme.is_empty() && host.is_empty() && path_str.is_empty() {
        return None;
    }
    let mut full = if !scheme.is_empty() || !host.is_empty() {
        format!("{scheme}://{host}{path_str}")
    } else {
        path_str
    };
    if !query.is_empty() {
        full.push('?');
        full.push_str(&query);
    }
    Some(full)
}

pub(super) fn recover_all(
    core: &ElfCore,
    cat: &TypeCatalog,
    objects: &[GoDecodedObject],
    stacks: &[(u64, u64, u64, u64)],
    extra_tls_addrs: &[u64],
) -> HttpAndCriRecovery {
    recover_all_with_live_heap(
        core,
        cat,
        objects,
        stacks,
        &[],
        &LiveHeapIndex::empty(),
        extra_tls_addrs,
    )
}

pub(super) fn recover_all_with_live_heap(
    core: &ElfCore,
    cat: &TypeCatalog,
    objects: &[GoDecodedObject],
    stacks: &[(u64, u64, u64, u64)],
    goroutines: &[GoGoroutineStackInfo],
    live_index: &LiveHeapIndex,
    extra_tls_addrs: &[u64],
) -> HttpAndCriRecovery {
    let (requests, server_req_addrs, server_conn_fds, mut all_tls_addrs) =
        recover_server_requests(core, cat, objects, stacks, live_index);
    let (clients, client_tls_addrs) = recover_http_clients(
        core,
        cat,
        objects,
        stacks,
        &server_req_addrs,
        &server_conn_fds,
        &all_tls_addrs,
        extra_tls_addrs,
    );
    all_tls_addrs.extend(client_tls_addrs);
    for o in objects {
        if is_tls_conn_type_name(&o.type_name) {
            all_tls_addrs.insert(o.address);
        }
    }
    all_tls_addrs.extend(extra_tls_addrs.iter().copied());
    let tls_sessions = recover_tls_sessions(core, cat, stacks, &all_tls_addrs);
    let cri_objects =
        recover_cri_objects_with_goroutines(core, cat, objects, stacks, goroutines, live_index);
    HttpAndCriRecovery {
        requests,
        clients,
        cri_objects,
        tls_sessions,
    }
}

fn is_valid_tcp_port_str(port: &str) -> bool {
    !port.is_empty()
        && port.len() <= 5
        && !port.starts_with('0')
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|p| p >= 1)
}

/// Validate an HTTP `Host` header (`host` or `host:port`) per RFC 9110/3986.
/// Rejects overwritten heap strings such as ISO-8601 timestamps (`2026-12-01T17:45:34Z`)
/// and impossible TCP ports (`198.51.100.17:575270`).
pub(crate) fn is_valid_http_host(raw: &str) -> bool {
    let s = raw.trim();
    if s.is_empty() || s.len() > 255 || s.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return false;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let Some((ip, tail)) = rest.split_once(']') else {
            return false;
        };
        if ip.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        return tail.is_empty() || tail.strip_prefix(':').is_some_and(is_valid_tcp_port_str);
    }
    let host = if let Some((h, p)) = s.split_once(':') {
        if p.contains(':') || !is_valid_tcp_port_str(p) {
            return false;
        }
        h
    } else {
        s
    };
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return true;
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    let labels_ok = host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    });
    labels_ok && host.bytes().any(|b| b.is_ascii_alphabetic())
}

/// Validate a Go `http.Request.RemoteAddr` (`ip:port` or `[ipv6]:port`).
pub(crate) fn is_valid_ip_port(raw: &str) -> bool {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix('[') {
        let Some((ip, tail)) = rest.split_once(']') else {
            return false;
        };
        return ip.parse::<std::net::Ipv6Addr>().is_ok()
            && tail.strip_prefix(':').is_some_and(is_valid_tcp_port_str);
    }
    let Some((ip, port)) = s.split_once(':') else {
        return false;
    };
    !port.contains(':') && ip.parse::<std::net::Ipv4Addr>().is_ok() && is_valid_tcp_port_str(port)
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn recover(
    core: &ElfCore,
    cat: &TypeCatalog,
    objects: &[GoDecodedObject],
    stacks: &[(u64, u64, u64, u64)],
) -> Vec<Value> {
    recover_all(core, cat, objects, stacks, &[]).requests
}

fn atomic_value(core: &ElfCore, cat: &TypeCatalog, owner: Cursor, name: &str) -> Option<u64> {
    let mut value = field(core, cat, owner, name)?;
    if cat.types.get(&value.typ)?.kind == KIND_STRUCT {
        value = field(core, cat, value, "v")?;
    }
    match cat.types.get(&value.typ)?.kind {
        KIND_BOOL | KIND_UINT8 => read_u8(core, value.addr).map(u64::from),
        KIND_UINT32 => core.read_u32(value.addr).map(u64::from),
        KIND_UINT64 => core.read_u64(value.addr),
        _ => None,
    }
}

fn http_method(core: &ElfCore, cat: &TypeCatalog, req: Cursor) -> Option<String> {
    string(core, cat, req, "Method").filter(|m| {
        !m.is_empty()
            && m.len() <= 32
            && m.bytes().all(|b| b.is_ascii_uppercase() || b == b'-')
            && m.bytes().any(|b| b.is_ascii_uppercase())
    })
}

fn response_pointer(
    core: &ElfCore,
    cat: &TypeCatalog,
    owner: Cursor,
    name: &str,
    target: &str,
) -> Option<Cursor> {
    let p = field(core, cat, owner, name)?;
    let ptr = cat.types.get(&p.typ)?;
    let dest = cat.types.get(&ptr.elem)?;
    let addr = core.read_u64(p.addr)?;
    (ptr.kind == KIND_PTR
        && dest.kind == KIND_STRUCT
        && dest.name == target
        && addr % 8 == 0
        && core.find_mapping(addr).is_some_and(|m| m.is_readable())
        && core.slice_virt(addr, 1).is_some())
    .then_some(Cursor {
        addr,
        typ: ptr.elem,
    })
}

fn valid_request_target(uri: &str) -> bool {
    !uri.bytes().any(|b| b <= b' ' || b == 0x7f)
        && (uri.starts_with('/')
            || uri == "*"
            || uri.starts_with("http://")
            || uri.starts_with("https://")
            || (uri.contains(':') && is_valid_http_host(uri)))
}

// readRequest obtains both fields from context.WithCancel. A freed response
// may still point at a request slot that now belongs to another transaction.
// In the amd64 Go funcval the first word is the entry PC. The returned
// closure captures exactly one value, the *context.cancelCtx in the next word.
fn residual_context_agrees(
    core: &ElfCore,
    cat: &TypeCatalog,
    response: Cursor,
    req: Cursor,
) -> bool {
    let (Some(cancel), Some(ctx)) = (
        field(core, cat, response, "cancelCtx"),
        field(core, cat, req, "ctx"),
    ) else {
        return true;
    };
    let Some(ctx) = resolve(core, cat, ctx) else {
        return false;
    };
    if cat.types[&ctx.typ].name != "context.cancelCtx" {
        return false;
    }
    core.read_u64(cancel.addr)
        .filter(|&addr| addr != 0 && addr % 8 == 0)
        .is_some_and(|closure| {
            core.read_u64(closure)
                .and_then(|pc| core.find_mapping(pc))
                .is_some_and(|m| m.is_executable())
                && closure.checked_add(8).and_then(|p| core.read_u64(p)) == Some(ctx.addr)
        })
}

fn corroborated_response(
    core: &ElfCore,
    cat: &TypeCatalog,
    response: Cursor,
    allocated: Option<bool>,
) -> Option<(Cursor, Cursor)> {
    let req = response_pointer(core, cat, response, "req", "http.Request")?;
    let conn = response_pointer(core, cat, response, "conn", "http.conn")?;
    let server = response_pointer(core, cat, conn, "server", "http.Server");
    let rwc = field(core, cat, conn, "rwc").is_some_and(|iface| {
        core.read_u64(iface.addr)
            .and_then(|tab| cat.itabs.get(&tab))
            .is_some_and(|&(inter, _)| inter == iface.typ && resolve(core, cat, iface).is_some())
    });
    ((server.is_some() || rwc)
        && (allocated == Some(true) || residual_context_agrees(core, cat, response, req))
        && http_method(core, cat, req).is_some()
        && (matches!(
            string(core, cat, req, "Proto").as_deref(),
            Some("HTTP/1.0" | "HTTP/1.1" | "HTTP/2.0")
        ) || string(core, cat, req, "RequestURI").is_some_and(|u| valid_request_target(&u))))
    .then_some((req, conn))
}

fn response_self_offset(cat: &TypeCatalog, ty: &AbiTypeInfo) -> Option<u64> {
    let cw = ty.fields.iter().find(|f| f.name == "cw")?;
    let res = cat
        .types
        .get(&cw.typ)?
        .fields
        .iter()
        .find(|f| f.name == "res")?;
    let ptr = cat.types.get(&res.typ)?;
    (ptr.kind == KIND_PTR && ptr.elem == ty.addr).then_some(())?;
    cw.offset
        .checked_add(res.offset)
        .filter(|off| off.checked_add(8).is_some_and(|end| end <= ty.size))
}

/// A headerless slot has no type tag. net/http initializes w.cw.res = w in
/// readRequest, which identifies the exact response even amongst same-size structs.
pub(super) fn supplement_server_responses(
    core: &ElfCore,
    cat: &TypeCatalog,
    heap: &LiveHeapIndex,
    objects: &mut Vec<GoDecodedObject>,
) {
    let Some(ty) = cat
        .types
        .values()
        .find(|t| t.kind == KIND_STRUCT && t.name == "http.response")
    else {
        return;
    };
    let header = if ty.size > 512 { 8 } else { 0 };
    let Some(total) = ty
        .size
        .checked_add(header)
        .filter(|&s| (1..=32768).contains(&s))
    else {
        return;
    };
    let class = go_size_class(total);
    let self_offset = response_self_offset(cat, ty);
    if header == 0 && self_offset.is_none() {
        return;
    }
    let mut seen: HashSet<_> = objects
        .iter()
        .filter(|o| o.type_name == ty.name)
        .map(|o| o.address)
        .collect();
    for span in heap
        .spans()
        .iter()
        .filter(|s| s.spanclass != 0 && s.spanclass & 1 == 0 && s.elemsize == class)
    {
        for i in 0..u64::from(span.nelems) {
            let slot = span.start + i * class;
            let addr = slot + header;
            if addr.checked_add(ty.size).is_none_or(|end| end > span.limit)
                || (header != 0 && core.read_u64(slot) != Some(ty.addr))
                || self_offset.is_some_and(|off| core.read_u64(addr + off) != Some(addr))
                || seen.contains(&addr)
            {
                continue;
            }
            let response = Cursor { addr, typ: ty.addr };
            let Some((req, conn)) =
                corroborated_response(core, cat, response, span.allocated(i as usize))
            else {
                continue;
            };
            seen.insert(addr);
            // Keep the corroborating fields without recursively expanding a possibly freed graph.
            let value = json!({"req":{"address":format!("{:#x}",req.addr)},"conn":{"address":format!("{:#x}",conn.addr)},
                "handlerDone":atomic_value(core,cat,response,"handlerDone").map(|v| v != 0)});
            objects.push(GoDecodedObject {
                address: addr,
                holder: format!("mspan:{:#x}", span.span_va),
                kind: "struct".into(),
                type_name: ty.name.clone(),
                fields: Some(value.clone()),
                value,
                entries: None,
                channel_state: None,
                semantic_summary: Some(
                    "Server response verified against its heap slot, request and connection".into(),
                ),
                elem_count: None,
            });
        }
    }
}

fn recover_server_requests(
    core: &ElfCore,
    cat: &TypeCatalog,
    objects: &[GoDecodedObject],
    stacks: &[(u64, u64, u64, u64)],
    heap: &LiveHeapIndex,
) -> (Vec<Value>, HashSet<u64>, HashSet<u64>, HashSet<u64>) {
    let mut server_req_addrs = HashSet::new();
    let mut server_conn_fds = HashSet::new();
    let mut tls_addrs_seen = HashSet::new();
    let Some(response_ty) = cat
        .types
        .values()
        .find(|t| t.name == "http.response" && t.kind == KIND_STRUCT)
    else {
        return (
            Vec::new(),
            server_req_addrs,
            server_conn_fds,
            tls_addrs_seen,
        );
    };
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    let self_offset = response_self_offset(cat, response_ty);
    for obj in objects.iter().filter(|o| o.type_name == "http.response") {
        if !seen.insert(obj.address) {
            continue;
        }
        let response = Cursor {
            addr: obj.address,
            typ: response_ty.addr,
        };
        let Some(req) = response_pointer(core, cat, response, "req", "http.Request") else {
            continue;
        };
        let Some(method) = http_method(core, cat, req) else {
            continue;
        };
        let uri = string(core, cat, req, "RequestURI");
        let Some(conn) = response_pointer(core, cat, response, "conn", "http.conn") else {
            continue;
        };
        let slot = heap.slot_at(response.addr);
        let allocated = slot.and_then(|(span, i)| span.allocated(i));
        let inferred = obj.holder.starts_with("mspan:");
        let allocation_unknown = slot.is_some() && allocated.is_none();
        // Independently typed roots do not need the structural checks used to
        // identify inferred heap slots or known residual bytes.
        if slot.is_some()
            && (inferred || allocated == Some(false))
            && (self_offset.is_some_and(|off| {
                response
                    .addr
                    .checked_add(off)
                    .and_then(|a| core.read_u64(a))
                    != Some(response.addr)
            }) || corroborated_response(core, cat, response, allocated).is_none())
        {
            continue;
        }
        server_req_addrs.insert(req.addr);
        let current = path(core, cat, conn, &["curReq", "v"]).and_then(|c| core.read_u64(c.addr));
        let proto = string(core, cat, req, "Proto");
        let handler_done = atomic_value(core, cat, response, "handlerDone").map(|n| n != 0);
        let conn_state = atomic_value(core, cat, conn, "curState").map(|n| n as u8);
        // curReq can survive close-after-reply and an HTTP hijack.
        let active = allocated != Some(false)
            && (!allocation_unknown
                || (!inferred && handler_done == Some(false) && conn_state == Some(1)))
            && handler_done != Some(true)
            && !matches!(conn_state, Some(2..=4))
            && current == Some(response.addr)
            && matches!(proto.as_deref(), Some("HTTP/1.0" | "HTTP/1.1"));
        let rwc = field(core, cat, conn, "rwc");
        let conn_details = rwc.and_then(|c| extract_conn_details(core, cat, c));
        if let Some(ref cd) = conn_details {
            if let Some(fd) = cd.fd.filter(|_| active) {
                server_conn_fds.insert(fd);
            }
            if let Some(addr) = cd
                .tls
                .as_ref()
                .and_then(|t| t.get("tls_conn_address"))
                .and_then(|v| v.as_str())
                .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            {
                tls_addrs_seen.insert(addr);
            }
        }
        let fd = conn_details.as_ref().and_then(|c| c.fd);
        let local = conn_details.as_ref().and_then(|c| c.local_endpoint.clone());
        let remote = conn_details
            .as_ref()
            .and_then(|c| c.remote_endpoint.clone());
        let tls = conn_details.as_ref().and_then(|c| c.tls.clone());
        let mut refs = Vec::new();
        if active {
            for &(goid, lo, hi, sp) in stacks {
                if sp < lo || sp >= hi || hi - sp > 256 << 10 {
                    continue;
                }
                let Some(bytes) = core.read_virt(sp, (hi - sp) as usize) else {
                    continue;
                };
                let mut req_slots = Vec::new();
                let mut response_slots = Vec::new();
                for (i, b) in bytes.chunks_exact(8).enumerate() {
                    let word = u64::from_le_bytes(b.try_into().unwrap());
                    if word == req.addr {
                        req_slots.push(format!("{:#x}", sp + i as u64 * 8));
                    }
                    if word == response.addr {
                        response_slots.push(format!("{:#x}", sp + i as u64 * 8));
                    }
                }
                if !req_slots.is_empty() && !response_slots.is_empty() {
                    refs.push(json!({"goid":goid,"request_slots":req_slots,"response_slots":response_slots}));
                }
            }
        }
        let goid = (refs.len() == 1).then(|| refs[0]["goid"].clone());
        let hdrs = decode_http_headers(core, cat, req);
        let body_info = decode_http_body(core, cat, req);
        let mut rec = json!({
            "request_address":format!("{:#x}",req.addr),"response_address":format!("{:#x}",response.addr),
            "connection_address":format!("{:#x}",conn.addr),"current_response":current.map(|a|format!("{a:#x}")),
            "request_state":if active {"current"} else {"not_current"},"method":method,"uri":uri,
            "handler_done":handler_done,"conn_state":conn_state.and_then(|n| ["new","active","idle","hijacked","closed"].get(n as usize).copied()),
            "response_slot_allocated":allocated, "response_span":slot.map(|(s,_)|format!("{:#x}",s.span_va)),
            "host":string(core,cat,req,"Host").filter(|h| is_valid_http_host(h)),"protocol":proto,"request_remote":string(core,cat,req,"RemoteAddr").filter(|r| is_valid_ip_port(r)),
            "headers": if hdrs.is_empty() { Value::Null } else { Value::Object(hdrs) },
            "fd":if active {fd} else {None},"observed_fd":fd,"local_endpoint":local,"remote_endpoint":remote,
            "goid":goid,"stack_references":refs,
            "goroutine_basis":"unique active-stack references to both request and response; not execution history or GC pointer-map proof",
            "basis":"abi.Type field offsets: http.response.req/conn -> http.conn.curReq.v/rwc -> (optional tls.Conn) -> net.TCPConn/UnixConn.conn.fd -> net.netFD.pfd.Sysfd/laddr/raddr",
            "execution_history":false
        });
        if let Some((body_text, body_src, body_len)) = body_info {
            rec["body"] = json!(body_text);
            rec["body_source"] = json!(body_src);
            rec["body_bytes"] = json!(body_len);
        }
        if let Some(t) = tls {
            rec["tls"] = t;
        }
        if let Some(ref cd) = conn_details {
            rec["conn_kind"] = json!(cd.conn_kind);
        }
        out.push(rec);
    }
    (out, server_req_addrs, server_conn_fds, tls_addrs_seen)
}

#[allow(clippy::too_many_arguments)]
fn recover_http_clients(
    core: &ElfCore,
    cat: &TypeCatalog,
    objects: &[GoDecodedObject],
    stacks: &[(u64, u64, u64, u64)],
    server_req_addrs: &HashSet<u64>,
    server_conn_fds: &HashSet<u64>,
    server_tls_addrs: &HashSet<u64>,
    extra_tls_addrs: &[u64],
) -> (Vec<Value>, HashSet<u64>) {
    let mut out = Vec::new();
    let mut seen_persist = HashSet::new();
    let mut seen_req = HashSet::new();
    let mut seen_tls = server_tls_addrs.clone();
    let mut client_fds_emitted = HashSet::new();

    let req_ty = cat
        .types
        .values()
        .find(|t| t.name == "http.Request" && t.kind == KIND_STRUCT);
    let persist_ty = cat
        .types
        .values()
        .find(|t| t.name == "http.persistConn" && t.kind == KIND_STRUCT);
    let tls_ty = cat
        .types
        .values()
        .find(|t| (t.name == "tls.Conn" || t.name == "crypto/tls.Conn") && t.kind == KIND_STRUCT);

    // Pre-collect outbound client `http.Request` candidates (distinct from server `http.response.req`).
    let mut client_reqs: Vec<Cursor> = Vec::new();
    let mut require_transport = HashSet::new();
    if let Some(rty) = req_ty {
        for obj in objects.iter().filter(|o| o.type_name == "http.Request") {
            if server_req_addrs.contains(&obj.address) || !seen_req.insert(obj.address) {
                continue;
            }
            let cur = Cursor {
                addr: obj.address,
                typ: rty.addr,
            };
            if http_method(core, cat, cur).is_none() {
                continue;
            }
            // A reverse proxy's direct RoundTrip can retain RequestURI and
            // RemoteAddr. Those fields also occur on incoming requests, so an
            // absolute URL and a unique observed transport link are required.
            if ["RequestURI", "RemoteAddr"]
                .iter()
                .any(|field| string(core, cat, cur, field).is_some_and(|value| !value.is_empty()))
            {
                let url = field(core, cat, cur, "URL").and_then(|c| resolve(core, cat, c));
                if !url.is_some_and(|u| {
                    matches!(
                        string(core, cat, u, "Scheme").as_deref(),
                        Some("http" | "https")
                    ) && string(core, cat, u, "Host").is_some_and(|h| is_valid_http_host(&h))
                }) {
                    continue;
                }
                require_transport.insert(cur.addr);
            }
            client_reqs.push(cur);
        }
    }

    let mut matched_reqs = HashSet::new();

    if let Some(pty) = persist_ty {
        let connections: Vec<_> = objects
            .iter()
            .filter(|o| o.type_name == "http.persistConn" && seen_persist.insert(o.address))
            .filter_map(|obj| {
                let cursor = Cursor {
                    addr: obj.address,
                    typ: pty.addr,
                };
                let conn = field(core, cat, cursor, "conn")
                    .and_then(|conn| extract_conn_details(core, cat, conn))?;
                Some((cursor, conn))
            })
            .collect();
        let connection_addrs: HashSet<_> = connections.iter().map(|(conn, _)| conn.addr).collect();
        let requests: HashMap<_, _> = client_reqs.iter().map(|&req| (req.addr, req)).collect();
        let mut by_connection = HashMap::<u64, Option<(u64, u64)>>::new();
        let mut matches_by_request = HashMap::<u64, usize>::new();
        let mut persist_goids = HashMap::<u64, Option<u64>>::new();
        let mut stack_requests = HashSet::new();
        let mut stack_connections = HashSet::new();
        let active_stacks = if connections.is_empty() {
            &[][..]
        } else {
            stacks
        };
        for &(goid, lo, hi, sp) in active_stacks {
            if sp < lo || sp >= hi || hi - sp > 256 << 10 {
                continue;
            }
            let Some(bytes) = core.read_virt(sp, (hi - sp) as usize) else {
                continue;
            };
            stack_requests.clear();
            stack_connections.clear();
            for bytes in bytes.chunks_exact(8) {
                let addr = u64::from_le_bytes(bytes.try_into().unwrap());
                if connection_addrs.contains(&addr) {
                    stack_connections.insert(addr);
                }
                if requests.contains_key(&addr) {
                    stack_requests.insert(addr);
                }
            }
            for &conn in &stack_connections {
                persist_goids
                    .entry(conn)
                    .and_modify(|previous| *previous = None)
                    .or_insert(Some(goid));
            }
            if stack_connections.is_empty() || stack_requests.is_empty() {
                continue;
            }
            for &request in &stack_requests {
                *matches_by_request.entry(request).or_default() += stack_connections.len();
            }
            let unique =
                (stack_requests.len() == 1).then(|| (*stack_requests.iter().next().unwrap(), goid));
            for &conn in &stack_connections {
                by_connection
                    .entry(conn)
                    .and_modify(|previous| *previous = None)
                    .or_insert(unique);
            }
        }
        for (pcur, details) in connections {
            if let Some(taddr) = details
                .tls
                .as_ref()
                .and_then(|t| t.get("tls_conn_address"))
                .and_then(|v| v.as_str())
                .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            {
                seen_tls.insert(taddr);
            }
            if let Some(fd) = details.fd {
                client_fds_emitted.insert(fd);
            }

            let persist_goid = persist_goids.remove(&pcur.addr).flatten();

            let linked_req = by_connection
                .remove(&pcur.addr)
                .flatten()
                .filter(|(request, _)| matches_by_request[request] == 1)
                .map(|(request, goid)| (requests[&request], goid));
            let (method, url_str, host, headers, body_info, req_addr, goid, state) =
                if let Some((rc, rg)) = linked_req {
                    matched_reqs.insert(rc.addr);
                    let m = string(core, cat, rc, "Method");
                    let u = extract_request_url(core, cat, rc);
                    let h = string(core, cat, rc, "Host").filter(|h| is_valid_http_host(h));
                    let hdrs = decode_http_headers(core, cat, rc);
                    let body = decode_http_body(core, cat, rc);
                    (
                        m,
                        u,
                        h,
                        if hdrs.is_empty() {
                            None
                        } else {
                            Some(Value::Object(hdrs))
                        },
                        body,
                        Some(format!("{:#x}", rc.addr)),
                        Some(rg),
                        "current",
                    )
                } else {
                    (None, None, None, None, None, None, persist_goid, "retained")
                };

            let tls_state = field(core, cat, pcur, "tlsState")
                .and_then(|c| resolve(core, cat, c))
                .filter(|c| {
                    cat.types
                        .get(&c.typ)
                        .is_some_and(|t| t.kind == KIND_STRUCT && t.name == "tls.ConnectionState")
                })
                .map(|c| c.addr);
            let mut rec = json!({
                "record_kind": "http_persist_conn",
                "tls_state_address": tls_state,
                "connection_address": format!("{:#x}", pcur.addr),
                "request_address": req_addr,
                "request_state": state,
                "conn_kind": details.conn_kind,
                "method": method,
                "url": url_str,
                "host": host,
                "headers": headers,
                "fd": details.fd,
                "observed_fd": details.fd,
                "local_endpoint": details.local_endpoint,
                "remote_endpoint": details.remote_endpoint,
                "tls": details.tls,
                "goid": goid,
                "basis": "net/http.persistConn.conn -> (optional tls.Conn) -> net.TCPConn/UnixConn.conn.fd",
                "execution_history": false,
            });
            if let Some((body_text, body_src, body_len)) = body_info {
                rec["body"] = json!(body_text);
                rec["body_source"] = json!(body_src);
                rec["body_bytes"] = json!(body_len);
            }
            if rec["tls"].is_null() {
                if let Some(obj) = rec.as_object_mut() {
                    obj.remove("tls");
                }
            }
            out.push(rec);
        }
    }

    // Standalone unmatched outbound `http.Request` objects
    for rc in client_reqs {
        if matched_reqs.contains(&rc.addr) || require_transport.contains(&rc.addr) {
            continue;
        }
        let req_stacks = find_stack_refs(core, stacks, &[rc.addr]);
        let goid = (req_stacks.len() == 1).then(|| req_stacks[0].0);
        let hdrs = decode_http_headers(core, cat, rc);
        let body_info = decode_http_body(core, cat, rc);
        let url_str = extract_request_url(core, cat, rc);
        let host = string(core, cat, rc, "Host").filter(|h| is_valid_http_host(h));
        let method = string(core, cat, rc, "Method");
        let mut rec = json!({
            "record_kind": "http_client_request",
            "connection_address": Value::Null,
            "request_address": format!("{:#x}", rc.addr),
            "request_state": if goid.is_some() { "current" } else { "retained" },
            "method": method,
            "url": url_str,
            "host": host,
            "headers": if hdrs.is_empty() { Value::Null } else { Value::Object(hdrs) },
            "fd": Value::Null,
            "observed_fd": Value::Null,
            "local_endpoint": Value::Null,
            "remote_endpoint": Value::Null,
            "goid": goid,
            "basis": "net/http.Request outbound client struct + URL/Header map decode",
            "execution_history": false,
        });
        if let Some((body_text, body_src, body_len)) = body_info {
            rec["body"] = json!(body_text);
            rec["body_source"] = json!(body_src);
            rec["body_bytes"] = json!(body_len);
        }
        out.push(rec);
    }

    // Standalone active `tls.Conn` client/custom TLS sessions not already covered above
    if let Some(tty) = tls_ty {
        let candidate_tls_addrs: BTreeSet<u64> = objects
            .iter()
            .filter(|o| is_tls_conn_type_name(&o.type_name))
            .map(|o| o.address)
            .chain(extra_tls_addrs.iter().copied())
            .collect();
        for addr in candidate_tls_addrs {
            if !seen_tls.insert(addr) {
                continue;
            }
            let cur = Cursor {
                addr,
                typ: tty.addr,
            };
            let Some(details) = extract_conn_details(core, cat, cur) else {
                continue;
            };
            let Some(fd) = details.fd else {
                continue;
            };
            if server_conn_fds.contains(&fd) || client_fds_emitted.contains(&fd) {
                continue;
            }
            let tls_stacks = find_stack_refs(core, stacks, &[addr]);
            let goid = (tls_stacks.len() == 1).then(|| tls_stacks[0].0);
            out.push(json!({
                "record_kind": "tls_conn",
                "connection_address": format!("{addr:#x}"),
                "request_state": if goid.is_some() { "current" } else { "retained" },
                "conn_kind": details.conn_kind,
                "fd": Some(fd),
                "observed_fd": Some(fd),
                "local_endpoint": details.local_endpoint,
                "remote_endpoint": details.remote_endpoint,
                "tls": details.tls,
                "goid": goid,
                "basis": "crypto/tls.Conn -> underlying net.TCPConn/UnixConn.conn.fd -> net.netFD",
                "execution_history": false,
            }));
        }
    }

    (out, seen_tls)
}

fn recover_tls_sessions(
    core: &ElfCore,
    cat: &TypeCatalog,
    stacks: &[(u64, u64, u64, u64)],
    tls_addrs: &HashSet<u64>,
) -> Vec<Value> {
    let Some(tty) = cat
        .types
        .values()
        .find(|t| is_tls_conn_type_name(&t.name) && t.kind == KIND_STRUCT)
    else {
        return Vec::new();
    };
    let mut sorted: Vec<u64> = tls_addrs.iter().copied().collect();
    sorted.sort_unstable();
    let mut out = Vec::new();
    for addr in sorted {
        let cur = Cursor {
            addr,
            typ: tty.addr,
        };
        let Some(resolved) = resolve(core, cat, cur) else {
            continue;
        };
        let details = extract_conn_details(core, cat, resolved);
        let is_client = field(core, cat, resolved, "isClient")
            .and_then(|f| read_u8(core, f.addr))
            .map(|b| b != 0);
        let vers = field(core, cat, resolved, "vers")
            .and_then(|f| read_u16(core, f.addr))
            .filter(|&v| (0x0301..=0x0304).contains(&v));
        let cipher_suite = field(core, cat, resolved, "cipherSuite")
            .and_then(|f| read_u16(core, f.addr))
            .filter(|&c| c != 0);
        let server_name = string(core, cat, resolved, "serverName")
            .filter(|s| !s.is_empty())
            .or_else(|| {
                field(core, cat, resolved, "config")
                    .and_then(|cfg| string(core, cat, cfg, "ServerName"))
                    .filter(|s| !s.is_empty())
            });
        let alpn = string(core, cat, resolved, "clientProtocol").filter(|s| !s.is_empty());
        let handshakes = field(core, cat, resolved, "handshakes")
            .and_then(|f| core.read_u64(f.addr))
            .map(|v| v as i64);

        let in_state = field(core, cat, resolved, "in")
            .and_then(|hc| extract_half_conn_state(core, cat, hc, vers, cipher_suite));
        let out_state = field(core, cat, resolved, "out")
            .and_then(|hc| extract_half_conn_state(core, cat, hc, vers, cipher_suite));
        let raw_input = field(core, cat, resolved, "rawInput")
            .and_then(|b| read_bytes_buffer_unread(core, cat, b));
        let raw_input_consumed = field(core, cat, resolved, "rawInput")
            .and_then(|b| read_bytes_buffer_consumed(core, cat, b));
        let unread_input = field(core, cat, resolved, "input")
            .and_then(|r| read_bytes_reader_unread(core, cat, r));
        let consumed_input = field(core, cat, resolved, "input")
            .and_then(|r| read_bytes_reader_consumed(core, cat, r));

        if in_state.is_none()
            && out_state.is_none()
            && raw_input.is_none()
            && raw_input_consumed.is_none()
            && unread_input.is_none()
            && consumed_input.is_none()
        {
            continue;
        }

        let tls_stacks = find_stack_refs(core, stacks, &[addr]);
        let goid = (tls_stacks.len() == 1).then(|| tls_stacks[0].0);

        let mut rec = json!({
            "tls_conn_address": format!("{addr:#x}"),
            "is_client": is_client,
            "vers": vers,
            "tls_version_label": vers.map(tls_version_label),
            "cipher_suite": cipher_suite,
            "cipher_suite_name": cipher_suite.and_then(cipher_suite_name),
            "server_name": server_name,
            "alpn": alpn,
            "handshakes": handshakes,
            "goid": goid,
            "conn_kind": details.as_ref().map(|d| d.conn_kind.clone()),
            "fd": details.as_ref().and_then(|d| d.fd),
            "local_endpoint": details.as_ref().and_then(|d| d.local_endpoint.clone()),
            "remote_endpoint": details.as_ref().and_then(|d| d.remote_endpoint.clone()),
        });
        if let Some((st, ts_hex)) = in_state {
            rec["in_cipher"] = serde_json::to_value(st).unwrap_or(Value::Null);
            if let Some(hex_s) = ts_hex {
                rec["in_traffic_secret_hex"] = Value::String(hex_s);
            }
        }
        if let Some((st, ts_hex)) = out_state {
            rec["out_cipher"] = serde_json::to_value(st).unwrap_or(Value::Null);
            if let Some(hex_s) = ts_hex {
                rec["out_traffic_secret_hex"] = Value::String(hex_s);
            }
        }
        if let Some(raw) = raw_input {
            rec["raw_input_hex"] = Value::String(hex::encode(raw));
        }
        if let Some(rawc) = raw_input_consumed {
            rec["raw_input_consumed_hex"] = Value::String(hex::encode(rawc));
        }
        if let Some(inp) = unread_input {
            rec["unread_input_hex"] = Value::String(hex::encode(inp));
        }
        if let Some(cinp) = consumed_input {
            rec["consumed_input_hex"] = Value::String(hex::encode(cinp));
        }
        out.push(rec);
    }
    out
}

fn is_cri_server_execsync_frame(fn_name: &str) -> bool {
    if fn_name.contains("remoteRuntimeService")
        || fn_name.contains("kuberuntime")
        || fn_name.contains("crictl")
        || fn_name.contains("Client")
        || fn_name.contains("Invoker")
    {
        return false;
    }
    fn_name.contains("_RuntimeService_ExecSync_Handler")
        || (fn_name.contains("criGRPCServer") && fn_name.contains(".ExecSync"))
        || (fn_name.contains("criGRPCServerWithTCP") && fn_name.contains(".ExecSync"))
        || (fn_name.contains("instrumentedService") && fn_name.contains(".ExecSync"))
        || (fn_name.contains("criService")
            && (fn_name.contains(".ExecSync")
                || fn_name.contains(".execInContainer")
                || fn_name.contains(".execInternal")))
        || fn_name.contains("drainExecSyncIO")
}

fn is_cri_client_execsync_frame(fn_name: &str) -> bool {
    (fn_name.contains("remoteRuntimeService")
        || fn_name.contains("kuberuntime")
        || fn_name.contains("crictl"))
        && fn_name.contains(".ExecSync")
}

fn is_grpc_server_transport_frame(fn_name: &str) -> bool {
    fn_name.contains("grpc.(*Server).processUnaryRPC")
        || fn_name.contains("grpc.(*Server).handleStream")
        || fn_name.contains("grpc.(*Server).serveStreams")
        || fn_name.contains("transport.(*http2Server).HandleStreams")
        || fn_name.contains("transport.(*http2Server).operateHeaders")
}

pub(super) fn read_go_string_slice(
    core: &ElfCore,
    addr: u64,
    max_elems: usize,
) -> Option<Vec<String>> {
    let ptr = core.read_u64(addr)?;
    let len = core.read_u64(addr + 8)?;
    let cap = core.read_u64(addr + 16)?;
    if len == 0 || len > cap || len > 1024 || ptr == 0 || ptr % 8 != 0 {
        return None;
    }
    let count = (len as usize).min(max_elems);
    let raw = core.read_virt(ptr, count * 16)?;
    let mut out = Vec::with_capacity(count);
    for chunk in raw.chunks_exact(16) {
        let sptr = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
        let slen = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
        if sptr == 0 || slen == 0 || slen > 8192 {
            return None;
        }
        let sbytes = core.read_virt(sptr, slen as usize)?;
        let s = std::str::from_utf8(&sbytes).ok()?;
        if s.chars()
            .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
        {
            return None;
        }
        out.push(s.to_string());
    }
    Some(out)
}

pub(super) fn extract_swiss_map_raw_entries(
    core: &ElfCore,
    cat: &TypeCatalog,
    map_cur: Cursor,
) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let Some(map_ty) = cat.types.get(&map_cur.typ) else {
        return out;
    };
    if map_ty.kind != KIND_MAP {
        return out;
    }
    let Some(ref layout) = map_ty.map_layout else {
        return out;
    };
    let Some(map_va) = core.read_u64(map_cur.addr) else {
        return out;
    };
    if map_va == 0 {
        return out;
    }
    let Some(used) = core.read_u64(map_va) else {
        return out;
    };
    let Some(dir_ptr) = core.read_u64(map_va + 16) else {
        return out;
    };
    let Some(dir_len) = core.read_u64(map_va + 24) else {
        return out;
    };
    if used == 0 || used > 1_000_000 || dir_ptr == 0 || dir_len > 65_536 {
        return out;
    }
    let mut group_vas = Vec::new();
    if dir_len == 0 {
        group_vas.push(dir_ptr);
    } else if let Some(dir_bytes) = core.read_virt(dir_ptr, (dir_len as usize) * 8) {
        let mut seen_tables = HashSet::new();
        for c in dir_bytes.chunks_exact(8) {
            let table_va = u64::from_le_bytes(c.try_into().unwrap());
            if table_va == 0 || !seen_tables.insert(table_va) {
                continue;
            }
            let Some(groups_data) = core.read_u64(table_va + 16) else {
                continue;
            };
            let Some(length_mask) = core.read_u64(table_va + 24) else {
                continue;
            };
            if groups_data == 0 || length_mask > 4095 {
                continue;
            }
            for g in 0..(length_mask + 1).min(512) {
                group_vas.push(groups_data.saturating_add(g * layout.group_size));
            }
        }
    }
    for gva in group_vas {
        let Some(ctrl) = core.read_virt(gva, 8) else {
            continue;
        };
        for slot in 0..8u64 {
            if (ctrl[slot as usize] & 0x80) != 0 {
                continue;
            }
            let (key_va, elem_va) = if layout.is_soa {
                (
                    gva.saturating_add(layout.keys_off + slot * layout.key_stride),
                    gva.saturating_add(layout.elems_off + slot * layout.elem_stride),
                )
            } else if layout.slot_size > 0 && 8 + 8 * layout.slot_size <= layout.group_size {
                let kv = gva.saturating_add(8 + slot * layout.slot_size);
                (kv, kv.saturating_add(layout.elem_off))
            } else {
                continue;
            };
            let actual_key_va = if (layout.flags & 4) != 0 {
                core.read_u64(key_va).unwrap_or(0)
            } else {
                key_va
            };
            let actual_elem_va = if (layout.flags & 8) != 0 {
                core.read_u64(elem_va).unwrap_or(0)
            } else {
                elem_va
            };
            if actual_key_va != 0 && actual_elem_va != 0 {
                out.push((actual_key_va, actual_elem_va));
            }
        }
    }
    out
}

pub(super) fn extract_swiss_map_u32_ptr(
    core: &ElfCore,
    cat: &TypeCatalog,
    map_cur: Cursor,
) -> HashMap<u32, u64> {
    let mut out = HashMap::new();
    for (k_va, e_va) in extract_swiss_map_raw_entries(core, cat, map_cur) {
        if let (Some(sid), Some(ptr_val)) = (core.read_u32(k_va), core.read_u64(e_va)) {
            if ptr_val >= 0x1_0000 && ptr_val % 8 == 0 {
                out.insert(sid, ptr_val);
            }
        }
    }
    out
}

pub(super) fn extract_swiss_map_str_entries(
    core: &ElfCore,
    cat: &TypeCatalog,
    map_cur: Cursor,
) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    for (k_va, e_va) in extract_swiss_map_raw_entries(core, cat, map_cur) {
        if let Some(k) = read_go_string(core, k_va) {
            out.push((k, e_va));
        }
    }
    out
}

fn is_valid_container_id_str(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

fn validate_untagged_execsync_request(
    core: &ElfCore,
    cat: &TypeCatalog,
    rty: &AbiTypeInfo,
    addr: u64,
) -> Option<(String, Vec<String>, Option<i64>)> {
    let (cid, cmd, timeout_sec) = decode_execsync_request_at(core, cat, rty, addr)?;
    if cid.len() < 12 {
        return None;
    }
    if let Some(sc_f) = rty.fields.iter().find(|f| f.name == "sizeCache") {
        let sc = core.read_u32(addr.saturating_add(sc_f.offset))? as i32;
        if !(0..=1_048_576).contains(&sc) {
            return None;
        }
    }
    if let Some(uf_f) = rty
        .fields
        .iter()
        .find(|f| matches!(f.name.as_str(), "unknownFields" | "XXX_unrecognized"))
    {
        let ubase = addr.saturating_add(uf_f.offset);
        let ptr = core.read_u64(ubase)?;
        let len = core.read_u64(ubase + 8)?;
        let cap = core.read_u64(ubase + 16)?;
        if len > cap || cap > 4096 {
            return None;
        }
        if len > 0 && (ptr == 0 || core.find_mapping(ptr).is_none()) {
            return None;
        }
    }
    Some((cid, cmd, timeout_sec))
}

fn decode_execsync_request_at(
    core: &ElfCore,
    cat: &TypeCatalog,
    req_ty: &AbiTypeInfo,
    addr: u64,
) -> Option<(String, Vec<String>, Option<i64>)> {
    let cid_f = req_ty.fields.iter().find(|f| f.name == "ContainerId")?;
    let cmd_f = req_ty.fields.iter().find(|f| f.name == "Cmd")?;
    if cat.types.get(&cid_f.typ)?.kind != KIND_STRING
        || cat.types.get(&cmd_f.typ)?.kind != KIND_SLICE
    {
        return None;
    }
    let cid = read_go_string(core, addr.saturating_add(cid_f.offset))?;
    if !is_valid_container_id_str(&cid) {
        return None;
    }
    let cmd = read_go_string_slice(core, addr.saturating_add(cmd_f.offset), 64)?;
    if cmd.is_empty() {
        return None;
    }
    let timeout_sec = req_ty
        .fields
        .iter()
        .find(|f| f.name == "Timeout")
        .and_then(|f| core.read_u64(addr.saturating_add(f.offset)))
        .map(|v| v as i64);
    if let Some(ts) = timeout_sec {
        if !(0..=365 * 86400).contains(&ts) {
            return None;
        }
    }
    Some((cid, cmd, timeout_sec))
}

fn decode_exec_options_at(
    core: &ElfCore,
    cat: &TypeCatalog,
    opt_ty: &AbiTypeInfo,
    addr: u64,
) -> Option<(String, Vec<String>)> {
    let cid_f = opt_ty
        .fields
        .iter()
        .find(|f| matches!(f.name.as_str(), "id" | "containerID" | "ContainerId"))?;
    let cmd_f = opt_ty
        .fields
        .iter()
        .find(|f| matches!(f.name.as_str(), "cmd" | "Cmd"))?;
    if cat.types.get(&cid_f.typ)?.kind != KIND_STRING
        || cat.types.get(&cmd_f.typ)?.kind != KIND_SLICE
    {
        return None;
    }
    let cid = read_go_string(core, addr.saturating_add(cid_f.offset))?;
    if !is_valid_container_id_str(&cid) {
        return None;
    }
    let cmd = read_go_string_slice(core, addr.saturating_add(cmd_f.offset), 64)?;
    if cmd.is_empty() {
        return None;
    }
    Some((cid, cmd))
}

#[derive(Clone)]
struct Http2ServerInfo {
    addr: u64,
    fd: Option<u64>,
    local_endpoint: Option<String>,
    remote_endpoint: Option<String>,
    active_streams: HashMap<u32, u64>,
}

fn inspect_http2_server_at(
    core: &ElfCore,
    cat: &TypeCatalog,
    http2_ty: &AbiTypeInfo,
    addr: u64,
) -> Option<Http2ServerInfo> {
    let cur = Cursor {
        addr,
        typ: http2_ty.addr,
    };
    let conn_cur = field(core, cat, cur, "conn")?;
    let details = extract_conn_details(core, cat, conn_cur)?;
    let active_streams = field(core, cat, cur, "activeStreams")
        .map(|as_cur| extract_swiss_map_u32_ptr(core, cat, as_cur))
        .unwrap_or_default();
    Some(Http2ServerInfo {
        addr,
        fd: details.fd,
        local_endpoint: details.local_endpoint,
        remote_endpoint: details.remote_endpoint,
        active_streams,
    })
}

fn decode_server_stream_at(
    core: &ElfCore,
    cat: &TypeCatalog,
    stream_ty: &AbiTypeInfo,
    addr: u64,
) -> Option<(u32, String, Option<u64>)> {
    let cur = Cursor {
        addr,
        typ: stream_ty.addr,
    };
    let emb = field(core, cat, cur, "Stream");
    let id_cur = ["id", "ID"].into_iter().find_map(|fname| {
        field(core, cat, cur, fname).or_else(|| emb.and_then(|ec| field(core, cat, ec, fname)))
    })?;
    let id = core.read_u32(id_cur.addr)?;
    if id == 0 {
        return None;
    }
    let method = string(core, cat, cur, "method")
        .or_else(|| emb.and_then(|ec| string(core, cat, ec, "method")))
        .filter(|s| !s.is_empty())
        .unwrap_or_default();
    if !method.is_empty() && !method.starts_with('/') {
        return None;
    }
    let st_va = ["st", "t"]
        .into_iter()
        .find_map(|fname| {
            field(core, cat, cur, fname).or_else(|| emb.and_then(|ec| field(core, cat, ec, fname)))
        })
        .and_then(|f_cur| {
            resolve(core, cat, f_cur).map(|r| r.addr).or_else(|| {
                cat.types
                    .get(&f_cur.typ)
                    .is_some_and(|ft| ft.kind == KIND_PTR)
                    .then(|| core.read_u64(f_cur.addr))
                    .flatten()
            })
        })
        .filter(|&v| v >= 0x1_0000 && v % 8 == 0);
    Some((id, method, st_va))
}

fn recover_cri_objects_with_goroutines(
    core: &ElfCore,
    cat: &TypeCatalog,
    objects: &[GoDecodedObject],
    stacks: &[(u64, u64, u64, u64)],
    goroutines: &[GoGoroutineStackInfo],
    live_index: &LiveHeapIndex,
) -> Vec<Value> {
    let types_base = cat.secs.types;
    let types_hi = cat
        .secs
        .etypes
        .max(cat.secs.types.saturating_add(cat.secs.typedesclen));

    let req_types: Vec<&AbiTypeInfo> = cat
        .types
        .values()
        .filter(|t| t.kind == KIND_STRUCT && t.name.rsplit('.').next() == Some("ExecSyncRequest"))
        .collect();
    let exec_opt_types: Vec<&AbiTypeInfo> = cat
        .types
        .values()
        .filter(|t| t.kind == KIND_STRUCT && t.name.rsplit('.').next() == Some("execOptions"))
        .collect();
    let mut stream_types: Vec<&AbiTypeInfo> = cat
        .types
        .values()
        .filter(|t| {
            t.kind == KIND_STRUCT
                && (t.name.ends_with("transport.ServerStream")
                    || t.name.ends_with("transport.Stream")
                    || t.name == "ServerStream")
        })
        .collect();
    stream_types.sort_by_key(|t| !t.name.ends_with("ServerStream"));
    let http2_types: Vec<&AbiTypeInfo> = cat
        .types
        .values()
        .filter(|t| {
            t.kind == KIND_STRUCT
                && (t.name.ends_with("transport.http2Server") || t.name == "http2Server")
        })
        .collect();

    // 1. Pre-index live gRPC http2Server objects (from heap objects and GC-live goroutine pointers)
    let mut http2_servers: HashMap<u64, Http2ServerInfo> = HashMap::new();
    let mut http2_cand_addrs: BTreeSet<u64> = objects
        .iter()
        .filter(|o| o.type_name.ends_with("http2Server"))
        .map(|o| o.address)
        .collect();
    for g in goroutines {
        for fr in &g.frames {
            for &(_, ptr_val) in fr.gc_live_ptrs.iter().chain(fr.gc_closure_ptrs.iter()) {
                http2_cand_addrs.insert(ptr_val);
            }
        }
    }
    for addr in http2_cand_addrs {
        let heap_ok = live_index.is_empty()
            || live_index
                .lookup(core, cat, addr, types_base, types_hi)
                .is_some();
        if !heap_ok {
            continue;
        }
        for &hty in &http2_types {
            if let Some(info) = inspect_http2_server_at(core, cat, hty, addr) {
                http2_servers.insert(addr, info);
                break;
            }
        }
    }

    let mut out = Vec::new();
    let mut seen_addrs = HashSet::new();
    let mut active_goid_reqs: HashSet<u64> = HashSet::new();

    // 2. Recover in-flight CRI ExecSync calls bound via GC-verified stackmaps & mspan liveness
    for g in goroutines {
        if (g.atomicstatus & !4096) == 6 {
            continue; // skip _Gdead goroutines
        }
        let server_frames: Vec<&GoGoroutineFrameSummary> = g
            .frames
            .iter()
            .filter(|fr| {
                fr.func_name
                    .as_deref()
                    .is_some_and(is_cri_server_execsync_frame)
            })
            .collect();
        let client_frames: Vec<&GoGoroutineFrameSummary> = g
            .frames
            .iter()
            .filter(|fr| {
                fr.func_name
                    .as_deref()
                    .is_some_and(is_cri_client_execsync_frame)
            })
            .collect();
        let is_server_g = !server_frames.is_empty();
        let is_client_g = !is_server_g && !client_frames.is_empty();
        if !is_server_g && !is_client_g {
            continue;
        }

        struct StackCand {
            frame_name: String,
            slot_va: u64,
            ptr_val: u64,
            span_va: Option<u64>,
            mspan_slot_va: Option<u64>,
            payload_cap: Option<u64>,
        }
        let mut cands: Vec<StackCand> = Vec::new();
        for fr in &g.frames {
            let fname = fr.func_name.as_deref().unwrap_or("");
            if !is_cri_server_execsync_frame(fname)
                && !is_cri_client_execsync_frame(fname)
                && !is_grpc_server_transport_frame(fname)
            {
                continue;
            }
            for &(slot_va, ptr_val) in fr.gc_live_ptrs.iter().chain(fr.gc_closure_ptrs.iter()) {
                let hit = live_index.lookup(core, cat, ptr_val, types_base, types_hi);
                if !live_index.is_empty() && hit.is_none() {
                    continue;
                }
                cands.push(StackCand {
                    frame_name: fname.to_string(),
                    slot_va,
                    ptr_val,
                    span_va: hit.as_ref().map(|h| h.span_va),
                    mspan_slot_va: hit.as_ref().map(|h| h.slot_addr),
                    payload_cap: hit.as_ref().map(|h| h.payload_cap),
                });
            }
        }

        // 2a. Find GC-live ExecSyncRequest
        #[derive(Clone)]
        struct MatchedReq {
            addr: u64,
            container_id: String,
            cmd: Vec<String>,
            timeout_sec: Option<i64>,
            handler_frame: String,
            stack_slot_va: u64,
            span_va: Option<u64>,
            mspan_slot_va: Option<u64>,
            liveness: &'static str,
        }
        let mut matched_reqs: BTreeMap<u64, MatchedReq> = BTreeMap::new();
        for c in &cands {
            if !is_cri_server_execsync_frame(&c.frame_name)
                && !is_cri_client_execsync_frame(&c.frame_name)
            {
                continue;
            }
            for &rty in &req_types {
                if c.payload_cap
                    .is_some_and(|cap| rty.size > 0 && cap < rty.size)
                {
                    continue;
                }
                if let Some((cid, cmd, timeout_sec)) =
                    decode_execsync_request_at(core, cat, rty, c.ptr_val)
                {
                    matched_reqs.entry(c.ptr_val).or_insert(MatchedReq {
                        addr: c.ptr_val,
                        container_id: cid,
                        cmd,
                        timeout_sec,
                        handler_frame: c.frame_name.clone(),
                        stack_slot_va: c.slot_va,
                        span_va: c.span_va,
                        mspan_slot_va: c.mspan_slot_va,
                        liveness: "gc_stackmap_and_mspan_verified",
                    });
                    break;
                }
            }
        }
        if matched_reqs.is_empty() {
            for c in &cands {
                if !is_cri_server_execsync_frame(&c.frame_name) {
                    continue;
                }
                for &oty in &exec_opt_types {
                    if c.payload_cap
                        .is_some_and(|cap| oty.size > 0 && cap < oty.size)
                    {
                        continue;
                    }
                    if let Some((cid, cmd)) = decode_exec_options_at(core, cat, oty, c.ptr_val) {
                        matched_reqs.entry(c.ptr_val).or_insert(MatchedReq {
                            addr: c.ptr_val,
                            container_id: cid,
                            cmd,
                            timeout_sec: None,
                            handler_frame: c.frame_name.clone(),
                            stack_slot_va: c.slot_va,
                            span_va: c.span_va,
                            mspan_slot_va: c.mspan_slot_va,
                            liveness: "request_reclaimed_exec_options_only",
                        });
                        break;
                    }
                }
            }
        }

        // 2b. Verify gRPC ServerStream -> http2Server.activeStreams -> server_fd
        let mut matched_streams: BTreeMap<u64, (u32, String, Option<u64>)> = BTreeMap::new();
        let mut matched_http2: BTreeSet<u64> = BTreeSet::new();
        for c in &cands {
            if let Some(hs) = http2_servers.get(&c.ptr_val) {
                matched_http2.insert(hs.addr);
            }
            for &sty in &stream_types {
                if c.payload_cap
                    .is_some_and(|cap| sty.size > 0 && cap < sty.size)
                {
                    continue;
                }
                if let Some((sid, smethod, st_va)) =
                    decode_server_stream_at(core, cat, sty, c.ptr_val)
                {
                    matched_streams.insert(c.ptr_val, (sid, smethod, st_va));
                    break;
                }
            }
        }

        type VerifiedTransportRow = (u64, u32, String, u64, u64, Option<String>, Option<String>);
        let mut verified_transports: Vec<VerifiedTransportRow> = Vec::new();
        for (&stream_va, (sid, smethod, st_va)) in &matched_streams {
            if let Some(h2_va) = st_va {
                if !http2_servers.contains_key(h2_va) {
                    let heap_ok = live_index.is_empty()
                        || live_index
                            .lookup(core, cat, *h2_va, types_base, types_hi)
                            .is_some();
                    if heap_ok {
                        for &hty in &http2_types {
                            if let Some(info) = inspect_http2_server_at(core, cat, hty, *h2_va) {
                                http2_servers.insert(*h2_va, info);
                                break;
                            }
                        }
                    }
                }
                if let Some(h2) = http2_servers.get(h2_va) {
                    let active_ok = h2.active_streams.get(sid) == Some(&stream_va);
                    if active_ok {
                        if let Some(fd) = h2.fd {
                            verified_transports.push((
                                stream_va,
                                *sid,
                                smethod.clone(),
                                h2.addr,
                                fd,
                                h2.local_endpoint.clone(),
                                h2.remote_endpoint.clone(),
                            ));
                        }
                    }
                }
            } else {
                for h2a in &matched_http2 {
                    if let Some(h2) = http2_servers.get(h2a) {
                        if h2.active_streams.get(sid) == Some(&stream_va) {
                            if let Some(fd) = h2.fd {
                                verified_transports.push((
                                    stream_va,
                                    *sid,
                                    smethod.clone(),
                                    h2.addr,
                                    fd,
                                    h2.local_endpoint.clone(),
                                    h2.remote_endpoint.clone(),
                                ));
                            }
                        }
                    }
                }
            }
        }
        // Fallback when st_va resolves cleanly to an active http2Server even if frame held only stream_va
        if verified_transports.is_empty() && !matched_streams.is_empty() {
            for (&stream_va, (sid, smethod, _)) in &matched_streams {
                for h2 in http2_servers.values() {
                    if h2.active_streams.get(sid) == Some(&stream_va) {
                        if let Some(fd) = h2.fd {
                            verified_transports.push((
                                stream_va,
                                *sid,
                                smethod.clone(),
                                h2.addr,
                                fd,
                                h2.local_endpoint.clone(),
                                h2.remote_endpoint.clone(),
                            ));
                        }
                    }
                }
            }
        }

        let distinct_fds: BTreeSet<u64> = verified_transports.iter().map(|t| t.4).collect();
        let unique_transport = if verified_transports.len() == 1 || distinct_fds.len() == 1 {
            verified_transports.first().cloned()
        } else {
            None
        };

        let record_role = if is_server_g {
            "active_server_execsync"
        } else {
            "active_client_execsync"
        };
        let top_handler = server_frames
            .first()
            .or_else(|| client_frames.first())
            .and_then(|f| f.func_name.as_deref())
            .unwrap_or("ExecSync");

        if matched_reqs.len() == 1 {
            let req = matched_reqs.into_values().next().unwrap();
            seen_addrs.insert(req.addr);
            active_goid_reqs.insert(g.goid);
            let (
                stream_va,
                stream_id,
                stream_method,
                h2_va,
                server_fd,
                local_ep,
                remote_ep,
                active_ok,
            ) = if let Some((sva, sid, sm, h2a, fd, lep, rep)) = unique_transport {
                (
                    Some(format!("{sva:#x}")),
                    Some(sid),
                    (!sm.is_empty()).then_some(sm),
                    Some(format!("{h2a:#x}")),
                    Some(fd),
                    lep,
                    rep,
                    true,
                )
            } else {
                (None, None, None, None, None, None, None, false)
            };
            out.push(json!({
                "address": format!("{:#x}", req.addr),
                "holder": format!("goroutine:{}:{}", g.goid, req.handler_frame),
                "type_name": if req.liveness == "request_reclaimed_exec_options_only" {
                    "execOptions"
                } else {
                    "v1.ExecSyncRequest"
                },
                "cri_method_kind": "ExecSyncRequest",
                "record_role": record_role,
                "verdict_tier_runtime": if is_server_g { 2 } else { 1 },
                "request_liveness": req.liveness,
                "goroutine_address": format!("{:#x}", g.g_addr),
                "goroutine_status": g.state_name,
                "goroutine_waitreason": g.waitreason,
                "handler_frame": req.handler_frame,
                "stack_slot_address": format!("{:#x}", req.stack_slot_va),
                "mspan_address": req.span_va.map(|v| format!("{v:#x}")),
                "mspan_slot_address": req.mspan_slot_va.map(|v| format!("{v:#x}")),
                "grpc_stream_address": stream_va,
                "grpc_stream_id": stream_id,
                "grpc_method": stream_method,
                "http2_server_address": h2_va,
                "active_streams_verified": active_ok,
                "server_fd": server_fd,
                "local_endpoint": local_ep,
                "remote_endpoint": remote_ep,
                "container_id": req.container_id,
                "pod_sandbox_id": Value::Null,
                "pod_uid": Value::Null,
                "pod_name": Value::Null,
                "pod_namespace": Value::Null,
                "container_name": Value::Null,
                "image": Value::Null,
                "cmd": req.cmd,
                "timeout_sec": req.timeout_sec,
                "exit_code": Value::Null,
                "exit_code_basis": Value::Null,
                "stdout_preview": Value::Null,
                "stderr_preview": Value::Null,
                "goid": g.goid,
                "basis": "GC stackmap + mspan live ExecSyncRequest + gRPC http2Server.activeStreams",
                "execution_history": false,
            }));
        } else if matched_reqs.len() > 1 {
            // Multiple live ExecSyncRequests on the same goroutine: record them conservatively without unique server binding
            for req in matched_reqs.into_values() {
                seen_addrs.insert(req.addr);
                out.push(json!({
                    "address": format!("{:#x}", req.addr),
                    "holder": format!("goroutine:{}:{}", g.goid, req.handler_frame),
                    "type_name": "v1.ExecSyncRequest",
                    "cri_method_kind": "ExecSyncRequest",
                    "record_role": record_role,
                    "verdict_tier_runtime": 1,
                    "request_liveness": "ambiguous_multiple_requests_on_goroutine",
                    "goroutine_address": format!("{:#x}", g.g_addr),
                    "goroutine_status": g.state_name,
                    "handler_frame": req.handler_frame,
                    "container_id": req.container_id,
                    "cmd": req.cmd,
                    "timeout_sec": req.timeout_sec,
                    "goid": g.goid,
                    "basis": "multiple candidate requests on goroutine; transport not uniquely bound",
                    "execution_history": false,
                }));
            }
        } else {
            // Active server ExecSync goroutine whose original request object could not be proven live via GC stackmap + mspan
            let _ = top_handler;
        }
    }

    // 3. Remaining standalone / unverified Go heap CRI objects (never promote raw stack words)
    for obj in objects {
        let short = obj.type_name.rsplit('.').next().unwrap_or(&obj.type_name);
        let cri_kind = match short {
            "ExecSyncRequest"
            | "ExecSyncResponse"
            | "ExecRequest"
            | "RunPodSandboxRequest"
            | "CreateContainerRequest"
            | "StopContainerRequest"
            | "RemoveContainerRequest"
            | "StartContainerRequest" => short,
            _ => continue,
        };
        if !seen_addrs.insert(obj.address) {
            continue;
        }
        let Some(map_obj) = obj.fields.as_ref().and_then(|v| v.as_object()) else {
            continue;
        };
        let raw_refs = find_stack_refs(core, stacks, &[obj.address]);
        let has_raw_stack_ref = !raw_refs.is_empty();
        let request_liveness = if has_raw_stack_ref {
            "raw_stack_unverified_not_promoted"
        } else {
            "heap_allocated_no_active_handler"
        };
        let container_id = map_obj
            .get("ContainerId")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        let pod_sandbox_id = map_obj
            .get("PodSandboxId")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        let mut cmd: Vec<String> = map_obj
            .get("Cmd")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let timeout_sec = map_obj.get("Timeout").and_then(|v| v.as_i64());
        let exit_code = map_obj.get("ExitCode").and_then(|v| v.as_i64());
        let stdout_preview = map_obj
            .get("Stdout")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(256).collect::<String>());
        let stderr_preview = map_obj
            .get("Stderr")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(256).collect::<String>());

        let (mut pod_uid, mut pod_name, mut pod_ns, mut cname, mut image) =
            (None, None, None, None, None);
        if let Some(cfg) = map_obj.get("Config").and_then(|v| v.as_object()) {
            if let Some(meta) = cfg.get("Metadata").and_then(|v| v.as_object()) {
                let mname = meta
                    .get("Name")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string());
                let muid = meta
                    .get("Uid")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string());
                let mns = meta
                    .get("Namespace")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string());
                if cri_kind == "RunPodSandboxRequest" {
                    pod_name = mname;
                    pod_uid = muid;
                    pod_ns = mns;
                } else {
                    cname = mname;
                }
            }
            if let Some(img) = cfg.get("Image").and_then(|v| v.as_object()) {
                image = img
                    .get("Image")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string());
            }
            if cmd.is_empty() {
                if let Some(arr) = cfg.get("Command").and_then(|v| v.as_array()) {
                    cmd.extend(arr.iter().filter_map(|x| x.as_str().map(|s| s.to_string())));
                }
                if let Some(arr) = cfg.get("Args").and_then(|v| v.as_array()) {
                    cmd.extend(arr.iter().filter_map(|x| x.as_str().map(|s| s.to_string())));
                }
            }
        }
        let _ = active_goid_reqs;
        out.push(json!({
            "address": format!("{:#x}", obj.address),
            "holder": obj.holder,
            "type_name": obj.type_name,
            "cri_method_kind": cri_kind,
            "record_role": "heap_cri_object",
            "verdict_tier_runtime": 1,
            "request_liveness": request_liveness,
            "raw_stack_ref_goids": raw_refs.iter().map(|r| r.0).collect::<Vec<_>>(),
            "container_id": container_id,
            "pod_sandbox_id": pod_sandbox_id,
            "pod_uid": pod_uid,
            "pod_name": pod_name,
            "pod_namespace": pod_ns,
            "container_name": cname,
            "image": image,
            "cmd": cmd,
            "timeout_sec": timeout_sec,
            "exit_code": exit_code,
            "exit_code_basis": if exit_code.is_some() { Some("go_struct_field") } else { None },
            "stdout_preview": stdout_preview,
            "stderr_preview": stderr_preview,
            "goid": if raw_refs.len() == 1 { Some(raw_refs[0].0) } else { None },
            "basis": "abi.Type CRI runtime.v1 Go struct decode (unlinked to GC-live active handler)",
            "execution_history": false,
        }));
    }

    // 4. Residual untagged ExecSyncRequest fallback in <= 512B heapBitsInSpan spans (Tier 1 only).
    if !req_types.is_empty() && !live_index.is_empty() {
        let mut probed_slots = 0usize;
        'span_scan: for sp in live_index.spans() {
            if (sp.spanclass & 1) != 0
                || (sp.spanclass >> 1) == 0
                || sp.elemsize == 0
                || sp.elemsize > 512
                || sp.nelems == 0
            {
                continue;
            }
            let matching_rty: Vec<&AbiTypeInfo> = req_types
                .iter()
                .copied()
                .filter(|rty| {
                    rty.size > 0
                        && sp.elemsize >= rty.size
                        && sp.elemsize <= rty.size.saturating_add(96)
                })
                .collect();
            if matching_rty.is_empty() {
                continue;
            }
            for slot_idx in 0..sp.nelems as usize {
                if probed_slots >= 100_000 {
                    out.push(json!({
                        "record_kind": "diagnostic",
                        "cri_method_kind": "ExecSyncScanCap",
                        "probed_slots": probed_slots,
                        "basis": "heapBitsInSpan <=512B residual ExecSyncRequest slot budget reached (100000 slots)",
                    }));
                    break 'span_scan;
                }
                probed_slots += 1;
                let slot_addr = sp.start.saturating_add((slot_idx as u64) * sp.elemsize);
                if seen_addrs.contains(&slot_addr) {
                    continue;
                }
                let allocated = slot_idx < sp.freeindex as usize
                    || sp
                        .alloc_bitmap
                        .as_ref()
                        .and_then(|bm| {
                            bm.get(slot_idx / 8)
                                .map(|b| (b & (1u8 << (slot_idx % 8))) != 0)
                        })
                        .unwrap_or(false);
                for &rty in &matching_rty {
                    if let Some((cid, cmd, timeout_sec)) =
                        validate_untagged_execsync_request(core, cat, rty, slot_addr)
                    {
                        seen_addrs.insert(slot_addr);
                        let raw_refs = find_stack_refs(core, stacks, &[slot_addr]);
                        let request_liveness = if !raw_refs.is_empty() {
                            "raw_stack_unverified_not_promoted"
                        } else if allocated {
                            "heap_allocated_no_active_handler"
                        } else {
                            "heap_swept_unallocated_residual"
                        };
                        out.push(json!({
                            "address": format!("{slot_addr:#x}"),
                            "holder": format!("mspan:{:#x}", sp.span_va),
                            "type_name": rty.name,
                            "cri_method_kind": "ExecSyncRequest",
                            "record_role": "heap_cri_object",
                            "verdict_tier_runtime": 1,
                            "request_liveness": request_liveness,
                            "mspan_address": format!("{:#x}", sp.span_va),
                            "mspan_slot_address": format!("{slot_addr:#x}"),
                            "container_id": cid,
                            "pod_sandbox_id": Value::Null,
                            "pod_uid": Value::Null,
                            "pod_name": Value::Null,
                            "pod_namespace": Value::Null,
                            "container_name": Value::Null,
                            "image": Value::Null,
                            "cmd": cmd,
                            "timeout_sec": timeout_sec,
                            "exit_code": Value::Null,
                            "exit_code_basis": Value::Null,
                            "stdout_preview": Value::Null,
                            "stderr_preview": Value::Null,
                            "goid": if raw_refs.len() == 1 { Some(raw_refs[0].0) } else { None },
                            "basis": "heapBitsInSpan <=512B residual ExecSyncRequest decode (unlinked to GC-live active handler)",
                            "execution_history": false,
                        }));
                        break;
                    }
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (tempfile::NamedTempFile, TypeCatalog, Vec<GoDecodedObject>) {
        let mut mem = vec![0u8; 0x6000];
        fn word(m: &mut [u8], a: usize, v: u64) {
            m[a - 0x10000..a - 0x10000 + 8].copy_from_slice(&v.to_le_bytes());
        }
        fn string(m: &mut [u8], a: usize, p: usize, s: &str) {
            word(m, a, p as u64);
            word(m, a + 8, s.len() as u64);
            m[p - 0x10000..p - 0x10000 + s.len()].copy_from_slice(s.as_bytes());
        }
        for (response, request) in [(0x10100, 0x10200), (0x10120, 0x10280)] {
            word(&mut mem, response, 0x10300);
            word(&mut mem, response + 8, request as u64);
            string(&mut mem, request, 0x13000, "GET");
            string(&mut mem, request + 16, 0x13010, "/same-text");
            string(&mut mem, request + 32, 0x13030, "peer");
            string(&mut mem, request + 48, 0x13040, "HTTP/1.1");
            string(&mut mem, request + 64, 0x13060, "10.0.0.2:4567");
        }
        for (a, v) in [
            (0x10300, 0x15000),
            (0x10308, 0x10400),
            (0x10340, 0x10100),
            (0x10400, 0x10500),
            (0x10500, 5),
            (0x10508, 0x15020),
            (0x10510, 0x10600),
            (0x10518, 0x15020),
            (0x10520, 0x10700),
            (0x10600, 0x14000),
            (0x10608, 4),
            (0x10610, 4),
            (0x10618, 8080),
            (0x10700, 0x14010),
            (0x10708, 4),
            (0x10710, 4),
            (0x10718, 4567),
            (0x11010, 0x10200),
            (0x11018, 0x10100),
            (0x11210, 0x10200),
            (0x11218, 0x10100),
        ] {
            word(&mut mem, a, v);
        }
        mem[0x4000..0x4004].copy_from_slice(&[10, 0, 0, 1]);
        mem[0x4010..0x4014].copy_from_slice(&[10, 0, 0, 2]);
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
        for (off, value) in [
            (72, 0x1000u64),
            (80, 0x10000),
            (96, mem.len() as u64),
            (104, mem.len() as u64),
            (112, 0x1000),
        ] {
            elf[off..off + 8].copy_from_slice(&value.to_le_bytes());
        }
        elf.extend(mem);
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), elf).unwrap();
        let mut types = HashMap::new();
        let mut add = |id, name: &str, kind, elem, fields: Vec<(&str, u64, u64)>| {
            types.insert(
                id,
                AbiTypeInfo {
                    addr: id,
                    size: 128,
                    ptr_bytes: 8,
                    tflag: 0,
                    _align: 8,
                    kind_raw: kind,
                    kind,
                    name: name.into(),
                    elem,
                    array_len: 0,
                    map_layout: None,
                    fields: fields
                        .into_iter()
                        .map(|(n, t, o)| AbiStructField {
                            name: n.into(),
                            typ: t,
                            offset: o,
                        })
                        .collect(),
                },
            );
        };
        add(
            1,
            "http.response",
            KIND_STRUCT,
            0,
            vec![("conn", 2, 0), ("req", 3, 8)],
        );
        add(2, "*http.conn", KIND_PTR, 6, vec![]);
        add(3, "*http.Request", KIND_PTR, 4, vec![]);
        add(
            4,
            "http.Request",
            KIND_STRUCT,
            0,
            vec![
                ("Method", 5, 0),
                ("RequestURI", 5, 16),
                ("Host", 5, 32),
                ("Proto", 5, 48),
                ("RemoteAddr", 5, 64),
            ],
        );
        add(5, "string", KIND_STRING, 0, vec![]);
        add(
            6,
            "http.conn",
            KIND_STRUCT,
            0,
            vec![("rwc", 8, 0), ("curReq", 7, 64)],
        );
        add(
            7,
            "atomic.Pointer[http.response]",
            KIND_STRUCT,
            0,
            vec![("v", 9, 0)],
        );
        add(8, "net.Conn", KIND_INTERFACE, 0, vec![]);
        add(9, "unsafe.Pointer", KIND_UNSAFE_PTR, 0, vec![]);
        add(10, "*net.TCPConn", KIND_PTR, 11, vec![]);
        add(11, "net.TCPConn", KIND_STRUCT, 0, vec![("conn", 12, 0)]);
        add(12, "net.conn", KIND_STRUCT, 0, vec![("fd", 13, 0)]);
        add(13, "*net.netFD", KIND_PTR, 14, vec![]);
        add(
            14,
            "net.netFD",
            KIND_STRUCT,
            0,
            vec![("pfd", 15, 0), ("laddr", 8, 8), ("raddr", 8, 24)],
        );
        add(15, "poll.FD", KIND_STRUCT, 0, vec![("Sysfd", 16, 0)]);
        add(16, "int", KIND_INT, 0, vec![]);
        add(
            17,
            "net.TCPAddr",
            KIND_STRUCT,
            0,
            vec![("IP", 18, 0), ("Port", 16, 24)],
        );
        add(18, "net.IP", KIND_SLICE, 0, vec![]);
        add(19, "*net.TCPAddr", KIND_PTR, 17, vec![]);
        let cat = TypeCatalog {
            go_minor: GoMinorAbi::Go126,
            types: types.into_iter().collect(),
            itabs: HashMap::from([(0x15000, (8, 10)), (0x15020, (8, 19))]),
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
        let objects = [0x10100, 0x10120]
            .into_iter()
            .map(|address| GoDecodedObject {
                address,
                holder: "test".into(),
                kind: "struct".into(),
                type_name: "http.response".into(),
                value: Value::Null,
                fields: None,
                entries: None,
                channel_state: None,
                semantic_summary: None,
                elem_count: None,
            })
            .collect();
        (file, cat, objects)
    }

    #[test]
    fn current_response_excludes_retained_request_on_reused_connection() {
        let (file, cat, objects) = fixture();
        let core = ElfCore::open(file.path()).unwrap();
        let rows = recover(&core, &cat, &objects, &[(7, 0x11000, 0x11100, 0x11000)]);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["request_state"], "current");
        assert_eq!(rows[0]["fd"], 5);
        assert_eq!(rows[0]["goid"], 7);
        assert_eq!(rows[0]["local_endpoint"], "10.0.0.1:8080");
        assert_eq!(rows[0]["remote_endpoint"], "10.0.0.2:4567");
        assert_eq!(rows[1]["request_state"], "not_current");
        assert!(rows[1]["fd"].is_null());
        assert!(rows[1]["goid"].is_null());
        assert!(rows[0]["handler_done"].is_null());
        assert!(rows[0]["conn_state"].is_null());
    }

    fn put_words(file: &mut tempfile::NamedTempFile, words: &[(u64, u64)]) {
        use std::io::{Seek, SeekFrom, Write};
        for &(addr, value) in words {
            file.seek(SeekFrom::Start(0x1000 + (addr - 0x10000)))
                .unwrap();
            file.write_all(&value.to_le_bytes()).unwrap();
        }
    }

    fn add_field(cat: &mut TypeCatalog, owner: u64, name: &str, typ: u64, offset: u64) {
        cat.types
            .get_mut(&owner)
            .unwrap()
            .fields
            .push(AbiStructField {
                name: name.into(),
                typ,
                offset,
            });
    }

    #[test]
    fn orphaned_server_request_with_parsed_url_is_not_an_outbound_client() {
        let (mut file, mut cat, mut objects) = fixture();
        let mut url = cat.types[&6].clone();
        url.addr = 20;
        url.name = "url.URL".into();
        url.fields.clear();
        cat.types.insert(20, url);
        add_field(&mut cat, 20, "Path", 5, 0);
        let mut ptr = cat.types[&3].clone();
        ptr.addr = 21;
        ptr.elem = 20;
        cat.types.insert(21, ptr);
        add_field(&mut cat, 4, "URL", 21, 80);
        put_words(
            &mut file,
            &[(0x10250, 0x12000), (0x12000, 0x13010), (0x12008, 10)],
        );
        objects.truncate(1);
        objects[0].type_name = "http.Request".into();
        objects[0].address = 0x10200;
        let core = ElfCore::open(file.path()).unwrap();
        assert!(extract_request_url(
            &core,
            &cat,
            Cursor {
                addr: 0x10200,
                typ: 4
            }
        )
        .is_some());
        let result = recover_all(&core, &cat, &objects, &[], &[]);
        assert!(result.clients.is_empty() && result.requests.is_empty());
    }

    #[test]
    fn swept_response_rejects_a_reused_request_with_the_same_method_and_uri() {
        use std::io::{Seek, SeekFrom, Write};
        let (mut file, mut cat, _) = fixture();
        file.seek(SeekFrom::Start(68)).unwrap();
        file.write_all(&7u32.to_le_bytes()).unwrap();
        cat.types.get_mut(&17).unwrap().name = "context.cancelCtx".into();
        add_field(&mut cat, 1, "cancelCtx", 16, 24);
        add_field(&mut cat, 4, "ctx", 8, 80);
        put_words(
            &mut file,
            &[
                (0x10118, 0x12000),
                (0x12000, 0x13000),
                (0x12008, 0x10600),
                (0x10250, 0x15020),
                (0x10258, 0x10600),
            ],
        );
        let response = Cursor {
            addr: 0x10100,
            typ: 1,
        };
        {
            let core = ElfCore::open(file.path()).unwrap();
            assert!(corroborated_response(&core, &cat, response, Some(false)).is_some());
        }
        put_words(&mut file, &[(0x10258, 0x10700)]);
        let core = ElfCore::open(file.path()).unwrap();
        assert!(corroborated_response(&core, &cat, response, Some(false)).is_none());
    }

    #[test]
    fn handler_completion_and_packed_connection_state_gate_live_attribution() {
        let (mut file, mut cat, objects) = fixture();
        for (id, kind) in [
            (20, KIND_UINT32),
            (21, KIND_UINT64),
            (22, KIND_BOOL),
            (23, KIND_UINT8),
        ] {
            let mut ty = cat.types[&16].clone();
            ty.addr = id;
            ty.kind = kind;
            cat.types.insert(id, ty);
        }
        // Use two distinct struct wrappers, as in sync/atomic.
        for (id, value_type) in [(24, 20), (25, 21)] {
            let mut ty = cat.types[&7].clone();
            ty.addr = id;
            ty.fields[0].typ = value_type;
            cat.types.insert(id, ty);
        }
        add_field(&mut cat, 1, "handlerDone", 24, 16);
        add_field(&mut cat, 6, "curState", 25, 72);
        for (ty, done, state, fd, current) in [
            (24, 0, 1, 5, true),
            (24, 0, 3, 5, false),
            (24, 1, 4, 5, false),
            (24, 1, 1, 5, false),
            (24, 0, 4, 5, false),
            (24, 0, 2, 5, false),
            (20, 256, 1, 5, false),
            (22, 1, 1, 5, false),
            (23, 1, 1, 5, false),
            (24, 0, 1, u64::MAX, true),
        ] {
            cat.types
                .get_mut(&1)
                .unwrap()
                .fields
                .last_mut()
                .unwrap()
                .typ = ty;
            put_words(
                &mut file,
                &[
                    (0x10110, done),
                    (0x10348, (1_700_000_000 << 8) | state),
                    (0x10500, fd),
                ],
            );
            let core = ElfCore::open(file.path()).unwrap();
            let rows = recover(&core, &cat, &objects, &[(7, 0x11000, 0x11100, 0x11000)]);
            let row = &rows[0];
            assert_eq!(row["handler_done"], done != 0);
            assert_eq!(
                row["conn_state"],
                ["new", "active", "idle", "hijacked", "closed"][state as usize]
            );
            assert_eq!(
                row["request_state"],
                if current { "current" } else { "not_current" }
            );
            assert_eq!(row["observed_fd"].as_u64(), (fd == 5).then_some(fd));
            assert_eq!(row["fd"].as_u64(), (current && fd == 5).then_some(fd));
            assert_eq!(row["goid"].as_u64(), current.then_some(7));
            assert_eq!(
                row["stack_references"].as_array().unwrap().len(),
                usize::from(current)
            );
        }
    }

    #[test]
    fn typed_active_response_does_not_require_an_observed_allocation_bit() {
        let (mut file, mut cat, objects) = fixture();
        for (id, kind) in [(90, KIND_UINT32), (91, KIND_UINT64)] {
            let mut scalar = cat.types[&16].clone();
            scalar.addr = id;
            scalar.kind = kind;
            cat.types.insert(id, scalar);
        }
        add_field(&mut cat, 1, "handlerDone", 90, 16);
        add_field(&mut cat, 6, "curState", 91, 72);
        put_words(
            &mut file,
            &[(0x10110, 0), (0x10348, (1_700_000_000 << 8) | 1)],
        );
        let core = ElfCore::open(file.path()).unwrap();
        let stacks = [(7, 0x11000, 0x11100, 0x11000)];
        let ambiguous_stacks = [stacks[0], (8, 0x11000, 0x11100, 0x11000)];
        for (holder, bitmap, handler_stack, expected, goid) in [
            ("test", None, &stacks[..], true, Some(7)),
            ("test", None, &[][..], true, None),
            ("test", None, &ambiguous_stacks[..], true, None),
            ("mspan:0x15080", None, &stacks[..], false, None),
            ("test", Some(vec![0]), &stacks[..], false, None),
        ] {
            let heap = LiveHeapIndex {
                spans: vec![LiveSpanRecord {
                    span_va: 0x15080,
                    start: 0x10100,
                    end: 0x10200,
                    freeindex: 0,
                    nelems: 1,
                    alloc_bitmap: bitmap,
                    spanclass: 20,
                    elemsize: 128,
                    limit: 0x10180,
                    large_type: 0,
                }],
            };
            let mut response = objects[0].clone();
            response.holder = holder.into();
            let (rows, _, fds, _) =
                recover_server_requests(&core, &cat, &[response], handler_stack, &heap);
            assert_eq!(rows.len(), 1);
            let row = &rows[0];
            assert_eq!(
                row["request_state"],
                if expected { "current" } else { "not_current" }
            );
            assert_eq!(row["fd"].as_u64(), expected.then_some(5));
            assert_eq!(row["goid"].as_u64(), goid);
            assert_eq!(fds.contains(&5), expected);
            assert_eq!(row["observed_fd"], 5);
        }
    }

    #[test]
    fn typed_active_response_survives_missing_transport_memory() {
        let (mut file, cat, objects) = fixture();
        put_words(&mut file, &[(0x10300, 0)]);
        let heap = LiveHeapIndex {
            spans: vec![LiveSpanRecord {
                span_va: 0x15080,
                start: 0x10100,
                end: 0x10200,
                freeindex: 1,
                nelems: 1,
                alloc_bitmap: None,
                spanclass: 20,
                elemsize: 128,
                limit: 0x10180,
                large_type: 0,
            }],
        };
        let core = ElfCore::open(file.path()).unwrap();
        let (rows, ..) = recover_server_requests(
            &core,
            &cat,
            &objects[..1],
            &[(7, 0x11000, 0x11100, 0x11000)],
            &heap,
        );
        assert_eq!(rows[0]["request_state"], "current");
        assert_eq!(rows[0]["goid"], 7);
        assert!(rows[0]["fd"].is_null());
    }

    #[test]
    fn full_general_collector_recovers_only_corroborated_response_slots() {
        for (size, class, header) in [(128, 128, 0), (520, 576, 8)] {
            let (mut file, mut cat, objects) = fixture();
            cat.types.get_mut(&1).unwrap().size = size;
            let mut ptr = cat.types[&2].clone();
            ptr.addr = 20;
            ptr.elem = 1;
            cat.types.insert(20, ptr);
            let mut cw = cat.types[&7].clone();
            cw.addr = 21;
            cw.fields.clear();
            cat.types.insert(21, cw);
            add_field(&mut cat, 21, "res", 20, 0);
            add_field(&mut cat, 1, "cw", 21, 16);
            let base = 0x12000;
            let live = base + header;
            let free = live + class;
            for i in 0..6 {
                let slot = base + i * class;
                let addr = slot + header;
                if header > 0 {
                    put_words(&mut file, &[(slot, if i == 5 { 2 } else { 1 })]);
                }
                // Slots 2-5 have self-pointer, connection, request or type-header damage.
                put_words(
                    &mut file,
                    &[
                        (addr, if i == 3 { 0x15080 } else { 0x10300 }),
                        (
                            addr + 8,
                            if i == 4 {
                                0x10201
                            } else if i == 1 {
                                0x10280
                            } else {
                                0x10200
                            },
                        ),
                        (
                            addr + 16,
                            if i == 2 || (i == 5 && header == 0) {
                                live
                            } else {
                                addr
                            },
                        ),
                    ],
                );
            }
            put_words(
                &mut file,
                &[(0x10340, free), (0x11010, 0x10280), (0x11018, free)],
            );
            let heap = LiveHeapIndex {
                spans: vec![LiveSpanRecord {
                    span_va: 0x15080,
                    start: base,
                    end: base + 8192,
                    freeindex: 0,
                    nelems: 6,
                    alloc_bitmap: Some(vec![1]),
                    spanclass: 2
                        * (GO_SMALL_SIZE_CLASSES
                            .iter()
                            .position(|&c| c == class)
                            .unwrap()
                            + 1) as u8,
                    elemsize: class,
                    limit: base + 6 * class,
                    large_type: 0,
                }],
            };
            let mut collector = DecodeCollector::new();
            let mut noise = objects[0].clone();
            noise.type_name = "main.Other".into();
            collector.objects.resize(6500, noise);
            assert!(collector.is_full());
            let core = ElfCore::open(file.path()).unwrap();
            supplement_server_responses(&core, &cat, &heap, &mut collector.objects);
            supplement_server_responses(&core, &cat, &heap, &mut collector.objects);
            assert_eq!(collector.objects.len(), 6502);
            let stacks = [(7, 0x11000, 0x11100, 0x11000)];
            let (rows, ..) =
                recover_server_requests(&core, &cat, &collector.objects, &stacks, &heap);
            assert_eq!(rows.len(), 2);
            assert_eq!(rows[0]["response_slot_allocated"], true);
            let row = &rows[1];
            assert_eq!(row["response_slot_allocated"], false);
            assert_eq!(row["request_state"], "not_current");
            assert_eq!(row["current_response"], row["response_address"]);
            assert_eq!(row["observed_fd"], 5);
            assert!(row["fd"].is_null() && row["goid"].is_null());
            assert_eq!(row["stack_references"], json!([]));
        }
    }

    #[test]
    fn ambiguous_or_inactive_stack_words_do_not_assign_a_goroutine() {
        let (file, cat, objects) = fixture();
        let core = ElfCore::open(file.path()).unwrap();
        let rows = recover(
            &core,
            &cat,
            &objects,
            &[
                (7, 0x11000, 0x11100, 0x11000),
                (8, 0x11200, 0x11300, 0x11200),
            ],
        );
        assert!(rows[0]["goid"].is_null());
        assert_eq!(rows[0]["stack_references"].as_array().unwrap().len(), 2);
        let rows = recover(&core, &cat, &objects, &[(7, 0x11000, 0x11100, 0x11020)]);
        assert!(rows[0]["goid"].is_null());
    }

    #[test]
    fn unwraps_tls_conn_unix_addr_persist_conn_and_cri_exec_sync() {
        let mut mem = vec![0u8; 0x8000];
        let base = 0x10000usize;
        let put_u64 = |m: &mut [u8], a: usize, v: u64| {
            m[a - base..a - base + 8].copy_from_slice(&v.to_le_bytes());
        };
        let put_u16 = |m: &mut [u8], a: usize, v: u16| {
            m[a - base..a - base + 2].copy_from_slice(&v.to_le_bytes());
        };
        let put_str = |m: &mut [u8], a: usize, p: usize, s: &str| {
            m[a - base..a - base + 8].copy_from_slice(&(p as u64).to_le_bytes());
            m[a - base + 8..a - base + 16].copy_from_slice(&(s.len() as u64).to_le_bytes());
            m[p - base..p - base + s.len()].copy_from_slice(s.as_bytes());
        };

        // persistConn @ 0x11000 -> conn iface (*tls.Conn @ 0x11100) -> net.UnixConn @ 0x11200 -> net.netFD @ 0x11300
        put_u64(&mut mem, 0x11000, 0x15100); // iface tab for *tls.Conn
        put_u64(&mut mem, 0x11008, 0x11100);
        put_u64(&mut mem, 0x11020, 0x15100);
        put_u64(&mut mem, 0x11028, 0x11100);
        // tls.Conn @ 0x11100: conn iface (+0) = (*net.UnixConn), isClient (+16)=1, serverName (+24), vers (+40)=0x0304, cipherSuite (+42)=0x1301
        put_u64(&mut mem, 0x11100, 0x15110); // iface tab for *net.UnixConn
        put_u64(&mut mem, 0x11108, 0x11200);
        mem[0x11110 - base] = 1;
        put_str(&mut mem, 0x11118, 0x16000, "updates.example.net");
        put_u16(&mut mem, 0x11128, 0x0304);
        put_u16(&mut mem, 0x1112a, 0x1301);

        // net.UnixConn -> net.conn.fd @ +0 -> 0x11300
        put_u64(&mut mem, 0x11200, 0x11300);
        // net.netFD: pfd.Sysfd (+0)=9, laddr (+8), raddr (+24)
        put_u64(&mut mem, 0x11300, 9);
        put_u64(&mut mem, 0x11318, 0x15120); // *net.UnixAddr
        put_u64(&mut mem, 0x11320, 0x11400);
        // net.UnixAddr @ 0x11400: Name (+0), Net (+16)
        put_str(
            &mut mem,
            0x11400,
            0x16040,
            "/run/containerd/containerd.sock",
        );
        put_str(&mut mem, 0x11410, 0x16080, "unix");

        // Outbound http.Request @ 0x11500: Method(+0), URL(+16)
        put_str(&mut mem, 0x11500, 0x16100, "POST");
        put_u64(&mut mem, 0x11510, 0x11600);
        put_str(&mut mem, 0x11518, 0x16180, "/original/beacon");
        // A forwarded request may retain the caller's RemoteAddr.
        put_str(&mut mem, 0x11528, 0x16160, "10.0.0.2:4567");
        put_str(&mut mem, 0x11600, 0x16110, "https");
        put_str(&mut mem, 0x11610, 0x16120, "updates.example.net");
        put_str(&mut mem, 0x11620, 0x16140, "/beacon");
        mem.copy_within(0x11500 - base..0x11540 - base, 0x11700 - base);

        // Stack for goid 11 @ 0x17000 references both persistConn (0x11000) and client Request (0x11500)
        put_u64(&mut mem, 0x17010, 0x11000);
        put_u64(&mut mem, 0x17018, 0x11500);
        put_u64(&mut mem, 0x17020, 0x11700);
        put_u64(&mut mem, 0x17028, 0x11020);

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
        for (off, value) in [
            (72, 0x1000u64),
            (80, 0x10000),
            (96, mem.len() as u64),
            (104, mem.len() as u64),
            (112, 0x1000),
        ] {
            elf[off..off + 8].copy_from_slice(&value.to_le_bytes());
        }
        elf.extend(mem);
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), elf).unwrap();
        let core = ElfCore::open(file.path()).unwrap();

        let mut types = HashMap::new();
        let mut add = |id, name: &str, kind, elem, fields: Vec<(&str, u64, u64)>| {
            types.insert(
                id,
                AbiTypeInfo {
                    addr: id,
                    size: 64,
                    ptr_bytes: 8,
                    tflag: 0,
                    _align: 8,
                    kind_raw: kind,
                    kind,
                    name: name.into(),
                    elem,
                    array_len: 0,
                    map_layout: None,
                    fields: fields
                        .into_iter()
                        .map(|(n, t, o)| AbiStructField {
                            name: n.into(),
                            typ: t,
                            offset: o,
                        })
                        .collect(),
                },
            );
        };
        add(1, "string", KIND_STRING, 0, vec![]);
        add(2, "bool", KIND_BOOL, 0, vec![]);
        add(3, "uint16", KIND_UINT16, 0, vec![]);
        add(4, "int", KIND_INT, 0, vec![]);
        add(5, "net.Conn", KIND_INTERFACE, 0, vec![]);
        add(6, "net.Addr", KIND_INTERFACE, 0, vec![]);
        add(7, "poll.FD", KIND_STRUCT, 0, vec![("Sysfd", 4, 0)]);
        add(
            8,
            "net.UnixAddr",
            KIND_STRUCT,
            0,
            vec![("Name", 1, 0), ("Net", 1, 16)],
        );
        add(9, "*net.UnixAddr", KIND_PTR, 8, vec![]);
        add(
            10,
            "net.netFD",
            KIND_STRUCT,
            0,
            vec![("pfd", 7, 0), ("laddr", 6, 8), ("raddr", 6, 24)],
        );
        add(11, "*net.netFD", KIND_PTR, 10, vec![]);
        add(12, "net.conn", KIND_STRUCT, 0, vec![("fd", 11, 0)]);
        add(13, "net.UnixConn", KIND_STRUCT, 0, vec![("conn", 12, 0)]);
        add(14, "*net.UnixConn", KIND_PTR, 13, vec![]);
        add(
            15,
            "crypto/tls.Conn",
            KIND_STRUCT,
            0,
            vec![
                ("conn", 5, 0),
                ("isClient", 2, 16),
                ("serverName", 1, 24),
                ("vers", 3, 40),
                ("cipherSuite", 3, 42),
            ],
        );
        add(16, "*crypto/tls.Conn", KIND_PTR, 15, vec![]);
        add(17, "http.persistConn", KIND_STRUCT, 0, vec![("conn", 5, 0)]);
        add(
            18,
            "url.URL",
            KIND_STRUCT,
            0,
            vec![("Scheme", 1, 0), ("Host", 1, 16), ("Path", 1, 32)],
        );
        add(19, "*url.URL", KIND_PTR, 18, vec![]);
        add(
            20,
            "http.Request",
            KIND_STRUCT,
            0,
            vec![
                ("Method", 1, 0),
                ("URL", 19, 16),
                ("RequestURI", 1, 24),
                ("RemoteAddr", 1, 40),
            ],
        );

        let cat = TypeCatalog {
            go_minor: GoMinorAbi::Go126,
            types: types.into_iter().collect(),
            itabs: HashMap::from([(0x15100, (5, 16)), (0x15110, (5, 14)), (0x15120, (6, 9))]),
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

        let objects = vec![
            GoDecodedObject {
                address: 0x11000,
                holder: "heap".into(),
                kind: "struct".into(),
                type_name: "http.persistConn".into(),
                value: Value::Null,
                fields: None,
                entries: None,
                channel_state: None,
                semantic_summary: None,
                elem_count: None,
            },
            GoDecodedObject {
                address: 0x11500,
                holder: "heap".into(),
                kind: "struct".into(),
                type_name: "http.Request".into(),
                value: Value::Null,
                fields: None,
                entries: None,
                channel_state: None,
                semantic_summary: None,
                elem_count: None,
            },
            GoDecodedObject {
                address: 0x11800,
                holder: "heap".into(),
                kind: "struct".into(),
                type_name: "runtime.ExecSyncRequest".into(),
                value: Value::Null,
                fields: Some(json!({
                    "ContainerId": "abcdef0123456789",
                    "Cmd": ["/bin/sh", "-c", "id"],
                    "Timeout": 5
                })),
                entries: None,
                channel_state: None,
                semantic_summary: None,
                elem_count: None,
            },
        ];

        let res = recover_all(
            &core,
            &cat,
            &objects,
            &[(11, 0x17000, 0x17100, 0x17000)],
            &[],
        );
        assert_eq!(res.clients.len(), 1);
        let cl = &res.clients[0];
        assert_eq!(cl["record_kind"], "http_persist_conn");
        assert_eq!(cl["request_state"], "current");
        assert_eq!(cl["request_address"], "0x11500");
        assert_eq!(cl["method"], "POST");
        assert_eq!(cl["url"], "https://updates.example.net/beacon");
        assert_eq!(cl["fd"], 9);
        assert_eq!(
            cl["remote_endpoint"],
            "unix:///run/containerd/containerd.sock"
        );
        assert_eq!(cl["tls"]["server_name"], "updates.example.net");
        assert_eq!(cl["goid"], 11);
        let stacks = [(11, 0x17000, 0x17100, 0x17000)];
        let unmatched = recover_all(&core, &cat, &objects[1..], &stacks, &[]);
        assert!(unmatched.clients.is_empty());
        for (object, address, count) in [(1, 0x11700, 1), (0, 0x11020, 2)] {
            let mut ambiguous = objects.clone();
            let mut duplicate = ambiguous[object].clone();
            duplicate.address = address;
            ambiguous.push(duplicate);
            let rows = recover_all(&core, &cat, &ambiguous, &stacks, &[]).clients;
            assert_eq!(rows.len(), count);
            assert!(rows
                .iter()
                .all(|row| row["request_state"] == "retained" && row["request_address"].is_null()));
        }

        assert_eq!(res.cri_objects.len(), 1);
        assert_eq!(res.cri_objects[0]["cri_method_kind"], "ExecSyncRequest");
        assert_eq!(res.cri_objects[0]["container_id"], "abcdef0123456789");
        assert_eq!(res.cri_objects[0]["cmd"], json!(["/bin/sh", "-c", "id"]));
    }

    #[test]
    fn extracts_tls13_half_conn_and_decrypts_raw_input() {
        let mut mem = vec![0u8; 0x8000];
        let base = 0x10000usize;
        let put_u64 = |m: &mut [u8], a: usize, v: u64| {
            m[a - base..a - base + 8].copy_from_slice(&v.to_le_bytes());
        };
        let put_u16 = |m: &mut [u8], a: usize, v: u16| {
            m[a - base..a - base + 2].copy_from_slice(&v.to_le_bytes());
        };
        let put_str = |m: &mut [u8], a: usize, p: usize, s: &str| {
            put_u64(m, a, p as u64);
            put_u64(m, a + 8, s.len() as u64);
            m[p - base..p - base + s.len()].copy_from_slice(s.as_bytes());
        };

        // Wire TLS 1.3 AES-128-GCM record encrypted by Node/OpenSSL for seq=1, key=feffe992..., mask=cafebabefacedbaddecaf888
        let wire_tls13 = hex::decode(
            "1703030043c255a08f7e8f1ff4438eaa4ca1f7dbf7442903e9b34e2cef117b2da4d3bbebf372fd51bdac606b3e76e34aed8ee076f30cf50c9549240c556eb6327bdf3659b7afecd6",
        )
        .unwrap();

        // tls.Conn @ 0x11000:
        // conn(+0: net.Conn iface), isClient(+16: bool), serverName(+24: string),
        // clientProtocol(+40: string), vers(+56: u16), cipherSuite(+58: u16),
        // in(+64: halfConn), rawInput(+128: bytes.Buffer)
        put_u64(&mut mem, 0x11000, 0x15110); // iface *net.TCPConn
        put_u64(&mut mem, 0x11008, 0x11200);
        mem[0x11010 - base] = 1;
        put_str(&mut mem, 0x11018, 0x16000, "vault.internal");
        put_str(&mut mem, 0x11028, 0x16020, "http/1.1");
        put_u16(&mut mem, 0x11038, 0x0304);
        put_u16(&mut mem, 0x1103a, 0x1301);

        // in halfConn @ 0x11040: version(+0: u16), cipher(+8: eface `any`), seq(+24: [8]byte)
        put_u16(&mut mem, 0x11040, 0x0304);
        put_u64(&mut mem, 0x11048, 30); // eface word0 = *xorNonceAEAD type VA directly! (no itab!)
        put_u64(&mut mem, 0x11050, 0x11300);
        put_u64(&mut mem, 0x11058, 1u64.to_be()); // seq = [0,0,0,0,0,0,0,1] big-endian

        // rawInput bytes.Buffer @ 0x11080: buf(+0: []byte), off(+24: int)
        let buf_ptr = 0x16100usize;
        let off_skip = 5usize;
        mem[buf_ptr - base + off_skip..buf_ptr - base + off_skip + wire_tls13.len()]
            .copy_from_slice(&wire_tls13);
        put_u64(&mut mem, 0x11080, buf_ptr as u64);
        put_u64(&mut mem, 0x11088, (off_skip + wire_tls13.len()) as u64);
        put_u64(&mut mem, 0x11090, 256);
        put_u64(&mut mem, 0x11098, off_skip as u64);

        // net.TCPConn @ 0x11200 -> net.netFD @ 0x11220 -> Sysfd=14
        put_u64(&mut mem, 0x11200, 0x11220);
        put_u64(&mut mem, 0x11220, 14);

        // xorNonceAEAD @ 0x11300: nonceMask(+0: [12]byte), aead(+16: cipher.AEAD iface)
        let mask = hex::decode("cafebabefacedbaddecaf888").unwrap();
        mem[0x11300 - base..0x1130c - base].copy_from_slice(&mask);
        put_u64(&mut mem, 0x11310, 0x15120); // itab for *gcm.GCMWithXORCounterNonce
        put_u64(&mut mem, 0x11318, 0x11400);

        // gcm.GCMWithXORCounterNonce @ 0x11400: g.cipher.block.blockExpanded -> rounds(+0: int)=10, enc(+8: [60]uint32)
        put_u64(&mut mem, 0x11400, 10);
        let aes_key = hex::decode("feffe9928665731c6d6a8f9467308308").unwrap();
        mem[0x11408 - base..0x11418 - base].copy_from_slice(&aes_key);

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
        for (off, value) in [
            (72, 0x1000u64),
            (80, 0x10000),
            (96, mem.len() as u64),
            (104, mem.len() as u64),
            (112, 0x1000),
        ] {
            elf[off..off + 8].copy_from_slice(&value.to_le_bytes());
        }
        elf.extend(mem);
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), elf).unwrap();
        let core = ElfCore::open(file.path()).unwrap();

        let mut types = HashMap::new();
        let mut add = |id, name: &str, kind, size: u64, elem, fields: Vec<(&str, u64, u64)>| {
            types.insert(
                id,
                AbiTypeInfo {
                    addr: id,
                    size,
                    ptr_bytes: 8,
                    tflag: 0,
                    _align: 8,
                    kind_raw: kind,
                    kind,
                    name: name.into(),
                    elem,
                    array_len: 0,
                    map_layout: None,
                    fields: fields
                        .into_iter()
                        .map(|(n, t, o)| AbiStructField {
                            name: n.into(),
                            typ: t,
                            offset: o,
                        })
                        .collect(),
                },
            );
        };
        add(1, "string", KIND_STRING, 16, 0, vec![]);
        add(2, "bool", KIND_BOOL, 1, 0, vec![]);
        add(3, "uint16", KIND_UINT16, 2, 0, vec![]);
        add(4, "int", KIND_INT, 8, 0, vec![]);
        add(5, "net.Conn", KIND_INTERFACE, 16, 0, vec![]);
        add(6, "any", KIND_INTERFACE, 16, 0, vec![]);
        add(7, "cipher.AEAD", KIND_INTERFACE, 16, 0, vec![]);
        add(8, "poll.FD", KIND_STRUCT, 8, 0, vec![("Sysfd", 4, 0)]);
        add(9, "net.netFD", KIND_STRUCT, 8, 0, vec![("pfd", 8, 0)]);
        add(10, "*net.netFD", KIND_PTR, 8, 9, vec![]);
        add(11, "net.conn", KIND_STRUCT, 8, 0, vec![("fd", 10, 0)]);
        add(12, "net.TCPConn", KIND_STRUCT, 8, 0, vec![("conn", 11, 0)]);
        add(13, "*net.TCPConn", KIND_PTR, 8, 12, vec![]);
        add(14, "[8]uint8", KIND_ARRAY, 8, 0, vec![]);
        add(15, "[12]uint8", KIND_ARRAY, 12, 0, vec![]);
        add(16, "[60]uint32", KIND_ARRAY, 240, 0, vec![]);
        add(17, "[]uint8", KIND_SLICE, 24, 0, vec![]);
        add(
            18,
            "bytes.Buffer",
            KIND_STRUCT,
            32,
            0,
            vec![("buf", 17, 0), ("off", 4, 24)],
        );
        add(
            19,
            "crypto/internal/fips140/aes.blockExpanded",
            KIND_STRUCT,
            256,
            0,
            vec![("rounds", 4, 0), ("enc", 16, 8)],
        );
        add(
            20,
            "crypto/internal/fips140/aes/gcm.GCMWithXORCounterNonce",
            KIND_STRUCT,
            256,
            0,
            vec![("g", 19, 0)],
        );
        add(
            21,
            "*crypto/internal/fips140/aes/gcm.GCMWithXORCounterNonce",
            KIND_PTR,
            8,
            20,
            vec![],
        );
        add(
            22,
            "crypto/tls.xorNonceAEAD",
            KIND_STRUCT,
            32,
            0,
            vec![("nonceMask", 15, 0), ("aead", 7, 16)],
        );
        add(30, "*crypto/tls.xorNonceAEAD", KIND_PTR, 8, 22, vec![]);
        add(
            23,
            "crypto/tls.halfConn",
            KIND_STRUCT,
            40,
            0,
            vec![("version", 3, 0), ("cipher", 6, 8), ("seq", 14, 24)],
        );
        add(
            24,
            "crypto/tls.Conn",
            KIND_STRUCT,
            160,
            0,
            vec![
                ("conn", 5, 0),
                ("isClient", 2, 16),
                ("serverName", 1, 24),
                ("clientProtocol", 1, 40),
                ("vers", 3, 56),
                ("cipherSuite", 3, 58),
                ("in", 23, 64),
                ("rawInput", 18, 128),
            ],
        );

        let cat = TypeCatalog {
            go_minor: GoMinorAbi::Go126,
            types: types.into_iter().collect(),
            itabs: HashMap::from([(0x15110, (5, 13)), (0x15120, (7, 21))]),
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

        let res = recover_all(&core, &cat, &[], &[], &[0x11000]);
        assert_eq!(res.tls_sessions.len(), 1);
        let ts = &res.tls_sessions[0];
        assert_eq!(ts["fd"], 14);
        assert_eq!(ts["server_name"], "vault.internal");
        assert_eq!(ts["alpn"], "http/1.1");

        let hc: TlsHalfConnState = serde_json::from_value(ts["in_cipher"].clone()).unwrap();
        let raw_in = hex::decode(ts["raw_input_hex"].as_str().unwrap()).unwrap();
        let recs = kkrow_core::tls_crypto::decrypt_tls_stream(&hc, &raw_in, hc.seq, hc.seq + 4);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].inner_type, 23);
        assert_eq!(
            recs[0].plaintext,
            b"GET /secret-tls HTTP/1.1\r\nHost: vault.internal\r\n\r\n"
        );
    }

    #[test]
    fn http_host_and_remote_validation_rejects_overwritten_heap_strings() {
        assert!(is_valid_http_host("198.51.100.201:30080"));
        assert!(is_valid_http_host("10.96.0.1:443"));
        assert!(is_valid_http_host("[::1]:8080"));
        assert!(is_valid_http_host(
            "product-catalog.commerce-prod.svc.cluster.local:8080"
        ));
        assert!(is_valid_http_host("localhost:3000"));
        assert!(is_valid_http_host("example.com"));

        assert!(!is_valid_http_host("2026-12-01T17:45:34Z"));
        assert!(!is_valid_http_host("198.51.100.17:575270"));
        assert!(!is_valid_http_host("2026-12-01"));
        assert!(!is_valid_http_host("198.51.100.17:0"));
        assert!(!is_valid_http_host(":8080"));
        assert!(!is_valid_http_host("bad host:80"));
        assert!(!is_valid_http_host(""));

        assert!(is_valid_ip_port("198.51.100.22:38553"));
        assert!(is_valid_ip_port("[2001:db8::1]:443"));
        assert!(!is_valid_ip_port("2026-12-01T17:45:34Z"));
        assert!(!is_valid_ip_port("198.51.100.17:575270"));
    }
}
