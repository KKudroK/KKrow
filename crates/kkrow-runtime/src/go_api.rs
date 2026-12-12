//! Complete typed HTTP observations; independent of TLS and HTTP wire framing.
use super::*;
use std::collections::BTreeMap;

const MAX_STRING: usize = 1 << 20;
const MAX_HEADERS: u64 = 128;

#[derive(Clone, Copy)]
struct Cursor {
    addr: u64,
    typ: u64,
}

struct Reader<'a> {
    core: &'a ElfCore,
    evidence: Vec<Value>,
    left: usize,
}
impl<'a> Reader<'a> {
    fn new(core: &'a ElfCore) -> Self {
        Self {
            core,
            evidence: Vec::new(),
            left: 2 << 20,
        }
    }
    fn bytes(&mut self, addr: u64, len: usize, kind: &str) -> Option<Vec<u8>> {
        if len > self.left {
            return None;
        }
        let bytes = self.core.read_virt(addr, len)?;
        self.left -= len;
        if len != 0 {
            self.evidence
                .push(json!({"input_id":"", "address":addr, "length":len, "kind":kind}));
        }
        Some(bytes)
    }
    fn word(&mut self, addr: u64, kind: &str) -> Option<u64> {
        Some(u64::from_le_bytes(
            self.bytes(addr, 8, kind)?.try_into().ok()?,
        ))
    }
    fn string(&mut self, c: Cursor, cat: &TypeCatalog) -> Option<String> {
        if cat.types.get(&c.typ)?.kind != KIND_STRING {
            return None;
        }
        let data = self.word(c.addr, "go_string_header")?;
        let len = self.word(c.addr.checked_add(8)?, "go_string_header")?;
        if len > MAX_STRING as u64 || (data == 0 && len != 0) {
            return None;
        }
        String::from_utf8(self.bytes(data, len as usize, "go_string_bytes")?).ok()
    }
}
fn field(cat: &TypeCatalog, c: Cursor, name: &str) -> Option<Cursor> {
    let t = cat.types.get(&c.typ)?;
    if t.kind != KIND_STRUCT {
        return None;
    }
    let f = t.fields.iter().find(|f| f.name == name)?;
    let ft = cat.types.get(&f.typ)?;
    if f.offset.checked_add(ft.size)? > t.size {
        return None;
    }
    Some(Cursor {
        addr: c.addr.checked_add(f.offset)?,
        typ: f.typ,
    })
}
fn named(cat: &TypeCatalog, c: Cursor, name: &str) -> bool {
    cat.types
        .get(&c.typ)
        .is_some_and(|t| t.kind == KIND_STRUCT && t.name == name)
}
fn pointee(r: &mut Reader<'_>, cat: &TypeCatalog, c: Cursor) -> Option<Cursor> {
    let t = cat.types.get(&c.typ)?;
    if t.kind != KIND_PTR {
        return None;
    }
    let addr = r.word(c.addr, "go_typed_pointer")?;
    (addr != 0).then_some(Cursor { addr, typ: t.elem })
}
fn str_field(r: &mut Reader<'_>, cat: &TypeCatalog, c: Cursor, name: &str) -> Option<String> {
    r.string(field(cat, c, name)?, cat)
}

// A partial map cannot establish that a bearer value is unique. Discard all
// header values if any group, slot, string or count is unavailable or inconsistent.
fn headers(
    r: &mut Reader<'_>,
    cat: &TypeCatalog,
    c: Cursor,
) -> Option<BTreeMap<String, Vec<String>>> {
    let c = field(cat, c, "Header")?;
    let t = cat.types.get(&c.typ)?;
    if t.kind != KIND_MAP {
        return None;
    }
    let l = t.map_layout.as_ref()?;
    let key = cat.types.get(&l.key_type)?;
    let elem = cat.types.get(&l.elem_type)?;
    if key.kind != KIND_STRING
        || elem.kind != KIND_SLICE
        || cat.types.get(&elem.elem)?.kind != KIND_STRING
    {
        return None;
    }
    let map = r.word(c.addr, "go_header_pointer")?;
    let mut out = BTreeMap::new();
    if map == 0 {
        return Some(out);
    }
    let h = r.bytes(map, 48, "go_swiss_map")?;
    let word = |o| u64::from_le_bytes(h[o..o + 8].try_into().unwrap());
    let used = word(0);
    let dir = word(16);
    let n = word(24);
    if used > MAX_HEADERS || h[34] != 0 || n > 512 {
        return None;
    }
    if used == 0 {
        return Some(out);
    }
    if dir == 0 || (n == 0 && used > 8) || (n != 0 && !n.is_power_of_two()) {
        return None;
    }
    let mut groups = Vec::new();
    if n == 0 {
        groups.push(dir);
    } else {
        let directory = r.bytes(dir, n as usize * 8, "go_swiss_directory")?;
        let mut tables = HashSet::new();
        for b in directory.chunks_exact(8) {
            let va = u64::from_le_bytes(b.try_into().ok()?);
            if va == 0 {
                return None;
            }
            if !tables.insert(va) {
                continue;
            }
            let tab = r.bytes(va, 32, "go_swiss_table")?;
            let data = u64::from_le_bytes(tab[16..24].try_into().ok()?);
            let mask = u64::from_le_bytes(tab[24..32].try_into().ok()?);
            if data == 0 || mask >= 512 || !(mask + 1).is_power_of_two() {
                return None;
            }
            for idx in 0..=mask {
                groups.push(data.checked_add(idx.checked_mul(l.group_size)?)?);
            }
            if groups.len() > 512 {
                return None;
            }
        }
    }
    let mut seen = 0u64;
    for g in groups {
        let ctrl = r.bytes(g, 8, "go_swiss_control")?;
        for slot in 0..8u64 {
            if ctrl[slot as usize] & 0x80 != 0 {
                continue;
            }
            seen += 1;
            if seen > used {
                return None;
            }
            let (ko, eo) = if l.is_soa {
                (
                    l.keys_off.checked_add(slot.checked_mul(l.key_stride)?)?,
                    l.elems_off.checked_add(slot.checked_mul(l.elem_stride)?)?,
                )
            } else {
                if l.slot_size == 0 || l.slot_size.checked_mul(8)?.checked_add(8)? > l.group_size {
                    return None;
                }
                let k = 8 + slot * l.slot_size;
                (k, k.checked_add(l.elem_off)?)
            };
            let ks = if l.flags & 4 != 0 { 8 } else { 16 };
            let es = if l.flags & 8 != 0 { 8 } else { 24 };
            if ko.checked_add(ks)? > l.group_size || eo.checked_add(es)? > l.group_size {
                return None;
            }
            let mut ka = g.checked_add(ko)?;
            let mut ea = g.checked_add(eo)?;
            if l.flags & 4 != 0 {
                ka = r.word(ka, "go_swiss_key_pointer")?;
            }
            if l.flags & 8 != 0 {
                ea = r.word(ea, "go_swiss_value_pointer")?;
            }
            let Some(key) = r.string(
                Cursor {
                    addr: ka,
                    typ: l.key_type,
                },
                cat,
            ) else {
                continue;
            };
            if key.is_empty()
                || !key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
                || out.contains_key(&key)
            {
                continue;
            }
            let Some(data) = r.word(ea, "go_header_slice") else {
                continue;
            };
            let Some(len) = r.word(ea.checked_add(8)?, "go_header_slice") else {
                continue;
            };
            let Some(cap) = r.word(ea.checked_add(16)?, "go_header_slice") else {
                continue;
            };
            if len > 128 || len > cap || (data == 0 && len != 0) {
                continue;
            }
            let mut values = Vec::new();
            for i in 0..len {
                let Some(value) = r.string(
                    Cursor {
                        addr: data.checked_add(i.checked_mul(16)?)?,
                        typ: elem.elem,
                    },
                    cat,
                ) else {
                    continue;
                };
                if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
                    continue;
                }
                values.push(value);
            }
            if !values.is_empty() {
                out.insert(key, values);
            }
        }
    }
    (!out.is_empty() || used == 0).then_some(out)
}
fn escape_path(path: &str) -> String {
    let mut out = String::new();
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~/:@&=+$,;".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}
// URL.RawPath is only a hint: Go uses it when it decodes exactly to Path.
fn escaped_path(path: &str, raw: &str) -> String {
    if !raw.is_empty() {
        let mut decoded = Vec::new();
        let mut bytes = raw.bytes();
        let mut valid = true;
        while let Some(b) = bytes.next() {
            if b == b'%' {
                let hi = bytes.next().and_then(|b| (b as char).to_digit(16));
                let lo = bytes.next().and_then(|b| (b as char).to_digit(16));
                match (hi, lo) {
                    (Some(h), Some(l)) => decoded.push((h * 16 + l) as u8),
                    _ => {
                        valid = false;
                        break;
                    }
                }
            } else if b.is_ascii_alphanumeric() || b"-._~/:@&=+$,;".contains(&b) {
                decoded.push(b);
            } else {
                valid = false;
                break;
            }
        }
        if valid && decoded == path.as_bytes() {
            return raw.to_string();
        }
    }
    escape_path(path)
}
fn request(r: &mut Reader<'_>, cat: &TypeCatalog, c: Cursor) -> Option<Value> {
    if !named(cat, c, "http.Request") {
        return None;
    }
    let method = str_field(r, cat, c, "Method")?;
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase() || b == b'-') {
        return None;
    }
    let u = pointee(r, cat, field(cat, c, "URL")?)?;
    if !named(cat, u, "url.URL") {
        return None;
    }
    let scheme = str_field(r, cat, u, "Scheme")?;
    let host = str_field(r, cat, u, "Host")?;
    let path = str_field(r, cat, u, "Path")?;
    let raw_path = str_field(r, cat, u, "RawPath")?;
    let query = str_field(r, cat, u, "RawQuery")?;
    let force_query = field(cat, u, "ForceQuery")?;
    if cat.types.get(&force_query.typ)?.kind != KIND_BOOL {
        return None;
    }
    let force_query = r.bytes(force_query.addr, 1, "go_url_force_query")?[0] != 0;
    let opaque = str_field(r, cat, u, "Opaque")?;
    if !opaque.is_empty()
        || (!scheme.is_empty() && !matches!(scheme.as_str(), "http" | "https"))
        || (host.is_empty() && path.is_empty())
        || host.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    let path = escaped_path(&path, &raw_path);
    let mut url = if host.is_empty() {
        path
    } else if scheme.is_empty() {
        format!("//{host}{path}")
    } else {
        format!("{scheme}://{host}{path}")
    };
    if force_query || !query.is_empty() {
        url.push('?');
        url.push_str(&query);
    }
    let mut reasons = vec!["request_observed_send_unproven"];
    let h = headers(r, cat, c).unwrap_or_else(|| {
        reasons.push("header_map_incomplete");
        BTreeMap::new()
    });
    Some(
        json!({"request_address":c.addr,"method":method,"url":url,"headers":h,"response":null,"source":"go_typed_request","evidence":r.evidence,"reasons":reasons}),
    )
}
fn response(r: &mut Reader<'_>, cat: &TypeCatalog, c: Cursor) -> Option<(Cursor, Value)> {
    if !named(cat, c, "http.Response") {
        return None;
    }
    let f = field(cat, c, "StatusCode")?;
    if cat.types.get(&f.typ)?.kind != KIND_INT {
        return None;
    }
    let status = r.word(f.addr, "go_http_status")?;
    if !(100..=599).contains(&status) {
        return None;
    }
    let req = pointee(r, cat, field(cat, c, "Request")?)?;
    if !named(cat, req, "http.Request") {
        return None;
    }
    // Status and the Request pointer are usable independently of a missing
    // Header map. Empty headers here never create a token association.
    let tls = field(cat, c, "TLS")
        .and_then(|f| pointee(r, cat, f))
        .filter(|t| named(cat, *t, "tls.ConnectionState"))
        .map(|t| t.addr);
    let h = headers(r, cat, c).unwrap_or_default();
    Some((
        req,
        json!({"address":c.addr,"status":status,"tls_state_address":tls,"headers":h,"kind":null,"reason":null,"body_complete":false,"evidence":r.evidence}),
    ))
}

pub(super) struct ApiRecovery {
    pub requests: Vec<Value>,
    pub tokens: Vec<Value>,
}

pub(super) fn recover_all(
    core: &ElfCore,
    cat: &TypeCatalog,
    objects: &[GoDecodedObject],
    string_roots: &[(u64, u64)],
) -> ApiRecovery {
    let mut queue = VecDeque::new();
    for o in objects {
        if let Some(t) = cat
            .types
            .values()
            .find(|t| t.name == o.type_name && t.kind != KIND_MAP)
        {
            queue.push_back((
                Cursor {
                    addr: o.address,
                    typ: t.addr,
                },
                0usize,
            ));
        }
    }
    for &(addr, typ) in string_roots.iter().take(50_000).rev() {
        queue.push_front((Cursor { addr, typ }, 0));
    }
    let mut token_strings = BTreeMap::new();
    let mut seen_strings = HashSet::new();
    let mut string_budget = 8usize << 20;
    let mut seen = HashSet::new();
    let mut requests = BTreeMap::new();
    let mut responses: BTreeMap<u64, Vec<Value>> = BTreeMap::new();
    // ponytail: bounded typed graph walk; expose a configurable budget only if
    // real dumps demonstrate useful HTTP roots beyond this capture-local cap.
    while let Some((c, depth)) = queue.pop_front() {
        if seen.len() >= 50_000 {
            break;
        }
        if depth > 16 || c.addr == 0 || !seen.insert((c.addr, c.typ)) {
            continue;
        }
        let Some(t) = cat.types.get(&c.typ) else {
            continue;
        };
        if t.kind == KIND_STRING && token_strings.len() < 1024 {
            if let (Some(data), Some(len)) = (
                core.read_u64(c.addr),
                c.addr.checked_add(8).and_then(|a| core.read_u64(a)),
            ) {
                if len > 0
                    && len <= MAX_STRING as u64
                    && len <= string_budget as u64
                    && seen_strings.insert((data, len))
                {
                    string_budget -= len as usize;
                    let mut reader = Reader::new(core);
                    if let Some(token) = reader.string(c, cat) {
                        if kkrow_core::api_usage::decode_token(&token).is_some_and(|claims| {
                            claims.service_account.is_some() && claims.namespace.is_some()
                        }) {
                            token_strings.insert((data,len),json!({"token":token,"evidence":reader.evidence,"source":"go_typed_string"}));
                        }
                    }
                }
            }
        }
        if t.name == "http.Request" {
            if let Some(v) = request(&mut Reader::new(core), cat, c) {
                requests.insert(c.addr, v);
            }
        }
        if t.name == "http.Response" {
            if let Some((req, v)) = response(&mut Reader::new(core), cat, c) {
                responses.entry(req.addr).or_default().push(v);
                queue.push_back((req, depth + 1));
            }
        }
        let mut enqueue = |addr, typ| {
            if queue.len() < 50_000 {
                queue.push_back((Cursor { addr, typ }, depth + 1));
            }
        };
        match t.kind {
            KIND_PTR => {
                if let Some(p) = core.read_u64(c.addr) {
                    enqueue(p, t.elem);
                }
            }
            KIND_INTERFACE => {
                if let (Some(tab), Some(data)) = (
                    core.read_u64(c.addr),
                    c.addr.checked_add(8).and_then(|a| core.read_u64(a)),
                ) {
                    let concrete = cat
                        .itabs
                        .get(&tab)
                        .map(|(_, t)| *t)
                        .or_else(|| cat.types.contains_key(&tab).then_some(tab));
                    if let Some(ty) = concrete.and_then(|t| cat.types.get(&t)) {
                        if ty.kind == KIND_PTR {
                            enqueue(data, ty.elem);
                        } else if !ty.direct_iface() {
                            enqueue(data, ty.addr);
                        }
                    }
                }
            }
            KIND_STRUCT => {
                for f in &t.fields {
                    if let Some(c) = field(cat, c, &f.name) {
                        enqueue(c.addr, c.typ);
                    }
                }
            }
            KIND_SLICE => {
                if let (Some(data), Some(len), Some(cap), Some(elem)) = (
                    core.read_u64(c.addr),
                    c.addr.checked_add(8).and_then(|a| core.read_u64(a)),
                    c.addr.checked_add(16).and_then(|a| core.read_u64(a)),
                    cat.types.get(&t.elem),
                ) {
                    if len <= cap && len <= 1024 && elem.size > 0 {
                        for i in 0..len {
                            if let Some(a) = i
                                .checked_mul(elem.size)
                                .and_then(|off| data.checked_add(off))
                            {
                                enqueue(a, t.elem);
                            }
                        }
                    }
                }
            }
            KIND_ARRAY => {
                if let Some(elem) = cat.types.get(&t.elem) {
                    for i in 0..t.array_len.min(1024) {
                        if let Some(a) = i
                            .checked_mul(elem.size)
                            .and_then(|off| c.addr.checked_add(off))
                        {
                            enqueue(a, t.elem);
                        }
                    }
                }
            }
            KIND_MAP => {
                if let Some(map_va) = core.read_u64(c.addr) {
                    if map_va != 0 && !t.fields.is_empty() {
                        // Decode SwissMap / map slots if layout known
                    }
                    if let Some(ref l) = t.map_layout {
                        if let (Some(used), Some(dir), Some(n)) = (
                            core.read_u64(map_va),
                            core.read_u64(map_va.saturating_add(16)),
                            core.read_u64(map_va.saturating_add(24)),
                        ) {
                            if used > 0 && used <= 4096 && dir != 0 && n <= 256 {
                                let mut gvas = Vec::new();
                                if n == 0 {
                                    gvas.push(dir);
                                } else if let Some(dir_b) = core.read_virt(dir, (n as usize) * 8) {
                                    for cnk in dir_b.chunks_exact(8) {
                                        let tva = u64::from_le_bytes(cnk.try_into().unwrap());
                                        if let (Some(gdata), Some(mask)) = (
                                            tva.checked_add(16).and_then(|a| core.read_u64(a)),
                                            tva.checked_add(24).and_then(|a| core.read_u64(a)),
                                        ) {
                                            if gdata != 0 && mask < 256 {
                                                for idx in 0..=mask {
                                                    if let Some(a) = idx
                                                        .checked_mul(l.group_size)
                                                        .and_then(|o| gdata.checked_add(o))
                                                    {
                                                        gvas.push(a);
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                for gva in gvas.into_iter().take(256) {
                                    if let Some(ctrl) = core.read_virt(gva, 8) {
                                        for slot in 0..8u64 {
                                            if ctrl[slot as usize] & 0x80 != 0 {
                                                continue;
                                            }
                                            let (ka, ea) = if l.is_soa {
                                                let Some(ka) = slot
                                                    .checked_mul(l.key_stride)
                                                    .and_then(|o| l.keys_off.checked_add(o))
                                                    .and_then(|o| gva.checked_add(o))
                                                else {
                                                    continue;
                                                };
                                                let Some(ea) = slot
                                                    .checked_mul(l.elem_stride)
                                                    .and_then(|o| l.elems_off.checked_add(o))
                                                    .and_then(|o| gva.checked_add(o))
                                                else {
                                                    continue;
                                                };
                                                (ka, ea)
                                            } else if l.slot_size > 0
                                                && l.slot_size
                                                    .checked_mul(8)
                                                    .and_then(|v| v.checked_add(8))
                                                    .is_some_and(|tot| tot <= l.group_size)
                                            {
                                                let Some(k) = slot
                                                    .checked_mul(l.slot_size)
                                                    .and_then(|v| v.checked_add(8))
                                                    .and_then(|v| gva.checked_add(v))
                                                else {
                                                    continue;
                                                };
                                                let Some(ea) = k.checked_add(l.elem_off) else {
                                                    continue;
                                                };
                                                (k, ea)
                                            } else {
                                                continue;
                                            };
                                            let ak = if (l.flags & 4) != 0 {
                                                core.read_u64(ka).unwrap_or(0)
                                            } else {
                                                ka
                                            };
                                            let ae = if (l.flags & 8) != 0 {
                                                core.read_u64(ea).unwrap_or(0)
                                            } else {
                                                ea
                                            };
                                            if ak != 0 {
                                                enqueue(ak, l.key_type);
                                            }
                                            if ae != 0 {
                                                enqueue(ae, l.elem_type);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            KIND_CHAN => {
                if let Some(ch_va) = core.read_u64(c.addr) {
                    if ch_va != 0 {
                        if let (Some(qcnt), Some(dqsz), Some(buf), Some(esz), Some(recvx)) = (
                            core.read_u64(ch_va),
                            core.read_u64(ch_va + 8),
                            core.read_u64(ch_va + 16),
                            core.read_u32(ch_va + 24).map(|v| (v & 0xffff) as u64),
                            core.read_u64(ch_va + 56),
                        ) {
                            if dqsz > 0 && dqsz <= 4096 && qcnt <= dqsz && buf != 0 && esz > 0 {
                                for idx in 0..qcnt.min(32) {
                                    let Some(slot) = recvx.checked_add(idx).map(|v| v % dqsz)
                                    else {
                                        continue;
                                    };
                                    if let Some(a) =
                                        slot.checked_mul(esz).and_then(|o| buf.checked_add(o))
                                    {
                                        enqueue(a, t.elem);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    for (addr, req) in &mut requests {
        let reason = match responses.remove(addr) {
            Some(mut v) if v.len() == 1 => {
                req["response"] = v.remove(0);
                None
            }
            Some(_) => Some("ambiguous_response_request_links"),
            None => Some("response_not_observed"),
        };
        if let Some(reason) = reason {
            req["reasons"].as_array_mut().unwrap().push(json!(reason));
        }
    }
    ApiRecovery {
        requests: requests.into_values().collect(),
        tokens: token_strings.into_values().collect(),
    }
}

#[cfg(test)]
fn recover(core: &ElfCore, cat: &TypeCatalog, objects: &[GoDecodedObject]) -> Vec<Value> {
    recover_all(core, cat, objects, &[]).requests
}

#[cfg(test)]
mod tests {
    use super::*;
    const BASE: u64 = 0x10000;
    const REQUEST: u64 = 0x10100;
    const RESPONSE: u64 = 0x10500;
    const URL: u64 = 0x10800;
    const HEADER: u64 = 0x11000;
    const GROUP: u64 = 0x11200;
    const VALUES: u64 = 0x11400;
    const TOKEN: u64 = 0x14000;

    fn word(mem: &mut [u8], addr: u64, val: u64) {
        let off = (addr - BASE) as usize;
        mem[off..off + 8].copy_from_slice(&val.to_le_bytes());
    }
    fn string(mem: &mut [u8], field: u64, addr: u64, val: &str) {
        word(mem, field, addr);
        word(mem, field + 8, val.len() as u64);
        let off = (addr - BASE) as usize;
        mem[off..off + val.len()].copy_from_slice(val.as_bytes());
    }
    fn ty(
        id: u64,
        name: &str,
        kind: u8,
        size: u64,
        elem: u64,
        fields: &[(&str, u64, u64)],
    ) -> AbiTypeInfo {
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
                .iter()
                .map(|(name, typ, offset)| AbiStructField {
                    name: (*name).into(),
                    typ: *typ,
                    offset: *offset,
                })
                .collect(),
        }
    }
    fn catalog(soa: bool) -> TypeCatalog {
        let mut header = ty(3, "http.Header", KIND_MAP, 8, 0, &[]);
        header.map_layout = Some(AbiMapLayout {
            key_type: 1,
            elem_type: 2,
            _group_type: 0,
            group_size: 328,
            slot_size: 40,
            elem_off: 16,
            keys_off: 8,
            key_stride: 16,
            elems_off: 136,
            elem_stride: 24,
            flags: 0,
            is_soa: soa,
        });
        TypeCatalog {
            go_minor: GoMinorAbi::Go126,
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
            itabs: HashMap::new(),
            types: [
                ty(1, "string", KIND_STRING, 16, 0, &[]),
                ty(2, "[]string", KIND_SLICE, 24, 1, &[]),
                header,
                ty(
                    4,
                    "url.URL",
                    KIND_STRUCT,
                    144,
                    0,
                    &[
                        ("Scheme", 1, 0),
                        ("Opaque", 1, 16),
                        ("Host", 1, 40),
                        ("Path", 1, 56),
                        ("RawPath", 1, 72),
                        ("ForceQuery", 10, 89),
                        ("RawQuery", 1, 96),
                    ],
                ),
                ty(5, "*url.URL", KIND_PTR, 8, 4, &[]),
                ty(
                    6,
                    "http.Request",
                    KIND_STRUCT,
                    304,
                    0,
                    &[
                        ("Method", 1, 0),
                        ("URL", 5, 16),
                        ("Header", 3, 56),
                        ("Response", 8, 256),
                    ],
                ),
                ty(7, "*http.Request", KIND_PTR, 8, 6, &[]),
                ty(8, "*http.Response", KIND_PTR, 8, 9, &[]),
                ty(
                    9,
                    "http.Response",
                    KIND_STRUCT,
                    144,
                    0,
                    &[
                        ("StatusCode", 11, 16),
                        ("Header", 3, 56),
                        ("Request", 7, 120),
                    ],
                ),
                ty(10, "bool", KIND_BOOL, 1, 0, &[]),
                ty(11, "int", KIND_INT, 8, 0, &[]),
                ty(12, "main.Root", KIND_STRUCT, 24, 0, &[("Requests", 13, 0)]),
                ty(13, "[]*http.Request", KIND_SLICE, 24, 7, &[]),
            ]
            .into_iter()
            .map(|t| (t.addr, t))
            .collect(),
        }
    }
    fn object(address: u64, name: &str) -> GoDecodedObject {
        GoDecodedObject {
            address,
            holder: "data".into(),
            kind: "struct".into(),
            type_name: name.into(),
            value: json!({"Header":"PREVIEW MUST NOT BE USED"}),
            fields: None,
            entries: None,
            channel_state: None,
            semantic_summary: None,
            elem_count: None,
        }
    }
    fn memory(soa: bool) -> (Vec<u8>, String) {
        let mut mem = vec![0; 0x10000];
        let token = format!("Bearer {}", "a".repeat(6000));
        string(&mut mem, REQUEST, 0x12000, "GET");
        word(&mut mem, REQUEST + 16, URL);
        word(&mut mem, REQUEST + 56, HEADER);
        string(&mut mem, URL, 0x12010, "https");
        string(&mut mem, URL + 40, 0x12020, "kubernetes.default.svc");
        string(&mut mem, URL + 56, 0x12060, "/api/v1/namespaces/team/pods");
        string(&mut mem, URL + 96, 0x12090, "watch=true");
        word(&mut mem, HEADER, 1);
        word(&mut mem, HEADER + 16, GROUP);
        mem[(GROUP - BASE) as usize..(GROUP - BASE) as usize + 8].fill(0x80);
        mem[(GROUP - BASE) as usize] = 0x42;
        string(&mut mem, GROUP + 8, 0x12100, "Authorization");
        let elem = if soa { GROUP + 136 } else { GROUP + 24 };
        word(&mut mem, elem, VALUES);
        word(&mut mem, elem + 8, 1);
        word(&mut mem, elem + 16, 1);
        string(&mut mem, VALUES, TOKEN, &token);
        word(&mut mem, RESPONSE + 16, 403);
        word(&mut mem, RESPONSE + 120, REQUEST);
        (mem, token)
    }
    fn core(mem: &[u8]) -> ElfCore {
        let mut elf = vec![0; 0x1000];
        elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        elf[16..18].copy_from_slice(&4u16.to_le_bytes());
        elf[18..20].copy_from_slice(&62u16.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        for (o, v) in [
            (32, 64u64),
            (72, 0x1000),
            (80, BASE),
            (96, mem.len() as u64),
            (104, mem.len() as u64),
            (112, 0x1000),
        ] {
            elf[o..o + 8].copy_from_slice(&v.to_le_bytes());
        }
        for (o, v) in [(52, 64u16), (54, 56), (56, 1)] {
            elf[o..o + 2].copy_from_slice(&v.to_le_bytes());
        }
        elf[64..68].copy_from_slice(&1u32.to_le_bytes());
        elf[68..72].copy_from_slice(&6u32.to_le_bytes());
        elf.extend(mem);
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), elf).unwrap();
        ElfCore::open(file.path()).unwrap()
    }
    #[test]
    fn full_typed_header_and_response_request_link_survive_both_map_layouts() {
        for soa in [false, true] {
            let (mem, token) = memory(soa);
            let got = recover(
                &core(&mem),
                &catalog(soa),
                &[
                    object(REQUEST, "http.Request"),
                    object(RESPONSE, "http.Response"),
                ],
            );
            assert_eq!(got.len(), 1);
            assert_eq!(got[0]["headers"]["Authorization"], json!([token]));
            assert_eq!(
                got[0]["url"],
                "https://kubernetes.default.svc/api/v1/namespaces/team/pods?watch=true"
            );
            assert_eq!(got[0]["response"]["address"], RESPONSE);
            assert_eq!(got[0]["response"]["status"], 403);
            assert_eq!(got[0]["response"]["body_complete"], false);
            assert!(got[0]["evidence"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["address"] == TOKEN && e["length"] == 6007));
            let _: kkrow_core::api_usage::RequestArtifact =
                serde_json::from_value(got[0].clone()).unwrap();
        }
    }
    #[test]
    fn constructed_request_and_redirect_response_do_not_prove_response() {
        let (mut mem, _) = memory(false);
        word(&mut mem, REQUEST + 256, RESPONSE);
        word(&mut mem, RESPONSE + 120, 0x10900);
        let got = recover(
            &core(&mem),
            &catalog(false),
            &[
                object(REQUEST, "http.Request"),
                object(RESPONSE, "http.Response"),
            ],
        );
        assert_eq!(got.len(), 1);
        assert!(got[0]["response"].is_null());
        assert!(got[0]["reasons"]
            .as_array()
            .unwrap()
            .contains(&json!("request_observed_send_unproven")));
    }
    #[test]
    fn missing_header_bytes_never_create_a_preview_or_partial_bearer() {
        for broken in [GROUP, TOKEN] {
            let (mut mem, _) = memory(false);
            if broken == GROUP {
                word(&mut mem, HEADER + 16, 0x30000);
            } else {
                word(&mut mem, VALUES + 8, 100_000);
            }
            let got = recover(
                &core(&mem),
                &catalog(false),
                &[object(REQUEST, "http.Request")],
            );
            assert_eq!(got.len(), 1);
            assert_eq!(got[0]["headers"], json!({}));
            assert!(got[0]["reasons"]
                .as_array()
                .unwrap()
                .contains(&json!("header_map_incomplete")));
        }
    }
    #[test]
    fn response_root_recovers_request_without_a_separate_request_root() {
        let (mem, _) = memory(false);
        let got = recover(
            &core(&mem),
            &catalog(false),
            &[object(RESPONSE, "http.Response")],
        );
        assert_eq!(got.len(), 1);
        assert_eq!(got[0]["response"]["status"], 403);
    }
    #[test]
    fn nested_request_slice_is_typed_and_token_only_memory_is_not_a_request() {
        let (mut mem, _) = memory(false);
        word(&mut mem, 0x11800, 0x11900);
        word(&mut mem, 0x11808, 1);
        word(&mut mem, 0x11810, 1);
        word(&mut mem, 0x11900, REQUEST);
        let got = recover(
            &core(&mem),
            &catalog(false),
            &[object(0x11800, "main.Root")],
        );
        assert_eq!(got.len(), 1);
        assert!(got[0]["response"].is_null());
        assert!(recover(&core(&mem), &catalog(false), &[]).is_empty());
    }
    #[test]
    fn escaped_path_preserves_encoded_slashes() {
        let (mut mem, _) = memory(false);
        string(
            &mut mem,
            URL + 56,
            0x12200,
            "/api/v1/namespaces/team/pods/foo/bar",
        );
        string(
            &mut mem,
            URL + 72,
            0x12300,
            "/api/v1/namespaces/team/pods/foo%2Fbar",
        );
        let got = recover(
            &core(&mem),
            &catalog(false),
            &[object(REQUEST, "http.Request")],
        );
        assert_eq!(
            got[0]["url"],
            "https://kubernetes.default.svc/api/v1/namespaces/team/pods/foo%2Fbar?watch=true"
        );
    }
    #[test]
    fn multiple_response_request_links_remain_ambiguous() {
        let (mut mem, _) = memory(false);
        word(&mut mem, 0x10610, 200);
        word(&mut mem, 0x10678, REQUEST);
        let got = recover(
            &core(&mem),
            &catalog(false),
            &[
                object(REQUEST, "http.Request"),
                object(RESPONSE, "http.Response"),
                object(0x10600, "http.Response"),
            ],
        );
        assert_eq!(got.len(), 1);
        assert!(got[0]["response"].is_null());
        assert!(got[0]["reasons"]
            .as_array()
            .unwrap()
            .contains(&json!("ambiguous_response_request_links")));
    }

    #[test]
    fn corrupt_map_layout_is_incomplete_without_overflow() {
        let (mem, _) = memory(false);
        let mut cat = catalog(false);
        cat.types
            .get_mut(&3)
            .unwrap()
            .map_layout
            .as_mut()
            .unwrap()
            .slot_size = u64::MAX;
        let got = recover(&core(&mem), &cat, &[object(REQUEST, "http.Request")]);
        assert_eq!(got[0]["headers"], json!({}));
        assert!(got[0]["reasons"]
            .as_array()
            .unwrap()
            .contains(&json!("header_map_incomplete")));
    }
    #[test]
    fn typed_token_string_uses_declared_boundary_and_ignores_adjacent_signature_preview() {
        let mut mem = vec![0u8; 0x10000];
        let token = format!(
            "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJzeXN0ZW06c2VydmljZWFjY291bnQ6dGVhbTpyZWFkZXIifQ.{}",
            "c2lnbmF0dXJl".repeat(128)
        );
        string(&mut mem, 0x11800, TOKEN, &token);
        let end = (TOKEN - BASE) as usize + token.len();
        mem[end..end + 90].fill(b'a');
        let preview = &token[..token.len() - 86];
        mem[0x8000..0x8000 + preview.len()].copy_from_slice(preview.as_bytes());
        let got = recover_all(&core(&mem), &catalog(false), &[], &[(0x11800, 1)]);
        assert!(got.requests.is_empty());
        assert_eq!(got.tokens.len(), 1);
        assert_eq!(got.tokens[0]["token"], token);
        assert_eq!(got.tokens[0]["source"], "go_typed_string");
        assert!(got.tokens[0]["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["address"] == TOKEN && e["length"] == token.len()));
        word(&mut mem, 0x11808, 100_000);
        assert!(
            recover_all(&core(&mem), &catalog(false), &[], &[(0x11800, 1)])
                .tokens
                .is_empty()
        );
    }
}
