//! Memory-only request observations. A request artifact does not prove transmission.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenClaims {
    pub issuer: Option<String>,
    pub subject: Option<String>,
    pub service_account: Option<String>,
    pub namespace: Option<String>,
    pub service_account_uid: Option<String>,
    pub bound_pod_name: Option<String>,
    pub bound_pod_uid: Option<String>,
    pub audiences: Vec<String>,
    pub issued_at: Option<i64>,
    pub not_before: Option<i64>,
    pub expires_at: Option<i64>,
    pub jwt_id: Option<String>,
    pub raw_claims: serde_json::Value,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiEvidence {
    pub input_id: String,
    pub address: u64,
    pub length: u64,
    pub kind: String,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RequestArtifact {
    pub request_address: Option<u64>,
    pub method: String,
    pub url: String,
    pub headers: BTreeMap<String, Vec<String>>,
    pub response: Option<ResponseArtifact>,
    pub body_object: Option<ApiObjectIdentity>,
    pub source: String,
    pub evidence: Vec<ApiEvidence>,
    pub reasons: Vec<String>,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiObjectIdentity {
    pub kind: Option<String>,
    pub name: Option<String>,
    pub namespace: Option<String>,
    pub uid: Option<String>,
    pub service_account_name: Option<String>,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResponseArtifact {
    pub address: Option<u64>,
    pub status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_state_address: Option<u64>,
    pub headers: BTreeMap<String, Vec<String>>,
    pub kind: Option<String>,
    pub reason: Option<String>,
    pub body_complete: bool,
    pub evidence: Vec<ApiEvidence>,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiTarget {
    pub group: Option<String>,
    pub version: Option<String>,
    pub namespace: Option<String>,
    pub resource: Option<String>,
    pub name: Option<String>,
    pub subresource: Option<String>,
    pub operation: String,
    pub command: Vec<String>,
}

const MAX_INPUT: usize = 16 * 1024 * 1024;
const MAX_HEADERS: usize = 64 * 1024;
const MAX_REQUESTS: usize = 4096;
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Identifies the exact complete token bytes; no signature verification is performed.
pub fn fingerprint(token: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(token.as_bytes()))
}
fn base64url(input: &str) -> Option<Vec<u8>> {
    if input.is_empty() || input.len() % 4 == 1 {
        return None;
    }
    let mut bits = 0u32;
    let mut count = 0;
    let mut result = Vec::with_capacity(input.len() * 3 / 4);
    for b in input.bytes() {
        let value = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        bits = (bits << 6) | value as u32;
        count += 6;
        if count >= 8 {
            count -= 8;
            result.push((bits >> count) as u8);
            bits &= (1 << count) - 1;
        }
    }
    if bits != 0 {
        return None;
    }
    Some(result)
}
/// Decodes syntactically complete JWT claims. Claims are assertions, not verified identities.
pub fn decode_token(token: &str) -> Option<TokenClaims> {
    if token.len() > 128 * 1024 {
        return None;
    }
    let mut p = token.split('.');
    let header: serde_json::Value = serde_json::from_slice(&base64url(p.next()?)?).ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&base64url(p.next()?)?).ok()?;
    base64url(p.next()?)?;
    if p.next().is_some()
        || !header.is_object()
        || header.get("alg")?.as_str()?.is_empty()
        || !claims.is_object()
    {
        return None;
    }
    let text = |v: Option<&serde_json::Value>| v.and_then(|v| v.as_str()).map(str::to_owned);
    let k = claims.get("kubernetes.io");
    let namespace = text(k.and_then(|v| v.get("namespace")))
        .or_else(|| text(claims.get("kubernetes.io/serviceaccount/namespace")));
    let service_account = text(k.and_then(|v| v.pointer("/serviceaccount/name")))
        .or_else(|| text(claims.get("kubernetes.io/serviceaccount/service-account.name")));
    let service_account_uid = text(k.and_then(|v| v.pointer("/serviceaccount/uid")))
        .or_else(|| text(claims.get("kubernetes.io/serviceaccount/service-account.uid")));
    let subject = text(claims.get("sub"));
    let sa_subject = subject
        .as_deref()
        .and_then(|s| s.strip_prefix("system:serviceaccount:"))
        .and_then(|s| s.split_once(':'))
        .filter(|(ns, sa)| !ns.is_empty() && !sa.is_empty() && !sa.contains(':'));
    Some(TokenClaims {
        issuer: text(claims.get("iss")),
        namespace: namespace.or_else(|| sa_subject.map(|(ns, _)| ns.into())),
        service_account: service_account.or_else(|| sa_subject.map(|(_, sa)| sa.into())),
        service_account_uid,
        bound_pod_name: text(k.and_then(|v| v.pointer("/pod/name"))),
        bound_pod_uid: text(k.and_then(|v| v.pointer("/pod/uid"))),
        audiences: match claims.get("aud") {
            Some(serde_json::Value::String(s)) => vec![s.clone()],
            Some(serde_json::Value::Array(a)) => a
                .iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect(),
            _ => vec![],
        },
        issued_at: claims.get("iat").and_then(|v| v.as_i64()),
        not_before: claims.get("nbf").and_then(|v| v.as_i64()),
        expires_at: claims.get("exp").and_then(|v| v.as_i64()),
        jwt_id: text(claims.get("jti")),
        subject,
        raw_claims: claims,
    })
}

/// Selects one entire bearer credential, refusing duplicates and incomplete header blocks.
pub fn bearer_token(request: &RequestArtifact) -> Option<&str> {
    if request.reasons.iter().any(|r| {
        matches!(
            r.as_str(),
            "headers_incomplete" | "headers_invalid" | "hpack_context_missing"
        )
    }) {
        return None;
    }
    let mut values = request
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        .flat_map(|(_, v)| v);
    let value = values.next()?.trim_matches([' ', '\t']);
    if values.next().is_some() {
        return None;
    }
    let (scheme, token) = value.split_once(' ')?;
    let token = token.trim_start_matches(' ');
    if !scheme.eq_ignore_ascii_case("bearer")
        || token.is_empty()
        || token.len() > 128 * 1024
        || token.starts_with('=')
    {
        return None;
    }
    let mut padding = false;
    for b in token.bytes() {
        if b == b'=' {
            padding = true;
        } else if padding || !(b.is_ascii_alphanumeric() || b"-._~+/".contains(&b)) {
            return None;
        }
    }
    Some(token)
}
fn percent_decode(s: &str, query: bool) -> Option<String> {
    let mut result = Vec::with_capacity(s.len());
    let b = s.as_bytes();
    let mut p = 0;
    while p < b.len() {
        match b[p] {
            b'%' => {
                let h = std::str::from_utf8(b.get(p + 1..p + 3)?).ok()?;
                result.push(u8::from_str_radix(h, 16).ok()?);
                p += 3;
            }
            b'+' if query => {
                result.push(b' ');
                p += 1;
            }
            v => {
                result.push(v);
                p += 1;
            }
        }
    }
    String::from_utf8(result).ok()
}
/// Recognizes Kubernetes resource URI shape; the host remains an unverified API candidate.
pub fn classify_target(method: &str, url: &str) -> Option<ApiTarget> {
    if url.len() > MAX_HEADERS || url.bytes().any(|b| b.is_ascii_control()) || url.contains('#') {
        return None;
    }
    let path = if let Some(rest) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
    {
        let i = rest.find('/')?;
        if i == 0 || rest[..i].contains(['?', '@']) {
            return None;
        }
        &rest[i..]
    } else {
        url
    };
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    let segments: Vec<_> = path.strip_prefix('/')?.split('/').collect();
    let (group, version, mut rest) = match segments.as_slice() {
        ["api", version, rest @ ..] if !version.is_empty() => (None, (*version).to_owned(), rest),
        ["apis", group, version, rest @ ..] if !group.is_empty() && !version.is_empty() => {
            (Some((*group).to_owned()), (*version).to_owned(), rest)
        }
        _ => return None,
    };
    if !version.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let legacy_watch = rest.first() == Some(&"watch");
    if legacy_watch {
        rest = &rest[1..];
    }
    let mut namespace = None;
    if rest.len() >= 3
        && rest[0] == "namespaces"
        && !(rest.len() == 3 && matches!(rest[2], "status" | "finalize"))
    {
        namespace = Some(rest[1].to_owned());
        rest = &rest[2..];
    }
    if rest.is_empty() || rest.len() > 3 || namespace.as_ref().is_some_and(|ns| ns.is_empty()) {
        return None;
    }
    let mut decoded = vec![];
    for s in rest {
        let s = percent_decode(s, false)?;
        if s.is_empty()
            || s == "."
            || s == ".."
            || s.contains('/')
            || s.bytes().any(|b| b.is_ascii_control())
        {
            return None;
        }
        decoded.push(s);
    }
    if let Some(ns) = namespace.as_mut() {
        *ns = percent_decode(ns, false)?;
        if ns.contains('/')
            || ns.is_empty()
            || ns == "."
            || ns == ".."
            || ns.bytes().any(|b| b.is_ascii_control())
        {
            return None;
        }
    }
    let resource = decoded.first().cloned();
    let name = decoded.get(1).cloned();
    let subresource = decoded.get(2).cloned();
    let mut watch = legacy_watch;
    let mut command = vec![];
    for part in query.split('&').filter(|s| !s.is_empty()) {
        let (k, v) = part.split_once('=').unwrap_or((part, ""));
        let k = percent_decode(k, true)?;
        let v = percent_decode(v, true)?;
        if k == "watch" && (v == "true" || v == "1") {
            watch = true;
        }
        if k == "command" {
            command.push(v);
        }
    }
    let operation = match (method, subresource.as_deref()) {
        ("GET" | "POST", Some("exec")) => "exec",
        ("GET" | "POST", Some("attach")) => "attach",
        ("GET" | "POST", Some("portforward")) => "portforward",
        ("GET", _) if watch => "watch",
        ("GET", _) if name.is_none() => "list",
        ("GET" | "HEAD", _) => "get",
        ("POST", _) => "create",
        ("PUT", _) => "update",
        ("PATCH", _) => "patch",
        ("DELETE", _) if name.is_none() => "deletecollection",
        ("DELETE", _) => "delete",
        _ => return None,
    };
    Some(ApiTarget {
        group,
        version: Some(version),
        namespace,
        resource,
        name,
        subresource,
        operation: operation.into(),
        command,
    })
}
fn artifact(base: u64, start: usize, length: usize, source: &str) -> RequestArtifact {
    RequestArtifact {
        request_address: base.checked_add(start as u64),
        source: source.into(),
        evidence: vec![ApiEvidence {
            input_id: String::new(),
            address: base.saturating_add(start as u64),
            length: length as u64,
            kind: source.into(),
        }],
        reasons: vec![
            "capture_context_unavailable".into(),
            "response_pairing_unavailable".into(),
        ],
        ..Default::default()
    }
}

fn bounded_identity(value: Option<&serde_json::Value>) -> Option<String> {
    value
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 253 && !s.chars().any(char::is_control))
        .map(str::to_string)
}

fn request_body_identity(body: &[u8]) -> Option<ApiObjectIdentity> {
    if body.is_empty() || body.len() > 1024 * 1024 {
        return None;
    }
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let metadata = value.get("metadata");
    let identity = ApiObjectIdentity {
        kind: bounded_identity(value.get("kind")),
        name: bounded_identity(metadata.and_then(|m| m.get("name"))),
        namespace: bounded_identity(metadata.and_then(|m| m.get("namespace"))),
        uid: bounded_identity(metadata.and_then(|m| m.get("uid"))),
        service_account_name: bounded_identity(
            value
                .pointer("/spec/template/spec/serviceAccountName")
                .or_else(|| value.pointer("/spec/serviceAccountName")),
        ),
    };
    (identity.kind.is_some() || identity.name.is_some() || identity.service_account_name.is_some())
        .then_some(identity)
}
fn header_name(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}
fn crlf(bytes: &[u8]) -> Option<usize> {
    bytes.windows(2).position(|w| w == b"\r\n")
}
fn chunked_end(bytes: &[u8], mut p: usize) -> Option<usize> {
    for _ in 0..MAX_REQUESTS {
        let e = p + crlf(bytes.get(p..)?.get(..MAX_HEADERS.min(bytes.len() - p))?)?;
        let line = std::str::from_utf8(&bytes[p..e]).ok()?;
        let size = usize::from_str_radix(line.split(';').next()?.trim(), 16).ok()?;
        p = e + 2;
        if size == 0 {
            for _ in 0..MAX_REQUESTS {
                let e = p + crlf(bytes.get(p..)?)?;
                if e == p {
                    return Some(p + 2);
                }
                p = e + 2;
            }
            return None;
        }
        p = p.checked_add(size).filter(|p| *p <= bytes.len())?;
        if bytes.get(p..p + 2)? != b"\r\n" {
            return None;
        }
        p += 2;
    }
    None
}
/// Scans bounded raw memory for HTTP/1 requests and skips declared bodies, never pairing adjacent responses.
pub fn parse_http1_requests(input: &[u8], base: u64) -> Vec<RequestArtifact> {
    let bytes = &input[..input.len().min(MAX_INPUT)];
    let mut out = vec![];
    let mut p = 0;
    let mut next_line_end = None;
    while p < bytes.len() && out.len() < MAX_REQUESTS {
        let method_hit = match bytes[p] {
            b'G' => bytes[p..].starts_with(b"GET "),
            b'P' => {
                bytes[p..].starts_with(b"POST ")
                    || bytes[p..].starts_with(b"PUT ")
                    || bytes[p..].starts_with(b"PATCH ")
            }
            b'D' => bytes[p..].starts_with(b"DELETE "),
            b'H' => bytes[p..].starts_with(b"HEAD "),
            b'O' => bytes[p..].starts_with(b"OPTIONS "),
            b'C' => bytes[p..].starts_with(b"CONNECT "),
            b'T' => bytes[p..].starts_with(b"TRACE "),
            _ => false,
        };
        if !method_hit {
            p += 1;
            continue;
        }
        let line_end = match next_line_end.filter(|end| *end >= p) {
            Some(end) => end,
            None => {
                let Some(end) = crlf(&bytes[p..]).map(|n| p + n) else {
                    break;
                };
                next_line_end = Some(end);
                end
            }
        };
        let line_len = line_end - p;
        if line_len > MAX_HEADERS {
            p += 1;
            continue;
        }
        let Ok(line) = std::str::from_utf8(&bytes[p..p + line_len]) else {
            p += 1;
            continue;
        };
        let parts: Vec<_> = line.split(' ').collect();
        if parts.len() != 3
            || !matches!(parts[2], "HTTP/1.0" | "HTTP/1.1")
            || !(parts[1].starts_with('/')
                || parts[1].starts_with("https://")
                || parts[1].starts_with("http://"))
            || parts[1].bytes().any(|b| b.is_ascii_control())
        {
            p += 1;
            continue;
        }
        let mut r = artifact(base, p, line_len + 2, "raw_http1");
        r.method = parts[0].into();
        r.url = parts[1].into();
        if p > 0 && bytes[p - 1] != 0 && (p < 2 || &bytes[p - 2..p] != b"\r\n") {
            r.reasons.push("request_boundary_unknown".into());
        }
        let start = p;
        let mut cursor = p + line_len + 2;
        let mut complete = false;
        while cursor < bytes.len() && cursor - start < MAX_HEADERS {
            let Some(len) = crlf(&bytes[cursor..bytes.len().min(start + MAX_HEADERS)]) else {
                break;
            };
            if len == 0 {
                cursor += 2;
                complete = true;
                break;
            }
            let Ok(line) = std::str::from_utf8(&bytes[cursor..cursor + len]) else {
                r.reasons.push("headers_invalid".into());
                break;
            };
            let Some((name, value)) = line.split_once(':') else {
                r.reasons.push("headers_invalid".into());
                break;
            };
            if !header_name(name) || value.bytes().any(|b| b < 32 && b != b'\t' || b == 127) {
                r.reasons.push("headers_invalid".into());
                break;
            }
            r.headers
                .entry(name.to_ascii_lowercase())
                .or_default()
                .push(value.trim_matches([' ', '\t']).into());
            cursor += len + 2;
        }
        r.evidence[0].length = (cursor - start) as u64;
        if !complete {
            r.reasons.push("headers_incomplete".into());
            if cursor - start >= MAX_HEADERS {
                r.reasons.push("budget_exceeded".into());
            }
            out.push(r);
            break;
        }
        let lengths = r.headers.get("content-length");
        let encoding = r.headers.get("transfer-encoding");
        let end = if let Some(te) = encoding {
            if lengths.is_some() || te.len() != 1 || !te[0].eq_ignore_ascii_case("chunked") {
                r.reasons.push("body_framing_unknown".into());
                None
            } else {
                chunked_end(bytes, cursor)
            }
        } else if let Some(cl) = lengths {
            if cl.len() != 1 || cl[0].is_empty() || !cl[0].bytes().all(|b| b.is_ascii_digit()) {
                r.reasons.push("body_framing_unknown".into());
                None
            } else {
                cl[0]
                    .parse::<usize>()
                    .ok()
                    .and_then(|n| cursor.checked_add(n))
                    .filter(|end| *end <= bytes.len())
            }
        } else {
            Some(cursor)
        };
        if end.is_none() {
            r.reasons.push("body_incomplete".into());
        }
        if input.len() > MAX_INPUT {
            r.reasons.push("input_budget_exceeded".into());
        }
        if encoding.is_none()
            && lengths.is_some()
            && r.headers.get("content-type").is_some_and(|values| {
                values
                    .iter()
                    .any(|v| v.to_ascii_lowercase().starts_with("application/json"))
            })
        {
            if let Some(end) = end {
                if end > cursor {
                    if let Some(identity) = request_body_identity(&bytes[cursor..end]) {
                        r.body_object = Some(identity);
                        r.evidence.push(ApiEvidence {
                            input_id: String::new(),
                            address: base.saturating_add(cursor as u64),
                            length: (end - cursor) as u64,
                            kind: "raw_http1_json_identity".into(),
                        });
                    }
                }
            }
        }
        out.push(r);
        match end {
            Some(end) => p = end,
            None => break,
        };
    }
    out
}

// httlib-hpack 0.1.3 assumes complete integer/string representations. Check all
// boundaries before invoking it, and bound decoded Huffman expansion as well.
fn hpack_integer(b: &[u8], p: &mut usize, prefix: u8) -> Result<usize, &'static str> {
    let first = *b.get(*p).ok_or("malformed_input")?;
    *p += 1;
    let mask = (1usize << prefix) - 1;
    let mut n = first as usize & mask;
    if n < mask {
        return Ok(n);
    }
    for shift in (0..28).step_by(7) {
        let v = *b.get(*p).ok_or("malformed_input")?;
        *p += 1;
        n = n
            .checked_add(((v & 127) as usize) << shift)
            .ok_or("malformed_input")?;
        if v & 128 == 0 {
            return Ok(n);
        }
    }
    Err("malformed_input")
}
fn hpack_string(b: &[u8], p: &mut usize, remaining: usize) -> Result<(), &'static str> {
    let huffman = *b.get(*p).ok_or("malformed_input")? & 128 != 0;
    let n = hpack_integer(b, p, 7)?;
    let expansion = if huffman {
        n.saturating_mul(8) / 5 + 1
    } else {
        n
    };
    if expansion > remaining {
        return Err("budget_exceeded");
    }
    *p = p
        .checked_add(n)
        .filter(|p| *p <= b.len())
        .ok_or("malformed_input")?;
    Ok(())
}
fn hpack_headers(
    decoder: &mut httlib_hpack::Decoder<'_>,
    block: &[u8],
    known: &mut bool,
) -> Result<Vec<(String, String)>, &'static str> {
    let mut p = 0;
    let mut used = 0;
    let mut out = vec![];
    let mut fields_started = false;
    while p < block.len() {
        let start = p;
        let b = block[p];
        if b & 128 != 0 {
            let index = hpack_integer(block, &mut p, 7)?;
            if index > 61 && !*known {
                return Err("hpack_context_missing");
            }
            fields_started = true;
        } else if b & 0xe0 == 0x20 {
            if fields_started {
                return Err("malformed_input");
            }
            let size = hpack_integer(block, &mut p, 5)?;
            if size > 4096 {
                return Err("hpack_context_missing");
            }
            if size == 0 {
                *known = true;
            }
        } else {
            let index = hpack_integer(block, &mut p, if b & 64 != 0 { 6 } else { 4 })?;
            if index > 61 && !*known {
                return Err("hpack_context_missing");
            }
            if index == 0 {
                hpack_string(block, &mut p, MAX_HEADERS - used)?;
            }
            hpack_string(block, &mut p, MAX_HEADERS - used)?;
            fields_started = true;
        }
        let mut encoded = block[start..p].to_vec();
        let mut one = Vec::with_capacity(1);
        decoder
            .decode_exact(&mut encoded, &mut one)
            .map_err(|_| "hpack_context_missing")?;
        if !encoded.is_empty() {
            return Err("malformed_input");
        }
        for (k, v, _) in one {
            used = used
                .checked_add(k.len() + v.len() + 32)
                .ok_or("budget_exceeded")?;
            if used > MAX_HEADERS {
                return Err("budget_exceeded");
            }
            out.push((
                String::from_utf8(k).map_err(|_| "headers_invalid")?,
                String::from_utf8(v).map_err(|_| "headers_invalid")?,
            ));
        }
    }
    Ok(out)
}
fn http2_fields(
    r: &mut RequestArtifact,
    fields: Vec<(String, String)>,
) -> Result<(), &'static str> {
    let mut pseudo = BTreeMap::new();
    let mut regular = false;
    for (name, value) in fields {
        if name.bytes().any(|b| b.is_ascii_uppercase())
            || value.bytes().any(|b| b < 32 && b != b'\t' || b == 127)
        {
            return Err("headers_invalid");
        }
        if name.starts_with(':') {
            if regular
                || !matches!(
                    name.as_str(),
                    ":method" | ":path" | ":scheme" | ":authority"
                )
                || pseudo.insert(name, value).is_some()
            {
                return Err("headers_invalid");
            }
        } else {
            regular = true;
            if !header_name(&name)
                || matches!(
                    name.as_str(),
                    "connection" | "transfer-encoding" | "upgrade"
                )
            {
                return Err("headers_invalid");
            }
            r.headers.entry(name).or_default().push(value);
        }
    }
    r.method = pseudo.remove(":method").ok_or("headers_incomplete")?;
    let path = pseudo.remove(":path").ok_or("headers_incomplete")?;
    if !header_name(&r.method)
        || !path.starts_with('/')
        || path.bytes().any(|b| b.is_ascii_control() || b == b' ')
    {
        return Err("headers_invalid");
    }
    r.url = match (pseudo.remove(":scheme"), pseudo.remove(":authority")) {
        (Some(scheme), Some(authority))
            if matches!(scheme.as_str(), "https" | "http")
                && !authority.is_empty()
                && !authority
                    .bytes()
                    .any(|b| b.is_ascii_control() || b == b' ' || b == b'/' || b == b'@') =>
        {
            format!("{scheme}://{authority}{path}")
        }
        (None, None) => path,
        (Some(scheme), None) if matches!(scheme.as_str(), "https" | "http") => path,
        _ => return Err("headers_invalid"),
    };
    Ok(())
}
fn mark_http2(out: &mut [RequestArtifact], reason: &str) {
    for r in out {
        if !r.reasons.iter().any(|v| v == reason) {
            r.reasons.push(reason.into());
        }
    }
}
struct HeaderBlock {
    id: u32,
    start: usize,
    end: usize,
    bytes: Vec<u8>,
}
fn parse_http2_connection(
    bytes: &[u8],
    base: u64,
    offset: usize,
    has_preface: bool,
    first_only: bool,
) -> (Vec<RequestArtifact>, usize) {
    let mut out = vec![];
    let mut p = if has_preface { PREFACE.len() } else { 0 };
    let mut consumed = p;
    let mut decoder = httlib_hpack::Decoder::with_dynamic_size(4096);
    let mut known = has_preface;
    let mut boundary_known = has_preface;
    let mut pending: Option<HeaderBlock> = None;
    let mut seen = std::collections::BTreeSet::new();
    let mut frames = 0;
    while p < bytes.len() && out.len() < MAX_REQUESTS && frames < 65536 {
        if pending.is_none() && bytes[p..].starts_with(PREFACE) {
            decoder = httlib_hpack::Decoder::with_dynamic_size(4096);
            known = true;
            boundary_known = true;
            seen.clear();
            p += PREFACE.len();
            consumed = p;
            continue;
        }
        if bytes.len() - p < 9 {
            mark_http2(&mut out, "capture_gap");
            break;
        }
        let h = &bytes[p..p + 9];
        let len = ((h[0] as usize) << 16) | ((h[1] as usize) << 8) | h[2] as usize;
        let ty = h[3];
        let flags = h[4];
        let id = u32::from_be_bytes(h[5..9].try_into().unwrap()) & 0x7fff_ffff;
        let Some(end) = p
            .checked_add(9)
            .and_then(|p| p.checked_add(len))
            .filter(|end| *end <= bytes.len())
        else {
            if ty == 1 && id > 0 {
                let mut r = artifact(base, offset + p, bytes.len() - p, "raw_http2");
                r.reasons.push("headers_incomplete".into());
                out.push(r);
            }
            mark_http2(&mut out, "capture_gap");
            consumed = bytes.len();
            break;
        };
        // The complete frame extent is known even when its protocol fields or
        // HPACK subsequently fail. Do not restart carving inside that payload.
        consumed = end;
        if let Some(block) = &pending {
            if ty != 9 || id != block.id {
                mark_http2(&mut out, "malformed_input");
                break;
            }
        }
        let payload = &bytes[p + 9..end];
        frames += 1;
        match ty {
            1 | 9 => {
                if id == 0 || id % 2 == 0 {
                    mark_http2(&mut out, "malformed_input");
                    break;
                }
                if ty == 1 {
                    let mut start = 0;
                    let mut finish = payload.len();
                    if flags & 8 != 0 {
                        let Some(padding) = payload.first() else {
                            mark_http2(&mut out, "malformed_input");
                            break;
                        };
                        start = 1;
                        let Some(e) = finish.checked_sub(*padding as usize) else {
                            mark_http2(&mut out, "malformed_input");
                            break;
                        };
                        finish = e;
                    }
                    if flags & 32 != 0 {
                        start += 5;
                    }
                    let Some(fragment) = payload.get(start..finish) else {
                        mark_http2(&mut out, "malformed_input");
                        break;
                    };
                    pending = Some(HeaderBlock {
                        id,
                        start: p,
                        end,
                        bytes: fragment.to_vec(),
                    });
                } else if let Some(block) = pending.as_mut() {
                    block.end = end;
                    if block.bytes.len().saturating_add(payload.len()) > MAX_HEADERS {
                        mark_http2(&mut out, "budget_exceeded");
                        break;
                    }
                    block.bytes.extend(payload);
                } else {
                    mark_http2(&mut out, "request_boundary_unknown");
                    break;
                }
                if pending
                    .as_ref()
                    .is_some_and(|b| b.bytes.len() > MAX_HEADERS)
                {
                    mark_http2(&mut out, "budget_exceeded");
                    break;
                }
                if flags & 4 != 0 {
                    let block = pending.take().unwrap();
                    let mut r = artifact(
                        base,
                        offset + block.start,
                        block.end - block.start,
                        "raw_http2",
                    );
                    r.evidence[0].kind = format!("raw_http2_stream:{}", block.id);
                    if !boundary_known {
                        r.reasons.push("request_boundary_unknown".into());
                    }
                    match hpack_headers(&mut decoder, &block.bytes, &mut known) {
                        Ok(fields) => {
                            if seen.insert(id) {
                                if let Err(reason) = http2_fields(&mut r, fields) {
                                    r.headers.clear();
                                    r.reasons.push(reason.into());
                                }
                                out.push(r);
                            } else if fields.iter().any(|(k, _)| k.starts_with(':')) {
                                mark_http2(&mut out, "malformed_input");
                                break;
                            }
                        }
                        Err(reason) => {
                            r.reasons.push(reason.into());
                            r.reasons.push("headers_incomplete".into());
                            out.push(r);
                            consumed = end;
                            break;
                        }
                    }
                }
            }
            4 => {
                if id != 0 || len % 6 != 0 || (flags & 1 != 0 && len != 0) {
                    mark_http2(&mut out, "malformed_input");
                    break;
                }
            }
            0 => {
                if id == 0 {
                    mark_http2(&mut out, "malformed_input");
                    break;
                }
            }
            3 => {
                if id == 0 || len != 4 {
                    mark_http2(&mut out, "malformed_input");
                    break;
                }
            }
            6 => {
                if id != 0 || len != 8 {
                    mark_http2(&mut out, "malformed_input");
                    break;
                }
            }
            7 => {
                if id != 0 || len < 8 {
                    mark_http2(&mut out, "malformed_input");
                    break;
                }
            }
            8 if len != 4 => {
                mark_http2(&mut out, "malformed_input");
                break;
            }
            _ => {}
        }
        p = end;
        consumed = p;
        if first_only && !out.is_empty() {
            break;
        }
    }
    if let Some(block) = pending {
        let mut r = artifact(
            base,
            offset + block.start,
            block.end - block.start,
            "raw_http2",
        );
        r.reasons
            .extend(["headers_incomplete".into(), "capture_gap".into()]);
        out.push(r);
    }
    if frames >= 65536 || out.len() >= MAX_REQUESTS {
        mark_http2(&mut out, "budget_exceeded");
    }
    (out, consumed)
}
/// Decodes client-side HTTP/2 header streams. No response or cross-buffer pairing is inferred.
/// HPACK starts empty only at the connection preface; midstream dynamic indexes are refused.
pub fn parse_http2_requests(input: &[u8], base: u64) -> Vec<RequestArtifact> {
    let bytes = &input[..input.len().min(MAX_INPUT)];
    let mut out = vec![];
    let mut p = 0;
    // Probe work is bounded separately from the byte scan; accepted connections
    // advance past their frames so their payloads are never carved as requests.
    let mut carve_budget = MAX_INPUT;
    while p < bytes.len() && out.len() < MAX_REQUESTS {
        let has_preface = bytes[p] == b'P' && bytes[p..].starts_with(PREFACE);
        let aligned = p == 0 && bytes.len() >= 9 && matches!(bytes[3], 1 | 4);
        if has_preface || aligned {
            let (requests, consumed) =
                parse_http2_connection(&bytes[p..], base, p, has_preface, false);
            out.extend(requests);
            p += consumed.max(if has_preface { PREFACE.len() } else { 1 });
            continue;
        }
        if bytes.len() - p < 9 {
            break;
        }
        let h = &bytes[p..p + 9];
        if h[3] > 1 {
            p += 1;
            continue;
        }
        let len = ((h[0] as usize) << 16) | ((h[1] as usize) << 8) | h[2] as usize;
        let id = u32::from_be_bytes(h[5..9].try_into().unwrap());
        // A surviving DATA frame can outlive its connection's HEADERS. Its
        // complete nonempty payload remains body evidence, including at heap
        // offsets; never reinterpret embedded HEADERS or prefaces as requests.
        if h[3] == 0
            && id & 0x7fff_ffff != 0
            && len > 0
            && p + 9 + len <= bytes.len()
            && (h[4] & 8 == 0 || (bytes[p + 9] as usize) < len)
        {
            p += 9 + len;
            continue;
        }
        if h[3] != 1
            || h[4] & !0x2d != 0
            || id == 0
            || id & 0x8000_0001 != 1
            || len == 0
            || len > MAX_HEADERS
            || p + 9 + len > bytes.len()
        {
            p += 1;
            continue;
        }
        if carve_budget < 9 + len {
            mark_http2(&mut out, "budget_exceeded");
            break;
        }
        let probe_end = bytes.len().min(p + carve_budget);
        let (probe, consumed) = parse_http2_connection(&bytes[p..probe_end], base, p, false, true);
        carve_budget = carve_budget.saturating_sub(consumed.max(9 + len));
        let valid = probe.first().is_some_and(|r| {
            !r.method.is_empty()
                && !r.url.is_empty()
                && !r
                    .reasons
                    .iter()
                    .any(|r| matches!(r.as_str(), "headers_invalid" | "headers_incomplete"))
        });
        if valid {
            let (requests, consumed) = parse_http2_connection(&bytes[p..], base, p, false, false);
            out.extend(requests);
            p += consumed.max(9 + len);
        } else {
            p += 1;
        }
    }
    if out.len() > MAX_REQUESTS {
        out.truncate(MAX_REQUESTS);
        mark_http2(&mut out, "budget_exceeded");
    }
    if input.len() > MAX_INPUT {
        mark_http2(&mut out, "input_budget_exceeded");
    }
    out
}
