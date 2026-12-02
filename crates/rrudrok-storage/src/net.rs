//! Shared normalization helpers for network addresses, Kubernetes IDs, timestamps, and paths.

/// Normalize IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) and trim/lowercase IPv6 literals.
pub fn normalize_ip(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim();
    if s.is_empty() || s == "-" || s == "*" {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    if let Some(v4) = lower.strip_prefix("::ffff:") {
        if v4.contains('.') {
            return Some(v4.to_string());
        }
    }
    Some(lower)
}

/// Normalize TCP state labels from Linux numeric codes or `TCP_*` variants.
pub fn normalize_tcp_state(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim();
    if s.is_empty() || s == "-" {
        return None;
    }
    let upper = s.to_ascii_uppercase();
    let stripped = upper.strip_prefix("TCP_").unwrap_or(&upper);
    let normalized = match stripped {
        "1" | "ESTABLISHED" => "ESTABLISHED",
        "2" | "SYN_SENT" => "SYN_SENT",
        "3" | "SYN_RECV" => "SYN_RECV",
        "4" | "FIN_WAIT1" => "FIN_WAIT1",
        "5" | "FIN_WAIT2" => "FIN_WAIT2",
        "6" | "TIME_WAIT" => "TIME_WAIT",
        "7" | "CLOSE" => "CLOSE",
        "8" | "CLOSE_WAIT" => "CLOSE_WAIT",
        "9" | "LAST_ACK" => "LAST_ACK",
        "10" | "LISTEN" => "LISTEN",
        "11" | "CLOSING" => "CLOSING",
        "12" | "NEW_SYN_RECV" => "NEW_SYN_RECV",
        other => return Some(other.to_string()),
    };
    Some(normalized.to_string())
}

/// Format an address or integer in canonical lowercase `0x...` hex notation.
pub fn norm_hex(addr: u64) -> String {
    format!("{addr:#x}")
}

fn is_canonical_uuid36(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (i, &ch) in b.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// Normalize a Kubernetes Pod UID (`_` -> `-`, lowercase, canonical 8-4-4-4-12 hyphenation).
pub fn normalize_pod_uid(raw: Option<&str>) -> Option<String> {
    let cleaned = raw?.trim().replace('_', "-").to_ascii_lowercase();
    if cleaned.is_empty() {
        return None;
    }
    if cleaned.len() > 36 && cleaned.is_char_boundary(36) && is_canonical_uuid36(&cleaned[..36]) {
        return Some(cleaned[..36].to_string());
    }
    if cleaned.len() == 32
        && !cleaned.contains('-')
        && cleaned.chars().all(|c| c.is_ascii_hexdigit())
    {
        return Some(format!(
            "{}-{}-{}-{}-{}",
            &cleaned[0..8],
            &cleaned[8..12],
            &cleaned[12..16],
            &cleaned[16..20],
            &cleaned[20..32]
        ));
    }
    Some(cleaned)
}

/// Normalize a container ID by trimming whitespace, runtime prefixes, and lowercasing.
pub fn normalize_container_id(raw: Option<&str>) -> Option<String> {
    let mut s = raw?.trim().to_ascii_lowercase();
    for prefix in ["containerd://", "docker://", "cri-o://", "crio://"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.to_string();
            break;
        }
    }
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// Return `true` when `path` belongs to pseudo/kernel virtual filesystems or anonymous handles.
pub fn is_pseudo_fs_path(path: &str) -> bool {
    let p = path.trim();
    p.is_empty()
        || p.starts_with("/proc/")
        || p.starts_with("/sys/")
        || p.starts_with("/dev/")
        || p.starts_with("pipe:[")
        || p.starts_with("socket:[")
        || p.starts_with("anon_inode:")
        || p.starts_with("[eventfd")
        || p.starts_with("[eventpoll")
        || p.starts_with("[timerfd")
        || p.starts_with("[signalfd")
}

/// Distinguish wall-clock UTC capture timestamps (`CAPTURE_UTC`) from per-node monotonic nanoseconds (`KERN_BOOT_NS`).
pub fn format_capture_timestamp(raw: Option<&str>) -> (Option<&'static str>, String) {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty() && *s != "-") else {
        return (None, String::new());
    };
    if s.chars().all(|c| c.is_ascii_digit()) {
        if let Ok(ns) = s.parse::<u64>() {
            return (Some("KERN_BOOT_NS"), format!("+{:.3}s", (ns as f64) / 1e9));
        }
    }
    if s.contains('T') || s.ends_with('Z') {
        return (Some("CAPTURE_UTC"), s.to_string());
    }
    (Some("CAPTURE_UTC"), s.to_string())
}

/// Format a capture window string clearly identifying clock domain.
pub fn format_capture_window(start: Option<&str>, end: Option<&str>) -> String {
    let (dom_s, s_disp) = format_capture_timestamp(start);
    let (_, e_disp) = format_capture_timestamp(end);
    match (dom_s, s_disp.is_empty(), e_disp.is_empty()) {
        (Some(dom), false, false) => format!("{dom}: {s_disp} .. {e_disp}"),
        (Some(dom), false, true) => format!("{dom}: {s_disp}"),
        _ => "-".to_string(),
    }
}

#[derive(Debug, Clone, Default)]
pub struct ParsedPodPath {
    pub pod_namespace: Option<String>,
    pub pod_name: Option<String>,
    pub pod_uid: Option<String>,
    pub container_name: Option<String>,
}

/// Parse `/var/log/pods/<ns>_<name>_<uid>/<container>/...` or `/var/lib/kubelet/pods/<uid>/...`.
pub fn parse_pod_path(path: &str) -> Option<ParsedPodPath> {
    use rrudrok_core::elf_core::{extract_pod_uid_from_cgroup, parse_strict_pod_uuid};

    if let Some(idx) = path.find("/var/log/pods/") {
        let rest = &path[idx + "/var/log/pods/".len()..];
        let mut parts = rest.split('/');
        let pod_seg = parts.next().unwrap_or("");
        let container = parts
            .next()
            .filter(|s| !s.is_empty() && !s.ends_with(".log"))
            .map(str::to_string);
        if let Some((ns, rem)) = pod_seg.split_once('_') {
            if !ns.is_empty() && !ns.contains('/') {
                let split_uid = if rem.len() > 37 && rem.as_bytes()[rem.len() - 37] == b'_' {
                    let cand = &rem[rem.len() - 36..];
                    parse_strict_pod_uuid(cand).map(|uid| (&rem[..rem.len() - 37], uid))
                } else {
                    None
                };
                if let Some((name, uid)) = split_uid {
                    if !name.is_empty() && !name.contains('/') {
                        return Some(ParsedPodPath {
                            pod_namespace: Some(ns.to_string()),
                            pod_name: Some(name.to_string()),
                            pod_uid: Some(uid),
                            container_name: container,
                        });
                    }
                }
                if let Some((name, uid_raw)) = rem.rsplit_once('_') {
                    if !name.is_empty() && !name.contains('/') {
                        if let Some(uid) = parse_strict_pod_uuid(uid_raw) {
                            return Some(ParsedPodPath {
                                pod_namespace: Some(ns.to_string()),
                                pod_name: Some(name.to_string()),
                                pod_uid: Some(uid),
                                container_name: container,
                            });
                        }
                    }
                }
            }
        }
    }
    for marker in ["/var/lib/kubelet/pods/", "/kubelet/pods/"] {
        if let Some(idx) = path.find(marker) {
            let rest = &path[idx + marker.len()..];
            let mut parts = rest.split('/');
            let uid_raw = parts.next().unwrap_or("");
            if let Some(uid) = parse_strict_pod_uuid(uid_raw) {
                let container = match (parts.next(), parts.next()) {
                    (Some("containers"), Some(c)) if !c.is_empty() => Some(c.to_string()),
                    _ => None,
                };
                return Some(ParsedPodPath {
                    pod_namespace: None,
                    pod_name: None,
                    pod_uid: Some(uid),
                    container_name: container,
                });
            }
        }
    }
    if let Some(uid) = extract_pod_uid_from_cgroup(path) {
        return Some(ParsedPodPath {
            pod_namespace: None,
            pod_name: None,
            pod_uid: Some(uid),
            container_name: None,
        });
    }
    None
}

/// Format an arbitrary path component into a filesystem-safe slug.
pub fn slugify_node(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_');
    if matches!(trimmed, "" | "." | "..") {
        "node".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Return true if IPv4/IPv6 string is a loopback, unspecified, or link-local address.
pub fn is_loopback_or_unspecified(ip: Option<&str>) -> bool {
    let Some(s) = normalize_ip(ip) else {
        return true;
    };
    s == "0.0.0.0" || s == "::" || s == "::1" || s.starts_with("127.")
}
