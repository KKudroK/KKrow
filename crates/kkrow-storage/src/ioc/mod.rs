//! Read observed network indicators and prepare distinct reputation lookup targets.

mod store;
mod virustotal;
mod worker;

pub use store::{IocReputation, IocStore, PendingCandidates};
pub use virustotal::validate_api_key;
pub use worker::{run_search, SearchStopReason, SearchSummary};

use anyhow::Result;
use idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};
use rusqlite::{functions::FunctionFlags, Connection};
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use url::{Host, Url};

/// The normalized target shared by the lookup worker and reputation reader.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum IocKey {
    Ip(IpAddr),
    Domain(String),
}

impl IocKey {
    pub(crate) fn parts(&self) -> (&'static str, Cow<'_, str>) {
        match self {
            Self::Ip(ip) => ("ip", Cow::Owned(ip.to_string())),
            Self::Domain(domain) => ("domain", Cow::Borrowed(domain)),
        }
    }
}

pub(crate) fn reputation_table_exists(conn: &Connection) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS (
            SELECT 1 FROM main.sqlite_schema WHERE type = 'table' AND name = 'ioc_reputation'
        )",
        [],
        |row| row.get(0),
    )
}

pub(crate) fn register_lookup_function(conn: &Connection) -> rusqlite::Result<()> {
    for name in ["kkrow_ioc_part", "rrudrok_ioc_part"] {
        conn.create_scalar_function(
            name,
            3,
            FunctionFlags::SQLITE_UTF8
                | FunctionFlags::SQLITE_DETERMINISTIC
                | FunctionFlags::SQLITE_DIRECTONLY,
            |ctx| {
                let want_value = ctx.get::<bool>(2)?;
                let observation = ctx
                    .get_raw(0)
                    .as_str()
                    .ok()
                    .zip(ctx.get_raw(1).as_str().ok());
                Ok(observation
                    .and_then(|(kind, value)| normalize_candidate(kind, value))
                    .map(|key| {
                        let (kind, value) = key.parts();
                        if want_value {
                            value.into_owned()
                        } else {
                            kind.to_owned()
                        }
                    }))
            },
        )?;
    }
    conn.create_scalar_function(
        "kkrow_ip_scope",
        2,
        FunctionFlags::SQLITE_UTF8
            | FunctionFlags::SQLITE_DETERMINISTIC
            | FunctionFlags::SQLITE_DIRECTONLY,
        |ctx| {
            Ok(indicator_ip_scope(
                ctx.get_raw(0).as_str()?,
                ctx.get_raw(1).as_str()?,
            ))
        },
    )
}

/// Read lookup targets from an already opened v13 catalog, in stable key order.
pub fn read_candidates(conn: &Connection) -> Result<BTreeSet<IocKey>> {
    let mut stmt = conn.prepare(
        "SELECT DISTINCT indicator_kind, indicator_value
         FROM indicators
         WHERE indicator_kind IN ('ip', 'domain', 'url')",
    )?;
    let mut rows = stmt.query([])?;
    let mut candidates = BTreeSet::new();
    while let Some(row) = rows.next()? {
        if let (Ok(kind), Ok(value)) = (row.get_ref(0)?.as_str(), row.get_ref(1)?.as_str()) {
            candidates.extend(normalize_candidate(kind, value));
        }
    }
    Ok(candidates)
}

/// Derive a public address or hostname from one observation using local data only.
pub fn normalize_candidate(kind: &str, value: &str) -> Option<IocKey> {
    let value = value.trim();
    match kind {
        "ip" => public_ip(value.parse().ok()?),
        "domain" => public_domain(value),
        "url" => url_host(value),
        _ => None,
    }
}

fn url_host(value: &str) -> Option<IocKey> {
    let (scheme, rest) = value.split_once("://")?;
    // Require a complete HTTP(S) URL with an authority. The URL parser otherwise
    // accepts missing authority separators and repairs backslashes and newlines.
    if !(scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
        || rest.starts_with(['/', '?', '#'])
        || value
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || ch == '\\')
    {
        return None;
    }
    match Url::parse(value).ok()?.host()? {
        Host::Ipv4(ip) => public_ip(ip.into()),
        Host::Ipv6(ip) => public_ip(ip.into()),
        Host::Domain(domain) => public_domain(domain),
    }
}

fn public_domain(domain: &str) -> Option<IocKey> {
    let domain = domain
        .strip_suffix(['.', '\u{3002}', '\u{ff0e}', '\u{ff61}'])
        .unwrap_or(domain);
    // Check hostname boundaries without rejecting consecutive internal hyphens
    // found in real DNS names, such as some public CDN endpoints.
    let host = Uts46::new()
        .to_ascii(
            domain.as_bytes(),
            AsciiDenyList::STD3,
            Hyphens::CheckFirstLast,
            DnsLength::Verify,
        )
        .ok()?;
    let (_, tld) = host.rsplit_once('.')?;
    if matches!(
        tld,
        "alt"
            | "arpa"
            | "example"
            | "internal"
            | "invalid"
            | "local"
            | "localhost"
            | "onion"
            | "test"
    ) || ["example.com", "example.net", "example.org"]
        .iter()
        .any(|reserved| {
            host.strip_suffix(reserved)
                .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('.'))
        })
    {
        return None;
    }
    // Kubernetes FQDNs put svc or pod after the resource and namespace labels,
    // even when the cluster uses a domain under a public suffix.
    if host
        .split('.')
        .skip(2)
        .any(|label| matches!(label, "svc" | "pod"))
    {
        return None;
    }
    // A multi-label suffix can itself be a public hostname (e.g. gov.uk).
    psl::suffix(host.as_bytes())?.typ()?;
    Some(IocKey::Domain(host.into_owned()))
}

pub fn classify_ip_scope(ip_str: &str) -> Option<&'static str> {
    let ip = ip_str.trim().parse::<IpAddr>().ok()?.to_canonical();
    Some(match ip {
        ip if ip.is_loopback() => "loopback",
        IpAddr::V4(ip) if ip.is_link_local() => "link_local",
        IpAddr::V6(ip) if ip.is_unicast_link_local() => "link_local",
        IpAddr::V4(ip) if ip.is_private() => "private",
        IpAddr::V6(ip) if ip.is_unique_local() => "private",
        ip if public_ip(ip).is_some() => "public",
        _ => "other",
    })
}

fn indicator_ip_scope(kind: &str, value: &str) -> Option<&'static str> {
    match kind {
        "ip" => classify_ip_scope(value),
        "url" if matches!(normalize_candidate(kind, value), Some(IocKey::Ip(_))) => Some("public"),
        _ => None,
    }
}

fn public_ip(ip: IpAddr) -> Option<IocKey> {
    let ip = ip.to_canonical();
    let is_public = match ip {
        IpAddr::V4(ip) => is_public_v4(ip),
        IpAddr::V6(ip) => is_public_v6(ip),
    };
    is_public.then_some(IocKey::Ip(ip))
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    !ip.is_private()
        && !ip.is_link_local()
        && !ip.is_loopback()
        && !ip.is_documentation()
        // Remaining non-global special-purpose ranges and multicast/broadcast.
        // IANA lists 192.0.0.9 and 192.0.0.10 as globally reachable anycast.
        && !matches!(
            ip.octets(),
            [0 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [192, 0, 0, 0..=8 | 11..=255]
                | [192, 88, 99, _]
                | [198, 18..=19, ..]
        )
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    match ip.segments() {
        // Routable IANA allocations within 2001::/23. ORCHIDv2 and DRIP
        // are overlay identifiers (RFC 7343 and RFC 9374).
        [0x2001, 1, 0, 0, 0, 0, 0, 1..=3] | [0x2001, 3, ..] | [0x2001, 4, 0x112, ..] => true,
        [0x2001, 0xdb8, ..] => false, // Documentation within an allocated range.
        // Adjacent RIR allocations from the IANA IPv6 Global Unicast Address Space
        // registry (2025-10-10). Leave reserved, 6to4 and NAT64 ranges excluded.
        [0x2001, 0x0200..=0x0fff | 0x1200..=0x4dff | 0x5000..=0x5fff | 0x8000..=0xbfff, ..]
        | [0x2003, 0..=0x3fff, ..]
        | [0x2610 | 0x2620, 0..=0x1ff, ..]
        | [0x2400..=0x241f
        | 0x2600..=0x260f
        | 0x2630..=0x263f
        | 0x2800..=0x280f
        | 0x2a00..=0x2a1f
        | 0x2c00..=0x2c0f, ..] => true,
        _ => false,
    }
}

#[cfg(test)]
mod scope_tests {
    use super::classify_ip_scope;

    #[test]
    fn classifies_canonical_ipv4_and_ipv6_scopes() {
        for (ip, expected) in [
            ("::ffff:10.2.1.1", "private"),
            ("fd12::1", "private"),
            ("::ffff:169.254.1.1", "link_local"),
            ("fe80::1", "link_local"),
            ("127.9.1.1", "loopback"),
            ("::1", "loopback"),
            ("192.0.2.1", "other"),
            ("::", "other"),
            ("::ffff:45.9.148.108", "public"),
            ("2606:4700::1111", "public"),
        ] {
            assert_eq!(classify_ip_scope(ip), Some(expected), "{ip}");
        }
        assert_eq!(classify_ip_scope("not-an-ip"), None);
    }
}
