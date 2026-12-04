use rrudrok_storage::ioc::{normalize_candidate, IocKey};

#[test]
fn normalize_candidate_keeps_only_the_canonical_network_target() {
    for (kind, observed, expected) in [
        ("domain", "Docs.RUST-LANG.Org.", "docs.rust-lang.org"),
        ("domain", "BÜCHER.de。", "xn--bcher-kva.de"),
        ("domain", "gov.uk", "gov.uk"),
        ("domain", "github.io", "github.io"),
        ("domain", "foo.github.io", "foo.github.io"),
        (
            "domain",
            "r2---sn-a5mekn7y.googlevideo.com",
            "r2---sn-a5mekn7y.googlevideo.com",
        ),
        (
            "url",
            "https://r2---sn-a5mekn7y.googlevideo.com/videoplayback",
            "r2---sn-a5mekn7y.googlevideo.com",
        ),
        (
            "url",
            "HTTPS://user:password@BÜCHER.de:8443/path?q=secret#fragment",
            "xn--bcher-kva.de",
        ),
    ] {
        assert_eq!(
            normalize_candidate(kind, observed),
            Some(IocKey::Domain(expected.into()))
        );
    }
    for (kind, observed, expected) in [
        ("ip", "100.63.255.255", "100.63.255.255"),
        ("ip", "100.128.0.0", "100.128.0.0"),
        ("ip", "192.0.0.9", "192.0.0.9"),
        ("ip", "::ffff:8.8.8.8", "8.8.8.8"),
        ("ip", "2606:4700:0:0:0:0:0:1111", "2606:4700::1111"),
        ("ip", "2001:1::3", "2001:1::3"),
        ("ip", "2001:4dff::1", "2001:4dff::1"),
        ("ip", "2003:3fff::1", "2003:3fff::1"),
        ("ip", "241f::1", "241f::1"),
        ("ip", "2610:1ff::1", "2610:1ff::1"),
        ("ip", "2620:1ff::1", "2620:1ff::1"),
        ("url", "https://[::ffff:8.8.8.8]:443/private", "8.8.8.8"),
        ("url", "https://[2606:4700::1111]/path", "2606:4700::1111"),
    ] {
        assert_eq!(
            normalize_candidate(kind, observed),
            Some(IocKey::Ip(expected.parse().unwrap()))
        );
    }
}

#[test]
fn normalize_candidate_rejects_non_public_or_malformed_targets() {
    for ip in [
        "0.0.0.0",
        "0.0.0.1",
        "10.244.0.7",
        "100.64.0.0",
        "100.127.255.255",
        "127.0.0.1",
        "169.254.169.254",
        "172.16.0.1",
        "192.0.0.11",
        "192.0.2.1",
        "192.88.99.2",
        "192.168.0.1",
        "198.19.255.255",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "::ffff:192.168.0.1",
        "64:ff9b::808:808",
        "100::1",
        "2001:1::4",
        "2001:2::1",
        "2001:20::1",
        "2001:30::1",
        "2001:db8::1",
        "2001:1000::1",
        "2001:4e00::1",
        "2002::1",
        "2003:4000::1",
        "2420::1",
        "2610:200::1",
        "2611::1",
        "2620:200::1",
        "2621::1",
        "3000::1",
        "3ffe::1",
        "3fff:fff::1",
        "3fff:1000::1",
        "fd00::1",
        "fe80::1",
        "ff02::1",
    ] {
        assert_eq!(normalize_candidate("ip", ip), None, "{ip}");
    }
    for domain in [
        "localhost",
        "uk",
        "db.internal",
        "db.home.arpa",
        "router.local",
        "host.onion",
        "sub.example.com",
        "example.net",
        "kubernetes.default.svc.cluster.local",
        "api.prod.svc.kube.rust-lang.org",
        "headless-0.api.prod.svc.kube.rust-lang.org",
        "10-1-0-2.prod.pod.kube.rust-lang.org",
        "host.invalid",
        "host.unknown-suffix",
        "docs.rust-lang.org..",
        "bad_label.rust-lang.org",
        "-bad.rust-lang.org",
        "bad-.rust-lang.org",
        "a..rust-lang.org",
        "docs.rust-lang.org:443",
    ] {
        assert_eq!(normalize_candidate("domain", domain), None, "{domain}");
    }
    for url in [
        "/relative/path",
        "//docs.rust-lang.org",
        "ftp://docs.rust-lang.org/",
        "https:docs.rust-lang.org",
        "https:///docs.rust-lang.org/",
        "https://docs.rust-lang.org\\@127.0.0.1/",
        "https://docs.rust-lang.o\nrg/",
        "https://docs.rust-lang.org:99999/",
        "https://docs.rust-lang.org@localhost/",
        "https://[::ffff:10.0.0.2]/",
        "https://0x7f000001/",
    ] {
        assert_eq!(normalize_candidate("url", url), None, "{url}");
    }
    assert_eq!(normalize_candidate("sha256", "docs.rust-lang.org"), None);
}
