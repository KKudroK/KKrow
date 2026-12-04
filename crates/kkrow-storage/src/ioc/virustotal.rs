use super::{normalize_candidate, IocKey, IocReputation, SearchStopReason};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::io;
use std::time::Duration;
use ureq::http::HeaderValue;
use ureq::Agent;

const API_BASE: &str = "https://www.virustotal.com/api/v3";
const RESPONSE_LIMIT: u64 = 2 * 1024 * 1024;

pub fn validate_api_key(api_key: &str) -> Result<(), SearchStopReason> {
    if api_key.is_empty() || !api_key.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(SearchStopReason::InvalidKey);
    }
    Ok(())
}

pub(super) struct VirusTotal {
    agent: Agent,
    api_key: HeaderValue,
}

impl VirusTotal {
    pub(super) fn new(api_key: &str) -> Result<Self, SearchStopReason> {
        validate_api_key(api_key)?;
        let mut api_key =
            HeaderValue::from_str(api_key).map_err(|_| SearchStopReason::InvalidKey)?;
        api_key.set_sensitive(true);
        Ok(Self {
            agent: build_agent(true, Duration::from_secs(15)),
            api_key,
        })
    }

    #[cfg(test)]
    pub(super) fn with_test_agent(mut self, agent: Agent) -> Self {
        self.agent = agent;
        self
    }

    pub(super) fn lookup(&self, key: &IocKey) -> Result<Option<IocReputation>, SearchStopReason> {
        let url = report_url(key).ok_or(SearchStopReason::InvalidCandidate)?;
        self.request(&url, key)
    }

    fn request(&self, url: &str, key: &IocKey) -> Result<Option<IocReputation>, SearchStopReason> {
        let mut response = self
            .agent
            .get(url)
            .header("accept", "application/json")
            .header("x-apikey", self.api_key.clone())
            .call()
            .map_err(request_error)?;
        match response.status().as_u16() {
            200 => {
                let bytes = response
                    .body_mut()
                    .with_config()
                    .limit(RESPONSE_LIMIT)
                    .read_to_vec()
                    .map_err(request_error)?;
                decode_report(key, &bytes, chrono::Utc::now().timestamp()).map(Some)
            }
            401 | 403 => Err(SearchStopReason::AuthRejected),
            404 => Ok(None),
            429 => {
                let seconds = response
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| retry_after_seconds(v, chrono::Utc::now().timestamp()));
                Err(SearchStopReason::RateLimited(seconds))
            }
            408 | 500 | 502 | 503 | 504 => Err(SearchStopReason::TemporaryFailure),
            _ => Err(SearchStopReason::RequestFailed),
        }
    }
}

fn retry_after_seconds(value: &str, now: i64) -> Option<u64> {
    if value.bytes().all(|b| b.is_ascii_digit()) {
        return value.parse().ok();
    }
    let date = chrono::DateTime::parse_from_rfc2822(value).ok()?;
    Some(date.timestamp().saturating_sub(now).max(0) as u64)
}

fn build_agent(https_only: bool, timeout: Duration) -> Agent {
    Agent::config_builder()
        .https_only(https_only)
        .max_redirects(0)
        .proxy(None)
        .http_status_as_error(false)
        .timeout_global(Some(timeout))
        .build()
        .into()
}

fn report_url(key: &IocKey) -> Option<String> {
    let (kind, value) = key.parts();
    if normalize_candidate(kind, &value).as_ref() != Some(key) {
        return None;
    }
    let collection = match key {
        IocKey::Ip(_) => "ip_addresses",
        IocKey::Domain(_) => "domains",
    };
    Some(format!("{API_BASE}/{collection}/{value}"))
}

fn request_error(error: ureq::Error) -> SearchStopReason {
    match error {
        ureq::Error::Timeout(_) | ureq::Error::HostNotFound | ureq::Error::ConnectionFailed => {
            SearchStopReason::TemporaryFailure
        }
        ureq::Error::Io(error)
            if matches!(
                error.kind(),
                io::ErrorKind::TimedOut
                    | io::ErrorKind::WouldBlock
                    | io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::BrokenPipe
            ) =>
        {
            SearchStopReason::TemporaryFailure
        }
        ureq::Error::BodyExceedsLimit(_) => SearchStopReason::InvalidReport,
        _ => SearchStopReason::RequestFailed,
    }
}

#[derive(Deserialize)]
struct Envelope {
    data: Report,
}

#[derive(Deserialize)]
struct Report {
    #[serde(rename = "type")]
    resource_type: String,
    id: String,
    attributes: Attributes,
}

#[derive(Deserialize)]
struct Attributes {
    last_analysis_stats: BTreeMap<String, u64>,
    last_analysis_date: Option<i64>,
}

fn decode_report(
    key: &IocKey,
    bytes: &[u8],
    fetched_at: i64,
) -> Result<IocReputation, SearchStopReason> {
    let Envelope { mut data } =
        serde_json::from_slice(bytes).map_err(|_| SearchStopReason::InvalidReport)?;
    let kind = match data.resource_type.as_str() {
        "ip_address" => "ip",
        "domain" => "domain",
        _ => return Err(SearchStopReason::InvalidReport),
    };
    if normalize_candidate(kind, &data.id).as_ref() != Some(key)
        || !data
            .attributes
            .last_analysis_stats
            .contains_key("malicious")
    {
        return Err(SearchStopReason::InvalidReport);
    }
    data.attributes.last_analysis_stats.retain(|category, _| {
        matches!(
            category.as_str(),
            "malicious" | "suspicious" | "harmless" | "undetected" | "timeout"
        )
    });
    Ok(IocReputation {
        last_analysis_stats: data.attributes.last_analysis_stats,
        last_analysis_date: data.attributes.last_analysis_date,
        fetched_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    #[test]
    fn ioc_worker_sends_only_validated_targets_to_fixed_https_endpoints() {
        let ipv6 = IocKey::Ip("2606:4700::1111".parse().unwrap());
        let domain = IocKey::Domain("docs.rust-lang.org".into());
        assert_eq!(
            report_url(&ipv6).as_deref(),
            Some("https://www.virustotal.com/api/v3/ip_addresses/2606:4700::1111")
        );
        assert_eq!(
            report_url(&domain).as_deref(),
            Some("https://www.virustotal.com/api/v3/domains/docs.rust-lang.org")
        );
        assert!(report_url(&IocKey::Domain("docs.rust-lang.org/#secret".into())).is_none());
        assert!(report_url(&IocKey::Ip("192.168.0.1".parse().unwrap())).is_none());
        let client = VirusTotal::new("fixture-key").unwrap();
        assert!(client.agent.config().https_only());
        assert!(client.agent.config().proxy().is_none());
    }

    #[test]
    fn ioc_worker_accepts_zero_findings_and_rejects_incomplete_or_mismatched_reports() {
        let key = IocKey::Ip("2606:4700::1111".parse().unwrap());
        let body = json!({"data":{
            "type": "ip_address",
            "id": "2606:4700:0000:0000:0000:0000:0000:1111",
            "attributes": {
                "last_analysis_stats": {"malicious":0,"undetected":15,"fixture-private-label":1},
                "private_response_field": "fixture-private-value"
            }
        }});
        let parsed = decode_report(&key, &serde_json::to_vec(&body).unwrap(), 314).unwrap();
        assert_eq!(parsed.last_analysis_stats["malicious"], 0);
        assert_eq!(parsed.last_analysis_stats.len(), 2);
        assert_eq!(parsed.last_analysis_date, None);
        assert_eq!(parsed.fetched_at, 314);

        for (field, value) in [("type", "domain"), ("id", "2606:4700::2222")] {
            let mut bad = body.clone();
            bad["data"][field] = json!(value);
            assert!(matches!(
                decode_report(&key, &serde_json::to_vec(&bad).unwrap(), 0),
                Err(SearchStopReason::InvalidReport)
            ));
        }
        for stats in [
            json!({}),
            json!({"malicious":-1}),
            json!({"malicious":"0"}),
            json!(null),
        ] {
            let mut bad = body.clone();
            bad["data"]["attributes"]["last_analysis_stats"] = stats;
            assert!(matches!(
                decode_report(&key, &serde_json::to_vec(&bad).unwrap(), 0),
                Err(SearchStopReason::InvalidReport)
            ));
        }
    }

    #[test]
    fn rate_limit_message_accepts_seconds_or_http_date_and_preserves_the_json_code() {
        let date = "Sun, 06 Nov 1994 08:49:37 GMT";
        assert_eq!(retry_after_seconds(date, 784111760), Some(17));
        assert_eq!(retry_after_seconds(date, 784111780), Some(0));
        assert_eq!(retry_after_seconds("37", 0), Some(37));
        assert_eq!(retry_after_seconds("fixture-private-header", 0), None);
        for seconds in [Some(37), None] {
            let stop = SearchStopReason::RateLimited(seconds);
            assert_eq!(serde_json::to_value(stop).unwrap(), "rate_limited");
            assert_eq!(
                stop.message().contains("Retry-After: 37 seconds"),
                seconds.is_some()
            );
        }
    }

    #[test]
    fn ioc_worker_http_status_and_header_handling_use_loopback_only() {
        let key = IocKey::Domain("docs.rust-lang.org".into());
        let report = r#"{"data":{"id":"docs.rust-lang.org","type":"domain","attributes":{"last_analysis_stats":{"malicious":0},"last_analysis_date":7}}}"#;
        let cases = [
            ("200 OK", report, Ok(true)),
            (
                "200 OK",
                "invalid report body",
                Err(SearchStopReason::InvalidReport),
            ),
            ("302 Found", "", Err(SearchStopReason::RequestFailed)),
            ("401 Unauthorized", "", Err(SearchStopReason::AuthRejected)),
            ("403 Forbidden", "", Err(SearchStopReason::AuthRejected)),
            ("404 Not Found", "", Ok(false)),
            (
                "408 Request Timeout",
                "",
                Err(SearchStopReason::TemporaryFailure),
            ),
            (
                "429 Too Many Requests",
                "",
                Err(SearchStopReason::RateLimited(Some(37))),
            ),
            (
                "503 Service Unavailable",
                "",
                Err(SearchStopReason::TemporaryFailure),
            ),
            (
                "501 Not Implemented",
                "",
                Err(SearchStopReason::RequestFailed),
            ),
            (
                "505 HTTP Version Not Supported",
                "",
                Err(SearchStopReason::RequestFailed),
            ),
        ];
        for (status, body, expected) in cases {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                // Shut the listener down so a followed redirect cannot use it.
                drop(listener);
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut request = String::new();
                loop {
                    let previous_len = request.len();
                    if reader.read_line(&mut request).unwrap() == 0
                        || &request[previous_len..] == "\r\n"
                    {
                        break;
                    }
                }
                write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n{}\r\n{body}",
                    body.len(),
                    if status.starts_with("302") {
                        format!("Location: http://{addr}/unexpected\r\n")
                    } else if status.starts_with("429") {
                        "Retry-After: 37\r\n".to_owned()
                    } else {
                        String::new()
                    },
                )
                .unwrap();
                request
            });
            let mut client = VirusTotal::new("fixture-key").unwrap();
            client.agent = build_agent(false, Duration::from_secs(3));
            let result = client.request(
                &format!("http://{addr}/api/v3/domains/docs.rust-lang.org"),
                &key,
            );
            assert_eq!(result.map(|report| report.is_some()), expected, "{status}");
            let request = server.join().unwrap().to_ascii_lowercase();
            assert!(request.starts_with("get /api/v3/domains/docs.rust-lang.org http/1.1\r\n"));
            assert!(request.contains("\r\nx-apikey: fixture-key\r\n"));
        }
    }
}
