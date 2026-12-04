use super::{run_search_with_client, IocStore, SearchSummary, VirusTotal};
use crate::{AnalysisReader, QueryFilter, SCHEMA_V13};
use rusqlite::{Connection, DatabaseName};
use std::cell::Cell;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::Path;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::Duration;
use ureq::http::Request;
use ureq::middleware::MiddlewareNext;
use ureq::{Agent, SendBody};

const FIXTURE_KEY: &str = "fixture-key-never-written-to-analysis-db";
const DOMAIN: &str = "docs.rust-lang.org";
const RAW_URL: &str = "https://user:pass@docs.rust-lang.org:443/path?fixture-query#local";

fn seed_observations(db: &Path) {
    let connection = Connection::open(db).unwrap();
    connection.execute_batch(SCHEMA_V13).unwrap();
    connection
        .execute_batch(
            "INSERT INTO analysis_runs
                (run_id, schema_version, tool_version, mode, started_at, finished_at, overall_status, view_state)
             VALUES ('test', 13, '1', 'single', '2026-12-04', '2026-12-04', 'complete', 'complete');
             INSERT INTO capture_nodes
                (node_id, run_id, node_name, boot_id, capture_id, kernel_release,
                 capture_policy, policy_status, overall_status, isf_path)
             VALUES ('node', 'test', 'worker', '', '', '', '', '', 'complete', '');
             INSERT INTO pods (node_id, pod_uid, pod_name, pod_namespace, state, confidence)
             VALUES ('node', 'pod-1', 'web-1', 'prod', 'running', 'high'),
                    ('node', 'pod-2', 'web-2', 'prod', 'running', 'high');
             INSERT INTO indicators
                (indicator_kind, indicator_value, node_id, pod_uid, host_pid, source_table, source_key)
             VALUES ('domain', 'Docs.Rust-Lang.org.', 'node', 'pod-1', 21, 'sessions', 'first');",
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO indicators
                (indicator_kind, indicator_value, node_id, pod_uid, host_pid, source_table, source_key)
             VALUES ('url', ?1, 'node', 'pod-2', 22, 'sessions', 'second')",
            [RAW_URL],
        )
        .unwrap();
}

#[test]
fn two_pods_share_one_http_lookup_and_research_sends_none() {
    let directory = tempfile::tempdir().unwrap();
    let db = directory.path().join("analysis.db");
    seed_observations(&db);

    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, shutdown) = mpsc::channel::<()>();
    let (record, requests) = mpsc::channel();
    let server = thread::spawn(move || {
        let report = serde_json::json!({"data": {
            "type": "domain", "id": DOMAIN,
            "attributes": {
                "last_analysis_stats": {"malicious": 0, "undetected": 8},
                "last_analysis_date": 1700000000,
                "discarded_field": FIXTURE_KEY
            }
        }})
        .to_string();
        loop {
            let mut stream = match listener.accept() {
                Ok((stream, _)) => stream,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if shutdown.recv_timeout(Duration::from_millis(5))
                        != Err(RecvTimeoutError::Timeout)
                    {
                        return;
                    }
                    continue;
                }
                Err(error) => panic!("Loopback accept failed: {error}"),
            };
            stream.set_nonblocking(false).unwrap();
            let timeout = Some(Duration::from_secs(3));
            stream.set_read_timeout(timeout).unwrap();
            stream.set_write_timeout(timeout).unwrap();
            let mut reader = BufReader::new(&mut stream);
            let mut request = String::new();
            loop {
                let start = request.len();
                assert_ne!(reader.read_line(&mut request).unwrap(), 0);
                if &request[start..] == "\r\n" {
                    break;
                }
            }
            record.send(request).unwrap();
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{report}",
                report.len()
            )
            .unwrap();
        }
    });

    let agent: Agent = Agent::config_builder()
        .proxy(None)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(3)))
        .middleware(
            move |mut request: Request<SendBody>, next: MiddlewareNext<'_>| {
                let uri = request.uri();
                assert_eq!(uri.scheme_str(), Some("https"));
                assert_eq!(uri.host(), Some("www.virustotal.com"));
                // Replace only the origin. The real HTTP path and headers reach the mock server.
                let target = uri.path_and_query().unwrap();
                *request.uri_mut() = format!("http://{address}{target}").parse().unwrap();
                next.handle(request)
            },
        )
        .build()
        .into();
    let key_reads = Cell::new(0);
    let search = || {
        let store = IocStore::open_for_search(&db).unwrap();
        run_search_with_client(&store, Duration::ZERO, || {
            key_reads.set(key_reads.get() + 1);
            Ok(VirusTotal::new(FIXTURE_KEY)?.with_test_agent(agent.clone()))
        })
        .unwrap()
    };

    let first = search();
    let first_requests: Vec<String> = requests.try_iter().collect();
    assert_eq!(first_requests.len(), 1);
    assert_eq!(first.saved, 1);
    assert_eq!(first.stop_reason, None);
    let request = &first_requests[0];
    assert_eq!(
        request.lines().next().unwrap(),
        "GET /api/v3/domains/docs.rust-lang.org HTTP/1.1"
    );
    assert!(request
        .lines()
        .filter_map(|line| line.split_once(':'))
        .any(|(name, value)| name.eq_ignore_ascii_case("x-apikey") && value.trim() == FIXTURE_KEY));
    assert!(!request.contains("fixture-query"));
    assert!(!request.contains("user:pass"));

    let saved_bytes = fs::read(&db).unwrap();
    let moved_dir = tempfile::tempdir().unwrap();
    let moved = moved_dir.path().join("analysis.db");
    fs::copy(&db, &moved).unwrap();
    let reader = AnalysisReader::open(&moved).unwrap();
    assert!(reader.connection().is_readonly(DatabaseName::Main).unwrap());
    let page = reader
        .indicators(&QueryFilter::default(), Some("domain"), None)
        .unwrap();
    assert_eq!(page.total, 2);
    assert_eq!(page.items.len(), 2);
    assert_ne!(page.items[0].indicator_id, page.items[1].indicator_id);
    assert_eq!(page.items[1].indicator_kind, "url");
    for (observation, (pod, pid, source_key, value)) in page.items.iter().zip([
        ("pod-1", 21, "first", "Docs.Rust-Lang.org."),
        ("pod-2", 22, "second", RAW_URL),
    ]) {
        assert_eq!(observation.pod_uid.as_deref(), Some(pod));
        assert_eq!(observation.host_pid, Some(pid));
        assert_eq!(observation.source_key, source_key);
        assert_eq!(observation.indicator_value, value);
        assert_eq!(observation.lookup_target.as_ref().unwrap().value, DOMAIN);
        let reputation = observation.reputation.as_ref().unwrap();
        assert_eq!(reputation.last_analysis_stats["malicious"], 0);
        assert_eq!(reputation.last_analysis_date, Some(1700000000));
    }
    let counts: (i64, i64) = reader
        .connection()
        .query_row(
            "SELECT (SELECT count(*) FROM indicators), (SELECT count(*) FROM ioc_reputation)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(counts, (2, 1));
    assert!(!serde_json::to_string(&page).unwrap().contains(FIXTURE_KEY));
    assert!(!saved_bytes
        .windows(FIXTURE_KEY.len())
        .any(|bytes| bytes == FIXTURE_KEY.as_bytes()));
    drop(reader);
    assert_eq!(fs::read(&moved).unwrap(), saved_bytes);

    let again = search();
    drop(stop);
    server.join().unwrap();
    assert_eq!(requests.try_iter().count(), 0);
    assert_eq!(
        again,
        SearchSummary {
            already_saved: 1,
            ..SearchSummary::default()
        }
    );
    assert_eq!(key_reads.get(), 1);
    assert_eq!(fs::read(&db).unwrap(), saved_bytes);
}
