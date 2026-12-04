use super::{virustotal::VirusTotal, IocKey, IocReputation, IocStore, PendingCandidates};
use anyhow::Result;
use serde::Serialize;
use std::time::Duration;

const RETRY_DELAYS: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(2)];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchStopReason {
    KeyMissing,
    KeyUnavailable,
    KeyCancelled,
    KeyInputFailed,
    KeyEmpty,
    InvalidKey,
    AuthRejected,
    RateLimited,
    TemporaryFailure,
    InvalidCandidate,
    InvalidReport,
    RequestFailed,
    SaveFailed,
}

impl SearchStopReason {
    pub fn message(self) -> &'static str {
        match self {
            Self::KeyMissing => {
                "No VirusTotal API key is registered. Run `kkrow ioc --key` to register one."
            }
            Self::KeyUnavailable => {
                "Could not read the VirusTotal API key from the OS credential store."
            }
            Self::KeyCancelled => "VirusTotal API key entry was cancelled.",
            Self::KeyInputFailed => "Could not read the hidden terminal input.",
            Self::KeyEmpty => "The VirusTotal API key is empty.",
            Self::InvalidKey => {
                "Use a nonempty VirusTotal API key containing only printable ASCII characters and no spaces."
            }
            Self::AuthRejected => "VirusTotal rejected the key or account permissions.",
            Self::RateLimited => "VirusTotal request limit reached.",
            Self::TemporaryFailure => "VirusTotal lookup still failed after retrying.",
            Self::InvalidCandidate => "A lookup target failed validation.",
            Self::InvalidReport => "VirusTotal returned an invalid or mismatched report.",
            Self::RequestFailed => "The request to VirusTotal failed.",
            Self::SaveFailed => "Could not save the report to the analysis database.",
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct SearchSummary {
    pub saved: usize,
    pub already_saved: usize,
    pub not_found: usize,
    pub failed: usize,
    pub remaining: usize,
    pub stop_reason: Option<SearchStopReason>,
}

impl SearchSummary {
    fn from_pending(pending: &PendingCandidates) -> Self {
        Self {
            already_saved: pending.already_saved,
            remaining: pending.candidates.len(),
            ..Self::default()
        }
    }
}

/// Resolve credentials only when there is work, and persist every successful lookup.
pub fn run_search<K: AsRef<str>>(
    store: &IocStore,
    load_key: impl FnOnce() -> Result<K, SearchStopReason>,
) -> Result<SearchSummary> {
    run_search_with_client(store, || VirusTotal::new(load_key()?.as_ref()))
}

fn run_search_with_client(
    store: &IocStore,
    make_client: impl FnOnce() -> Result<VirusTotal, SearchStopReason>,
) -> Result<SearchSummary> {
    let pending = store.pending_candidates()?;
    if pending.candidates.is_empty() {
        return Ok(SearchSummary::from_pending(&pending));
    }
    let client = match make_client() {
        Ok(client) => client,
        Err(reason) => {
            return Ok(SearchSummary {
                stop_reason: Some(reason),
                ..SearchSummary::from_pending(&pending)
            });
        }
    };
    Ok(search_pending(
        store,
        pending,
        |key| client.lookup(key),
        std::thread::sleep,
    ))
}

fn search_pending(
    store: &IocStore,
    pending: PendingCandidates,
    mut lookup: impl FnMut(&IocKey) -> Result<Option<IocReputation>, SearchStopReason>,
    mut sleep: impl FnMut(Duration),
) -> SearchSummary {
    let mut summary = SearchSummary::from_pending(&pending);

    for key in pending.candidates {
        summary.remaining -= 1;
        let mut outcome = lookup(&key);
        for delay in RETRY_DELAYS {
            if !matches!(outcome, Err(SearchStopReason::TemporaryFailure)) {
                break;
            }
            sleep(delay);
            outcome = lookup(&key);
        }
        let stop = match outcome {
            Ok(Some(report)) => match store.save_success(&key, &report) {
                Ok(true) => {
                    summary.saved += 1;
                    continue;
                }
                Ok(false) => {
                    summary.already_saved += 1;
                    continue;
                }
                Err(_) => SearchStopReason::SaveFailed,
            },
            Ok(None) => {
                summary.not_found += 1;
                continue;
            }
            Err(reason) => reason,
        };
        summary.failed += 1;
        summary.stop_reason = Some(stop);
        break;
    }
    summary
}

#[cfg(test)]
mod integration_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SCHEMA_V13;
    use rusqlite::Connection;
    use std::path::{Path, PathBuf};

    fn catalog(dir: &Path) -> PathBuf {
        let db = dir.join("analysis.db");
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch(SCHEMA_V13).unwrap();
        conn.execute_batch(
            "INSERT INTO analysis_runs
                (run_id, schema_version, tool_version, mode, started_at, finished_at, overall_status, view_state)
             VALUES ('test', 13, '1', 'single', '2026-12-04', '2026-12-04', 'complete', 'complete');
             INSERT INTO capture_nodes
                (node_id, run_id, node_name, boot_id, capture_id, kernel_release,
                 capture_policy, policy_status, overall_status, isf_path)
             VALUES ('node', 'test', 'worker', '', '', '', '', '', 'complete', '');
             INSERT INTO indicators (indicator_kind, indicator_value, node_id, source_table, source_key)
             VALUES
                ('ip', '1.1.1.1', 'node', 'sockets', 'first'),
                ('ip', '8.8.4.4', 'node', 'sockets', 'second'),
                ('ip', '8.8.8.8', 'node', 'sockets', 'third'),
                ('ip', '9.9.9.9', 'node', 'sockets', 'fourth');",
        )
        .unwrap();
        db
    }

    fn report() -> IocReputation {
        IocReputation {
            last_analysis_stats: [("malicious".into(), 0)].into(),
            last_analysis_date: Some(100),
            fetched_at: 200,
        }
    }

    #[test]
    fn ioc_worker_resumes_after_rate_limit_without_resending_success() {
        let dir = tempfile::tempdir().unwrap();
        let db = catalog(dir.path());
        let store = IocStore::open_for_search(&db).unwrap();
        let pending = store.pending_candidates().unwrap();
        let order = pending.candidates.clone();
        let observer = Connection::open(&db).unwrap();
        let mut seen = Vec::new();
        let summary = search_pending(
            &store,
            pending,
            |key| {
                seen.push(key.clone());
                match seen.len() {
                    1 => Ok(Some(report())),
                    2 => {
                        // The prior success is already durable before the next lookup.
                        let first: String = observer
                            .query_row("SELECT normalized_value FROM ioc_reputation", [], |r| {
                                r.get(0)
                            })
                            .unwrap();
                        assert_eq!(first, "1.1.1.1");
                        Ok(None)
                    }
                    3 => Err(SearchStopReason::RateLimited),
                    _ => panic!("rate limit must stop the search"),
                }
            },
            |_| panic!("rate limit and missing reports must not retry"),
        );
        assert_eq!(seen, order[..3]);
        assert_eq!(
            summary,
            SearchSummary {
                saved: 1,
                not_found: 1,
                failed: 1,
                remaining: 1,
                stop_reason: Some(SearchStopReason::RateLimited),
                ..SearchSummary::default()
            }
        );

        drop(store);
        let reopened = IocStore::open_for_search(&db).unwrap();
        let mut seen = Vec::new();
        let summary = search_pending(
            &reopened,
            reopened.pending_candidates().unwrap(),
            |key| {
                seen.push(key.clone());
                Ok(Some(report()))
            },
            |_| panic!("successful lookups must not retry"),
        );
        assert_eq!(seen, order[1..]);
        assert_eq!(
            summary,
            SearchSummary {
                saved: 3,
                already_saved: 1,
                ..SearchSummary::default()
            }
        );

        let cached = run_search(&reopened, || -> Result<String, SearchStopReason> {
            panic!("cached candidates must not access the credential store")
        })
        .unwrap();
        assert_eq!(
            cached,
            SearchSummary {
                already_saved: 4,
                ..SearchSummary::default()
            }
        );
    }

    #[test]
    fn ioc_worker_retries_the_same_candidate_twice_and_stops_after_exhaustion() {
        let dir = tempfile::tempdir().unwrap();
        let db = catalog(dir.path());
        let store = IocStore::open_for_search(&db).unwrap();
        let pending = store.pending_candidates().unwrap();
        let order = pending.candidates.clone();
        let mut seen = Vec::new();
        let mut delays = Vec::new();
        let summary = search_pending(
            &store,
            pending,
            |key| {
                seen.push(key.clone());
                if seen.len() == 2 {
                    Ok(Some(report()))
                } else {
                    Err(SearchStopReason::TemporaryFailure)
                }
            },
            |delay| delays.push(delay.as_secs()),
        );
        assert_eq!(
            seen,
            [
                order[0].clone(),
                order[0].clone(),
                order[1].clone(),
                order[1].clone(),
                order[1].clone()
            ]
        );
        assert_eq!(delays, [1, 1, 2]);
        assert_eq!(
            summary,
            SearchSummary {
                saved: 1,
                failed: 1,
                remaining: 2,
                stop_reason: Some(SearchStopReason::TemporaryFailure),
                ..SearchSummary::default()
            }
        );
    }

    #[test]
    fn ioc_worker_stops_after_failed_save_without_losing_prior_success() {
        let dir = tempfile::tempdir().unwrap();
        let db = catalog(dir.path());
        let store = IocStore::open_for_search(&db).unwrap();
        Connection::open(&db)
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER simulate_write_error BEFORE INSERT ON ioc_reputation
             WHEN NEW.normalized_value = '8.8.4.4'
             BEGIN SELECT RAISE(ABORT, 'test write error'); END;",
            )
            .unwrap();
        let mut calls = 0;
        let summary = search_pending(
            &store,
            store.pending_candidates().unwrap(),
            |_| {
                calls += 1;
                Ok(Some(report()))
            },
            |_| panic!("DB writes must not retry the HTTP request"),
        );
        assert_eq!(calls, 2);
        assert_eq!(
            summary,
            SearchSummary {
                saved: 1,
                failed: 1,
                remaining: 2,
                stop_reason: Some(SearchStopReason::SaveFailed),
                ..SearchSummary::default()
            }
        );
        assert_eq!(store.pending_candidates().unwrap().already_saved, 1);
    }

    #[test]
    fn ioc_worker_reports_unattempted_candidates_if_credentials_are_unavailable() {
        let dir = tempfile::tempdir().unwrap();
        let db = catalog(dir.path());
        let store = IocStore::open_for_search(&db).unwrap();
        let first = store.pending_candidates().unwrap().candidates.remove(0);
        assert!(store.save_success(&first, &report()).unwrap());
        let summary =
            run_search(&store, || Err::<String, _>(SearchStopReason::KeyMissing)).unwrap();
        assert_eq!(
            summary,
            SearchSummary {
                already_saved: 1,
                remaining: 3,
                stop_reason: Some(SearchStopReason::KeyMissing),
                ..SearchSummary::default()
            }
        );
        let output = serde_json::to_value(&summary).unwrap();
        assert_eq!(output["stop_reason"], "key_missing");
        let malformed = run_search(&store, || Ok("invalid key fixture")).unwrap();
        assert_eq!(malformed.stop_reason, Some(SearchStopReason::InvalidKey));
        assert_eq!(malformed.remaining, 3);
        assert_eq!(malformed.failed, 0);
    }
}
