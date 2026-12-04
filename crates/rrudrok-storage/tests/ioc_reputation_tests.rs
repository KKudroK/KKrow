use rrudrok_storage::ioc::{IocKey, IocReputation, IocStore};
use rrudrok_storage::{AnalysisReader, QueryFilter, SCHEMA_V13};
use rusqlite::{Connection, TransactionBehavior};
use std::fs;
use std::path::Path;
use std::sync::Barrier;
use tempfile::TempDir;

fn seed_catalog(db: &Path) {
    let conn = Connection::open(db).unwrap();
    conn.execute_batch(SCHEMA_V13).unwrap();
    conn.execute_batch(
        "INSERT INTO analysis_runs
            (run_id, schema_version, tool_version, mode, started_at, finished_at, overall_status, view_state)
         VALUES ('test', 13, '1', 'single', '2026-12-04', '2026-12-04', 'complete', 'complete');
         INSERT INTO capture_nodes
            (node_id, run_id, node_name, boot_id, capture_id, kernel_release,
             capture_policy, policy_status, overall_status, isf_path)
         VALUES ('node', 'test', 'worker', '', '', '', '', '', 'complete', '');
         INSERT INTO indicators
            (indicator_kind, indicator_value, node_id, pod_uid, host_pid, source_table, source_key)
         VALUES
            ('domain', 'Docs.Rust-Lang.org.', 'node', 'pod-1', 21, 'sessions', 'first'),
            ('url', 'https://docs.rust-lang.org/page', 'node', 'pod-2', 22, 'sessions', 'second'),
            ('ip', '8.8.4.4', 'node', 'pod-2', 22, 'sockets', 'third');",
    )
    .unwrap();
}

fn domain() -> IocKey {
    IocKey::Domain("docs.rust-lang.org".into())
}

fn ip() -> IocKey {
    IocKey::Ip("8.8.4.4".parse().unwrap())
}

fn reputation(malicious: u64, fetched_at: i64) -> IocReputation {
    IocReputation {
        last_analysis_stats: [("malicious".into(), malicious), ("undetected".into(), 12)].into(),
        last_analysis_date: None,
        fetched_at,
    }
}

#[test]
fn reputation_is_lazy_per_catalog_and_preserves_first_success_and_observations() {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("analysis.db");
    let other_db = dir.path().join("other.db");
    seed_catalog(&db);
    seed_catalog(&other_db);

    let before = fs::read(&db).unwrap();
    let reader = AnalysisReader::open(dir.path()).unwrap();
    let observations = serde_json::to_value(
        reader
            .indicators(&QueryFilter::default(), None, None)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(observations["items"].as_array().unwrap().len(), 3);
    let table_count = "SELECT count(*) FROM sqlite_schema WHERE type = 'table'";
    assert_eq!(
        reader
            .connection()
            .query_row(table_count, [], |r| r.get::<_, i64>(0))
            .unwrap(),
        51
    );
    drop(reader);
    assert_eq!(fs::read(&db).unwrap(), before);

    let store = IocStore::open_for_search(dir.path()).unwrap();
    assert_eq!(store.db_path(), db);
    let pending = store.pending_candidates().unwrap();
    assert_eq!(pending.candidates, [ip(), domain()]);
    assert_eq!(pending.already_saved, 0);
    assert!(store.save_success(&domain(), &reputation(0, 100)).unwrap());
    assert!(!store
        .save_success(
            &domain(),
            &IocReputation {
                last_analysis_date: Some(200),
                ..reputation(2, 300)
            },
        )
        .unwrap());
    assert!(store
        .save_success(
            &IocKey::Domain("Docs.Rust-Lang.org.".into()),
            &reputation(3, 301)
        )
        .is_err());
    drop(store);

    let reader = AnalysisReader::open(&db).unwrap();
    assert_eq!(
        reader
            .connection()
            .query_row(table_count, [], |r| r.get::<_, i64>(0))
            .unwrap(),
        52
    );
    let conn = reader.connection();
    assert_eq!(
        conn.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
            .unwrap(),
        13
    );
    let row = conn
        .query_row(
            "SELECT indicator_kind, normalized_value, last_analysis_stats, last_analysis_date, fetched_at
             FROM ioc_reputation",
            [],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?,
                    r.get::<_, Option<i64>>(3)?, r.get::<_, i64>(4)?)),
        )
        .unwrap();
    assert_eq!(
        (row.0.as_str(), row.1.as_str()),
        ("domain", "docs.rust-lang.org")
    );
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&row.2).unwrap()["malicious"],
        0
    );
    assert_eq!((row.3, row.4), (None, 100));
    let mut enriched = serde_json::to_value(
        reader
            .indicators(&QueryFilter::default(), None, None)
            .unwrap(),
    )
    .unwrap();
    let items = enriched["items"].as_array_mut().unwrap();
    for item in items {
        let saved = item.as_object_mut().unwrap().remove("reputation");
        match item["source_key"].as_str() {
            Some("first" | "second") => {
                let saved = saved.expect("Both Pod observations share the saved report");
                assert_eq!(saved["last_analysis_stats"]["malicious"], 0);
                assert_eq!(saved["fetched_at"], 100);
            }
            Some("third") => assert!(saved.is_none()),
            unexpected => panic!("Unexpected observation {unexpected:?}"),
        }
    }
    assert_eq!(enriched, observations);
    drop(reader);

    let before_retry = fs::read(&db).unwrap();
    let store = IocStore::open_for_search(&db).unwrap();
    let pending = store.pending_candidates().unwrap();
    assert_eq!(pending.candidates, [ip()]);
    assert_eq!(pending.already_saved, 1);
    assert_eq!(fs::read(&db).unwrap(), before_retry);
    let mut independent_writer = Connection::open(&db).unwrap();
    independent_writer
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap()
        .rollback()
        .unwrap();
    for (kind, value, stats) in [
        ("url", "https://docs.rust-lang.org", "{}"),
        ("ip", "", "{}"),
        ("ip", "8.8.8.8", "[]"),
        ("ip", "8.8.8.8", "not-json"),
    ] {
        let err = independent_writer
            .execute(
                "INSERT INTO ioc_reputation VALUES (?1, ?2, ?3, NULL, 1)",
                rusqlite::params![kind, value, stats],
            )
            .unwrap_err();
        assert_eq!(
            err.sqlite_error_code(),
            Some(rusqlite::ErrorCode::ConstraintViolation)
        );
    }

    let other = IocStore::open_for_search(&other_db).unwrap();
    let pending = other.pending_candidates().unwrap();
    assert_eq!(pending.candidates, [ip(), domain()]);
    assert_eq!(pending.already_saved, 0);
}

#[test]
fn search_rejects_missing_or_incomplete_catalogs_before_migration() {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("analysis.db");
    assert!(IocStore::open_for_search(&db).is_err());
    assert!(!db.exists());
    seed_catalog(&db);
    for (update, message) in [
        ("PRAGMA user_version = 12", "schema v12"),
        (
            "PRAGMA user_version = 13; UPDATE analysis_runs SET view_state = 'building'",
            "view_state='building'",
        ),
    ] {
        Connection::open(&db)
            .unwrap()
            .execute_batch(update)
            .unwrap();
        let bytes = fs::read(&db).unwrap();
        let err = IocStore::open_for_search(&db).err().unwrap();
        assert!(err.to_string().contains(message), "{err:#}");
        assert_eq!(fs::read(&db).unwrap(), bytes);
    }
}

#[test]
fn search_rejects_incompatible_existing_reputation_tables() {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("analysis.db");
    seed_catalog(&db);
    for columns in [
        "indicator_kind TEXT, normalized_value TEXT",
        "indicator_kind TEXT, normalized_value TEXT, last_analysis_stats TEXT,
         last_analysis_date INTEGER, fetched_at INTEGER",
    ] {
        Connection::open(&db)
            .unwrap()
            .execute_batch(&format!(
                "DROP TABLE IF EXISTS ioc_reputation; CREATE TABLE ioc_reputation ({columns});"
            ))
            .unwrap();
        let before = fs::read(&db).unwrap();
        let err = IocStore::open_for_search(&db).err().unwrap();
        assert!(
            err.to_string()
                .contains("Incompatible IoC reputation table"),
            "{err:#}"
        );
        assert_eq!(fs::read(&db).unwrap(), before);
    }
}

#[test]
fn concurrent_searches_keep_exactly_one_success() {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("analysis.db");
    seed_catalog(&db);
    let start = Barrier::new(2);
    let save = |stamp| {
        start.wait();
        let store = IocStore::open_for_search(&db).unwrap();
        store
            .save_success(&domain(), &reputation(stamp as u64, stamp))
            .unwrap()
    };
    let winner = std::thread::scope(|scope| {
        let first = scope.spawn(|| save(10));
        let second = scope.spawn(|| save(20));
        let (first, second) = (first.join().unwrap(), second.join().unwrap());
        assert_ne!(first, second);
        if first {
            10
        } else {
            20
        }
    });
    let conn = Connection::open(&db).unwrap();
    let stored: (i64, i64, i64) = conn
        .query_row(
            "SELECT count(*), fetched_at, json_extract(last_analysis_stats, '$.malicious')
             FROM ioc_reputation",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(stored, (1, winner, winner));
}

#[cfg(unix)]
#[test]
fn existing_extension_needs_a_writable_file_and_rollback_journal() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().unwrap();
    let db = dir.path().join("analysis.db");
    seed_catalog(&db);
    drop(IocStore::open_for_search(&db).unwrap());
    let before = fs::read(&db).unwrap();
    fs::set_permissions(&db, fs::Permissions::from_mode(0o400)).unwrap();
    let can_write_file = fs::OpenOptions::new().write(true).open(&db).is_ok();
    let read_only = IocStore::open_for_search(&db);
    fs::set_permissions(&db, fs::Permissions::from_mode(0o600)).unwrap();
    if !can_write_file {
        assert!(read_only.is_err());
    }
    drop(read_only);

    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o500)).unwrap();
    let can_create_journal = tempfile::NamedTempFile::new_in(dir.path()).is_ok();
    let read_only = IocStore::open_for_search(&db);
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    if !can_create_journal {
        assert!(read_only.is_err());
    }
    assert_eq!(fs::read(&db).unwrap(), before);
}
