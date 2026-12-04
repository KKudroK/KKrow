use super::{normalize_candidate, read_candidates, IocKey};
use crate::blob_store::SCHEMA_VERSION;
use crate::reader::{catalog_paths, validate_completed_catalog};
use anyhow::{ensure, Context, Result};
use rusqlite::{params, Connection, DatabaseName, OpenFlags, TransactionBehavior};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const REPUTATION_SCHEMA: &str = include_str!("../../sql/ioc_reputation.sql");
const INSERT_REPUTATION: &str = "INSERT INTO ioc_reputation (
    indicator_kind, normalized_value, last_analysis_stats, last_analysis_date, fetched_at
) VALUES (?1, ?2, ?3, ?4, ?5)
ON CONFLICT (indicator_kind, normalized_value) DO NOTHING";

pub struct IocReputation {
    pub last_analysis_stats: BTreeMap<String, u64>,
    /// VirusTotal's last analysis time in Unix seconds, when reported.
    pub last_analysis_date: Option<i64>,
    /// Time the worker received the report, in Unix seconds.
    pub fetched_at: i64,
}

pub struct PendingCandidates {
    pub candidates: Vec<IocKey>,
    pub already_saved: usize,
}

/// Write successful lookup results to a completed catalog selected for search.
pub struct IocStore {
    conn: Connection,
    db_path: PathBuf,
}

impl IocStore {
    pub fn open_for_search(dir_or_db: &Path) -> Result<Self> {
        let (db_path, _) = catalog_paths(dir_or_db)?;
        let mut conn = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .with_context(|| format!("Failed to open {} for IoC search", db_path.display()))?;
        ensure!(
            !conn.is_readonly(DatabaseName::Main)?,
            "IoC search requires a writable catalog: {}",
            db_path.display()
        );

        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .with_context(|| format!("Failed to reserve writes in {}", db_path.display()))?;
        validate_completed_catalog(&tx, &db_path)?;
        let exists = tx.query_row(
            "SELECT EXISTS (
                SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'ioc_reputation'
            )",
            [],
            |r| r.get::<_, bool>(0),
        )?;
        if exists {
            tx.prepare(INSERT_REPUTATION)
                .context("Incompatible IoC reputation table")?;
            // An immediate lock alone does not exercise the pager. Writing the
            // already validated version checks journal access, then rolling it
            // back preserves the catalog bytes on a repeated search.
            tx.pragma_update(Some(DatabaseName::Main), "user_version", SCHEMA_VERSION)
                .with_context(|| {
                    format!("Could not write to the catalog at {}", db_path.display())
                })?;
            tx.rollback()
                .context("Failed to roll back the IoC write check")?;
        } else {
            tx.execute_batch(REPUTATION_SCHEMA)
                .context("Failed to create the IoC reputation table")?;
            tx.commit()
                .context("Failed to commit the IoC reputation table")?;
        }
        Ok(Self { conn, db_path })
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn pending_candidates(&self) -> Result<PendingCandidates> {
        let observed = read_candidates(&self.conn)?;
        let mut lookup = self.conn.prepare(
            "SELECT 1 FROM ioc_reputation WHERE indicator_kind = ?1 AND normalized_value = ?2",
        )?;
        let mut candidates = Vec::new();
        let mut already_saved = 0;
        for key in observed {
            let (kind, value) = key_parts(&key);
            if lookup.exists(params![kind, value.as_ref()])? {
                already_saved += 1;
            } else {
                candidates.push(key);
            }
        }
        Ok(PendingCandidates {
            candidates,
            already_saved,
        })
    }

    /// Store one report atomically. A false return means a success already exists.
    pub fn save_success(&self, key: &IocKey, report: &IocReputation) -> Result<bool> {
        let (kind, value) = key_parts(key);
        ensure!(
            normalize_candidate(kind, value.as_ref()).as_ref() == Some(key),
            "IoC reputation requires a normalized public IP or domain"
        );
        let stats = serde_json::to_string(&report.last_analysis_stats)?;
        let changes = self.conn.execute(
            INSERT_REPUTATION,
            params![
                kind,
                value.as_ref(),
                stats,
                report.last_analysis_date,
                report.fetched_at
            ],
        )?;
        Ok(changes == 1)
    }
}

fn key_parts(key: &IocKey) -> (&'static str, Cow<'_, str>) {
    match key {
        IocKey::Ip(ip) => ("ip", Cow::Owned(ip.to_string())),
        IocKey::Domain(domain) => ("domain", Cow::Borrowed(domain)),
    }
}
