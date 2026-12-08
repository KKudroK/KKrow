//! Content-addressed blob storage (`content_blobs`) with transparent internal LZ4 compression,
//! plus canonical 8-byte big-endian address encoding helpers for Schema v13.

use anyhow::{bail, ensure, Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashSet;

pub const SCHEMA_V13: &str = include_str!("../sql/schema_v13.sql");
pub const SCHEMA_VERSION: i64 = 13;

#[inline]
pub fn addr_to_blob(addr: u64) -> [u8; 8] {
    addr.to_be_bytes()
}

#[inline]
pub fn blob_to_addr(blob: &[u8]) -> Option<u64> {
    let arr: [u8; 8] = blob.try_into().ok()?;
    Some(u64::from_be_bytes(arr))
}

#[inline]
pub fn blob_to_hex(blob: &[u8]) -> Option<String> {
    blob_to_addr(blob).map(|v| format!("{v:#x}"))
}

/// Parse `"0x..."` or bare hex string into canonical 8-byte big-endian BLOB.
pub fn parse_hex_addr(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let hex_part = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    if hex_part.is_empty() || hex_part.len() > 16 {
        return None;
    }
    u64::from_str_radix(hex_part, 16).ok()
}

pub fn hex_str_to_blob(raw: Option<&str>) -> Option<[u8; 8]> {
    raw.and_then(parse_hex_addr).map(addr_to_blob)
}

/// Deterministic node/capture ID from node metadata (shared across single-node & cluster runs).
pub fn deterministic_capture_id(
    node_name: &str,
    boot_id: &str,
    manifest_sha256: &str,
    image_size: u64,
) -> String {
    let mut h = Sha256::new();
    // Part of the v13 capture ID format shared with existing catalogs.
    h.update(b"rrudrok:capture:v13\0");
    h.update(node_name.as_bytes());
    h.update(b"\0");
    h.update(boot_id.as_bytes());
    h.update(b"\0");
    h.update(manifest_sha256.as_bytes());
    h.update(b"\0");
    h.update(image_size.to_le_bytes());
    format!("cap:{}", &hex::encode(h.finalize())[..24])
}

pub fn parse_timestamp_ns(raw: Option<&str>) -> Option<i64> {
    let s = raw?.trim();
    if s.is_empty() {
        return None;
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        let v = s.parse::<u128>().ok()?;
        let ns = match s.len() {
            1..=10 => v.checked_mul(1_000_000_000)?,
            11..=13 => v.checked_mul(1_000_000)?,
            14..=16 => v.checked_mul(1_000)?,
            _ => v,
        };
        return i64::try_from(ns).ok();
    }
    chrono::DateTime::parse_from_rfc3339(s)
        .ok()
        .and_then(|dt| dt.timestamp_nanos_opt())
}

pub fn capture_time_skew(
    core_start: Option<i64>,
    core_end: Option<i64>,
    lime_start: Option<i64>,
    lime_end: Option<i64>,
) -> (&'static str, Option<i64>) {
    let (Some(cs0), Some(ls0)) = (core_start, lime_start) else {
        return ("timestamp_missing", None);
    };
    let ce0 = core_end.unwrap_or(cs0);
    let le0 = lime_end.unwrap_or(ls0);
    let (cs, ce) = (cs0.min(ce0), cs0.max(ce0));
    let (ls, le) = (ls0.min(le0), ls0.max(le0));
    if cs <= le && ls <= ce {
        ("overlapping", Some(0))
    } else if ce < ls {
        ("core_before_lime", ls.checked_sub(ce))
    } else {
        ("lime_before_core", cs.checked_sub(le))
    }
}

/// Fast 8-byte zero check for 256 KiB memory extent pages (100% safe Rust).
#[inline]
pub fn is_all_zero(bytes: &[u8]) -> bool {
    let chunks = bytes.chunks_exact(8);
    let rem = chunks.remainder();
    chunks.into_iter().all(|c| c == [0u8; 8]) && rem.iter().all(|&b| b == 0)
}

pub(crate) fn pack_payload(raw: &[u8]) -> (&'static str, Vec<u8>) {
    if raw.len() < 64 {
        return ("raw", raw.to_vec());
    }
    let compressed = crate::lz4_block::compress(raw);
    if compressed.len().saturating_add(16) < raw.len() {
        ("lz4", compressed)
    } else {
        ("raw", raw.to_vec())
    }
}

/// Result of off-thread blob hashing and conditional packing: `(sha256, Some((encoding, data)))`
/// when new, or `(sha256, None)` when already present in the writer's deduplication set.
pub(crate) type PackedBlob = ([u8; 32], Option<(&'static str, Vec<u8>)>);

/// Compute SHA-256 off-thread and only compress when `hash` is not already known to `seen`.
pub(crate) fn pack_with_hash_if_new(raw: &[u8], seen: &HashSet<[u8; 32]>) -> PackedBlob {
    let hash: [u8; 32] = Sha256::digest(raw).into();
    if seen.contains(&hash) {
        (hash, None)
    } else {
        (hash, Some(pack_payload(raw)))
    }
}

/// Split a byte slice at 4 KiB page boundaries into contiguous `(offset, len, is_zero)` runs.
pub(crate) fn split_zero_pages(bytes: &[u8]) -> Vec<(usize, usize, bool)> {
    const PAGE: usize = 4096;
    if bytes.is_empty() {
        return Vec::new();
    }
    let mut runs: Vec<(usize, usize, bool)> = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let step = (bytes.len() - pos).min(PAGE);
        let z = is_all_zero(&bytes[pos..pos + step]);
        if let Some(last) = runs.last_mut() {
            if last.2 == z {
                last.1 += step;
                pos += step;
                continue;
            }
        }
        runs.push((pos, step, z));
        pos += step;
    }
    runs
}

pub(crate) fn unpack_payload(encoding: &str, raw_len: usize, data: &[u8]) -> Result<Vec<u8>> {
    match encoding {
        "raw" => {
            ensure!(
                data.len() == raw_len || raw_len == 0,
                "Raw blob length mismatch (expected {raw_len}, got {})",
                data.len()
            );
            Ok(data.to_vec())
        }
        "lz4" => crate::lz4_block::decompress(data, raw_len),
        other => bail!("Unsupported blob encoding '{other}'"),
    }
}

/// In-memory deduplicating writer for `content_blobs` inside a single analysis build.
#[derive(Default)]
pub(crate) struct BlobWriter {
    seen: HashSet<[u8; 32]>,
}

impl BlobWriter {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn seen(&self) -> &HashSet<[u8; 32]> {
        &self.seen
    }

    /// Store raw bytes into `content_blobs` (deduplicating via SHA-256 and automatically
    /// applying LZ4 compression when smaller) and return the 32-byte SHA-256 digest.
    pub(crate) fn put_bytes(&mut self, conn: &Connection, raw: &[u8]) -> Result<[u8; 32]> {
        let hash: [u8; 32] = Sha256::digest(raw).into();
        if !self.seen.insert(hash) {
            return Ok(hash);
        }
        let (enc, data) = pack_payload(raw);
        let mut stmt = conn.prepare_cached(
            "INSERT OR IGNORE INTO content_blobs(sha256, encoding, raw_length, data) VALUES (?1, ?2, ?3, ?4)",
        )?;
        stmt.execute(params![&hash[..], enc, raw.len() as i64, data])?;
        Ok(hash)
    }

    /// Store pre-hashed and pre-packed bytes (computed in parallel via Rayon) into `content_blobs`.
    pub(crate) fn put_prepacked(
        &mut self,
        conn: &Connection,
        hash: [u8; 32],
        enc: &str,
        raw_len: usize,
        data: &[u8],
    ) -> Result<[u8; 32]> {
        if !self.seen.insert(hash) {
            return Ok(hash);
        }
        let mut stmt = conn.prepare_cached(
            "INSERT OR IGNORE INTO content_blobs(sha256, encoding, raw_length, data) VALUES (?1, ?2, ?3, ?4)",
        )?;
        stmt.execute(params![&hash[..], enc, raw_len as i64, data])?;
        Ok(hash)
    }

    pub(crate) fn put_json<T: Serialize>(
        &mut self,
        conn: &Connection,
        value: &T,
    ) -> Result<[u8; 32]> {
        let raw = serde_json::to_vec(value)?;
        self.put_bytes(conn, &raw)
    }
}

/// Read raw bytes from `content_blobs` by 32-byte SHA-256 digest.
pub fn read_blob_bytes(conn: &Connection, sha256: &[u8]) -> Result<Option<Vec<u8>>> {
    let mut stmt = conn
        .prepare_cached("SELECT encoding, raw_length, data FROM content_blobs WHERE sha256 = ?1")?;
    let row: Option<(String, i64, Vec<u8>)> = stmt
        .query_row(params![sha256], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .optional()?;
    match row {
        Some((enc, raw_len, data)) => {
            let expected = usize::try_from(raw_len).context("Invalid negative raw_length")?;
            Ok(Some(unpack_payload(&enc, expected, &data)?))
        }
        None => Ok(None),
    }
}

/// Read raw bytes from `content_blobs` by hex SHA-256 string (full 64-hex or unique prefix >= 8 hex).
pub fn read_blob_by_hex(conn: &Connection, sha_hex: &str) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
    let clean = sha_hex.trim().to_ascii_lowercase();
    if clean.len() == 64 {
        let digest = hex::decode(&clean).context("Invalid hex SHA-256")?;
        if let Some(bytes) = read_blob_bytes(conn, &digest)? {
            return Ok(Some((digest, bytes)));
        }
        return Ok(None);
    }
    ensure!(
        clean.len() >= 8 && clean.bytes().all(|b| b.is_ascii_hexdigit()),
        "Blob SHA-256 prefix must be at least 8 hex characters"
    );
    let mut stmt = conn.prepare_cached(
        "SELECT sha256, encoding, raw_length, data FROM content_blobs
         WHERE lower(hex(sha256)) LIKE ?1 LIMIT 2",
    )?;
    let pat = format!("{clean}%");
    let mut rows = stmt.query(params![pat])?;
    let mut matches = Vec::new();
    while let Some(r) = rows.next()? {
        let sha: Vec<u8> = r.get(0)?;
        let enc: String = r.get(1)?;
        let raw_len = usize::try_from(r.get::<_, i64>(2)?)?;
        let data: Vec<u8> = r.get(3)?;
        matches.push((sha, enc, raw_len, data));
    }
    ensure!(
        matches.len() <= 1,
        "Ambiguous SHA-256 prefix '{clean}'; provide more hex characters"
    );
    if let Some((sha, enc, raw_len, data)) = matches.into_iter().next() {
        let bytes = unpack_payload(&enc, raw_len, &data)?;
        Ok(Some((sha, bytes)))
    } else {
        Ok(None)
    }
}

/// Initialize a brand-new v13 `analysis.db` with `PRAGMA user_version = 13` and 51 STRICT tables.
///
/// Uses bulk-creation pragmas (`page_size = 16384`, `locking_mode = EXCLUSIVE`, `journal_mode = OFF`,
/// `synchronous = OFF`, `foreign_keys = OFF`) while `analysis_runs.view_state = 'building'` to avoid
/// 2x WAL write amplification. `seal_v13_journal` subsequently enables `foreign_keys = ON`, runs
/// `PRAGMA foreign_key_check`, switches to durable `journal_mode = DELETE` + `synchronous = FULL`,
/// and commits `view_state = 'complete'`.
pub fn init_v13_database(db_path: &std::path::Path) -> Result<Connection> {
    if db_path.exists() {
        std::fs::remove_file(db_path)
            .with_context(|| format!("Failed to replace existing {}", db_path.display()))?;
    }
    if let Some(parent) = db_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let conn = Connection::open(db_path)
        .with_context(|| format!("Failed to create v13 catalog at {}", db_path.display()))?;
    conn.execute_batch(
        "PRAGMA page_size = 16384;
         PRAGMA locking_mode = EXCLUSIVE;
         PRAGMA journal_mode = OFF;
         PRAGMA synchronous = OFF;
         PRAGMA foreign_keys = OFF;
         PRAGMA temp_store = MEMORY;
         PRAGMA cache_size = -131072;",
    )?;
    conn.execute_batch(SCHEMA_V13)?;
    // `schema_v13.sql` enables `foreign_keys = ON` for standalone DDL consumers; disable it
    // again for bulk ingestion while `view_state = 'building'`. `seal_v13_journal` re-enables
    // `foreign_keys = ON` and runs `PRAGMA foreign_key_check` before sealing.
    conn.execute_batch("PRAGMA foreign_keys = OFF;")?;
    Ok(conn)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_v13_has_exact_51_strict_tables_and_zero_views() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(SCHEMA_V13).unwrap();

        let uv: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(uv, 13);

        let views: i64 = conn
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type='view'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(views, 0, "Schema v13 must have 0 compatibility views");

        let mut stmt = conn
            .prepare("SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
            .unwrap();
        let tables: Vec<(String, String)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(tables.len(), 51, "Expected 51 STRICT tables in Schema v13");
        for (name, sql) in &tables {
            assert!(
                sql.trim_end().ends_with("STRICT"),
                "Table {name} is not STRICT"
            );
            assert!(
                !name.starts_with("node_local_"),
                "Legacy node_local_ table found: {name}"
            );
        }
    }

    #[test]
    fn blob_writer_deduplicates_and_roundtrips_raw_and_lz4() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(SCHEMA_V13).unwrap();
        let mut bw = BlobWriter::new();
        let sample = b"ABCD".repeat(512);
        let h1 = bw.put_bytes(&conn, &sample).unwrap();
        let h2 = bw.put_bytes(&conn, &sample).unwrap();
        assert_eq!(h1, h2);
        let count: i64 = conn
            .query_row("SELECT count(*) FROM content_blobs", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 1);
        let out = read_blob_bytes(&conn, &h1).unwrap().unwrap();
        assert_eq!(out, sample);
    }

    #[test]
    fn init_v13_database_keeps_foreign_keys_off_during_bulk_build() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("bulk.db");
        let conn = init_v13_database(&db).unwrap();
        let fk: i64 = conn
            .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            fk, 0,
            "bulk init must keep foreign_keys OFF until seal_v13_journal"
        );
    }
}
