//! Standalone v13 file recovery from stored `files` + `file_extents` + `content_blobs`
//! (with optional fallback to an explicit `--kernel-dump` when an extent was not captured inline).

use crate::blob_store::{blob_to_addr, read_blob_bytes};
use crate::reader::{pod_scope, AnalysisReader, QueryFilter};
use anyhow::{bail, ensure, Context, Result};
use kkrow_core::capture::DumpCase;
use kkrow_core::elf_core::{normalize_file_byte_ranges, subtract_file_byte_ranges, FileByteRange};
use rusqlite::{params, Connection, OpenFlags};
use serde::Serialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

#[derive(Debug, Clone, Serialize)]
pub struct ExportedExtentRun {
    pub file_offset: u64,
    pub length: u64,
    pub output_path: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct MissingGapRange {
    pub file_offset: u64,
    pub length: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RecoveryReadFailure {
    pub file_offset: u64,
    pub physical_address: u64,
    pub length: u64,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SaveFileResult {
    pub node_id: String,
    pub file_id: String,
    pub path: String,
    pub status: String,
    pub kernel_dump_dir: String,
    pub output_dir: String,
    pub written_files: Vec<String>,
    pub runs: Vec<ExportedExtentRun>,
    pub missing_gaps: Vec<MissingGapRange>,
    pub recovered_bytes: u64,
    pub size_bytes: u64,
    pub sha256: Option<String>,
    pub report_path: String,
    pub output_limit_reached: bool,
    pub available_but_not_exported: Vec<MissingGapRange>,
    pub read_failures: Vec<RecoveryReadFailure>,
}

fn sanitize_filename(raw_path: &str, file_id: &str) -> String {
    let base = Path::new(raw_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.eq_ignore_ascii_case("report.json")
    {
        let safe_id: String = file_id
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect();
        format!("file_{safe_id}.bin")
    } else {
        trimmed.to_string()
    }
}

pub fn save_file(
    result_dir: &Path,
    file_id: Option<&str>,
    path_query: Option<&str>,
    dest_dir: &Path,
    kernel_dump_override: Option<&Path>,
) -> Result<SaveFileResult> {
    save_file_with_limit(
        result_dir,
        file_id,
        path_query,
        dest_dir,
        kernel_dump_override,
        None,
    )
}

pub fn save_file_with_limit(
    result_dir: &Path,
    file_id: Option<&str>,
    path_query: Option<&str>,
    dest_dir: &Path,
    kernel_dump_override: Option<&Path>,
    max_bytes: Option<u64>,
) -> Result<SaveFileResult> {
    ensure!(
        file_id.is_some() || path_query.is_some(),
        "Provide --file-id or --path to select a cached file"
    );
    let db_path = if result_dir.is_file() {
        result_dir.to_path_buf()
    } else {
        result_dir.join("analysis.db")
    };
    let conn = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .with_context(|| format!("Failed to open {}", db_path.display()))?;
    let uv: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    ensure!(
        uv == 13,
        "Catalog schema v{uv} is not supported; re-run kkrow analyze to produce a v13 catalog"
    );

    export_cached_file(
        &conn,
        file_id,
        path_query,
        dest_dir,
        kernel_dump_override,
        max_bytes,
        None,
    )
}

impl AnalysisReader {
    pub fn export_file(
        &self,
        node: Option<&str>,
        file_id: Option<&str>,
        path_query: Option<&str>,
        dest_dir: &Path,
        max_bytes: Option<u64>,
    ) -> Result<SaveFileResult> {
        self.export_filtered_file(
            &QueryFilter {
                node: node.map(str::to_owned),
                ..Default::default()
            },
            file_id,
            path_query,
            dest_dir,
            max_bytes,
        )
    }

    pub fn export_filtered_file(
        &self,
        filter: &QueryFilter,
        file_id: Option<&str>,
        path_query: Option<&str>,
        dest_dir: &Path,
        max_bytes: Option<u64>,
    ) -> Result<SaveFileResult> {
        let nodes = self.scope_nodes(filter)?;
        export_cached_file(
            self.connection(),
            file_id,
            path_query,
            dest_dir,
            None,
            max_bytes,
            Some((filter, nodes.as_deref())),
        )
    }
}

fn export_cached_file(
    conn: &Connection,
    file_id: Option<&str>,
    path_query: Option<&str>,
    dest_dir: &Path,
    kernel_dump_override: Option<&Path>,
    max_bytes: Option<u64>,
    scope: Option<(&QueryFilter, Option<&[String]>)>,
) -> Result<SaveFileResult> {
    let mut params = Vec::new();
    let mut sql = String::from("SELECT node_id, file_id, path, size_bytes FROM files ");
    let pod_filter = scope
        .map(|(filter, _)| filter)
        .filter(|f| f.target_only || !f.exclude_namespace.is_empty());
    if let Some(filter) = pod_filter {
        sql.push_str(&pod_scope::file_scope(filter, &mut params));
    }
    if let Some(fid) = file_id {
        sql.push_str(" WHERE file_id = ?");
        params.push(fid.to_owned().into());
    } else {
        sql.push_str(" WHERE path = ?");
        params.push(
            path_query
                .context("Provide --file-id or --path to select a cached file")?
                .to_owned()
                .into(),
        );
    }
    if let Some(filter) = pod_filter {
        pod_scope::file_conditions(filter, &mut sql);
    }
    sql.push_str(" ORDER BY node_id, file_id");
    let mut matches: Vec<(String, String, String, i64)> = conn
        .prepare(&sql)?
        .query_map(rusqlite::params_from_iter(params), |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    if let Some((_, Some(nodes))) = scope {
        matches.retain(|(node, _, _, _)| nodes.contains(node));
    }
    if matches.is_empty() {
        bail!("No cached file matched the requested file_id/path");
    }
    if matches.len() > 1 {
        let list: Vec<String> = matches
            .iter()
            .map(|(n, f, p, _)| format!("{n}/{f} ({p})"))
            .collect();
        bail!(
            "Multiple cached files matched ({}); specify --file-id explicitly",
            list.join(", ")
        );
    }

    let (node_id, fid, path, size_i64) = matches.into_iter().next().unwrap();
    let size_bytes = u64::try_from(size_i64.max(0)).unwrap_or(0);

    struct ExtRow {
        file_offset: u64,
        phys_addr: u64,
        byte_length: u64,
        content_sha256: Option<Vec<u8>>,
        read_error: Option<String>,
    }
    let mut extents = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT file_offset, phys_addr_be, byte_length, content_sha256, read_error
             FROM file_extents
             WHERE node_id = ?1 AND file_id = ?2
             ORDER BY file_offset",
        )?;
        let mut rows = stmt.query(params![node_id, fid])?;
        while let Some(r) = rows.next()? {
            let foff = u64::try_from(r.get::<_, i64>(0)?.max(0)).unwrap_or(0);
            let pblob: Vec<u8> = r.get(1)?;
            let phys = blob_to_addr(&pblob).unwrap_or(0);
            let blen = u64::try_from(r.get::<_, i64>(2)?.max(0)).unwrap_or(0);
            extents.push(ExtRow {
                file_offset: foff,
                phys_addr: phys,
                byte_length: blen,
                content_sha256: r.get(3)?,
                read_error: r.get(4)?,
            });
        }
    }

    // If a hybrid page-cache + ELF Core VMA assembly in `drift_files` recovered the complete
    // file (more bytes than page-cache `file_extents` alone), use that assembled content_blob.
    let ext_total: u64 = extents.iter().map(|e| e.byte_length).sum();
    if size_bytes > 0 && ext_total < size_bytes {
        let hybrid: Option<(Vec<u8>, i64)> = conn
            .query_row(
                "SELECT content_sha256, recovered_bytes
                 FROM drift_files
                 WHERE node_id = ?1 AND file_id = ?2 AND content_sha256 IS NOT NULL
                   AND recovered_bytes >= ?3 AND recovered_bytes > ?4
                 ORDER BY recovered_bytes DESC LIMIT 1",
                params![&node_id, &fid, size_bytes as i64, ext_total as i64],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .ok();
        if let Some((sha, rec_len)) = hybrid {
            if let Some(raw) = read_blob_bytes(conn, &sha)? {
                if raw.len() as u64 == size_bytes && (rec_len as u64) >= size_bytes {
                    extents.clear();
                    extents.push(ExtRow {
                        file_offset: 0,
                        phys_addr: 0,
                        byte_length: size_bytes,
                        content_sha256: Some(sha),
                        read_error: None,
                    });
                }
            }
        }
    }

    // Validate non-overlapping monotonic extents.
    let mut prev_end = 0u64;
    for e in &extents {
        ensure!(
            e.file_offset >= prev_end,
            "Overlapping file extents at offset {}",
            e.file_offset
        );
        prev_end = e
            .file_offset
            .checked_add(e.byte_length)
            .context("File extent offset overflow")?;
    }

    let fallback_case = if let Some(kd) = kernel_dump_override {
        Some(DumpCase::open(kd, false)?)
    } else {
        None
    };

    fs::create_dir_all(dest_dir)?;
    let base_name = sanitize_filename(&path, &fid);

    let mut runs: Vec<ExportedExtentRun> = Vec::new();
    let mut written_files: Vec<String> = Vec::new();
    let mut read_failures: Vec<RecoveryReadFailure> = Vec::new();
    let mut recovered_ranges: Vec<FileByteRange> = Vec::new();
    let mut skipped_ranges: Vec<FileByteRange> = Vec::new();
    let mut recovered_bytes = 0u64;
    let mut remaining_budget = max_bytes.unwrap_or(u64::MAX);
    let mut limit_reached = false;

    // Group contiguous readable extents into runs.
    let mut current_run: Option<(u64, Vec<u8>)> = None;
    let flush_run = |run: &mut Option<(u64, Vec<u8>)>,
                     runs: &mut Vec<ExportedExtentRun>,
                     written_files: &mut Vec<String>,
                     dest_dir: &Path,
                     base_name: &str,
                     is_single_full: bool|
     -> Result<()> {
        if let Some((start_off, data)) = run.take() {
            if data.is_empty() {
                return Ok(());
            }
            let fname = if is_single_full && start_off == 0 {
                base_name.to_string()
            } else {
                format!("{base_name}.off_{start_off:#x}.bin")
            };
            let out_path = dest_dir.join(&fname);
            let mut f = File::create(&out_path)?;
            f.write_all(&data)?;
            let sha = hex::encode(Sha256::digest(&data));
            written_files.push(out_path.to_string_lossy().into_owned());
            runs.push(ExportedExtentRun {
                file_offset: start_off,
                length: data.len() as u64,
                output_path: out_path.to_string_lossy().into_owned(),
                sha256: sha,
            });
        }
        Ok(())
    };

    for ext in &extents {
        if ext.byte_length == 0 {
            continue;
        }
        let payload_opt: Option<Vec<u8>> = if let Some(ref sha) = ext.content_sha256 {
            read_blob_bytes(conn, sha)?
        } else if let Some(ref case) = fallback_case {
            case.slice_physical(ext.phys_addr, ext.byte_length as usize)
                .map(|s| s.to_vec())
        } else {
            None
        };

        let Some(mut data) = payload_opt else {
            flush_run(
                &mut current_run,
                &mut runs,
                &mut written_files,
                dest_dir,
                &base_name,
                false,
            )?;
            read_failures.push(RecoveryReadFailure {
                file_offset: ext.file_offset,
                physical_address: ext.phys_addr,
                length: ext.byte_length,
                reason: ext
                    .read_error
                    .clone()
                    .unwrap_or_else(|| "extent_bytes_unavailable".into()),
            });
            continue;
        };

        // Clamp to declared size_bytes if file_offset + len > size_bytes > 0.
        if size_bytes > 0 && ext.file_offset < size_bytes {
            let max_in_file = (size_bytes - ext.file_offset) as usize;
            if data.len() > max_in_file {
                data.truncate(max_in_file);
            }
        }

        if remaining_budget == 0 {
            limit_reached = true;
            skipped_ranges.push(FileByteRange {
                start: ext.file_offset,
                end: ext.file_offset + data.len() as u64,
            });
            continue;
        }
        if (data.len() as u64) > remaining_budget {
            let take = remaining_budget as usize;
            skipped_ranges.push(FileByteRange {
                start: ext.file_offset + take as u64,
                end: ext.file_offset + data.len() as u64,
            });
            data.truncate(take);
            limit_reached = true;
        }

        let dlen = data.len() as u64;
        remaining_budget = remaining_budget.saturating_sub(dlen);
        recovered_bytes += dlen;
        recovered_ranges.push(FileByteRange {
            start: ext.file_offset,
            end: ext.file_offset + dlen,
        });

        let contiguous = current_run
            .as_ref()
            .is_some_and(|(s, buf)| *s + buf.len() as u64 == ext.file_offset);
        if contiguous {
            current_run.as_mut().unwrap().1.extend_from_slice(&data);
        } else {
            flush_run(
                &mut current_run,
                &mut runs,
                &mut written_files,
                dest_dir,
                &base_name,
                false,
            )?;
            current_run = Some((ext.file_offset, data));
        }
    }

    let is_complete_single = current_run.as_ref().is_some_and(|(s, buf)| {
        runs.is_empty() && *s == 0 && (size_bytes == 0 || buf.len() as u64 == size_bytes)
    });
    flush_run(
        &mut current_run,
        &mut runs,
        &mut written_files,
        dest_dir,
        &base_name,
        is_complete_single,
    )?;

    let total_covered = normalize_file_byte_ranges(&recovered_ranges);
    let missing = if size_bytes > 0 {
        subtract_file_byte_ranges(
            &[FileByteRange {
                start: 0,
                end: size_bytes,
            }],
            &total_covered,
        )
    } else {
        Vec::new()
    };
    let missing_gaps: Vec<MissingGapRange> = missing
        .into_iter()
        .map(|r| MissingGapRange {
            file_offset: r.start,
            length: r.end - r.start,
        })
        .collect();
    let available_but_not_exported: Vec<MissingGapRange> =
        normalize_file_byte_ranges(&skipped_ranges)
            .into_iter()
            .map(|r| MissingGapRange {
                file_offset: r.start,
                length: r.end - r.start,
            })
            .collect();

    let whole_sha = if is_complete_single && runs.len() == 1 && missing_gaps.is_empty() {
        Some(runs[0].sha256.clone())
    } else {
        None
    };

    let status = if recovered_bytes == 0 {
        "unavailable"
    } else if missing_gaps.is_empty() && read_failures.is_empty() && !limit_reached {
        "complete"
    } else {
        "partial"
    }
    .to_string();

    let report_path = dest_dir.join("report.json");
    let result = SaveFileResult {
        node_id,
        file_id: fid,
        path,
        status,
        kernel_dump_dir: kernel_dump_override
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| "embedded_content_blobs".into()),
        output_dir: dest_dir.to_string_lossy().into_owned(),
        written_files,
        runs,
        missing_gaps,
        recovered_bytes,
        size_bytes,
        sha256: whole_sha,
        report_path: report_path.to_string_lossy().into_owned(),
        output_limit_reached: limit_reached,
        available_but_not_exported,
        read_failures,
    };
    fs::write(&report_path, serde_json::to_vec_pretty(&json!(result))?)?;
    Ok(result)
}
