//! Live dashboard rendering and complete timing records.
use crate::progress_view::{frame, Dashboard};
use anyhow::Result;
use kkrow_core::progress::{ProgressEvent, Reporter};
use serde::Serialize;
use std::io::{IsTerminal, Write};
use std::path::Path;
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Serialize)]
struct TimedEvent {
    since_start_ms: f64,
    #[serde(flatten)]
    event: ProgressEvent,
}

pub struct AnalysisProgress {
    pub reporter: Reporter,
    events: Arc<Mutex<Vec<TimedEvent>>>,
    dashboard: Arc<Mutex<Dashboard>>,
    started: Instant,
    enabled: bool,
    color: bool,
    stop: Option<mpsc::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
    finished: bool,
}

#[cfg(windows)]
fn enable_stderr_vt() {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, SetConsoleMode, ENABLE_VIRTUAL_TERMINAL_PROCESSING,
    };
    let output = std::io::stderr();
    let handle = output.as_raw_handle();
    let mut mode = 0;
    // SAFETY: stderr owns this handle, and mode is a writable DWORD.
    unsafe {
        if GetConsoleMode(handle, &mut mode) != 0 && mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING == 0
        {
            SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
        }
    }
}

fn geometry() -> (usize, usize) {
    let (w, h) = terminal_size::terminal_size()
        .map(|(w, h)| (usize::from(w.0), usize::from(h.0)))
        .unwrap_or((120, 30));
    (crate::terminal::width().min(w).max(4), h.max(8))
}

fn row_height(line: &str, width: usize) -> usize {
    crate::render::visible_width(line)
        .max(1)
        .div_ceil(width.max(1))
}

fn total_rows(lines: &[String], width: usize) -> usize {
    lines.iter().map(|s| row_height(s, width)).sum()
}

/// Start index of the longest suffix of `lines` that fits inside `max_rows`.
fn viewport_tail_start(lines: &[String], width: usize, max_rows: usize) -> usize {
    let mut used = 0usize;
    let mut start = lines.len();
    for (idx, line) in lines.iter().enumerate().rev() {
        let h = row_height(line, width);
        if used + h > max_rows && start < lines.len() {
            break;
        }
        used += h;
        start = idx;
        if used >= max_rows {
            break;
        }
    }
    start
}

/// Cursor stays immediately below the panel. No alternate screen or hidden cursor
/// is left behind when the process is interrupted.
///
/// When the full tree is taller than the terminal viewport (`height - 1`), the
/// whole tree is printed once without rotating pages; subsequent live ticks
/// update only the reachable bottom viewport rows in-place to prevent scrollback
/// duplication, and `final_full` emits the complete finalized tree once.
fn draw(
    out: &mut impl Write,
    previous: &mut Vec<String>,
    lines: &[String],
    width: usize,
    height: usize,
    final_full: bool,
) -> std::io::Result<()> {
    let max_rows = height.saturating_sub(1).max(1);
    let prev_rows = total_rows(previous, width);

    if prev_rows <= max_rows {
        if previous == lines {
            return Ok(());
        }
        let mut buffer = Vec::new();
        write!(buffer, "\r")?;
        if prev_rows > 0 {
            write!(buffer, "\x1b[{prev_rows}A")?;
        }
        let curr_rows = total_rows(lines, width);
        if curr_rows > max_rows {
            write!(buffer, "\x1b[J")?;
            for line in lines {
                write!(buffer, "\r{line}\r\n")?;
            }
        } else {
            let skip_equal = prev_rows == previous.len() && curr_rows == lines.len();
            for (i, line) in lines.iter().enumerate() {
                if skip_equal && previous.get(i) == Some(line) {
                    write!(buffer, "\r\n")?;
                } else {
                    write!(buffer, "\r\x1b[2K{line}\r\n")?;
                }
            }
            if prev_rows > curr_rows {
                write!(buffer, "\r\x1b[J")?;
            }
        }
        out.write_all(&buffer)?;
        out.flush()?;
        *previous = lines.to_vec();
        return Ok(());
    }

    let prev_start = viewport_tail_start(previous, width, max_rows);
    let old_vis = &previous[prev_start..];
    let old_vis_rows = total_rows(old_vis, width).min(max_rows);

    if final_full {
        let mut buffer = Vec::new();
        write!(buffer, "\r")?;
        if old_vis_rows > 0 {
            write!(buffer, "\x1b[{old_vis_rows}A")?;
        }
        write!(buffer, "\x1b[J")?;
        for line in lines {
            write!(buffer, "\r{line}\r\n")?;
        }
        out.write_all(&buffer)?;
        out.flush()?;
        *previous = lines.to_vec();
        return Ok(());
    }

    let curr_start = viewport_tail_start(lines, width, max_rows);
    let new_vis = &lines[curr_start..];
    if old_vis == new_vis {
        return Ok(());
    }

    let new_vis_rows = total_rows(new_vis, width);
    let mut buffer = Vec::new();
    write!(buffer, "\r")?;
    if old_vis_rows > 0 {
        write!(buffer, "\x1b[{old_vis_rows}A")?;
    }
    let skip_equal = old_vis_rows == old_vis.len() && new_vis_rows == new_vis.len();
    for (i, line) in new_vis.iter().enumerate() {
        if skip_equal && old_vis.get(i) == Some(line) {
            write!(buffer, "\r\n")?;
        } else {
            write!(buffer, "\r\x1b[2K{line}\r\n")?;
        }
    }
    if old_vis_rows > new_vis_rows {
        write!(buffer, "\r\x1b[J")?;
    }
    out.write_all(&buffer)?;
    out.flush()?;
    *previous = lines.to_vec();
    Ok(())
}

impl AnalysisProgress {
    pub fn new(enabled: bool, started: Instant, color: bool) -> Self {
        let events = Arc::new(Mutex::new(Vec::new()));
        let dashboard = Arc::new(Mutex::new(Dashboard::default()));
        let received = events.clone();
        let view = dashboard.clone();
        let reporter = Reporter::new(move |event| {
            let mut events = received.lock().unwrap_or_else(|e| e.into_inner());
            let since_start_ms = started.elapsed().as_secs_f64() * 1000.0;
            view.lock()
                .unwrap_or_else(|e| e.into_inner())
                .receive(&event, since_start_ms);
            events.push(TimedEvent {
                since_start_ms,
                event,
            });
        });
        let live = enabled
            && std::io::stderr().is_terminal()
            && std::env::var("TERM").as_deref() != Ok("dumb");
        #[cfg(windows)]
        if enabled && std::io::stderr().is_terminal() {
            enable_stderr_vt();
        }
        let (stop, thread) = if live {
            let (tx, rx) = mpsc::channel();
            let view = dashboard.clone();
            let thread = std::thread::spawn(move || {
                let stderr = std::io::stderr();
                let mut previous = Vec::new();
                loop {
                    let ended = !matches!(
                        rx.recv_timeout(Duration::from_millis(500)),
                        Err(mpsc::RecvTimeoutError::Timeout)
                    );
                    let model = view.lock().unwrap_or_else(|e| e.into_inner()).clone();
                    let seconds = started.elapsed().as_secs_f64();
                    let (width, height) = geometry();
                    let lines =
                        model.render_for_viewport(seconds * 1000.0, color, width, height, ended);
                    if draw(
                        &mut stderr.lock(),
                        &mut previous,
                        &lines,
                        width,
                        height,
                        ended,
                    )
                    .is_err()
                    {
                        break;
                    }
                    if ended {
                        break;
                    }
                }
            });
            (Some(tx), Some(thread))
        } else {
            (None, None)
        };
        Self {
            reporter,
            events,
            dashboard,
            started,
            enabled,
            color,
            stop,
            thread,
            finished: false,
        }
    }

    pub fn configure(
        &self,
        specs: &[kkrow_storage::NodeInputSpec],
        verify_hashes: bool,
    ) -> Result<()> {
        self.dashboard
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .verify_hashes = verify_hashes;
        for spec in specs {
            let case = kkrow_core::capture::DumpCase::open(&spec.kernel_dump_dir, false)?;
            let progress = self.reporter.for_node(case.source_node_name());
            progress.pending("input", "queued");
            for path in &spec.pod_manifest_paths {
                let manifest = kkrow_core::elf_core::load_pod_manifest_detailed(
                    path,
                    &spec.pod_core_dirs,
                    false,
                )?;
                for target in manifest.targets {
                    progress.for_target(&target).pending("runtime", "queued");
                }
            }
        }
        Ok(())
    }

    pub fn finish(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        self.dashboard
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .finished = true;
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        } else if self.enabled {
            let model = self.dashboard.lock().unwrap_or_else(|e| e.into_inner());
            let (width, _) = geometry();
            let lines = frame(
                &model.render(self.started.elapsed().as_secs_f64() * 1000.0, self.color),
                width,
            );
            let stderr = std::io::stderr();
            let mut out = stderr.lock();
            for line in lines {
                if writeln!(out, "{line}").is_err() {
                    break;
                }
            }
        }
    }

    pub fn save(&self, out: &Path, verify_hashes: bool, status: &str) -> Result<()> {
        if !out.is_dir() {
            return Ok(());
        }
        std::fs::create_dir_all(out.join("details"))?;
        let events = self.events.lock().unwrap_or_else(|e| e.into_inner());
        let value = serde_json::json!({
            "version":1,"elapsed_ms":self.started.elapsed().as_secs_f64()*1000.0,
            "verify_hashes":verify_hashes,"status":status,
            "timing_note":"Stage durations overlap across nodes, targets and nested stages; do not sum them as wall time. Pending events only declare queued work.",
            "events":*events,
        });
        std::fs::write(
            out.join("details/timings.json"),
            serde_json::to_vec_pretty(&value)?,
        )?;
        Ok(())
    }
}

impl Drop for AnalysisProgress {
    fn drop(&mut self) {
        self.finish();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn quiet_progress_still_saves_stage_status_and_durations() {
        let dir = tempfile::tempdir().unwrap();
        let progress = AnalysisProgress::new(false, Instant::now(), false);
        progress
            .reporter
            .for_node("node-a")
            .start("kernel", "network")
            .finish("partial");
        drop(progress.reporter.start("storage", "failed write"));
        progress.save(dir.path(), false, "failed").unwrap();
        let value: serde_json::Value = serde_json::from_slice(
            &std::fs::read(dir.path().join("details/timings.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(value["verify_hashes"], false);
        assert_eq!(value["events"][1]["status"], "partial");
        assert_eq!(value["events"][3]["status"], "aborted");
    }
    #[test]
    fn redraw_replaces_existing_lines_without_new_start_end_logs() {
        let mut bytes = Vec::new();
        let mut previous = Vec::new();
        draw(
            &mut bytes,
            &mut previous,
            &["Kernel RUNNING".into(), "PID 1 Go RUNNING".into()],
            80,
            24,
            false,
        )
        .unwrap();
        draw(
            &mut bytes,
            &mut previous,
            &["Kernel FINISHED".into()],
            80,
            24,
            false,
        )
        .unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.contains("\x1b[2A"));
        assert!(text.contains("\r\x1b[2KKernel FINISHED"));
        assert!(!text.contains("?25l"));
        assert_eq!(previous, vec!["Kernel FINISHED"]);
    }

    #[test]
    fn stable_rows_are_not_erased_and_identical_frames_write_nothing() {
        let mut bytes = Vec::new();
        let mut previous = vec!["Node a".into(), "Kernel RUNNING".into()];
        draw(
            &mut bytes,
            &mut previous,
            &["Node a".into(), "Kernel FINISHED".into()],
            80,
            24,
            false,
        )
        .unwrap();
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(!text.contains("\x1b[2KNode a"));
        assert_eq!(text.matches("\x1b[2K").count(), 1);
        bytes.clear();
        let same = previous.clone();
        draw(&mut bytes, &mut previous, &same, 80, 24, false).unwrap();
        assert!(bytes.is_empty());
    }

    #[test]
    fn tall_tree_updates_visible_tail_without_duplicating_and_finalizes_full_tree() {
        let mut bytes = Vec::new();
        let mut previous = Vec::new();
        let mut lines: Vec<String> = (0..20).map(|i| format!("row-{i:02} WAITING")).collect();

        // First draw prints the full 20-line tree even in a 10-row terminal.
        draw(&mut bytes, &mut previous, &lines, 80, 10, false).unwrap();
        let first = String::from_utf8(bytes.clone()).unwrap();
        assert!(first.contains("row-00 WAITING"));
        assert!(first.contains("row-19 WAITING"));
        bytes.clear();

        // Updating a line scrolled above the 9-row viewport writes nothing (no scrollback spam).
        lines[2] = "row-02 FINISHED".into();
        draw(&mut bytes, &mut previous, &lines, 80, 10, false).unwrap();
        assert!(bytes.is_empty());

        // Updating a line inside the bottom 9-row viewport updates only that row in-place.
        lines[15] = "row-15 RUNNING".into();
        draw(&mut bytes, &mut previous, &lines, 80, 10, false).unwrap();
        let live = String::from_utf8(bytes.clone()).unwrap();
        assert!(live.contains("\x1b[9A"));
        assert!(live.contains("\r\x1b[2Krow-15 RUNNING"));
        assert_eq!(live.matches("\x1b[2K").count(), 1);
        assert!(!live.contains("row-00"));
        bytes.clear();

        // Finalization clears the live viewport and prints all 20 finalized rows once.
        lines[15] = "row-15 FINISHED".into();
        draw(&mut bytes, &mut previous, &lines, 80, 10, true).unwrap();
        let done = String::from_utf8(bytes).unwrap();
        assert!(done.contains("\x1b[9A\x1b[J"));
        assert!(done.contains("row-00 WAITING"));
        assert!(done.contains("row-02 FINISHED"));
        assert!(done.contains("row-15 FINISHED"));
        assert!(done.contains("row-19 WAITING"));
    }

    #[test]
    fn compact_live_panel_expands_cleanly_into_tall_final_tree_without_duplication() {
        let mut bytes = Vec::new();
        let mut previous = Vec::new();
        let compact: Vec<String> = (0..12).map(|i| format!("compact-{i:02}")).collect();
        let full: Vec<String> = (0..55).map(|i| format!("full-{i:02}")).collect();

        // Live 12-line compact panel fits cleanly in a 30-row terminal.
        draw(&mut bytes, &mut previous, &compact, 90, 30, false).unwrap();
        bytes.clear();

        // On completion, cursor climbs 12 rows, erases compact panel, and writes full 55-line tree once.
        draw(&mut bytes, &mut previous, &full, 90, 30, true).unwrap();
        let expanded = String::from_utf8(bytes).unwrap();
        assert!(expanded.starts_with("\r\x1b[12A\x1b[J"));
        assert!(expanded.contains("full-00"));
        assert!(expanded.contains("full-54"));
        assert_eq!(expanded.matches("full-00").count(), 1);
    }
}
