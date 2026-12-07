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

/// Cursor stays immediately below the panel. No alternate screen or hidden cursor
/// is left behind when the process is interrupted.
fn draw(
    out: &mut impl Write,
    previous: &mut Vec<String>,
    lines: &[String],
    width: usize,
    height: usize,
) -> std::io::Result<()> {
    if previous == lines {
        return Ok(());
    }
    let mut buffer = Vec::new();
    let old_rows: usize = previous
        .iter()
        .map(|s| {
            crate::render::visible_width(s)
                .max(1)
                .div_ceil(width.max(1))
        })
        .sum();
    let old_rows = old_rows.min(height.saturating_sub(1));
    write!(buffer, "\r")?;
    if old_rows > 0 {
        write!(buffer, "\x1b[{old_rows}A")?;
    }
    for i in 0..old_rows.max(lines.len()) {
        if previous.get(i) == lines.get(i) && i < lines.len() {
            write!(buffer, "\r\n")?;
        } else {
            write!(
                buffer,
                "\r\x1b[2K{}\r\n",
                lines.get(i).map(String::as_str).unwrap_or("")
            )?;
        }
    }
    if old_rows > lines.len() {
        write!(buffer, "\x1b[{}A", old_rows - lines.len())?;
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
                    let lines = frame(
                        &model.render(seconds * 1000.0, color),
                        width,
                        height,
                        seconds,
                        ended,
                    );
                    if draw(&mut stderr.lock(), &mut previous, &lines, width, height).is_err() {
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
            let (width, height) = geometry();
            let lines = frame(
                &model.render(self.started.elapsed().as_secs_f64() * 1000.0, self.color),
                width,
                height,
                0.0,
                true,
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
        )
        .unwrap();
        draw(
            &mut bytes,
            &mut previous,
            &["Kernel FINISHED".into()],
            80,
            24,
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
        )
        .unwrap();
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(!text.contains("\x1b[2KNode a"));
        assert_eq!(text.matches("\x1b[2K").count(), 1);
        bytes.clear();
        let same = previous.clone();
        draw(&mut bytes, &mut previous, &same, 80, 24).unwrap();
        assert!(bytes.is_empty());
    }
}
