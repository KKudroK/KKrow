//! Normal-terminal streaming progress output and complete timing records.
//!
//! Completed stages append once to normal terminal scrollback; while work is active
//! on an interactive terminal, only the single bottom status line updates in-place via
//! `\r\x1b[2K`. Never enters alternate screen, raw mode, mouse capture, or multi-line
//! cursor-up (`\x1b[nA`), so native scroll and terminal zoom work identically across
//! Windows, Linux, and macOS without duplicating previous steps.
use crate::progress_view::Dashboard;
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

fn live_width() -> usize {
    let term_w = terminal_size::terminal_size_of(std::io::stderr())
        .or_else(terminal_size::terminal_size)
        .map(|(w, _)| usize::from(w.0))
        .unwrap_or(120);
    match crate::terminal::explicit_width() {
        Some(explicit) => explicit.min(term_w).max(4),
        None => term_w.max(4),
    }
}

#[derive(Default)]
struct StreamState {
    status_visible: bool,
    last_status: String,
}

fn write_stream_step(
    out: &mut impl Write,
    state: &mut StreamState,
    new_lines: &[String],
    status_line: Option<&str>,
    live: bool,
) -> std::io::Result<()> {
    let mut buf = Vec::new();

    if !new_lines.is_empty() {
        if state.status_visible {
            write!(buf, "\r\x1b[2K")?;
            state.status_visible = false;
            state.last_status.clear();
        }
        for line in new_lines {
            writeln!(buf, "{line}")?;
        }
    }

    if live {
        match status_line {
            Some(status) => {
                if !state.status_visible || state.last_status != status {
                    write!(buf, "\r\x1b[2K{status}")?;
                    state.status_visible = true;
                    state.last_status.clear();
                    state.last_status.push_str(status);
                }
            }
            None => {
                if state.status_visible {
                    write!(buf, "\r\x1b[2K")?;
                    state.status_visible = false;
                    state.last_status.clear();
                }
            }
        }
    }

    if !buf.is_empty() {
        out.write_all(&buf)?;
        out.flush()?;
    }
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
                let mut state = StreamState::default();
                let tick = Duration::from_millis(200);
                loop {
                    let now = started.elapsed().as_secs_f64() * 1000.0;
                    let width = live_width();
                    let (new_lines, status_line) = {
                        let mut model = view.lock().unwrap_or_else(|e| e.into_inner());
                        let lines = model.drain_completed_lines(now, color);
                        let status = model.live_status_line(now, width);
                        (lines, status)
                    };
                    if write_stream_step(
                        &mut stderr.lock(),
                        &mut state,
                        &new_lines,
                        status_line.as_deref(),
                        true,
                    )
                    .is_err()
                    {
                        break;
                    }
                    let ended =
                        !matches!(rx.recv_timeout(tick), Err(mpsc::RecvTimeoutError::Timeout));
                    if ended {
                        let now = started.elapsed().as_secs_f64() * 1000.0;
                        let final_lines = {
                            let mut model = view.lock().unwrap_or_else(|e| e.into_inner());
                            model.finished = true;
                            model.drain_completed_lines(now, color)
                        };
                        let _ = write_stream_step(
                            &mut stderr.lock(),
                            &mut state,
                            &final_lines,
                            None,
                            true,
                        );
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
            let lines = self
                .dashboard
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .drain_completed_lines(self.started.elapsed().as_secs_f64() * 1000.0, self.color);
            let stderr = std::io::stderr();
            let mut out = stderr.lock();
            for line in lines {
                if writeln!(out, "{line}").is_err() {
                    break;
                }
            }
            let _ = out.flush();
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
    fn stream_updates_single_bottom_line_and_never_uses_altscreen_or_cursor_up() {
        let mut bytes = Vec::new();
        let mut state = StreamState::default();

        write_stream_step(
            &mut bytes,
            &mut state,
            &["[+] Step 1/4: Validating inputs  FINISHED  0.5s".into()],
            Some("[*] Step 2/4 · 0/4 nodes · 0/30 procs · 1.0s"),
            true,
        )
        .unwrap();

        // Identical status tick writes nothing.
        let len_before = bytes.len();
        write_stream_step(
            &mut bytes,
            &mut state,
            &[],
            Some("[*] Step 2/4 · 0/4 nodes · 0/30 procs · 1.0s"),
            true,
        )
        .unwrap();
        assert_eq!(bytes.len(), len_before);

        // New completed line clears the 1-line status bar, prints permanently, then redraws status.
        write_stream_step(
            &mut bytes,
            &mut state,
            &["    [+] node-a · Kernel  FINISHED  13.7s".into()],
            Some("[*] Step 2/4 · 0/4 nodes · 1/30 procs · 13.7s"),
            true,
        )
        .unwrap();

        // Completion clears the 1-line status bar cleanly.
        write_stream_step(
            &mut bytes,
            &mut state,
            &["[+] Step 4/4: Finalizing results  FINISHED  2.0s".into()],
            None,
            true,
        )
        .unwrap();

        let text = String::from_utf8(bytes).unwrap();
        assert!(!text.contains("?1049"));
        assert!(!text.contains("?25l"));
        assert!(!text.contains("?1000"));
        assert!(!text.contains("A\x1b"));
        assert_eq!(text.matches("Step 1/4: Validating inputs").count(), 1);
        assert!(text.contains("node-a · Kernel  FINISHED  13.7s\n"));
        assert!(text.ends_with("Step 4/4: Finalizing results  FINISHED  2.0s\n"));
        assert!(!state.status_visible);
    }

    #[test]
    fn non_live_stream_writes_only_plain_permanent_lines() {
        let mut bytes = Vec::new();
        let mut state = StreamState::default();
        write_stream_step(
            &mut bytes,
            &mut state,
            &["[+] Step 1/4: Validating inputs  FINISHED  0.5s".into()],
            Some("[*] Step 2/4 · 0/1 nodes · 1.0s"),
            false,
        )
        .unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert_eq!(text, "[+] Step 1/4: Validating inputs  FINISHED  0.5s\n");
        assert!(!text.contains("\x1b[2K"));
        assert!(!text.contains('\r'));
    }
}
