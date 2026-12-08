//! Live full-tree progress dashboard (alternate screen, zero TUI chrome) and complete timing records.
use crate::progress_view::{frame, Dashboard};
use anyhow::Result;
use crossterm::event::{
    self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEventKind, KeyModifiers,
    MouseEventKind,
};
use crossterm::execute;
use crossterm::terminal::{disable_raw_mode, enable_raw_mode};
use kkrow_core::progress::{ProgressEvent, Reporter};
use serde::Serialize;
use std::io::{IsTerminal, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, Once};
use std::time::{Duration, Instant};

static ALT_SCREEN_ACTIVE: AtomicBool = AtomicBool::new(false);
static RAW_MODE_ACTIVE: AtomicBool = AtomicBool::new(false);
static MOUSE_CAPTURE_ACTIVE: AtomicBool = AtomicBool::new(false);
static PANIC_HOOK_ONCE: Once = Once::new();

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

fn install_panic_restore_hook() {
    PANIC_HOOK_ONCE.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            restore_terminal_emergency();
            prev(info);
        }));
    });
}

fn restore_terminal_emergency() {
    if MOUSE_CAPTURE_ACTIVE.swap(false, Ordering::SeqCst) {
        let mut stderr = std::io::stderr();
        let _ = execute!(stderr, DisableMouseCapture);
    }
    if RAW_MODE_ACTIVE.swap(false, Ordering::SeqCst) {
        let _ = disable_raw_mode();
    }
    if ALT_SCREEN_ACTIVE.swap(false, Ordering::SeqCst) {
        let mut stderr = std::io::stderr();
        let _ = stderr.write_all(b"\x1b[?2026l\x1b[?25h\x1b[?1049l");
        let _ = stderr.flush();
    }
}

struct LiveScreenGuard {
    interactive: bool,
    active: bool,
}

impl LiveScreenGuard {
    fn enter(want_interactive: bool) -> std::io::Result<Self> {
        install_panic_restore_hook();
        {
            let stderr = std::io::stderr();
            let mut out = stderr.lock();
            out.write_all(b"\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H")?;
            out.flush()?;
        }
        ALT_SCREEN_ACTIVE.store(true, Ordering::SeqCst);

        let mut interactive = false;
        if want_interactive && enable_raw_mode().is_ok() {
            RAW_MODE_ACTIVE.store(true, Ordering::SeqCst);
            interactive = true;
            let mut stderr = std::io::stderr();
            if execute!(stderr, EnableMouseCapture).is_ok() {
                MOUSE_CAPTURE_ACTIVE.store(true, Ordering::SeqCst);
            }
        }
        Ok(Self {
            interactive,
            active: true,
        })
    }

    fn leave(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        if self.interactive {
            if MOUSE_CAPTURE_ACTIVE.swap(false, Ordering::SeqCst) {
                let mut stderr = std::io::stderr();
                let _ = execute!(stderr, DisableMouseCapture);
            }
            // Drain pending wheel/key bytes so stray escape codes cannot spill into the shell prompt.
            while event::poll(Duration::ZERO).unwrap_or(false) {
                let _ = event::read();
            }
            if RAW_MODE_ACTIVE.swap(false, Ordering::SeqCst) {
                let _ = disable_raw_mode();
            }
        }
        if ALT_SCREEN_ACTIVE.swap(false, Ordering::SeqCst) {
            let stderr = std::io::stderr();
            let mut out = stderr.lock();
            let _ = out.write_all(b"\x1b[?2026l\x1b[?25h\x1b[?1049l");
            let _ = out.flush();
        }
    }
}

impl Drop for LiveScreenGuard {
    fn drop(&mut self) {
        self.leave();
    }
}

fn geometry() -> (usize, usize) {
    let live = terminal_size::terminal_size_of(std::io::stderr())
        .map(|(w, h)| (usize::from(w.0), usize::from(h.0)))
        .or_else(|| {
            crossterm::terminal::size()
                .ok()
                .map(|(w, h)| (usize::from(w), usize::from(h)))
        })
        .unwrap_or((120, 30));
    let width = match crate::terminal::explicit_width() {
        Some(explicit) => explicit.min(live.0).max(4),
        None => live.0.max(4),
    };
    (width, live.1.max(1))
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ViewportState {
    scroll: usize,
    last_size: (usize, usize),
    last_frame: Vec<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ScrollBounds {
    view_rows: usize,
    max_scroll: usize,
}

/// Paint only the pure unfolded tree into the alternate screen using explicit row
/// positioning (`\x1b[row;1H\x1b[2K`) wrapped in DEC synchronized updates.
/// No scrollbar, no footer chrome, no node folding, and no relative cursor-up (`\x1b[nA`),
/// so zooming/resizing or scrolling can never duplicate Step 1/Step 2.
fn write_alt_frame(
    out: &mut impl Write,
    state: &mut ViewportState,
    raw_lines: &[String],
    width: usize,
    height: usize,
) -> std::io::Result<ScrollBounds> {
    let width = width.max(4);
    let height = height.max(1);
    let wrapped = frame(raw_lines, width);
    let max_scroll = wrapped.len().saturating_sub(height);
    let scroll = state.scroll.min(max_scroll);
    state.scroll = scroll;
    let end = (scroll + height).min(wrapped.len());
    let visible = &wrapped[scroll..end];

    let resized = state.last_size != (width, height);
    let shrank = state.last_frame.len() > visible.len();
    let full_clear = resized || shrank;

    if !full_clear && state.last_frame.as_slice() == visible {
        return Ok(ScrollBounds {
            view_rows: height,
            max_scroll,
        });
    }

    let mut buf = Vec::with_capacity(visible.len() * 96 + 64);
    write!(buf, "\x1b[?2026h")?;
    if full_clear {
        write!(buf, "\x1b[2J\x1b[H")?;
    }

    for r in 0..height {
        let row_1 = r + 1;
        let line = visible.get(r).map(String::as_str).unwrap_or("");
        let prev = state.last_frame.get(r).map(String::as_str).unwrap_or("");
        if full_clear || prev != line {
            write!(buf, "\x1b[{row_1};1H\x1b[2K{line}")?;
        }
    }

    write!(buf, "\x1b[?2026l")?;
    out.write_all(&buf)?;
    out.flush()?;

    state.last_size = (width, height);
    state.last_frame = visible.to_vec();

    Ok(ScrollBounds {
        view_rows: height,
        max_scroll,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InputAction {
    None,
    Redraw,
    Interrupt,
}

fn handle_input_event(ev: Event, scroll: &mut usize, bounds: ScrollBounds) -> InputAction {
    let page = bounds.view_rows.saturating_sub(1).max(1);
    match ev {
        Event::Key(key) if key.kind != KeyEventKind::Release => {
            if key.modifiers.contains(KeyModifiers::CONTROL)
                && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C'))
            {
                return InputAction::Interrupt;
            }
            let prev = *scroll;
            match key.code {
                KeyCode::Up | KeyCode::Char('k') => *scroll = scroll.saturating_sub(1),
                KeyCode::Down | KeyCode::Char('j') => {
                    *scroll = scroll.saturating_add(1).min(bounds.max_scroll);
                }
                KeyCode::PageUp | KeyCode::Char('b') => *scroll = scroll.saturating_sub(page),
                KeyCode::PageDown | KeyCode::Char(' ') | KeyCode::Char('f') => {
                    *scroll = scroll.saturating_add(page).min(bounds.max_scroll);
                }
                KeyCode::Home | KeyCode::Char('g') => *scroll = 0,
                KeyCode::End | KeyCode::Char('G') => *scroll = bounds.max_scroll,
                _ => return InputAction::None,
            }
            if *scroll != prev {
                InputAction::Redraw
            } else {
                InputAction::None
            }
        }
        Event::Mouse(mouse) => {
            let prev = *scroll;
            match mouse.kind {
                MouseEventKind::ScrollUp => *scroll = scroll.saturating_sub(3),
                MouseEventKind::ScrollDown => {
                    *scroll = scroll.saturating_add(3).min(bounds.max_scroll);
                }
                _ => return InputAction::None,
            }
            if *scroll != prev {
                InputAction::Redraw
            } else {
                InputAction::None
            }
        }
        Event::Resize(_, _) => InputAction::Redraw,
        _ => InputAction::None,
    }
}

fn write_final_tree(dashboard: &Dashboard, started: Instant, color: bool) {
    let (width, _) = geometry();
    let lines = frame(
        &dashboard.render(started.elapsed().as_secs_f64() * 1000.0, color),
        width,
    );
    let stderr = std::io::stderr();
    let mut out = stderr.lock();
    for line in lines {
        if writeln!(out, "{line}").is_err() {
            break;
        }
    }
    let _ = out.flush();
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
            let want_interactive = std::io::stdin().is_terminal();
            let thread = std::thread::spawn(move || {
                let Ok(mut guard) = LiveScreenGuard::enter(want_interactive) else {
                    return;
                };
                let mut state = ViewportState::default();
                let mut bounds = ScrollBounds::default();
                let tick = Duration::from_millis(200);
                let mut last_draw = Instant::now()
                    .checked_sub(tick)
                    .unwrap_or_else(Instant::now);
                let mut dirty = true;

                loop {
                    if !matches!(rx.try_recv(), Err(mpsc::TryRecvError::Empty)) {
                        break;
                    }
                    let (width, height) = geometry();
                    if state.last_size != (width, height) {
                        dirty = true;
                    }
                    if dirty || last_draw.elapsed() >= tick {
                        let model = view.lock().unwrap_or_else(|e| e.into_inner()).clone();
                        let raw_lines =
                            model.render(started.elapsed().as_secs_f64() * 1000.0, color);
                        let stderr = std::io::stderr();
                        match write_alt_frame(
                            &mut stderr.lock(),
                            &mut state,
                            &raw_lines,
                            width,
                            height,
                        ) {
                            Ok(next_bounds) => bounds = next_bounds,
                            Err(_) => break,
                        }
                        last_draw = Instant::now();
                        dirty = false;
                    }

                    let wait = tick
                        .saturating_sub(last_draw.elapsed())
                        .min(Duration::from_millis(40));

                    if guard.interactive {
                        if event::poll(wait).unwrap_or(false) {
                            while event::poll(Duration::ZERO).unwrap_or(false) {
                                let Ok(ev) = event::read() else {
                                    break;
                                };
                                match handle_input_event(ev, &mut state.scroll, bounds) {
                                    InputAction::None => {}
                                    InputAction::Redraw => dirty = true,
                                    InputAction::Interrupt => {
                                        guard.leave();
                                        let _ =
                                            writeln!(std::io::stderr(), "Analysis interrupted.");
                                        std::process::exit(130);
                                    }
                                }
                            }
                        }
                    } else if !matches!(rx.recv_timeout(wait), Err(mpsc::RecvTimeoutError::Timeout))
                    {
                        break;
                    }
                }

                guard.leave();
                let model = view.lock().unwrap_or_else(|e| e.into_inner()).clone();
                write_final_tree(&model, started, color);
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
            write_final_tree(&model, self.started, self.color);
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
    use crossterm::event::{KeyEvent, KeyEventState, MouseEvent};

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
    fn alt_frame_renders_pure_tree_without_tui_scrollbar_footer_or_cursor_up() {
        let mut bytes = Vec::new();
        let mut state = ViewportState::default();
        let lines: Vec<String> = (0..30).map(|i| format!("row-{i:02} RUNNING")).collect();

        let bounds = write_alt_frame(&mut bytes, &mut state, &lines, 80, 12).unwrap();
        let first = String::from_utf8(bytes.clone()).unwrap();
        assert!(first.contains("\x1b[?2026h"));
        assert!(first.contains("\x1b[2J\x1b[H"));
        assert!(!first.contains("\x1b[12A"));
        assert!(first.contains("row-00 RUNNING"));
        assert!(first.contains("row-11 RUNNING"));
        assert!(!first.contains("row-12 RUNNING"));
        assert!(!first.contains("┃"));
        assert!(!first.contains("│"));
        assert!(!first.contains("Lines "));
        assert!(!first.contains("Mouse wheel"));
        assert_eq!(bounds.view_rows, 12);
        assert_eq!(bounds.max_scroll, 18);

        // Identical redraw emits zero bytes.
        bytes.clear();
        write_alt_frame(&mut bytes, &mut state, &lines, 80, 12).unwrap();
        assert!(bytes.is_empty());

        // Scroll to bottom reveals final rows cleanly across all 12 rows.
        state.scroll = bounds.max_scroll;
        write_alt_frame(&mut bytes, &mut state, &lines, 80, 12).unwrap();
        let bottom = String::from_utf8(bytes).unwrap();
        assert!(bottom.contains("row-18 RUNNING"));
        assert!(bottom.contains("row-29 RUNNING"));
        assert!(!bottom.contains("┃"));
        assert!(!bottom.contains("Lines "));
    }

    #[test]
    fn alt_frame_resize_zoom_in_and_out_never_duplicates_step1() {
        let mut state = ViewportState::default();
        let mut lines = vec![
            "KKROW v1.0.1  ·  Kubernetes Memory Forensics".into(),
            String::new(),
            "[+] Step 1/4: Validating inputs  FINISHED  0.5s".into(),
            "    4 nodes · 8 Pods · 30 processes · SHA-256 OFF".into(),
        ];
        for i in 0..45 {
            lines.push(format!(
                "        [+] PID {} worker · Go go1.26.8  FINISHED",
                2000 + i
            ));
        }

        for &(w, h) in &[(100, 30), (60, 14), (40, 10), (120, 60), (50, 12)] {
            let mut bytes = Vec::new();
            let bounds = write_alt_frame(&mut bytes, &mut state, &lines, w, h).unwrap();
            let text = String::from_utf8(bytes).unwrap();
            assert!(text.contains("\x1b[2J\x1b[H"));
            let plain = crate::render::strip_ansi(&text);
            assert_eq!(
                plain.matches("Step 1/4: Validating inputs").count(),
                1,
                "Step 1 must appear once at {w}x{h}"
            );
            assert!(!plain.contains("┃") && !plain.contains("│") && !plain.contains("Lines "));
            if h >= 60 {
                assert_eq!(bounds.max_scroll, 0);
            } else {
                assert!(bounds.max_scroll > 0);
            }
        }
    }

    #[test]
    fn scroll_actions_handle_wheel_keys_and_ctrl_c() {
        let bounds = ScrollBounds {
            view_rows: 10,
            max_scroll: 30,
        };
        let mut scroll = 0usize;

        let wheel_down = Event::Mouse(MouseEvent {
            kind: MouseEventKind::ScrollDown,
            column: 10,
            row: 5,
            modifiers: KeyModifiers::NONE,
        });
        assert_eq!(
            handle_input_event(wheel_down, &mut scroll, bounds),
            InputAction::Redraw
        );
        assert_eq!(scroll, 3);

        let pgdn = Event::Key(KeyEvent {
            code: KeyCode::PageDown,
            modifiers: KeyModifiers::NONE,
            kind: KeyEventKind::Press,
            state: KeyEventState::NONE,
        });
        assert_eq!(
            handle_input_event(pgdn, &mut scroll, bounds),
            InputAction::Redraw
        );
        assert_eq!(scroll, 12);

        // Key release events on Windows must not double-scroll.
        let pgdn_release = Event::Key(KeyEvent {
            code: KeyCode::PageDown,
            modifiers: KeyModifiers::NONE,
            kind: KeyEventKind::Release,
            state: KeyEventState::NONE,
        });
        assert_eq!(
            handle_input_event(pgdn_release, &mut scroll, bounds),
            InputAction::None
        );
        assert_eq!(scroll, 12);

        let end = Event::Key(KeyEvent {
            code: KeyCode::End,
            modifiers: KeyModifiers::NONE,
            kind: KeyEventKind::Press,
            state: KeyEventState::NONE,
        });
        assert_eq!(
            handle_input_event(end, &mut scroll, bounds),
            InputAction::Redraw
        );
        assert_eq!(scroll, 30);

        let ctrl_c = Event::Key(KeyEvent {
            code: KeyCode::Char('c'),
            modifiers: KeyModifiers::CONTROL,
            kind: KeyEventKind::Press,
            state: KeyEventState::NONE,
        });
        assert_eq!(
            handle_input_event(ctrl_c, &mut scroll, bounds),
            InputAction::Interrupt
        );
    }
}
