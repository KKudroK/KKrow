//! Live alternate-screen full-tree progress dashboard and complete timing records.
use crate::progress_view::{frame, Dashboard};
use anyhow::Result;
use crossterm::event::{
    self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEventKind, KeyModifiers,
    MouseButton, MouseEventKind,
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
    last_footer: Option<String>,
    last_thumb: Option<(usize, usize)>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ScrollGeometry {
    body_rows: usize,
    max_scroll: usize,
    scrollbar_col: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AltLayout {
    visible: Vec<String>,
    body_rows: usize,
    scroll: usize,
    max_scroll: usize,
    thumb: Option<(usize, usize)>,
    footer: Option<String>,
    scrollbar_col: Option<usize>,
}

fn compute_layout(
    raw_lines: &[String],
    width: usize,
    height: usize,
    requested_scroll: usize,
    color: bool,
) -> AltLayout {
    let width = width.max(4);
    let height = height.max(1);
    let initial = frame(raw_lines, width);

    if initial.len() <= height {
        return AltLayout {
            visible: initial,
            body_rows: height,
            scroll: 0,
            max_scroll: 0,
            thumb: None,
            footer: None,
            scrollbar_col: None,
        };
    }

    let show_footer = height >= 3;
    let body_rows = if show_footer { height - 1 } else { height };
    let show_scrollbar = show_footer && width >= 12 && body_rows >= 2;
    let lines = if show_scrollbar {
        frame(raw_lines, width.saturating_sub(2))
    } else {
        initial
    };

    let total = lines.len();
    let max_scroll = total.saturating_sub(body_rows);
    let scroll = requested_scroll.min(max_scroll);
    let end = (scroll + body_rows).min(total);
    let visible = lines[scroll..end].to_vec();

    let thumb = if show_scrollbar {
        let thumb_len = ((body_rows * body_rows) / total.max(1)).clamp(1, body_rows);
        let max_top = body_rows.saturating_sub(thumb_len);
        let thumb_top = (scroll * max_top + max_scroll / 2)
            .checked_div(max_scroll)
            .unwrap_or(0);
        Some((thumb_top, thumb_len))
    } else {
        None
    };

    let footer = if show_footer {
        let first = scroll + 1;
        let raw_footer = if width >= 58 {
            format!("  Lines {first}-{end}/{total} · Mouse wheel / Up·Down / PgUp·PgDn")
        } else if width >= 26 {
            format!("  Lines {first}-{end}/{total} · ↑/↓")
        } else {
            format!("  {first}-{end}/{total}")
        };
        let fitted = frame(&[raw_footer], width)
            .into_iter()
            .next()
            .unwrap_or_default();
        Some(if color {
            format!("\x1b[90m{fitted}\x1b[0m")
        } else {
            fitted
        })
    } else {
        None
    };

    AltLayout {
        visible,
        body_rows,
        scroll,
        max_scroll,
        thumb,
        footer,
        scrollbar_col: show_scrollbar.then_some(width),
    }
}

/// Paint the full unfolded tree into the alternate screen using explicit row
/// positioning (`\x1b[row;1H\x1b[2K`) wrapped in DEC synchronized updates.
/// Because alternate screen has no scrollback buffer and never uses relative
/// cursor-up (`\x1b[nA`), resizing/zooming or scrolling cannot duplicate lines.
fn write_alt_frame(
    out: &mut impl Write,
    state: &mut ViewportState,
    raw_lines: &[String],
    width: usize,
    height: usize,
    color: bool,
) -> std::io::Result<ScrollGeometry> {
    let width = width.max(4);
    let height = height.max(1);
    let layout = compute_layout(raw_lines, width, height, state.scroll, color);
    state.scroll = layout.scroll;

    let resized = state.last_size != (width, height);
    let mode_changed = state.last_footer.is_some() != layout.footer.is_some()
        || state.last_thumb.is_some() != layout.thumb.is_some()
        || state.last_frame.len() > layout.visible.len();
    let full_clear = resized || mode_changed;

    if !full_clear
        && state.last_frame == layout.visible
        && state.last_footer == layout.footer
        && state.last_thumb == layout.thumb
    {
        return Ok(ScrollGeometry {
            body_rows: layout.body_rows,
            max_scroll: layout.max_scroll,
            scrollbar_col: layout.scrollbar_col,
        });
    }

    let thumb_changed = full_clear || state.last_thumb != layout.thumb;
    let mut buf = Vec::with_capacity(layout.visible.len() * 96 + 128);
    write!(buf, "\x1b[?2026h")?;
    if full_clear {
        write!(buf, "\x1b[2J\x1b[H")?;
    }

    for r in 0..layout.body_rows {
        let row_1 = r + 1;
        let line = layout.visible.get(r).map(String::as_str).unwrap_or("");
        let prev = state.last_frame.get(r).map(String::as_str).unwrap_or("");
        if full_clear || prev != line || thumb_changed {
            write!(buf, "\x1b[{row_1};1H\x1b[2K{line}")?;
            if let (Some((thumb_top, thumb_len)), Some(col)) = (layout.thumb, layout.scrollbar_col)
            {
                let in_thumb = r >= thumb_top && r < thumb_top + thumb_len;
                let glyph = match (in_thumb, color) {
                    (true, true) => "\x1b[36m┃\x1b[0m",
                    (true, false) => "┃",
                    (false, true) => "\x1b[90m│\x1b[0m",
                    (false, false) => "│",
                };
                write!(buf, "\x1b[{row_1};{col}H{glyph}")?;
            }
        }
    }

    if let Some(ref footer) = layout.footer {
        if full_clear || state.last_footer.as_deref() != Some(footer.as_str()) {
            write!(buf, "\x1b[{height};1H\x1b[2K{footer}")?;
        }
    } else if full_clear && layout.body_rows < height {
        for r in layout.body_rows..height {
            write!(buf, "\x1b[{};1H\x1b[2K", r + 1)?;
        }
    }

    write!(buf, "\x1b[?2026l")?;
    out.write_all(&buf)?;
    out.flush()?;

    state.last_size = (width, height);
    state.last_frame = layout.visible;
    state.last_footer = layout.footer;
    state.last_thumb = layout.thumb;

    Ok(ScrollGeometry {
        body_rows: layout.body_rows,
        max_scroll: layout.max_scroll,
        scrollbar_col: layout.scrollbar_col,
    })
}

fn scroll_for_track_row(row: usize, geom: ScrollGeometry) -> usize {
    if geom.max_scroll == 0 || geom.body_rows <= 1 {
        return 0;
    }
    let clamped_row = row.min(geom.body_rows - 1);
    (clamped_row * geom.max_scroll + (geom.body_rows - 1) / 2) / (geom.body_rows - 1)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InputAction {
    None,
    Redraw,
    Interrupt,
}

fn handle_input_event(ev: Event, scroll: &mut usize, geom: ScrollGeometry) -> InputAction {
    let page = geom.body_rows.saturating_sub(1).max(1);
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
                    *scroll = scroll.saturating_add(1).min(geom.max_scroll);
                }
                KeyCode::PageUp | KeyCode::Char('b') => *scroll = scroll.saturating_sub(page),
                KeyCode::PageDown | KeyCode::Char(' ') | KeyCode::Char('f') => {
                    *scroll = scroll.saturating_add(page).min(geom.max_scroll);
                }
                KeyCode::Home | KeyCode::Char('g') => *scroll = 0,
                KeyCode::End | KeyCode::Char('G') => *scroll = geom.max_scroll,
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
                    *scroll = scroll.saturating_add(3).min(geom.max_scroll);
                }
                MouseEventKind::Down(MouseButton::Left)
                | MouseEventKind::Drag(MouseButton::Left) => {
                    if let Some(sb_col) = geom.scrollbar_col {
                        let col_1 = usize::from(mouse.column) + 1;
                        let row = usize::from(mouse.row);
                        if col_1 + 1 >= sb_col && row < geom.body_rows {
                            *scroll = scroll_for_track_row(row, geom);
                        }
                    }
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
                let mut geom = ScrollGeometry::default();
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
                            color,
                        ) {
                            Ok(next_geom) => geom = next_geom,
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
                                match handle_input_event(ev, &mut state.scroll, geom) {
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
    fn alt_frame_renders_full_tree_with_scroll_and_scrollbar_without_cursor_up() {
        let mut bytes = Vec::new();
        let mut state = ViewportState::default();
        let lines: Vec<String> = (0..30).map(|i| format!("row-{i:02} RUNNING")).collect();

        let geom = write_alt_frame(&mut bytes, &mut state, &lines, 80, 12, false).unwrap();
        let first = String::from_utf8(bytes.clone()).unwrap();
        assert!(first.contains("\x1b[?2026h"));
        assert!(first.contains("\x1b[2J\x1b[H"));
        assert!(!first.contains("A\x1b") && !first.contains("\x1b[12A"));
        assert!(first.contains("row-00 RUNNING"));
        assert!(first.contains("row-10 RUNNING"));
        assert!(!first.contains("row-29 RUNNING"));
        assert!(first.contains("Lines 1-11/30"));
        assert!(first.contains("┃"));
        assert_eq!(geom.body_rows, 11);
        assert_eq!(geom.max_scroll, 19);
        assert_eq!(geom.scrollbar_col, Some(80));

        // Identical redraw emits zero bytes.
        bytes.clear();
        write_alt_frame(&mut bytes, &mut state, &lines, 80, 12, false).unwrap();
        assert!(bytes.is_empty());

        // Scroll to bottom reveals final rows cleanly.
        state.scroll = geom.max_scroll;
        write_alt_frame(&mut bytes, &mut state, &lines, 80, 12, false).unwrap();
        let bottom = String::from_utf8(bytes).unwrap();
        assert!(bottom.contains("row-29 RUNNING"));
        assert!(bottom.contains("Lines 20-30/30"));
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
            let geom = write_alt_frame(&mut bytes, &mut state, &lines, w, h, true).unwrap();
            let text = String::from_utf8(bytes).unwrap();
            assert!(text.contains("\x1b[2J\x1b[H"));
            let plain = crate::render::strip_ansi(&text);
            assert_eq!(
                plain.matches("Step 1/4: Validating inputs").count(),
                1,
                "Step 1 must appear once at {w}x{h}"
            );
            if h >= 60 {
                assert_eq!(geom.max_scroll, 0);
                assert_eq!(geom.scrollbar_col, None);
                assert!(!plain.contains("Lines "));
            } else {
                assert!(geom.max_scroll > 0);
                assert_eq!(geom.scrollbar_col, Some(w));
            }
        }
    }

    #[test]
    fn alt_frame_tiny_terminal_stays_within_bounds() {
        let mut bytes = Vec::new();
        let mut state = ViewportState::default();
        let lines: Vec<String> = (0..10).map(|i| format!("line-{i}")).collect();
        let geom = write_alt_frame(&mut bytes, &mut state, &lines, 18, 2, false).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert_eq!(geom.body_rows, 2);
        assert_eq!(geom.scrollbar_col, None);
        assert!(!text.contains("\x1b[3;1H"));
    }

    #[test]
    fn scroll_actions_clamp_and_map_scrollbar_drag() {
        let geom = ScrollGeometry {
            body_rows: 10,
            max_scroll: 30,
            scrollbar_col: Some(80),
        };
        let mut scroll = 0usize;

        let wheel_down = Event::Mouse(MouseEvent {
            kind: MouseEventKind::ScrollDown,
            column: 10,
            row: 5,
            modifiers: KeyModifiers::NONE,
        });
        assert_eq!(
            handle_input_event(wheel_down, &mut scroll, geom),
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
            handle_input_event(pgdn, &mut scroll, geom),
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
            handle_input_event(pgdn_release, &mut scroll, geom),
            InputAction::None
        );
        assert_eq!(scroll, 12);

        // Drag bottom of right scrollbar jumps to bottom.
        let drag_bottom = Event::Mouse(MouseEvent {
            kind: MouseEventKind::Drag(MouseButton::Left),
            column: 79,
            row: 9,
            modifiers: KeyModifiers::NONE,
        });
        assert_eq!(
            handle_input_event(drag_bottom, &mut scroll, geom),
            InputAction::Redraw
        );
        assert_eq!(scroll, 30);

        // Ctrl+C interrupts cleanly.
        let ctrl_c = Event::Key(KeyEvent {
            code: KeyCode::Char('c'),
            modifiers: KeyModifiers::CONTROL,
            kind: KeyEventKind::Press,
            state: KeyEventState::NONE,
        });
        assert_eq!(
            handle_input_event(ctrl_c, &mut scroll, geom),
            InputAction::Interrupt
        );
    }
}
