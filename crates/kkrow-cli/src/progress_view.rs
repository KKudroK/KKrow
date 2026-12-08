//! Append-only streaming progress model + single-line live status bar, independent of terminal I/O.
use kkrow_core::progress::{ProgressEvent, Scope};
use std::collections::{BTreeMap, BTreeSet};
use unicode_width::UnicodeWidthChar;

pub fn safe_label(value: &str) -> String {
    value
        .chars()
        .map(|ch| {
            if ch.is_control() || matches!(ch, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
                format!("\\u{:04x}", ch as u32)
            } else {
                ch.to_string()
            }
        })
        .collect()
}

/// Truncate a plain (no-ANSI) single status line strictly to `max_cols` display
/// columns so `\r\x1b[2K` always clears it as one physical terminal row.
pub fn truncate_single_line(text: &str, max_cols: usize) -> String {
    let limit = max_cols.max(2);
    let mut used = 0usize;
    let mut out = String::new();
    let mut truncated = false;
    for ch in text.chars() {
        let w = ch.width().unwrap_or(0);
        if used + w > limit {
            truncated = true;
            break;
        }
        out.push(ch);
        used += w;
    }
    if truncated && limit >= 4 {
        while used + 3 > limit {
            if let Some(last) = out.pop() {
                used = used.saturating_sub(last.width().unwrap_or(0));
            } else {
                break;
            }
        }
        out.push_str("...");
    }
    out
}

#[derive(Clone, Default)]
struct Work {
    status: String,
    started: Option<f64>,
    ended: Option<f64>,
    issue: bool,
}

impl Work {
    fn update(&mut self, event: &ProgressEvent, now: f64, terminal: bool) {
        if event.status == "pending" {
            return;
        }
        if event.status == "running" {
            self.started.get_or_insert(now);
            self.ended = None;
            self.status = "running".into();
        } else {
            self.issue |= !matches!(event.status.as_str(), "complete" | "available");
            if terminal || event.status == "aborted" {
                self.status = if self.issue && event.status == "complete" {
                    "partial".into()
                } else {
                    event.status.clone()
                };
                self.ended = Some(now);
            }
        }
    }

    fn elapsed(&self, now: f64) -> f64 {
        self.started
            .map(|s| (self.ended.unwrap_or(now) - s).max(0.0) / 1000.0)
            .unwrap_or(0.0)
    }

    fn status(&self, stopped: bool) -> &str {
        if stopped && self.status == "running" {
            "aborted"
        } else if self.status.is_empty() {
            "pending"
        } else {
            &self.status
        }
    }
}

#[derive(Clone, Default)]
struct Process {
    scope: Scope,
    work: Work,
    emitted: bool,
}

#[derive(Clone, Default)]
struct Node {
    input: Work,
    kernel: Work,
    kernel_emitted: bool,
    storage: Work,
    storage_emitted: bool,
    processes: BTreeMap<String, Process>,
}

#[derive(Clone)]
enum CompletedItem {
    Kernel {
        node: String,
        work: Work,
    },
    Process {
        node: String,
        scope: Scope,
        work: Work,
    },
    Storage {
        node: String,
        work: Work,
    },
}

fn paint(color: bool, code: &str, text: &str) -> String {
    if color && !code.is_empty() {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.into()
    }
}

fn format_row(
    color: bool,
    finished: bool,
    now: f64,
    indent: &str,
    label: &str,
    work: &Work,
) -> String {
    let status = work.status(finished);
    let (symbol, label_status, code) = match status {
        "complete" | "available" => ("[+]", "FINISHED", "32"),
        "running" => ("[*]", "RUNNING", ""),
        "partial" => ("[!]", "PARTIAL", "33"),
        "unsupported" => ("[-]", "UNSUPPORTED", "33"),
        "unavailable" => ("[!]", "UNAVAILABLE", "33"),
        "aborted" | "failed" => ("[!]", "FAILED", "31"),
        _ => ("[ ]", "WAITING", "90"),
    };
    let duration = if work.started.is_some() {
        format!("  {:.1}s", work.elapsed(now))
    } else {
        String::new()
    };
    format!(
        "{indent}{} {label}  {}{duration}",
        paint(color, code, symbol),
        paint(color, code, label_status)
    )
}

fn format_process_label(color: bool, node: &str, scope: &Scope) -> String {
    let pod_raw = match (scope.pod.as_deref(), scope.pod_uid.as_deref()) {
        (Some(name), Some(uid)) if name != uid => name,
        (Some(name), _) => name,
        (None, Some(uid)) => uid,
        (None, None) => "unassigned",
    };
    let family = match scope.runtime.as_deref() {
        Some("native") => "Native (C/C++)",
        Some("rust") => "Rust",
        Some("go") => "Go",
        Some(other) => other,
        None => "detecting",
    };
    let version = scope
        .runtime_version
        .as_deref()
        .map(|v| format!(" {}", safe_label(v)))
        .unwrap_or_default();
    format!(
        "{} · {} · PID {} {} · {}{version}",
        paint(color, "36", &safe_label(node)),
        safe_label(pod_raw),
        scope.pid.unwrap_or(0),
        safe_label(scope.process.as_deref().unwrap_or("unknown")),
        safe_label(family),
    )
}

#[derive(Clone, Default)]
pub struct Dashboard {
    validation: Work,
    linking: Work,
    finalizing: Work,
    nodes: BTreeMap<String, Node>,
    completed_queue: Vec<CompletedItem>,
    banner_emitted: bool,
    step1_emitted: bool,
    step2_header_emitted: bool,
    step2_done_emitted: bool,
    step3_emitted: bool,
    step4_emitted: bool,
    pub finished: bool,
    pub verify_hashes: bool,
}

impl Dashboard {
    pub fn receive(&mut self, event: &ProgressEvent, now: f64) {
        if let Some(name) = &event.scope.node {
            let node = self.nodes.entry(name.clone()).or_default();
            if let Some(target) = &event.scope.target_id {
                let process = node.processes.entry(target.clone()).or_default();
                // Preserve identified runtime and human-readable pod name across later events.
                let mut scope = event.scope.clone();
                if scope.runtime.is_none() {
                    scope.runtime = process.scope.runtime.clone();
                    scope.runtime_version = process.scope.runtime_version.clone();
                }
                if scope.pod.is_none()
                    || (scope.pod == scope.pod_uid && process.scope.pod != process.scope.pod_uid)
                {
                    if let Some(prev_pod) = &process.scope.pod {
                        scope.pod = Some(prev_pod.clone());
                    }
                }
                process.scope = scope;
                let terminal = (event.engine == "runtime" && event.stage.ends_with(" analysis"))
                    || matches!(
                        event.status.as_str(),
                        "aborted" | "unavailable" | "unsupported"
                    );
                process.work.update(event, now, terminal);
                if process.work.ended.is_some() && !process.emitted {
                    process.emitted = true;
                    self.completed_queue.push(CompletedItem::Process {
                        node: name.clone(),
                        scope: process.scope.clone(),
                        work: process.work.clone(),
                    });
                }
            } else {
                match event.engine.as_str() {
                    "input" => node.input.update(event, now, true),
                    "kernel" => {
                        node.kernel
                            .update(event, now, event.stage == "kernel analysis");
                        if node.kernel.ended.is_some() && !node.kernel_emitted {
                            node.kernel_emitted = true;
                            self.completed_queue.push(CompletedItem::Kernel {
                                node: name.clone(),
                                work: node.kernel.clone(),
                            });
                        }
                    }
                    "storage" => {
                        node.storage.update(
                            event,
                            now,
                            event.stage == "write node results / correlate evidence",
                        );
                        if node.storage.ended.is_some() && !node.storage_emitted {
                            node.storage_emitted = true;
                            self.completed_queue.push(CompletedItem::Storage {
                                node: name.clone(),
                                work: node.storage.clone(),
                            });
                        }
                    }
                    _ => {}
                }
            }
        } else if event.engine == "input"
            && event.stage == "validate inputs / node and boot identity"
        {
            self.validation.update(event, now, true);
        } else if event.engine == "cluster" {
            self.linking.update(event, now, true);
        } else if event.engine == "finalize" {
            self.finalizing.update(event, now, true);
        }
    }

    fn analysis_work(&self) -> Work {
        let mut work = Work::default();
        let all_done =
            !self.nodes.is_empty() && self.nodes.values().all(|n| n.storage.ended.is_some());
        for node in self.nodes.values() {
            for child in [&node.input, &node.kernel, &node.storage]
                .into_iter()
                .chain(node.processes.values().map(|p| &p.work))
            {
                if let Some(start) = child.started {
                    work.started = Some(work.started.map_or(start, |s| s.min(start)));
                }
                work.issue |= child.issue;
            }
            if all_done {
                if let Some(end) = node.storage.ended {
                    work.ended = Some(work.ended.map_or(end, |e| e.max(end)));
                }
            }
        }
        work.status = if all_done {
            if work.issue {
                "partial"
            } else {
                "complete"
            }
        } else if work.started.is_some() {
            "running"
        } else {
            "pending"
        }
        .into();
        work
    }

    fn counts(&self) -> (usize, usize, usize, usize, usize) {
        let mut pods = BTreeSet::new();
        let mut total_procs = 0usize;
        let mut done_procs = 0usize;
        let mut done_nodes = 0usize;
        for (name, node) in &self.nodes {
            if node.storage.ended.is_some() {
                done_nodes += 1;
            }
            for process in node.processes.values() {
                pods.insert((
                    name,
                    process
                        .scope
                        .pod_uid
                        .as_deref()
                        .or(process.scope.pod.as_deref())
                        .unwrap_or("unknown"),
                ));
                total_procs += 1;
                if process.work.ended.is_some() {
                    done_procs += 1;
                }
            }
        }
        (
            self.nodes.len(),
            done_nodes,
            pods.len(),
            total_procs,
            done_procs,
        )
    }

    /// Drain newly completed permanent lines to append to the normal terminal.
    /// Every line is emitted at most once, so scrolling or resizing can never duplicate it.
    pub fn drain_completed_lines(&mut self, now: f64, color: bool) -> Vec<String> {
        let mut out = Vec::new();

        if !self.banner_emitted {
            self.banner_emitted = true;
            out.push(format!(
                "{}  ·  Kubernetes Memory Forensics",
                paint(color, "1;36", concat!("KKROW v", env!("CARGO_PKG_VERSION")))
            ));
            out.push(String::new());
        }

        if !self.step1_emitted && (self.validation.ended.is_some() || self.finished) {
            self.step1_emitted = true;
            let (node_count, _, pod_count, proc_count, _) = self.counts();
            out.push(format_row(
                color,
                self.finished,
                now,
                "",
                "Step 1/4: Validating inputs",
                &self.validation,
            ));
            out.push(format!(
                "    {node_count} nodes · {pod_count} Pods · {proc_count} processes · SHA-256 {}",
                if self.verify_hashes { "ON" } else { "OFF" }
            ));
            out.push(String::new());
        }

        if !self.step1_emitted {
            return out;
        }

        // Flush any interrupted items when analysis ends abnormally mid-Step 2.
        if self.finished {
            for (name, node) in &mut self.nodes {
                if node.kernel.started.is_some() && !node.kernel_emitted {
                    node.kernel_emitted = true;
                    self.completed_queue.push(CompletedItem::Kernel {
                        node: name.clone(),
                        work: node.kernel.clone(),
                    });
                }
                for process in node.processes.values_mut() {
                    if process.work.started.is_some() && !process.emitted {
                        process.emitted = true;
                        self.completed_queue.push(CompletedItem::Process {
                            node: name.clone(),
                            scope: process.scope.clone(),
                            work: process.work.clone(),
                        });
                    }
                }
                if node.storage.started.is_some() && !node.storage_emitted {
                    node.storage_emitted = true;
                    self.completed_queue.push(CompletedItem::Storage {
                        node: name.clone(),
                        work: node.storage.clone(),
                    });
                }
            }
        }

        let analysis = self.analysis_work();
        let step2_active = analysis.started.is_some() || !self.completed_queue.is_empty();
        if !self.step2_header_emitted && step2_active {
            self.step2_header_emitted = true;
            out.push("Step 2/4: Analyzing nodes".into());
        }

        for item in self.completed_queue.drain(..) {
            match item {
                CompletedItem::Kernel { node, work } => {
                    let label = format!("{} · Kernel", paint(color, "36", &safe_label(&node)));
                    out.push(format_row(color, self.finished, now, "    ", &label, &work));
                }
                CompletedItem::Process { node, scope, work } => {
                    let label = format_process_label(color, &node, &scope);
                    out.push(format_row(color, self.finished, now, "    ", &label, &work));
                }
                CompletedItem::Storage { node, work } => {
                    let label = format!(
                        "{} · Save node results",
                        paint(color, "36", &safe_label(&node))
                    );
                    out.push(format_row(color, self.finished, now, "    ", &label, &work));
                }
            }
        }

        let all_nodes_done = analysis.ended.is_some();
        if self.step2_header_emitted
            && !self.step2_done_emitted
            && (all_nodes_done || self.finished)
        {
            self.step2_done_emitted = true;
            out.push(format_row(
                color,
                self.finished,
                now,
                "",
                "Step 2/4: Analyzing nodes",
                &analysis,
            ));
            out.push(String::new());
            if self.nodes.len() == 1 && all_nodes_done && !self.step3_emitted {
                self.step3_emitted = true;
                out.push("[-] Step 3/4: Linking nodes  NOT NEEDED (single node)".into());
            }
        }

        if !self.step3_emitted
            && (self.linking.ended.is_some() || (self.finished && self.linking.started.is_some()))
        {
            self.step3_emitted = true;
            out.push(format_row(
                color,
                self.finished,
                now,
                "",
                "Step 3/4: Linking nodes",
                &self.linking,
            ));
        }

        if !self.step4_emitted
            && (self.finalizing.ended.is_some()
                || (self.finished && self.finalizing.started.is_some()))
        {
            self.step4_emitted = true;
            out.push(format_row(
                color,
                self.finished,
                now,
                "",
                "Step 4/4: Finalizing results",
                &self.finalizing,
            ));
        }

        out
    }

    /// Single-line bottom status ticker shown only on live terminals while work is active.
    /// Always truncated strictly below `width` so it never wraps onto a second row.
    pub fn live_status_line(&self, now: f64, width: usize) -> Option<String> {
        if self.finished {
            return None;
        }
        let max_cols = width.saturating_sub(1).max(2);
        let raw = if self.finalizing.started.is_some() && self.finalizing.ended.is_none() {
            format!(
                "[*] Step 4/4: Finalizing results · {:.1}s",
                self.finalizing.elapsed(now)
            )
        } else if self.linking.started.is_some() && self.linking.ended.is_none() {
            format!(
                "[*] Step 3/4: Linking nodes · {:.1}s",
                self.linking.elapsed(now)
            )
        } else if self.validation.ended.is_none() {
            if self.validation.started.is_some() {
                format!(
                    "[*] Step 1/4: Validating inputs · {:.1}s",
                    self.validation.elapsed(now)
                )
            } else {
                "[*] Step 1/4: Validating inputs".into()
            }
        } else {
            let analysis = self.analysis_work();
            if analysis.ended.is_some() {
                return None;
            }
            let (total_nodes, done_nodes, _, total_procs, done_procs) = self.counts();
            let elapsed = analysis.elapsed(now);
            if total_procs > 0 {
                format!(
                    "[*] Step 2/4 · {done_nodes}/{total_nodes} nodes · {done_procs}/{total_procs} procs · {elapsed:.1}s"
                )
            } else if total_nodes > 0 {
                format!("[*] Step 2/4 · {done_nodes}/{total_nodes} nodes · {elapsed:.1}s")
            } else {
                format!("[*] Step 2/4: Analyzing nodes · {elapsed:.1}s")
            }
        };
        Some(truncate_single_line(&raw, max_cols))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn event(
        id: u64,
        node: &str,
        target: Option<&str>,
        stage: &str,
        status: &str,
    ) -> ProgressEvent {
        ProgressEvent {
            id,
            scope: Scope {
                node: Some(node.into()),
                target_id: target.map(str::to_string),
                pid: target.map(|_| 42),
                pod: target.map(|_| "web".into()),
                pod_uid: target.map(|_| "uid".into()),
                process: target.map(|_| "app".into()),
                runtime: target.map(|_| "go".into()),
                runtime_version: target.map(|_| "go1.26.0".into()),
            },
            engine: if target.is_some() {
                "runtime"
            } else {
                "kernel"
            }
            .into(),
            stage: stage.into(),
            status: status.into(),
            elapsed_ms: 100.0,
        }
    }

    fn stage_event(
        id: u64,
        node: Option<&str>,
        engine: &str,
        stage: &str,
        status: &str,
    ) -> ProgressEvent {
        ProgressEvent {
            id,
            scope: Scope {
                node: node.map(str::to_string),
                ..Default::default()
            },
            engine: engine.into(),
            stage: stage.into(),
            status: status.into(),
            elapsed_ms: 100.0,
        }
    }

    #[test]
    fn streams_each_node_pod_process_once_without_collapsing_or_duplicating() {
        let mut d = Dashboard::default();
        d.receive(
            &stage_event(
                1,
                None,
                "input",
                "validate inputs / node and boot identity",
                "running",
            ),
            0.0,
        );
        d.receive(
            &stage_event(
                1,
                None,
                "input",
                "validate inputs / node and boot identity",
                "complete",
            ),
            500.0,
        );
        for node in ["worker-a", "worker-b"] {
            d.receive(&event(2, node, None, "kernel analysis", "running"), 500.0);
            d.receive(
                &event(3, node, Some("42:1"), "go analysis", "running"),
                600.0,
            );
        }
        let first = d.drain_completed_lines(700.0, false).join("\n");
        assert_eq!(first.matches("Step 1/4: Validating inputs").count(), 1);
        assert!(first.contains("2 nodes · 2 Pods · 2 processes · SHA-256 OFF"));
        assert!(first.contains("Step 2/4: Analyzing nodes"));

        let status = d.live_status_line(1000.0, 80).unwrap();
        assert!(status.contains("0/2 nodes · 0/2 procs"));
        assert!(crate::render::visible_width(&status) < 80);

        d.receive(
            &event(2, "worker-a", None, "kernel analysis", "complete"),
            1000.0,
        );
        d.receive(
            &event(3, "worker-a", Some("42:1"), "go analysis", "partial"),
            1200.0,
        );
        d.receive(
            &stage_event(
                4,
                Some("worker-a"),
                "storage",
                "write node results / correlate evidence",
                "running",
            ),
            1200.0,
        );
        d.receive(
            &stage_event(
                4,
                Some("worker-a"),
                "storage",
                "write node results / correlate evidence",
                "complete",
            ),
            1500.0,
        );
        let mid = d.drain_completed_lines(1500.0, false).join("\n");
        assert!(mid.contains("worker-a · Kernel  FINISHED"));
        assert!(mid.contains("worker-a · web · PID 42 app · Go go1.26.0  PARTIAL"));
        assert!(mid.contains("worker-a · Save node results  FINISHED"));
        // Step 1 must never be emitted again.
        assert!(!mid.contains("Step 1/4"));

        // Draining again with no new completions emits nothing.
        assert!(d.drain_completed_lines(1600.0, false).is_empty());

        d.receive(
            &event(2, "worker-b", None, "kernel analysis", "complete"),
            1600.0,
        );
        d.receive(
            &event(3, "worker-b", Some("42:1"), "go analysis", "complete"),
            1800.0,
        );
        d.receive(
            &stage_event(
                5,
                Some("worker-b"),
                "storage",
                "write node results / correlate evidence",
                "running",
            ),
            1800.0,
        );
        d.receive(
            &stage_event(
                5,
                Some("worker-b"),
                "storage",
                "write node results / correlate evidence",
                "complete",
            ),
            2000.0,
        );
        d.receive(&stage_event(6, None, "cluster", "link", "running"), 2000.0);
        d.receive(&stage_event(6, None, "cluster", "link", "complete"), 2300.0);
        d.receive(&stage_event(7, None, "finalize", "save", "running"), 2300.0);
        d.receive(
            &stage_event(7, None, "finalize", "save", "complete"),
            2600.0,
        );
        d.finished = true;
        let tail = d.drain_completed_lines(2600.0, false).join("\n");
        assert!(tail.contains("worker-b · web · PID 42 app · Go go1.26.0  FINISHED"));
        assert!(tail.contains("[!] Step 2/4: Analyzing nodes  PARTIAL"));
        assert!(tail.contains("[+] Step 3/4: Linking nodes  FINISHED"));
        assert!(tail.contains("[+] Step 4/4: Finalizing results  FINISHED"));
        assert!(d.live_status_line(2600.0, 80).is_none());
    }

    #[test]
    fn completed_child_does_not_finish_kernel_and_nested_storage_stays_running() {
        let mut d = Dashboard::default();
        d.receive(
            &stage_event(
                1,
                None,
                "input",
                "validate inputs / node and boot identity",
                "complete",
            ),
            100.0,
        );
        d.receive(
            &event(2, "worker", None, "kernel analysis", "running"),
            100.0,
        );
        d.receive(&event(3, "worker", None, "network", "running"), 150.0);
        d.receive(&event(3, "worker", None, "network", "complete"), 200.0);
        let emitted = d.drain_completed_lines(250.0, false).join("\n");
        assert!(!emitted.contains("Kernel  FINISHED"));
        d.receive(
            &event(2, "worker", None, "kernel analysis", "aborted"),
            300.0,
        );
        let failed = d.drain_completed_lines(350.0, false).join("\n");
        assert!(failed.contains("worker · Kernel  FAILED"));

        d.receive(
            &stage_event(
                4,
                Some("worker"),
                "storage",
                "write node results / correlate evidence",
                "running",
            ),
            400.0,
        );
        d.receive(
            &stage_event(
                5,
                Some("worker"),
                "storage",
                "symmetric AEAD decryption",
                "complete",
            ),
            450.0,
        );
        assert!(d.drain_completed_lines(460.0, false).is_empty());
        d.receive(
            &stage_event(
                4,
                Some("worker"),
                "storage",
                "write node results / correlate evidence",
                "complete",
            ),
            500.0,
        );
        let done = d.drain_completed_lines(500.0, false).join("\n");
        assert!(done.contains("worker · Save node results  FINISHED"));
        assert!(done.contains("[-] Step 3/4: Linking nodes  NOT NEEDED (single node)"));
    }

    #[test]
    fn live_status_line_never_exceeds_terminal_width_and_stays_neutral() {
        let mut d = Dashboard::default();
        d.receive(
            &stage_event(
                1,
                None,
                "input",
                "validate inputs / node and boot identity",
                "complete",
            ),
            100.0,
        );
        d.receive(
            &event(2, "node-a", Some("1:1"), "go analysis", "running"),
            200.0,
        );
        for width in [12, 24, 40, 80, 120] {
            let line = d.live_status_line(5000.0, width).unwrap();
            assert!(
                crate::render::visible_width(&line) < width,
                "status line too wide for {width}: {line:?}"
            );
            assert!(!line.contains('\x1b'));
            assert!(!line.contains('\n'));
        }
    }

    #[test]
    fn labels_cannot_inject_terminal_controls() {
        let text = safe_label("node\x1b[31m\nFAKE\u{202e}");
        assert!(!text.contains('\x1b'));
        assert!(!text.contains('\n'));
        assert!(text.contains("\\u001b"));
    }
}
