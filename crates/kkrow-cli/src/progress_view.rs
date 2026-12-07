//! Stable node -> Pod -> process dashboard, independent of terminal I/O.
use kkrow_core::progress::{ProgressEvent, Scope};
use std::collections::BTreeMap;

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
}

#[derive(Clone, Default)]
struct Node {
    input: Work,
    kernel: Work,
    storage: Work,
    processes: BTreeMap<String, Process>,
}

impl Node {
    fn summary_work(&self) -> Work {
        let mut work = Work::default();
        let done = self.storage.ended.is_some();
        for child in [&self.input, &self.kernel, &self.storage]
            .into_iter()
            .chain(self.processes.values().map(|p| &p.work))
        {
            if let Some(start) = child.started {
                work.started = Some(work.started.map_or(start, |s| s.min(start)));
            }
            work.issue |= child.issue;
        }
        if done {
            work.ended = self.storage.ended;
        }
        let failed = matches!(self.kernel.status.as_str(), "aborted" | "failed")
            || matches!(self.storage.status.as_str(), "aborted" | "failed");
        work.status = if done {
            if work.issue {
                "partial"
            } else {
                "complete"
            }
        } else if failed {
            "failed"
        } else if work.started.is_some() {
            "running"
        } else {
            "pending"
        }
        .into();
        work
    }

    fn compact_note(&self, stopped: bool) -> String {
        let total = self.processes.len();
        let done = self
            .processes
            .values()
            .filter(|p| p.work.ended.is_some())
            .count();
        if self.summary_work().status(stopped) == "running" {
            if self.storage.status == "running" {
                if total > 0 {
                    format!("  ({done}/{total} procs · saving)")
                } else {
                    "  (saving)".into()
                }
            } else if self.kernel.ended.is_none() {
                "  (kernel)".into()
            } else if total > 0 {
                format!("  ({done}/{total} procs)")
            } else {
                String::new()
            }
        } else if total > 0 {
            format!("  ({done}/{total} procs)")
        } else {
            String::new()
        }
    }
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

#[derive(Clone, Default)]
pub struct Dashboard {
    validation: Work,
    linking: Work,
    finalizing: Work,
    nodes: BTreeMap<String, Node>,
    pub finished: bool,
    pub verify_hashes: bool,
}

impl Dashboard {
    pub fn receive(&mut self, event: &ProgressEvent, now: f64) {
        if let Some(name) = &event.scope.node {
            let node = self.nodes.entry(name.clone()).or_default();
            if let Some(target) = &event.scope.target_id {
                let process = node.processes.entry(target.clone()).or_default();
                // Preserve identified runtime while later non-runtime events arrive.
                let mut scope = event.scope.clone();
                if scope.runtime.is_none() {
                    scope.runtime = process.scope.runtime.clone();
                    scope.runtime_version = process.scope.runtime_version.clone();
                }
                process.scope = scope;
                let terminal = (event.engine == "runtime" && event.stage.ends_with(" analysis"))
                    || matches!(
                        event.status.as_str(),
                        "aborted" | "unavailable" | "unsupported"
                    );
                process.work.update(event, now, terminal);
            } else {
                match event.engine.as_str() {
                    "input" => node.input.update(event, now, true),
                    "kernel" => node
                        .kernel
                        .update(event, now, event.stage == "kernel analysis"),
                    "storage" => node.storage.update(
                        event,
                        now,
                        event.stage == "write node results / correlate evidence",
                    ),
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

    fn header_lines(&self, now: f64, color: bool) -> Vec<String> {
        let mut pods = std::collections::BTreeSet::new();
        let mut process_count = 0;
        for (name, node) in &self.nodes {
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
                process_count += 1;
            }
        }
        vec![
            format!(
                "{}  ·  Kubernetes Memory Forensics",
                paint(color, "1;36", concat!("KKROW v", env!("CARGO_PKG_VERSION")))
            ),
            String::new(),
            format_row(
                color,
                self.finished,
                now,
                "",
                "Step 1/4: Validating inputs",
                &self.validation,
            ),
            format!(
                "    {} nodes · {} Pods · {} processes · SHA-256 {}",
                self.nodes.len(),
                pods.len(),
                process_count,
                if self.verify_hashes { "ON" } else { "OFF" }
            ),
            String::new(),
        ]
    }

    fn footer_lines(&self, now: f64, color: bool) -> Vec<String> {
        let step3 = if self.nodes.len() == 1 && self.analysis_work().ended.is_some() {
            "[-] Step 3/4: Linking nodes  NOT NEEDED (single node)".into()
        } else {
            format_row(
                color,
                self.finished,
                now,
                "",
                "Step 3/4: Linking nodes",
                &self.linking,
            )
        };
        vec![
            step3,
            format_row(
                color,
                self.finished,
                now,
                "",
                "Step 4/4: Finalizing results",
                &self.finalizing,
            ),
        ]
    }

    pub fn render(&self, now: f64, color: bool) -> Vec<String> {
        let mut lines = self.header_lines(now, color);
        lines.push(format_row(
            color,
            self.finished,
            now,
            "",
            "Step 2/4: Analyzing nodes",
            &self.analysis_work(),
        ));
        for (name, node) in &self.nodes {
            lines.push(format!(
                "    {}",
                paint(color, "1;36", &format!("Node {}", safe_label(name)))
            ));
            lines.push(format_row(
                color,
                self.finished,
                now,
                "      ",
                "Kernel",
                &node.kernel,
            ));
            let mut groups: BTreeMap<&str, Vec<&Process>> = BTreeMap::new();
            for process in node.processes.values() {
                groups
                    .entry(
                        process
                            .scope
                            .pod_uid
                            .as_deref()
                            .or(process.scope.pod.as_deref())
                            .unwrap_or("unassigned"),
                    )
                    .or_default()
                    .push(process);
            }
            for (uid, mut processes) in groups {
                processes.sort_by_key(|p| p.scope.pid);
                let pod = processes
                    .iter()
                    .filter_map(|p| p.scope.pod.as_deref())
                    .find(|name| *name != uid)
                    .unwrap_or(uid);
                lines.push(format!(
                    "      Pod {}  ({} processes)",
                    safe_label(pod),
                    processes.len()
                ));
                for process in processes {
                    let scope = &process.scope;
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
                    let label = format!(
                        "PID {} {} · {}{version}",
                        scope.pid.unwrap_or(0),
                        safe_label(scope.process.as_deref().unwrap_or("unknown")),
                        safe_label(family)
                    );
                    lines.push(format_row(
                        color,
                        self.finished,
                        now,
                        "        ",
                        &label,
                        &process.work,
                    ));
                }
            }
            lines.push(format_row(
                color,
                self.finished,
                now,
                "      ",
                "Save node results",
                &node.storage,
            ));
        }
        lines.push(String::new());
        lines.extend(self.footer_lines(now, color));
        lines
    }

    /// Compact one-row-per-node view used while running when the full tree is
    /// taller than the terminal, avoiding both rotating pages and scrollback corruption.
    pub fn render_compact(&self, now: f64, color: bool) -> Vec<String> {
        let mut lines = self.header_lines(now, color);
        lines.push(format_row(
            color,
            self.finished,
            now,
            "",
            "Step 2/4: Analyzing nodes",
            &self.analysis_work(),
        ));
        for (name, node) in &self.nodes {
            let work = node.summary_work();
            let node_label = paint(color, "1;36", &format!("Node {}", safe_label(name)));
            lines.push(format!(
                "{}{}",
                format_row(color, self.finished, now, "    ", &node_label, &work),
                node.compact_note(self.finished)
            ));
        }
        lines.push(String::new());
        lines.extend(self.footer_lines(now, color));
        lines
    }

    /// Minimal four-step fallback when even the one-row-per-node view exceeds terminal height.
    pub fn render_summary(&self, now: f64, color: bool) -> Vec<String> {
        let mut lines = self.header_lines(now, color);
        let total_nodes = self.nodes.len();
        let done_nodes = self
            .nodes
            .values()
            .filter(|n| n.storage.ended.is_some())
            .count();
        let total_procs: usize = self.nodes.values().map(|n| n.processes.len()).sum();
        let done_procs: usize = self
            .nodes
            .values()
            .flat_map(|n| n.processes.values())
            .filter(|p| p.work.ended.is_some())
            .count();
        let counts = if total_nodes > 0 {
            format!("  ({done_nodes}/{total_nodes} nodes · {done_procs}/{total_procs} procs)")
        } else {
            String::new()
        };
        lines.push(format!(
            "{}{counts}",
            format_row(
                color,
                self.finished,
                now,
                "",
                "Step 2/4: Analyzing nodes",
                &self.analysis_work(),
            )
        ));
        lines.extend(self.footer_lines(now, color));
        lines
    }

    /// Pick the most detailed non-paging layout that fits inside the live viewport,
    /// and always emit the full tree once analysis completes.
    pub fn render_for_viewport(
        &self,
        now: f64,
        color: bool,
        width: usize,
        height: usize,
        full: bool,
    ) -> Vec<String> {
        let full_lines = frame(&self.render(now, color), width);
        let max_live_rows = height.saturating_sub(2).max(6);
        if full || full_lines.len() <= max_live_rows {
            return full_lines;
        }
        let compact = frame(&self.render_compact(now, color), width);
        if compact.len() <= max_live_rows {
            return compact;
        }
        frame(&self.render_summary(now, color), width)
    }
}

/// Wrap lines to terminal width without splitting the tree into rotating pages.
pub fn frame(lines: &[String], width: usize) -> Vec<String> {
    lines
        .iter()
        .flat_map(|line| crate::terminal::wrap(line, width.saturating_sub(1).max(2)))
        .collect()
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
    #[test]
    fn same_pid_on_different_nodes_and_runtime_versions_stay_separate() {
        let mut d = Dashboard::default();
        for node in ["worker-a", "worker-b"] {
            d.receive(&event(1, node, Some("42:1"), "go analysis", "running"), 0.0);
        }
        d.receive(
            &event(1, "worker-a", Some("42:1"), "go analysis", "partial"),
            200.0,
        );
        let text = d.render(1000.0, false).join("\n");
        assert_eq!(text.matches("PID 42 app · Go go1.26.0").count(), 2);
        assert!(text.contains("PARTIAL  0.2s"));
        assert!(text.contains("RUNNING  1.0s"));
        assert!(text.contains("2 nodes · 2 Pods · 2 processes"));
    }
    #[test]
    fn completed_child_does_not_finish_kernel_and_aborted_is_not_success() {
        let mut d = Dashboard::default();
        d.receive(&event(1, "worker", None, "kernel analysis", "running"), 0.0);
        d.receive(&event(2, "worker", None, "network", "running"), 100.0);
        d.receive(&event(2, "worker", None, "network", "complete"), 200.0);
        assert!(d
            .render(300.0, false)
            .join("\n")
            .contains("Kernel  RUNNING"));
        d.receive(
            &event(1, "worker", None, "kernel analysis", "aborted"),
            400.0,
        );
        assert!(d.render(500.0, false).join("\n").contains("Kernel  FAILED"));
    }
    #[test]
    fn nested_storage_substages_keep_running_until_outer_storage_finishes() {
        let mut d = Dashboard::default();
        let make = |id: u64, stage: &str, status: &str| ProgressEvent {
            id,
            scope: Scope {
                node: Some("worker-a".into()),
                ..Default::default()
            },
            engine: "storage".into(),
            stage: stage.into(),
            status: status.into(),
            elapsed_ms: 100.0,
        };
        d.receive(
            &make(1, "write node results / correlate evidence", "running"),
            0.0,
        );
        d.receive(&make(2, "symmetric AEAD decryption", "running"), 100.0);
        d.receive(&make(2, "symmetric AEAD decryption", "complete"), 250.0);
        let mid = d.render(300.0, false).join("\n");
        assert!(mid.contains("Save node results  RUNNING"));
        d.receive(
            &make(1, "write node results / correlate evidence", "complete"),
            400.0,
        );
        d.finished = true;
        let done = d.render(500.0, false).join("\n");
        assert!(done.contains("Save node results  FINISHED"));
        assert!(done.contains("Step 2/4: Analyzing nodes  FINISHED"));
    }
    #[test]
    fn frame_wraps_every_line_without_paging_or_dropping_processes() {
        let lines: Vec<_> = (0..100)
            .map(|n| format!("PID {n} 한글 process · Go"))
            .collect();
        for width in [40, 80, 120] {
            let display = frame(&lines, width);
            assert_eq!(display.len(), 100);
            assert!(display
                .iter()
                .all(|s| crate::render::visible_width(s) < width));
            assert!(!display.join("\n").contains("View "));
        }
    }
    #[test]
    fn labels_cannot_inject_terminal_controls() {
        let text = safe_label("node\x1b[31m\nFAKE\u{202e}");
        assert!(!text.contains('\x1b'));
        assert!(!text.contains('\n'));
        assert!(text.contains("\\u001b"));
    }

    #[test]
    fn running_rows_stay_neutral_and_omit_transient_substage_details() {
        let mut d = Dashboard::default();
        let make =
            |id: u64, node: Option<&str>, engine: &str, stage: &str, status: &str| ProgressEvent {
                id,
                scope: Scope {
                    node: node.map(str::to_string),
                    ..Default::default()
                },
                engine: engine.into(),
                stage: stage.into(),
                status: status.into(),
                elapsed_ms: 100.0,
            };
        d.receive(
            &make(
                1,
                Some("cm-prod-node-a"),
                "input",
                "PodDump manifest: C:\\BoB\\Project\\KKudroK\\final\\dumps\\rs01_s3\\cm-prod-node-a\\pod\\manifest.json",
                "running",
            ),
            10.0,
        );
        d.receive(
            &event(2, "cm-prod-node-a", None, "kernel analysis", "running"),
            20.0,
        );
        d.receive(
            &event(
                3,
                "cm-prod-node-a",
                None,
                "processes / FDs / threads / memory maps",
                "running",
            ),
            30.0,
        );
        d.receive(
            &event(4, "cm-prod-node-a", Some("42:1"), "go analysis", "running"),
            40.0,
        );
        d.receive(
            &event(
                5,
                "cm-prod-node-a",
                Some("42:1"),
                "functions / disassembly / pseudocode",
                "running",
            ),
            50.0,
        );
        d.receive(
            &make(
                6,
                Some("cm-prod-node-a"),
                "storage",
                "write node results / correlate evidence",
                "running",
            ),
            60.0,
        );
        d.receive(
            &make(
                7,
                Some("cm-prod-node-a"),
                "storage",
                "symmetric AEAD decryption",
                "running",
            ),
            70.0,
        );
        d.receive(
            &make(
                8,
                None,
                "cluster",
                "4-tier cross-node correlation / finalization",
                "running",
            ),
            80.0,
        );
        d.receive(
            &make(9, None, "finalize", "save case / timing records", "running"),
            90.0,
        );

        let running_lines = d.render(1000.0, true);
        let running_text = running_lines.join("\n");
        for forbidden in [
            "PodDump manifest:",
            "processes / FDs",
            "functions / disassembly",
            "symmetric AEAD",
            "4-tier cross-node",
            "save case / timing",
        ] {
            assert!(
                !running_text.contains(forbidden),
                "unexpected transient detail {forbidden:?} in:\n{running_text}"
            );
        }
        for line in &running_lines {
            if line.contains("RUNNING") {
                assert!(
                    !line.contains("\x1b[36m"),
                    "running row should not switch to cyan: {line:?}"
                );
                assert!(
                    line.contains("[*]"),
                    "running row should keep neutral marker: {line:?}"
                );
            }
        }
        let framed_running = frame(&running_lines, 80);
        assert_eq!(framed_running.len(), running_lines.len());
        assert!(framed_running
            .iter()
            .all(|line| crate::render::visible_width(line) < 80));

        d.receive(
            &make(1, Some("cm-prod-node-a"), "input", "done", "complete"),
            200.0,
        );
        d.receive(
            &event(2, "cm-prod-node-a", None, "kernel analysis", "complete"),
            300.0,
        );
        d.receive(
            &event(4, "cm-prod-node-a", Some("42:1"), "go analysis", "complete"),
            400.0,
        );
        d.receive(
            &make(
                6,
                Some("cm-prod-node-a"),
                "storage",
                "write node results / correlate evidence",
                "complete",
            ),
            500.0,
        );
        d.receive(
            &make(
                8,
                None,
                "cluster",
                "4-tier cross-node correlation / finalization",
                "complete",
            ),
            600.0,
        );
        d.receive(
            &make(
                9,
                None,
                "finalize",
                "save case / timing records",
                "complete",
            ),
            700.0,
        );
        d.finished = true;

        let done_lines = d.render(1000.0, true);
        assert_eq!(done_lines.len(), running_lines.len());
        assert!(done_lines.join("\n").contains("\x1b[32mFINISHED\x1b[0m"));
    }

    #[test]
    fn viewport_uses_compact_live_view_when_tall_and_expands_full_tree_on_finish() {
        let mut d = Dashboard::default();
        for n in 0..4 {
            let node = format!("cm-prod-node-{n}");
            d.receive(&event(1, &node, None, "kernel analysis", "complete"), 100.0);
            for p in 0..8 {
                let tid = format!("{}:{}", 1000 + p, n);
                d.receive(
                    &event(
                        (n * 10 + p + 2) as u64,
                        &node,
                        Some(&tid),
                        "go analysis",
                        if p < 4 { "complete" } else { "running" },
                    ),
                    200.0,
                );
            }
        }
        // Full tree is > 40 lines; in a 30-row terminal live view collapses to compact
        // node-per-row (12 lines) with Step 1-4 and all 4 nodes visible at once.
        let full_count = d.render(500.0, false).len();
        assert!(full_count > 40);
        let live = d.render_for_viewport(500.0, true, 90, 30, false);
        assert!(live.len() <= 28);
        let live_plain = crate::render::strip_ansi(&live.join("\n"));
        assert!(live_plain.contains("Step 1/4: Validating inputs"));
        assert!(live_plain.contains("Step 2/4: Analyzing nodes"));
        assert!(live_plain.contains("Node cm-prod-node-0"));
        assert!(live_plain.contains("Node cm-prod-node-3"));
        assert!(live_plain.contains("(4/8 procs)"));
        assert!(live_plain.contains("Step 3/4: Linking nodes"));
        assert!(live_plain.contains("Step 4/4: Finalizing results"));
        assert!(!live_plain.contains("View "));

        // Tiny 10-row terminal falls back to the 8-line 4-step summary.
        let tiny = d.render_for_viewport(500.0, false, 90, 10, false);
        assert!(tiny.len() <= 8);
        assert!(tiny.join("\n").contains("0/4 nodes · 16/32 procs"));

        // On completion, full=true always emits the complete tree regardless of height.
        let final_tree = d.render_for_viewport(500.0, false, 90, 30, true);
        assert_eq!(final_tree.len(), full_count);
    }
}
