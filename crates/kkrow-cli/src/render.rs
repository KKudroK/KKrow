//! Terminal-safe English text renderers and uniform MCP-friendly JSON envelopes for `kkrow`.
//!
//! All text rendered to stdout is sanitized via `terminal::display_safe` so raw unmasked
//! strings, environment variables, arguments, and recovered bytes never inject terminal escapes.

use crate::terminal;
use kkrow_storage::{
    ActivityView, BytesReadView, CallFlowView, CapabilitiesCatalog, CaptureNodeView,
    CarvedArtifactView, ClusterWriteSummary, CodeAnomalyView, CodeEdgeView, CodeUnitDetailView,
    CodeUnitView, ConntrackView, ContentBlobMetaView, CoverageView, DataBufferView, DiagnosticView,
    DriftFileView, ElfFileMappingView, ElfNoteView, ElfThreadView, EntityDetailView,
    FileExtentView, FileView, FindHitView, GoroutineView, HostAccessView, IndicatorView, InputView,
    KernelFieldReadView, KernelLogView, KernelStructureDetailView, KernelStructureView,
    KernelTypeLayoutView, MemoryExtentView, MemoryGapView, MemoryRegionView, NamespaceView,
    NeighborView, OpenFileView, Page, PeerRelationView, PipeView, PodCounts, PodDossierView,
    PodNamespaceView, PodView, ProcessCandidateView, ProcessView, ReplicaDifferenceView,
    ResourceBindingView, RunSummaryView, RuntimeLinkView, RuntimeObjectView, RuntimeRootView,
    SaveFileResult, SecretSightingView, SecretView, SessionView, SingleNodeWriteSummary,
    SocketFilterView, SocketView, ThreadView, TimelineEntryView, VmaView,
};
use serde::Serialize;
use serde_json::{json, Value};
use std::io::IsTerminal;
use std::net::{IpAddr, SocketAddr};
#[cfg(test)]
use unicode_width::UnicodeWidthChar;

#[derive(Clone, Copy)]
pub struct Colorizer {
    enabled: bool,
}

impl Colorizer {
    pub fn from_mode(mode: &str) -> Self {
        let enabled = match mode {
            "always" => true,
            "never" => false,
            _ => std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none(),
        };
        Self { enabled }
    }

    pub fn enabled(self) -> bool {
        self.enabled
    }

    pub fn bold(self, s: &str) -> String {
        if self.enabled {
            format!("\x1b[1m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    pub fn dim(self, s: &str) -> String {
        if self.enabled {
            format!("\x1b[2m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    pub fn cyan(self, s: &str) -> String {
        if self.enabled {
            format!("\x1b[36m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    pub fn green(self, s: &str) -> String {
        if self.enabled {
            format!("\x1b[32m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    pub fn yellow(self, s: &str) -> String {
        if self.enabled {
            format!("\x1b[33m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    pub fn red(self, s: &str) -> String {
        if self.enabled {
            format!("\x1b[31m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }
}

#[cfg(test)]
pub fn strip_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            if let Some(next) = chars.next() {
                if next == '[' {
                    for c in chars.by_ref() {
                        if c.is_ascii_alphabetic() {
                            break;
                        }
                    }
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
pub fn visible_width(input: &str) -> usize {
    strip_ansi(input)
        .chars()
        .map(|c| c.width().unwrap_or(0))
        .sum()
}

fn endpoint_scope(value: &str) -> Option<&'static str> {
    let value = value.trim();
    let value = value
        .split_once(':')
        .filter(|(protocol, _)| matches!(*protocol, "tcp" | "udp" | "sctp"))
        .map_or(value, |(_, endpoint)| endpoint);
    let address = value
        .parse::<IpAddr>()
        .or_else(|_| value.parse::<SocketAddr>().map(|endpoint| endpoint.ip()))
        .ok()?;
    kkrow_storage::ioc::classify_ip_scope(&address.to_string())
}

fn endpoint_fields(schema: &str) -> &[&str] {
    match schema {
        "sockets/v1" => &["src_ip", "dst_ip"],
        "conntrack/v1" => &["orig_src_ip", "orig_dst_ip", "reply_src_ip", "reply_dst_ip"],
        "sessions/v1" => &["local_endpoint", "remote_endpoint"],
        "activities/v1" => &["object_id", "object_label"],
        _ => &[],
    }
}

fn add_endpoint_scopes(schema: &str, items: &mut Value) {
    let fields = endpoint_fields(schema);
    if fields.is_empty() {
        return;
    }
    for row in items.as_array_mut().into_iter().flatten() {
        if schema == "activities/v1" && row["object_kind"].as_str() != Some("endpoint") {
            continue;
        }
        let scopes = fields
            .iter()
            .filter_map(|&key| {
                let scope = endpoint_scope(row[key].as_str()?)?;
                Some((key.to_owned(), json!(scope)))
            })
            .collect::<serde_json::Map<String, Value>>();
        if !scopes.is_empty() {
            row["endpoint_scopes"] = Value::Object(scopes);
        }
    }
}

pub fn emit_list_json<T: Serialize>(
    schema: &str,
    page: &Page<T>,
    filters: Value,
) -> anyhow::Result<()> {
    emit_list_json_with_metadata(schema, page, filters, None)
}

pub fn emit_list_json_with_metadata<T: Serialize>(
    schema: &str,
    page: &Page<T>,
    filters: Value,
    metadata: Option<(&str, Value)>,
) -> anyhow::Result<()> {
    if metadata.is_none() && crate::agent_json::enabled() {
        if endpoint_fields(schema).is_empty() {
            println!("{}", serde_json::to_string(&page.items)?);
        } else {
            let mut items = serde_json::to_value(&page.items)?;
            add_endpoint_scopes(schema, &mut items);
            println!("{}", serde_json::to_string(&items)?);
        }
        return Ok(());
    }
    let mut envelope = list_json(schema, page, filters);
    add_endpoint_scopes(schema, &mut envelope["items"]);
    if let Some((key, value)) = metadata {
        envelope[key] = value;
    }
    println!("{}", serde_json::to_string_pretty(&envelope)?);
    Ok(())
}

fn list_json<T: Serialize>(schema: &str, page: &Page<T>, filters: Value) -> Value {
    json!({
        "schema": schema,
        "items": page.items,
        "total": page.total,
        "offset": page.offset,
        "limit": page.limit,
        "has_more": page.has_more,
        "filters": filters,
    })
}

pub fn emit_pod_list_json(
    page: &Page<PodView>,
    counts: &PodCounts,
    filters: Value,
) -> anyhow::Result<()> {
    let mut envelope = list_json("pods/v1", page, filters);
    envelope["pod_counts"] = serde_json::to_value(counts)?;
    println!("{}", serde_json::to_string_pretty(&envelope)?);
    Ok(())
}

pub fn emit_item_json<T: Serialize>(schema: &str, item: &T) -> anyhow::Result<()> {
    if crate::agent_json::enabled() {
        println!("{}", serde_json::to_string(item)?);
        return Ok(());
    }
    let envelope = json!({
        "schema": schema,
        "item": item,
    });
    println!("{}", serde_json::to_string_pretty(&envelope)?);
    Ok(())
}

pub fn emit_error(json_out: bool, code: &str, message: &str, hint: Option<&str>) {
    if json_out {
        if crate::agent_json::enabled() {
            eprintln!("error [{code}]: {message}");
        }
        let payload = json!({
            "error": {
                "code": code,
                "message": message,
                "hint": hint,
            }
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_else(|_| format!(
                "{{\"error\":{{\"code\":\"{code}\",\"message\":\"error\"}}}}"
            ))
        );
    } else if code == "catalog_not_found" {
        eprintln!("not found: {message}");
        if let Some(h) = hint {
            eprintln!("hint: {h}");
        }
    } else {
        eprintln!("error [{code}]: {message}");
        if let Some(h) = hint {
            eprintln!("hint: {h}");
        }
    }
}

fn page_header<T>(title: &str, page: &Page<T>, col: Colorizer) {
    let end = page.offset.saturating_add(page.items.len());
    let more = if page.has_more {
        format!("  (next: --offset {end} | all: --all)")
    } else {
        String::new()
    };
    terminal::line(format_args!(
        "{}  showing {}..{} of {}{}",
        col.bold(title),
        page.offset,
        end,
        page.total,
        col.dim(&more)
    ));
}

fn trunc(s: &str, max_chars: usize) -> String {
    let safe = terminal::display_safe(s);
    let mut chars = safe.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{head}...")
    } else {
        head
    }
}

pub fn render_single_analyze(sum: &SingleNodeWriteSummary, elapsed_ms: u128, col: Colorizer) {
    terminal::line(format_args!(
        "{}  run={}  status={}",
        col.green("ANALYZE COMPLETE"),
        sum.run_id,
        sum.overall_status
    ));
    terminal::line(format_args!(
        "  node={}  kernel={}",
        sum.node_name, sum.kernel_release
    ));
    terminal::line(format_args!(
        "  output={}  records={}  warnings={}  errors={}  elapsed={}ms",
        sum.out_dir.display(),
        sum.record_count,
        sum.warning_count,
        sum.error_count,
        elapsed_ms
    ));
}

pub fn render_cluster_analyze(sum: &ClusterWriteSummary, elapsed_ms: u128, col: Colorizer) {
    terminal::line(format_args!(
        "{}  run={}  status={}",
        col.green("CLUSTER ANALYZE COMPLETE"),
        sum.run_id,
        sum.overall_status
    ));
    terminal::line(format_args!(
        "  nodes={}  pods={}  pod observations={}  relations={} (cross={}, intra={})",
        sum.node_count,
        sum.unique_pods,
        sum.pod_observations,
        sum.relation_count,
        sum.cross_node_relation_count,
        sum.intra_node_relation_count
    ));
    terminal::line(format_args!(
        "  output={}  elapsed={}ms",
        sum.out_dir.display(),
        elapsed_ms
    ));
}

pub fn render_save_file(res: &SaveFileResult, col: Colorizer) {
    terminal::line(format_args!(
        "{}  file_id={}  path={}  out={}  recovered={}/{} bytes  status={}  sha256={}",
        col.green("SAVED FILE"),
        res.file_id,
        res.path,
        res.output_dir,
        res.recovered_bytes,
        res.size_bytes,
        res.status,
        res.sha256.as_deref().unwrap_or("-")
    ));
}

pub fn render_capabilities(cap: &CapabilitiesCatalog, col: Colorizer) {
    terminal::line(format_args!(
        "{}  schema=v{}  base_tables={}  commands={}  verbs={}",
        col.bold("KKROW SHOW CAPABILITIES"),
        cap.schema_version,
        cap.total_tables,
        cap.commands.len(),
        cap.fundamental_verbs.len()
    ));
    for (table, command) in &cap.optional_tables {
        terminal::line(format_args!(
            "  Optional table {table} used by show {command}"
        ));
    }
    for c in &cap.commands {
        terminal::line(format_args!(
            "  {:<15} [{}]  {}  (tables: {})",
            col.cyan(c.command),
            c.category,
            c.description,
            if c.tables.is_empty() {
                "-".to_string()
            } else {
                c.tables.join(", ")
            }
        ));
    }
}

pub fn render_summary(s: &RunSummaryView, col: Colorizer) {
    terminal::line(format_args!(
        "{}  run={}  schema=v{}  mode={}  status={}  view_state={}",
        col.bold("SUMMARY"),
        s.run_id,
        s.schema_version,
        s.mode,
        s.overall_status,
        s.view_state
    ));
    terminal::line(format_args!(
        "  nodes={}  pods={}  pod observations={}  processes={}  activities={}  diagnostics(info={}, warn={}, err={})",
        s.total_nodes,
        s.unique_pods.map_or_else(|| "unknown".to_owned(), |n| n.to_string()),
        s.pod_observations.unwrap_or(s.counts.pods),
        s.total_processes,
        s.total_activities,
        s.diagnostic_counts.info,
        s.diagnostic_counts.warning,
        s.diagnostic_counts.error
    ));
    let c = &s.counts;
    terminal::line(format_args!(
        "  inventory: inputs={} blobs={} regions={} gaps={} extents={} structs={} fields={}",
        c.inputs,
        c.content_blobs,
        c.memory_regions,
        c.memory_gaps,
        c.memory_extents,
        c.kernel_structures,
        c.kernel_field_reads
    ));
    terminal::line(format_args!(
        "  process/io: procs={} threads={} vmas={} anomalies={} open_files={} files={} pipes={} sockets={} buffers={}",
        c.processes,
        c.threads,
        c.vmas,
        c.code_anomalies,
        c.open_files,
        c.files,
        c.pipes,
        c.sockets,
        c.data_buffers
    ));
    terminal::line(format_args!(
        "  runtime/k8s: code_units={} code_edges={} goroutines={} objects={} bindings={} secrets={} sessions={} drift={} diff={} peers={} indicators={}",
        c.code_units,
        c.code_edges,
        c.goroutines,
        c.runtime_objects,
        c.resource_bindings,
        c.secrets,
        c.sessions,
        c.drift_files,
        c.replica_differences,
        c.peer_relations,
        c.indicators
    ));
}

pub fn render_nodes(page: &Page<CaptureNodeView>, col: Colorizer) {
    page_header("NODES", page, col);
    for n in &page.items {
        terminal::line(format_args!(
            "  {} ({})  kernel={}  policy={}/{}  pods={} procs={} inputs={} acts={}  window={}..{}",
            col.cyan(&n.node_name),
            n.node_id,
            n.kernel_release,
            n.capture_policy,
            n.policy_status,
            n.pod_count,
            n.process_count,
            n.input_count,
            n.activity_count,
            n.capture_started_at.as_deref().unwrap_or("?"),
            n.capture_ended_at.as_deref().unwrap_or("?")
        ));
    }
}

pub fn render_inputs(page: &Page<InputView>, col: Colorizer) {
    page_header("INPUTS", page, col);
    for i in &page.items {
        terminal::line(format_args!(
            "  [{}] {}  kind={}  size={}  status={}  target={}  path={}",
            i.node_id,
            col.cyan(&i.input_id),
            i.input_kind,
            i.size_bytes,
            i.capture_status,
            i.target_id.as_deref().unwrap_or("-"),
            i.file_path
        ));
    }
}

pub fn render_coverage(page: &Page<CoverageView>, col: Colorizer) {
    page_header("COVERAGE", page, col);
    for c in &page.items {
        terminal::line(format_args!(
            "  [{}] {} ({})  items={}  capped={}  omitted={}  status={}  {}",
            c.node_id,
            col.cyan(&c.subsystem),
            c.scope_kind,
            c.item_count,
            c.capped,
            c.omitted_count,
            c.status,
            c.note.as_deref().unwrap_or("")
        ));
    }
}

pub fn render_diagnostics(page: &Page<DiagnosticView>, col: Colorizer) {
    page_header("DIAGNOSTICS", page, col);
    for d in &page.items {
        let sev = match d.severity.as_str() {
            "error" => col.red(&d.severity),
            "warning" => col.yellow(&d.severity),
            _ => col.dim(&d.severity),
        };
        terminal::line(format_args!(
            "  #{} [{}] {}  stage={}  code={}  {}",
            d.diagnostic_id,
            d.node_id.as_deref().unwrap_or("cluster"),
            sev,
            d.stage,
            d.code,
            d.message
        ));
    }
}

pub fn render_pods(page: &Page<PodView>, counts: &PodCounts, col: Colorizer) {
    page_header("PODS", page, col);
    terminal::line(format_args!(
        "  observations={}  unique_uids={}  active_uids={}  target_uids={}",
        counts.observations, counts.unique_uids, counts.active_uids, counts.target_uids
    ));
    for p in &page.items {
        terminal::line(format_args!(
            "  [{}] {}/{}  uid={}  ip={}  state={}  procs={}+{}  socks={}  secrets={}  drift={}  acts={}",
            p.node_id,
            p.pod_namespace.as_deref().unwrap_or("?"),
            col.cyan(p.pod_name.as_deref().unwrap_or(&p.pod_uid)),
            p.pod_uid,
            p.pod_ip.as_deref().unwrap_or("-"),
            p.state,
            p.live_proc_count,
            p.dead_proc_count,
            p.open_socket_count,
            p.secret_count,
            p.drift_count,
            p.activity_count
        ));
    }
}

pub fn render_pod_namespaces(page: &Page<PodNamespaceView>, col: Colorizer) {
    page_header("KUBERNETES NAMESPACES OBSERVED IN PODS", page, col);
    for row in &page.items {
        terminal::line(format_args!(
            "  {}  pod_observations={}",
            col.cyan(&row.namespace),
            row.observations
        ));
    }
}

pub fn render_pod_dossier(d: &PodDossierView, col: Colorizer) {
    let p = &d.pod;
    terminal::line(format_args!(
        "{}  {}/{}  uid={}  node={}  ip={}  state={}",
        col.bold("POD DOSSIER"),
        p.pod_namespace.as_deref().unwrap_or("?"),
        p.pod_name.as_deref().unwrap_or(&p.pod_uid),
        p.pod_uid,
        p.node_id,
        p.pod_ip.as_deref().unwrap_or("-"),
        p.state
    ));
    terminal::line(format_args!(
        "  processes={}  sockets={}  sessions={}  secrets={}  drift={}  host_accesses={}  peers={}  activities={}  diffs={}",
        d.processes.len(),
        d.sockets.len(),
        d.sessions.len(),
        d.secrets.len(),
        d.drift_files.len(),
        d.host_accesses.len(),
        d.peer_relations.len(),
        d.activities.len(),
        d.replica_differences.len()
    ));
    for process in &d.processes {
        terminal::line(format_args!(
            "  pid={}  comm={}  exec_layer={}",
            process.host_pid,
            process.comm,
            process.exec_layer.as_deref().unwrap_or("-")
        ));
    }
    for a in d.activities.iter().take(20) {
        terminal::line(format_args!(
            "  act#{} [{}] {} --[{}]--> {}  {}",
            a.activity_id,
            a.temporal_state,
            a.subject_label,
            col.cyan(&a.verb),
            a.object_label,
            a.data_preview
                .as_deref()
                .map(|s| format!("data=\"{}\"", trunc(s, 80)))
                .unwrap_or_default()
        ));
    }
}

pub fn render_process(p: &ProcessView, col: Colorizer) {
    terminal::line(format_args!(
        "{}  [{}] {}  pid={}  comm={}",
        col.bold("PROCESS"),
        p.node_id,
        p.process_key,
        p.host_pid,
        p.comm
    ));
    terminal::line(format_args!(
        "  exe={}  exec_layer={}  exec_backing_path={}",
        p.exe_path.as_deref().unwrap_or("-"),
        p.exec_layer.as_deref().unwrap_or("-"),
        p.exec_backing_path.as_deref().unwrap_or("-")
    ));
}

pub fn render_processes(page: &Page<ProcessView>, col: Colorizer) {
    page_header("PROCESSES", page, col);
    for p in &page.items {
        terminal::line(format_args!(
            "  [{}] {}  pid={} ppid={}  [{}]  comm={}  pod={}  rt={}  exe={}  exec_layer={}  args={}",
            p.node_id,
            col.cyan(&p.process_key),
            p.host_pid,
            p.ppid.map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
            p.lifecycle,
            p.comm,
            p.pod_name.as_deref().unwrap_or("-"),
            p.runtime_family.as_deref().unwrap_or("-"),
            p.exe_path.as_deref().unwrap_or("-"),
            p.exec_layer.as_deref().unwrap_or("-"),
            trunc(&p.argv.join(" "), 80)
        ));
    }
}

pub fn render_process_candidates(page: &Page<ProcessCandidateView>, col: Colorizer) {
    page_header("PROCESS CANDIDATES", page, col);
    for c in &page.items {
        terminal::line(format_args!(
            "  [{}] target={}  cand={}  pid={}  status={}  kproc={}  basis={}",
            c.node_id,
            c.target_id,
            c.candidate_key,
            c.host_pid,
            c.candidate_status,
            c.kernel_process_key.as_deref().unwrap_or("-"),
            c.basis
        ));
    }
}

pub fn render_threads(page: &Page<ThreadView>, col: Colorizer) {
    page_header("THREADS", page, col);
    for t in &page.items {
        terminal::line(format_args!(
            "  [{}] proc={}  tid={}  comm={}  state={}  on_cpu={}  syscall={}  path={}  sock={}",
            t.node_id,
            t.process_key,
            t.tid,
            t.comm,
            t.state.as_deref().unwrap_or("-"),
            t.on_cpu,
            t.syscall_name.as_deref().unwrap_or("-"),
            t.path_arg.as_deref().unwrap_or("-"),
            t.sockaddr_arg.as_deref().unwrap_or("-")
        ));
    }
}

pub fn render_vmas(page: &Page<VmaView>, col: Colorizer) {
    page_header("VMAS", page, col);
    for v in &page.items {
        terminal::line(format_args!(
            "  [{}] {} (pid={})  {}..{}  {}  anon={} unlinked={}  {}",
            v.node_id,
            v.process_key,
            v.host_pid
                .map(|x| x.to_string())
                .unwrap_or_else(|| "-".into()),
            v.start_va,
            v.end_va,
            v.perms,
            v.is_anonymous,
            v.unlinked,
            v.path.as_deref().unwrap_or("[anon]")
        ));
    }
}

pub fn render_anomalies(page: &Page<CodeAnomalyView>, col: Colorizer) {
    page_header("CODE ANOMALIES", page, col);
    for a in &page.items {
        terminal::line(format_args!(
            "  #{} [{}] {}  kind={}  vma={}  page={}  diff={}B  path={}  sha={}",
            a.anomaly_id,
            a.node_id,
            a.process_key,
            col.yellow(&a.anomaly_kind),
            a.vma_start_va,
            a.page_va,
            a.diff_bytes,
            a.backing_path.as_deref().unwrap_or("-"),
            a.content_sha256
                .as_deref()
                .map(|s| &s[..s.len().min(12)])
                .unwrap_or("-")
        ));
    }
}

pub fn render_namespaces(page: &Page<NamespaceView>, col: Colorizer) {
    page_header("NAMESPACES", page, col);
    for n in &page.items {
        terminal::line(format_args!(
            "  [{}] {:<6}  inum={}  host_init={}  procs={}  addr={}",
            n.node_id,
            n.ns_kind,
            n.ns_inum,
            n.is_host_init,
            n.process_count,
            n.ns_addr.as_deref().unwrap_or("-")
        ));
    }
}

pub fn render_open_files(page: &Page<OpenFileView>, col: Colorizer) {
    page_header("OPEN FILES", page, col);
    for f in &page.items {
        terminal::line(format_args!(
            "  [{}] {} fd={}  kind={}  unlinked={}  f_pos={}  path={}",
            f.node_id,
            f.process_key,
            f.fd,
            f.kind,
            f.unlinked.unwrap_or(false),
            f.f_pos.map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
            f.path
        ));
    }
}

pub fn render_files(page: &Page<FileView>, col: Colorizer) {
    page_header("FILES", page, col);
    for f in &page.items {
        terminal::line(format_args!(
            "  [{}] {}  fs={}  size={}  cached={} ({}p)  unlinked={}  status={}  path={}",
            f.node_id,
            col.cyan(&f.file_id),
            f.fs_type,
            f.size_bytes,
            f.cached_bytes,
            f.cached_pages,
            f.unlinked,
            f.status,
            f.path
        ));
        for ext in &f.extents {
            terminal::line(format_args!(
                "      ext off={} len={} phys={} sha={}",
                ext.file_offset,
                ext.byte_length,
                ext.phys_addr,
                ext.content_sha256
                    .as_deref()
                    .map(|s| &s[..s.len().min(12)])
                    .unwrap_or("-")
            ));
        }
    }
}

pub fn render_file_extents(page: &Page<FileExtentView>, col: Colorizer) {
    page_header("FILE EXTENTS", page, col);
    for e in &page.items {
        terminal::line(format_args!(
            "  [{}] file={}  off={}  len={}  phys={}  lime_off={}  sha={}",
            e.node_id,
            e.file_id,
            e.file_offset,
            e.byte_length,
            e.phys_addr,
            e.source_file_offset
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".into()),
            e.content_sha256
                .as_deref()
                .map(|s| &s[..s.len().min(12)])
                .unwrap_or("-")
        ));
    }
}

pub fn render_pipes(page: &Page<PipeView>, col: Colorizer) {
    page_header("PIPES", page, col);
    for p in &page.items {
        terminal::line(format_args!(
            "  [{}] {}  r={} w={}  unread={}B  residual={}B  preview={}",
            p.node_id,
            p.pipe_inode_addr,
            p.readers,
            p.writers,
            p.unread_bytes,
            p.residual_bytes,
            p.preview_text
                .as_deref()
                .map(|s| trunc(s, 72))
                .unwrap_or_else(|| "-".into())
        ));
    }
}

pub fn render_sockets(page: &Page<SocketView>, col: Colorizer) {
    page_header("SOCKETS", page, col);
    for s in &page.items {
        let ep = if let Some(ref u) = s.unix_path {
            format!("unix:{u}")
        } else {
            format!(
                "{}:{} -> {}:{}",
                s.src_ip.as_deref().unwrap_or("*"),
                s.src_port.unwrap_or(0),
                s.dst_ip.as_deref().unwrap_or("*"),
                s.dst_port.unwrap_or(0)
            )
        };
        let owners = s
            .owners
            .iter()
            .map(|o| format!("pid={}/fd={}", o.host_pid, o.fd))
            .collect::<Vec<_>>()
            .join(",");
        terminal::line(format_args!(
            "  [{}] {}  {}  {}  {}  tw={} ktls={}  owners=[{}]{}  filters={}",
            s.node_id,
            s.sock_addr,
            s.protocol,
            s.state,
            ep,
            s.is_timewait,
            s.has_ktls,
            owners,
            s.attributed_pod_uid
                .as_ref()
                .map(|uid| format!("  attributed_pod={uid}"))
                .unwrap_or_default(),
            s.filters.len()
        ));
    }
}

pub fn render_socket_filters(page: &Page<SocketFilterView>, col: Colorizer) {
    page_header("SOCKET FILTERS", page, col);
    for f in &page.items {
        terminal::line(format_args!(
            "  [{}] sock={}  #{}  kind={}  insns={}  prog={}  {}",
            f.node_id,
            f.sock_addr,
            f.filter_index,
            f.filter_kind,
            f.insn_count,
            f.prog_addr.as_deref().unwrap_or("-"),
            f.summary.as_deref().unwrap_or("")
        ));
    }
}

pub fn render_buffers(page: &Page<DataBufferView>, col: Colorizer) {
    page_header("DATA BUFFERS", page, col);
    for b in &page.items {
        terminal::line(format_args!(
            "  #{} [{}] {}/{} ({})  proc={}  len={}B  sha={}  preview={}",
            b.buffer_id,
            b.node_id,
            b.buffer_kind,
            b.direction,
            b.temporal_state,
            b.process_key.as_deref().unwrap_or("-"),
            b.byte_length,
            b.content_sha256
                .as_deref()
                .map(|s| &s[..s.len().min(12)])
                .unwrap_or("-"),
            b.preview_text
                .as_deref()
                .map(|s| trunc(s, 72))
                .unwrap_or_else(|| "-".into())
        ));
    }
}

pub fn render_conntrack(page: &Page<ConntrackView>, col: Colorizer) {
    page_header("CONNTRACK", page, col);
    for c in &page.items {
        terminal::line(format_args!(
            "  [{}] {}  orig={}:{}->{}:{}  reply={}:{}->{}:{}  nat={}",
            c.node_id,
            c.protocol,
            c.orig_src_ip,
            c.orig_src_port,
            c.orig_dst_ip,
            c.orig_dst_port,
            c.reply_src_ip,
            c.reply_src_port,
            c.reply_dst_ip,
            c.reply_dst_port,
            c.translated
        ));
    }
}

pub fn render_neighbors(page: &Page<NeighborView>, col: Colorizer) {
    page_header("NEIGHBORS", page, col);
    for n in &page.items {
        terminal::line(format_args!(
            "  [{}] {}  mac={}  dev={}  state={}",
            n.node_id,
            n.ip_addr,
            n.mac_addr.as_deref().unwrap_or("-"),
            n.dev_name.as_deref().unwrap_or("-"),
            n.state.as_deref().unwrap_or("-")
        ));
    }
}

pub fn render_host_accesses(page: &Page<HostAccessView>, col: Colorizer) {
    page_header("HOST ACCESSES", page, col);
    for h in &page.items {
        terminal::line(format_args!(
            "  [{}] {}  kind={}  sev={}  pod={}  pid={}  path={}  host_path={}",
            h.node_id,
            h.access_id,
            h.access_kind,
            h.severity,
            h.pod_name.as_deref().unwrap_or("-"),
            h.host_pid
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".into()),
            h.resource_path.as_deref().unwrap_or("-"),
            h.host_path.as_deref().unwrap_or("-")
        ));
    }
}

pub fn render_kernel_log(page: &Page<KernelLogView>, col: Colorizer) {
    page_header("KERNEL LOG", page, col);
    for l in &page.items {
        terminal::line(format_args!(
            "  [{}] seq={} lvl={}  {}",
            l.node_id,
            l.seq,
            l.level.map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
            l.message
        ));
    }
}

pub fn render_carved(page: &Page<CarvedArtifactView>, col: Colorizer) {
    page_header("CARVED ARTIFACTS", page, col);
    for c in &page.items {
        terminal::line(format_args!(
            "  #{} [{}] {}  phys={}  len={}B  pod={}  preview={}",
            c.carve_id,
            c.node_id,
            c.artifact_kind,
            c.phys_addr.as_deref().unwrap_or("-"),
            c.byte_length,
            c.pod_uid.as_deref().unwrap_or("-"),
            c.preview_text
                .as_deref()
                .map(|s| trunc(s, 80))
                .unwrap_or_else(|| "-".into())
        ));
    }
}

pub fn render_code_units(page: &Page<CodeUnitView>, col: Colorizer) {
    page_header("CODE UNITS", page, col);
    for u in &page.items {
        terminal::line(format_args!(
            "  [{}] {}  {}  {}..{}  kind={} dialect={}  edges(out={}, in={})  status={}",
            u.node_id,
            col.cyan(&u.unit_id),
            u.name,
            u.start_addr,
            u.end_addr,
            u.kind,
            u.dialect.as_deref().unwrap_or("-"),
            u.outgoing_edge_count,
            u.incoming_edge_count,
            u.status
        ));
    }
}

pub fn render_code_edges(page: &Page<CodeEdgeView>, col: Colorizer) {
    page_header("CODE EDGES", page, col);
    for e in &page.items {
        terminal::line(format_args!(
            "  [{}] {} ({}) --[{} @ {}]--> {} ({})  status={} tail={}",
            e.node_id,
            e.caller_name.as_deref().unwrap_or(&e.caller_unit_id),
            e.caller_unit_id,
            e.edge_kind,
            e.pc,
            e.callee_name.as_deref().unwrap_or("?"),
            e.callee_unit_id
                .as_deref()
                .or(e.callee_addr.as_deref())
                .unwrap_or("-"),
            e.target_status,
            e.tail
        ));
    }
}

pub fn render_code_detail(d: &CodeUnitDetailView, view_mode: &str, col: Colorizer) {
    let u = &d.unit;
    terminal::line(format_args!(
        "{}  {}  unit={}  target={}  {}..{}  kind={} dialect={} status={}",
        col.bold("CODE UNIT"),
        col.cyan(&u.name),
        u.unit_id,
        u.target_id,
        u.start_addr,
        u.end_addr,
        u.kind,
        u.dialect.as_deref().unwrap_or("-"),
        u.status
    ));
    if let Some(ref sf) = u.source_file {
        terminal::line(format_args!(
            "  source={}:{}",
            sf,
            u.source_line
                .map(|l| l.to_string())
                .unwrap_or_else(|| "?".into())
        ));
    }
    if let Some(ref flow) = d.flow {
        terminal::line(format_args!(
            "  insns={}  blocks={}  cfg_edges={}  calls={}  literals={}  machine_code_sha={}",
            flow.instruction_count,
            flow.blocks.len(),
            flow.edges.len(),
            flow.calls.len(),
            flow.literals.len(),
            flow.machine_code_sha256.as_deref().unwrap_or("-")
        ));
        let show_all = view_mode == "all";
        if (show_all || view_mode == "pseudocode") && flow.pseudocode_text.is_some() {
            terminal::line(format_args!("{}", col.bold("--- PSEUDOCODE ---")));
            if let Some(ref txt) = flow.pseudocode_text {
                terminal::line(format_args!("{txt}"));
            }
        }
        if (show_all || view_mode == "rust-like") && flow.rust_like_text.is_some() {
            terminal::line(format_args!("{}", col.bold("--- RUST-LIKE ---")));
            if let Some(ref txt) = flow.rust_like_text {
                terminal::line(format_args!("{txt}"));
            }
        }
        if (show_all || view_mode == "disasm") && flow.disassembly_text.is_some() {
            terminal::line(format_args!("{}", col.bold("--- DISASSEMBLY ---")));
            if let Some(ref txt) = flow.disassembly_text {
                terminal::line(format_args!("{txt}"));
            }
        }
        if show_all || view_mode == "cfg" {
            terminal::line(format_args!(
                "{}  ({} blocks, {} edges)",
                col.bold("--- CFG ---"),
                flow.blocks.len(),
                flow.edges.len()
            ));
            for b in &flow.blocks {
                terminal::line(format_args!(
                    "  block {}..{}  insns={}  term={}  cond={}",
                    b.start,
                    b.end,
                    b.instructions,
                    b.terminator,
                    b.condition.as_deref().unwrap_or("-")
                ));
            }
        }
        if show_all || view_mode == "calls" {
            terminal::line(format_args!(
                "{}  ({})",
                col.bold("--- CALL SITES & ARGUMENTS ---"),
                flow.calls.len()
            ));
            for c in &flow.calls {
                let args = c
                    .arguments
                    .iter()
                    .map(|a| {
                        format!(
                            "{}={}",
                            a.name,
                            a.captured_text
                                .as_deref()
                                .or(a.value.as_deref())
                                .unwrap_or(&a.status)
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                terminal::line(format_args!(
                    "  @{} -> {} ({})  args=[{}]",
                    c.pc,
                    c.target_name
                        .as_deref()
                        .or(c.target.as_deref())
                        .unwrap_or("?"),
                    c.kind,
                    args
                ));
            }
        }
        if (show_all || view_mode == "literals") && !flow.literals.is_empty() {
            terminal::line(format_args!(
                "{}  ({})",
                col.bold("--- LITERALS ---"),
                flow.literals.len()
            ));
            for lit in &flow.literals {
                terminal::line(format_args!("  {lit}"));
            }
        }
    }
    if !d.outgoing_edges.is_empty() || !d.incoming_edges.is_empty() {
        terminal::line(format_args!(
            "  outgoing_edges={}  incoming_edges={}",
            d.outgoing_edges.len(),
            d.incoming_edges.len()
        ));
    }
}

pub fn render_call_flow(cf: &CallFlowView, col: Colorizer) {
    terminal::line(format_args!(
        "{}  root={} ({})  direction={}  depth={}  edges={}",
        col.bold("CALL FLOW"),
        col.cyan(&cf.root.name),
        cf.root.unit_id,
        cf.direction,
        cf.max_depth,
        cf.graph_edges.len()
    ));
    for e in &cf.graph_edges {
        let indent = "  ".repeat(e.depth as usize);
        terminal::line(format_args!(
            "{indent}[d={} {}] {} --[{} @ {}]--> {}",
            e.depth,
            e.direction,
            e.caller_name.as_deref().unwrap_or(&e.caller_unit_id),
            e.edge_kind,
            e.pc,
            e.callee_name
                .as_deref()
                .or(e.callee_addr.as_deref())
                .unwrap_or("?")
        ));
    }
}

pub fn render_goroutines(page: &Page<GoroutineView>, col: Colorizer, show_frames: bool) {
    page_header("GOROUTINES", page, col);
    for g in &page.items {
        terminal::line(format_args!(
            "  [{}] target={}  goid={}  status={}  wait={}  frames={}  top={}  g_addr={}",
            g.node_id,
            g.target_id,
            g.goid,
            g.status_label.as_deref().unwrap_or("-"),
            g.waitreason.as_deref().unwrap_or("-"),
            g.frame_count,
            g.top_func_name.as_deref().unwrap_or("-"),
            g.g_addr.as_deref().unwrap_or("unknown")
        ));
        if show_frames {
            let frames = g.frames.as_array().map(Vec::as_slice).unwrap_or_default();
            if frames.is_empty() && g.frame_count > 0 {
                terminal::line(format_args!(
                    "    Stack frame details are unavailable in this catalog."
                ));
            }
            for (position, frame) in frames.iter().enumerate() {
                let function = frame["function"]
                    .as_str()
                    .or_else(|| frame["func"].as_str());
                let file = frame["source_file"].as_str().unwrap_or("?");
                let location = match frame["source_line"].as_u64() {
                    Some(line) => format!("{file}:{line}"),
                    None => file.to_owned(),
                };
                terminal::line(format_args!(
                    "    #{}  {}  pc={}  {}",
                    frame["index"].as_u64().unwrap_or(position as u64),
                    function.unwrap_or("?"),
                    frame["pc"].as_str().unwrap_or("?"),
                    location,
                ));
            }
        }
    }
}

pub fn render_objects(page: &Page<RuntimeObjectView>, col: Colorizer) {
    page_header("RUNTIME OBJECTS", page, col);
    for o in &page.items {
        terminal::line(format_args!(
            "  [{}] {}  {}  [{}]  addr={}  summary={}",
            o.node_id,
            col.cyan(&o.object_id),
            o.type_name,
            o.category,
            o.addr.as_deref().unwrap_or("-"),
            o.summary_text
                .as_deref()
                .map(|s| trunc(s, 80))
                .unwrap_or_else(|| "-".into())
        ));
    }
}

pub fn render_roots(page: &Page<RuntimeRootView>, col: Colorizer) {
    page_header("RUNTIME ROOTS", page, col);
    for r in &page.items {
        terminal::line(format_args!(
            "  [{}] {}  kind={}  slot={}  obj={}  func={}",
            r.node_id,
            r.root_id,
            r.kind,
            r.slot_addr,
            r.target_object_id.as_deref().unwrap_or("-"),
            r.func_name.as_deref().unwrap_or("-")
        ));
    }
}

pub fn render_links(page: &Page<RuntimeLinkView>, col: Colorizer) {
    page_header("RUNTIME LINKS", page, col);
    for l in &page.items {
        terminal::line(format_args!(
            "  [{}] {} --[{} {}]--> {}  status={}",
            l.node_id,
            l.source_id,
            l.relationship,
            l.member_name.as_deref().unwrap_or(""),
            l.dst_id,
            l.status
        ));
    }
}

pub fn render_bindings(page: &Page<ResourceBindingView>, col: Colorizer) {
    page_header("RESOURCE BINDINGS", page, col);
    for b in &page.items {
        terminal::line(format_args!(
            "  #{} [{}] {} {}={} ({}) -> {} {} fd={}  {}",
            b.binding_id,
            b.node_id,
            b.runtime_family,
            if b.object_backed {
                "object"
            } else {
                "unmatched object ID"
            },
            b.object_id,
            b.handle_type,
            b.resource_kind,
            b.resource_key,
            b.fd.map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
            b.remote_endpoint
                .as_deref()
                .or(b.file_path.as_deref())
                .unwrap_or("")
        ));
    }
}

pub fn render_memory_regions(page: &Page<MemoryRegionView>, col: Colorizer) {
    page_header("MEMORY REGIONS", page, col);
    for r in &page.items {
        terminal::line(format_args!(
            "  [{}] {} #{}  start={}  len={}  kind={}  status={}  path={}",
            r.node_id,
            r.input_id,
            r.region_index,
            r.start_addr,
            r.byte_length,
            r.kind,
            r.status,
            r.path.as_deref().unwrap_or("-")
        ));
    }
}

pub fn render_memory_gaps(page: &Page<MemoryGapView>, col: Colorizer) {
    page_header("MEMORY GAPS", page, col);
    for g in &page.items {
        terminal::line(format_args!(
            "  [{}] {} #{}  start={}  len={}  status={}  reason={}",
            g.node_id,
            g.input_id,
            g.gap_index,
            g.start_addr,
            g.byte_length,
            g.status,
            g.reason.as_deref().unwrap_or("-")
        ));
    }
}

pub fn render_memory_extents(page: &Page<MemoryExtentView>, col: Colorizer) {
    page_header("MEMORY EXTENTS", page, col);
    for e in &page.items {
        terminal::line(format_args!(
            "  [{}] {} reg#{} off={} len={} status={} sha={}",
            e.node_id,
            e.input_id,
            e.region_index,
            e.extent_offset,
            e.byte_length,
            e.status,
            e.content_sha256
                .as_deref()
                .map(|s| &s[..s.len().min(12)])
                .unwrap_or("-")
        ));
    }
}

pub fn render_elf_notes(page: &Page<ElfNoteView>, col: Colorizer) {
    page_header("ELF NOTES", page, col);
    for n in &page.items {
        terminal::line(format_args!(
            "  [{}] {} #{}  {} ({})  len={}  state={}",
            n.node_id,
            n.input_id,
            n.note_index,
            n.kind,
            n.note_name,
            n.descriptor_length,
            n.decode_state
        ));
    }
}

pub fn render_elf_threads(page: &Page<ElfThreadView>, col: Colorizer) {
    page_header("ELF THREADS", page, col);
    for t in &page.items {
        terminal::line(format_args!(
            "  [{}] {} #{}  tid={}  pid={}  sig={}  rip={}  rsp={}",
            t.node_id,
            t.input_id,
            t.thread_index,
            t.tid,
            t.pid.map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
            t.current_signal
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".into()),
            t.rip.as_deref().unwrap_or("-"),
            t.rsp.as_deref().unwrap_or("-")
        ));
    }
}

pub fn render_elf_mappings(page: &Page<ElfFileMappingView>, col: Colorizer) {
    page_header("ELF FILE MAPPINGS", page, col);
    for m in &page.items {
        terminal::line(format_args!(
            "  [{}] {} #{}  {}..{}  {}  src={}  {}",
            m.node_id,
            m.input_id,
            m.mapping_index,
            m.start_va,
            m.end_va,
            m.perms.as_deref().unwrap_or("-"),
            m.source,
            m.path
        ));
    }
}

pub fn render_type_layouts(page: &Page<KernelTypeLayoutView>, col: Colorizer) {
    page_header("KERNEL TYPE LAYOUTS", page, col);
    for l in &page.items {
        let count = l.fields_json.as_array().map(|a| a.len()).unwrap_or(0);
        terminal::line(format_args!(
            "  [{}] {}  size={}B  fields={}",
            l.node_id,
            col.cyan(&l.type_name),
            l.size_bytes,
            count
        ));
    }
}

pub fn render_structures(page: &Page<KernelStructureView>, col: Colorizer) {
    page_header("KERNEL STRUCTURES", page, col);
    for s in &page.items {
        terminal::line(format_args!(
            "  [{}] {}@{}  size={}B  avail={}B  status={}  owner={}:{}",
            s.node_id,
            col.cyan(&s.type_name),
            s.addr,
            s.size_bytes,
            s.available_bytes,
            s.status,
            s.owner_kind.as_deref().unwrap_or("-"),
            s.owner_key.as_deref().unwrap_or("-")
        ));
    }
}

pub fn render_field_reads(page: &Page<KernelFieldReadView>, col: Colorizer) {
    page_header("KERNEL FIELD READS", page, col);
    for f in &page.items {
        terminal::line(format_args!(
            "  [{}] {}@{} +{}  {} ({}) = {}  ptr={}",
            f.node_id,
            f.type_name,
            f.addr,
            f.byte_offset,
            f.field_name,
            f.field_type,
            f.decoded_value.as_deref().unwrap_or(&f.status),
            f.pointer_target.as_deref().unwrap_or("-")
        ));
    }
}

pub fn render_structure_detail(d: &KernelStructureDetailView, col: Colorizer) {
    let s = &d.structure;
    terminal::line(format_args!(
        "{}  {}@{}  node={}  size={}B  avail={}B  status={}  raw_sha={}  decoded_sha={}",
        col.bold("KERNEL STRUCTURE"),
        col.cyan(&s.type_name),
        s.addr,
        s.node_id,
        s.size_bytes,
        s.available_bytes,
        s.status,
        s.content_sha256.as_deref().unwrap_or("-"),
        s.decoded_sha256.as_deref().unwrap_or("-")
    ));
    for f in &d.field_reads {
        terminal::line(format_args!(
            "  +0x{:x}  {:<28} ({}) = {}",
            f.byte_offset,
            f.field_name,
            f.field_type,
            f.decoded_value
                .as_deref()
                .or(f.pointer_target.as_deref())
                .unwrap_or(&f.status)
        ));
    }
}

pub fn render_secrets(page: &Page<SecretView>, col: Colorizer) {
    page_header("SECRETS", page, col);
    for s in &page.items {
        terminal::line(format_args!(
            "  {}  kind={}  key={}  origin={}  sightings={}  mismatch={} cross_pod={} cross_node={}  value={}",
            col.cyan(&s.secret_id),
            s.secret_kind,
            s.key_or_label,
            s.origin_pod_name.as_deref().unwrap_or("-"),
            s.sighting_count,
            s.holder_mismatch,
            s.cross_pod_spread,
            s.cross_node_spread,
            s.raw_value
        ));
    }
}

pub fn render_secret_sightings(page: &Page<SecretSightingView>, col: Colorizer) {
    page_header("SECRET SIGHTINGS", page, col);
    for s in &page.items {
        terminal::line(format_args!(
            "  #{} [{}] secret={}  pod={}  pid={}  loc={}  addr={}  origin={}",
            s.sighting_id,
            s.node_id,
            s.secret_id,
            s.pod_name.as_deref().unwrap_or("-"),
            s.host_pid
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".into()),
            s.location_kind,
            s.address_or_path.as_deref().unwrap_or("-"),
            s.is_origin_pod
        ));
    }
}

pub fn render_sessions(page: &Page<SessionView>, col: Colorizer) {
    page_header("SESSIONS", page, col);
    for s in &page.items {
        terminal::line(format_args!(
            "  [{}] {}  {}/{} ({})  pod={}  {} -> {}  dec={}  {}",
            s.node_id,
            col.cyan(&s.session_id),
            s.protocol,
            s.direction,
            s.temporal_state,
            s.pod_name.as_deref().unwrap_or("-"),
            s.local_endpoint.as_deref().unwrap_or("-"),
            s.remote_endpoint.as_deref().unwrap_or("-"),
            s.decrypted,
            s.preview_text
                .as_deref()
                .map(|t| trunc(t, 80))
                .unwrap_or_else(|| "-".into())
        ));
    }
}

pub fn render_peer_relations(page: &Page<PeerRelationView>, col: Colorizer) {
    page_header("PEER RELATIONS", page, col);
    for r in &page.items {
        terminal::line(format_args!(
            "  {}  [{} {}]  {}:{} ({}) -> {}:{} ({})  vip={}  state={}",
            col.cyan(&r.relation_id),
            r.tier,
            r.relation_kind,
            r.src_node_id,
            r.src_pod_name.as_deref().unwrap_or(&r.src_endpoint),
            r.src_endpoint,
            r.dst_node_id,
            r.dst_pod_name.as_deref().unwrap_or(&r.dst_endpoint),
            r.dst_endpoint,
            r.service_vip.as_deref().unwrap_or("-"),
            r.state.as_deref().unwrap_or("-")
        ));
    }
}

pub fn render_drift(page: &Page<DriftFileView>, col: Colorizer) {
    page_header("DRIFT FILES", page, col);
    for d in &page.items {
        terminal::line(format_args!(
            "  [{}] {}  kind={}  pod={}  unlinked={}  rec={}/{}B  dec={}  path={}",
            d.node_id,
            col.cyan(&d.drift_id),
            d.drift_kind,
            d.pod_name.as_deref().unwrap_or("-"),
            d.unlinked,
            d.recovered_bytes,
            d.size_bytes,
            d.decrypted_sha256.is_some(),
            d.path
        ));
    }
}

pub fn render_diff(page: &Page<ReplicaDifferenceView>, col: Colorizer) {
    page_header("REPLICA DIFFERENCES", page, col);
    for d in &page.items {
        terminal::line(format_args!(
            "  #{} stem={}  [{} {}]  base={} vs cand={}  {}",
            d.diff_id,
            d.workload_stem,
            d.diff_category,
            d.severity,
            d.baseline_pod_name
                .as_deref()
                .unwrap_or(&d.baseline_pod_uid),
            d.candidate_pod_name
                .as_deref()
                .unwrap_or(&d.candidate_pod_uid),
            d.summary
        ));
    }
}

pub fn render_indicators(page: &Page<IndicatorView>, col: Colorizer) {
    page_header("INDICATORS", page, col);
    let timestamp = |seconds| {
        chrono::DateTime::from_timestamp(seconds, 0).map_or_else(
            || seconds.to_string(),
            |time| time.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        )
    };
    for i in &page.items {
        let pid = i
            .host_pid
            .map_or_else(|| "—".to_owned(), |pid| pid.to_string());
        terminal::line(format_args!(
            "  #{} [{}] {:<6}  {}  pod={}  pid={}  src={}:{}  path={}{}{}",
            i.indicator_id,
            i.node_id,
            i.indicator_kind,
            col.cyan(&i.indicator_value),
            i.pod_uid.as_deref().unwrap_or("—"),
            pid,
            i.source_table,
            i.source_key,
            i.file_path.as_deref().unwrap_or("-"),
            i.ip_scope
                .as_ref()
                .map(|s| format!("  ip_scope={s}"))
                .unwrap_or_default(),
            i.occurrence_count
                .map(|n| format!("  count={n}"))
                .unwrap_or_default()
        ));
        let target = i.lookup_target.as_ref().map_or_else(String::new, |target| {
            format!("  target={}:{}", target.kind, target.value)
        });
        let Some(report) = &i.reputation else {
            terminal::line(format_args!("    VirusTotal: —{target}"));
            continue;
        };
        let stats = report
            .last_analysis_stats
            .iter()
            .map(|(label, count)| format!("{label}={count}"))
            .collect::<Vec<_>>()
            .join("  ");
        let analyzed = report
            .last_analysis_date
            .map_or_else(|| "—".to_owned(), timestamp);
        terminal::line(format_args!(
            "    VirusTotal: {stats}{target}  analyzed={analyzed}  fetched={}",
            timestamp(report.fetched_at)
        ));
    }
}

pub fn render_activities(page: &Page<ActivityView>, col: Colorizer) {
    page_header("ACTIVITIES", page, col);
    for a in &page.items {
        let mut data_parts = Vec::new();
        if let Some(n) = a.data_bytes.filter(|&v| v > 0) {
            data_parts.push(format!("{n}B"));
        }
        if let Some(p) = a
            .data_preview
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            data_parts.push(format!("\"{}\"", trunc(p, 120)));
        }
        if let Some(ref sha) = a.content_sha256 {
            let short = if sha.len() > 12 {
                &sha[..12]
            } else {
                sha.as_str()
            };
            data_parts.push(format!("sha256:{short}"));
        }
        let data_chip = if data_parts.is_empty() {
            String::new()
        } else {
            format!("  data=[{}]", data_parts.join(" "))
        };
        let arrow = if a.verb == "receive" {
            format!("<--[{}]--", col.cyan(&a.verb))
        } else {
            format!("--[{}]-->", col.cyan(&a.verb))
        };
        terminal::line(format_args!(
            "  #{} [{} {}]  {} {} {}  ({}){}",
            a.activity_id,
            a.temporal_state,
            a.certainty,
            a.subject_label,
            arrow,
            a.object_label,
            a.basis,
            data_chip
        ));
        for ev in &a.evidence {
            terminal::line(format_args!(
                "      ev#{} {}:{} addr={} off={}",
                ev.ordinal,
                ev.source_table,
                ev.source_key,
                ev.address.as_deref().unwrap_or("-"),
                ev.file_offset
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "-".into())
            ));
        }
    }
}

pub fn render_timeline(page: &Page<TimelineEntryView>, col: Colorizer) {
    page_header("TIMELINE", page, col);
    for t in &page.items {
        terminal::line(format_args!(
            "  [{} {}]  order={}  {}  {}",
            t.temporal_state,
            t.entry_kind,
            t.order_ns
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".into()),
            t.node_id,
            t.summary
        ));
    }
}

pub fn render_find(page: &Page<FindHitView>, col: Colorizer) {
    page_header("FIND HITS", page, col);
    for h in &page.items {
        terminal::line(format_args!(
            "  [{} {}]  {}  {}  ->  {}",
            h.entity_kind,
            h.node_id,
            col.cyan(&h.label),
            h.preview
                .as_deref()
                .map(|s| trunc(s, 64))
                .unwrap_or_default(),
            col.dim(&h.suggested_command)
        ));
    }
}

pub fn render_entity(e: &EntityDetailView, col: Colorizer) {
    terminal::line(format_args!(
        "{}  kind={}  id={}  node={}  activities={}  blobs={}  code={}  bindings={}",
        col.bold("ENTITY"),
        col.cyan(&e.entity_kind),
        e.entity_id,
        e.node_id.as_deref().unwrap_or("-"),
        e.activities.len(),
        e.blobs.len(),
        e.related_code.len(),
        e.related_bindings.len()
    ));
    if let Ok(pretty) = serde_json::to_string_pretty(&e.entity) {
        terminal::line(format_args!("{pretty}"));
    }
    for b in &e.blobs {
        terminal::line(format_args!(
            "  blob [{}] sha={} len={}  -> {}",
            b.role,
            b.sha256,
            b.raw_length
                .map(|v| v.to_string())
                .unwrap_or_else(|| "?".into()),
            b.suggested_command
        ));
    }
}

pub fn render_blobs(page: &Page<ContentBlobMetaView>, col: Colorizer) {
    page_header("CONTENT BLOBS", page, col);
    for b in &page.items {
        terminal::line(format_args!(
            "  {}  enc={}  raw={}B  stored={}B",
            col.cyan(&b.sha256),
            b.encoding,
            b.raw_length,
            b.stored_length
        ));
    }
}

pub fn render_bytes(b: &BytesReadView, col: Colorizer) {
    terminal::line(format_args!(
        "{}  src={}  sha={}  offset={}  returned={}/{}B  fmt={}",
        col.bold("BYTES"),
        b.source_kind,
        b.sha256.as_deref().unwrap_or("-"),
        b.offset,
        b.returned_length,
        b.total_length,
        b.format
    ));
    terminal::line(format_args!("{}", b.data));
}
