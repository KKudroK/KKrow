//! Self-describing capability catalog for `kkrow show capabilities`.
//!
//! Maps every `show` command to its accepted filters, output schema, and exact Schema v13
//! tables queried, plus a reverse index guaranteeing 51/51 table coverage with zero blind spots.

use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize)]
pub struct CapabilitiesCatalog {
    pub schema_version: u32,
    pub total_tables: usize,
    pub fundamental_verbs: Vec<String>,
    pub temporal_states: Vec<&'static str>,
    pub commands: Vec<ShowCommandCapability>,
    /// Additional response schemas selected by a command's arguments.
    pub schema_variants: BTreeMap<&'static str, BTreeMap<&'static str, &'static str>>,
    pub table_coverage: BTreeMap<String, Vec<String>>,
    /// Tables that may be present in an analysis DB and are outside the base coverage count.
    pub optional_tables: BTreeMap<&'static str, &'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ShowCommandCapability {
    pub command: &'static str,
    pub category: &'static str,
    pub description: &'static str,
    pub output_mode: &'static str,
    pub schema: &'static str,
    pub tables: Vec<&'static str>,
    pub global_filters: Vec<&'static str>,
    pub command_filters: Vec<&'static str>,
    pub examples: Vec<&'static str>,
}

/// Build the complete self-describing capability map for Schema v13.
pub fn build_capabilities_catalog() -> CapabilitiesCatalog {
    let commands = vec![
        ShowCommandCapability {
            command: "capabilities",
            category: "discovery",
            description: "Describe all show commands, supported filters, output schemas, and exact 51-table coverage map",
            output_mode: "item",
            schema: "capabilities/v1",
            tables: vec![],
            global_filters: vec![],
            command_filters: vec![],
            examples: vec!["kkrow show capabilities --json"],
        },
        ShowCommandCapability {
            command: "summary",
            category: "metadata",
            description: "Run overview, node list, table counts, coverage and diagnostic totals",
            output_mode: "item",
            schema: "summary/v1",
            tables: vec!["analysis_runs", "capture_nodes", "coverage", "diagnostics"],
            global_filters: vec![],
            command_filters: vec![],
            examples: vec!["kkrow show summary --json"],
        },
        ShowCommandCapability {
            command: "nodes",
            category: "metadata",
            description: "Per-node capture metadata, KASLR/CR3 anchors, capture windows, and counts",
            output_mode: "list",
            schema: "nodes/v1",
            tables: vec!["capture_nodes"],
            global_filters: vec!["--node"],
            command_filters: vec![],
            examples: vec!["kkrow show nodes --json"],
        },
        ShowCommandCapability {
            command: "inputs",
            category: "metadata",
            description: "Captured LiME, ELF Core, manifest, and ISF input files with hashes and capture windows",
            output_mode: "list",
            schema: "inputs/v1",
            tables: vec!["inputs"],
            global_filters: vec!["--node", "--target-id"],
            command_filters: vec!["--kind", "--status"],
            examples: vec!["kkrow show inputs --json", "kkrow show inputs --kind elf_core --json"],
        },
        ShowCommandCapability {
            command: "coverage",
            category: "metadata",
            description: "Per-subsystem extraction counts, caps, and omission records",
            output_mode: "list",
            schema: "coverage/v1",
            tables: vec!["coverage"],
            global_filters: vec!["--node"],
            command_filters: vec!["--subsystem", "--capped-only"],
            examples: vec!["kkrow show coverage --json"],
        },
        ShowCommandCapability {
            command: "diagnostics",
            category: "metadata",
            description: "Analysis warnings, errors, and stage diagnostics",
            output_mode: "list",
            schema: "diagnostics/v1",
            tables: vec!["diagnostics"],
            global_filters: vec!["--node", "--target-id"],
            command_filters: vec!["--severity", "--stage", "--code"],
            examples: vec!["kkrow show diagnostics --severity warning --json"],
        },
        ShowCommandCapability {
            command: "pods",
            category: "kubernetes",
            description: "Reconstructed Kubernetes pods across all nodes",
            output_mode: "list",
            schema: "pods/v1",
            tables: vec!["pods"],
            global_filters: vec!["--node", "--pod"],
            command_filters: vec!["--namespace", "--state"],
            examples: vec!["kkrow show pods --json"],
        },
        ShowCommandCapability {
            command: "pod",
            category: "kubernetes",
            description: "Single-pod forensic dossier combining processes, sockets, sessions, secrets, drift, host accesses, peers, activities, and replica diffs",
            output_mode: "item",
            schema: "pod_dossier/v1",
            tables: vec![
                "pods",
                "processes",
                "sockets",
                "socket_owners",
                "sessions",
                "secret_sightings",
                "drift_files",
                "host_accesses",
                "peer_relations",
                "activities",
                "replica_differences",
            ],
            global_filters: vec!["--node"],
            command_filters: vec!["<SELECTOR>"],
            examples: vec!["kkrow show pod api-server --json"],
        },
        ShowCommandCapability {
            command: "processes",
            category: "process",
            description: "Live, exited-SLAB, core-only, and census-only processes, or process attribution candidates",
            output_mode: "list",
            schema: "processes/v1",
            tables: vec!["processes", "process_candidates"],
            global_filters: vec!["--node", "--pod", "--pid", "--target-id"],
            command_filters: vec![
                "--target-only",
                "--exclude-namespace",
                "--lifecycle",
                "--ppid",
                "--comm",
                "--runtime",
                "--unlinked-only",
                "--cred-differs",
                "--candidates",
            ],
            examples: vec![
                "kkrow show processes --lifecycle exited_slab --json",
                "kkrow show processes --candidates --json",
            ],
        },
        ShowCommandCapability {
            command: "threads",
            category: "process",
            description: "Kernel threads, active syscalls, register state, and stack frames",
            output_mode: "list",
            schema: "threads/v1",
            tables: vec!["threads"],
            global_filters: vec!["--node", "--pod", "--pid"],
            command_filters: vec!["--process", "--syscall", "--on-cpu-only"],
            examples: vec!["kkrow show threads --syscall execve --json"],
        },
        ShowCommandCapability {
            command: "vmas",
            category: "process",
            description: "Process virtual memory areas (VMAs) including executable, writable, anonymous, and unlinked mappings",
            output_mode: "list",
            schema: "vmas/v1",
            tables: vec!["vmas"],
            global_filters: vec!["--node", "--pod", "--pid"],
            command_filters: vec!["--process", "--exec-only", "--writable-only", "--anon-only", "--unlinked-only", "--path"],
            examples: vec!["kkrow show vmas --exec-only --anon-only --json"],
        },
        ShowCommandCapability {
            command: "anomalies",
            category: "process",
            description: "Executable code-page anomalies (dirty private code pages, anonymous executable code, hooks)",
            output_mode: "list",
            schema: "code_anomalies/v1",
            tables: vec!["code_anomalies"],
            global_filters: vec!["--node", "--pod", "--pid"],
            command_filters: vec!["--process", "--kind"],
            examples: vec!["kkrow show anomalies --json"],
        },
        ShowCommandCapability {
            command: "namespaces",
            category: "process",
            description: "Linux namespaces (net, mnt, pid, ipc, uts, user, cgroup) and host init flags",
            output_mode: "list",
            schema: "namespaces/v1",
            tables: vec!["namespaces"],
            global_filters: vec!["--node"],
            command_filters: vec!["--kind", "--host-only", "--inum"],
            examples: vec!["kkrow show namespaces --host-only --json"],
        },
        ShowCommandCapability {
            command: "open-files",
            category: "io",
            description: "Per-process open file descriptors, f_pos, f_mode, socket/pipe targets, and unlinked status",
            output_mode: "list",
            schema: "open_files/v1",
            tables: vec!["open_files"],
            global_filters: vec!["--node", "--pod", "--pid"],
            command_filters: vec!["--process", "--kind", "--path", "--unlinked-only"],
            examples: vec!["kkrow show open-files --unlinked-only --json"],
        },
        ShowCommandCapability {
            command: "files",
            category: "io",
            description: "Page-cache files, physical page extents, and standalone file extraction from analysis.db",
            output_mode: "list",
            schema: "files/v1",
            tables: vec!["files", "file_extents", "content_blobs"],
            global_filters: vec!["--node"],
            command_filters: vec!["--target-only", "--exclude-namespace", "--file-id", "--path", "--fs-type", "--unlinked-only", "--cached-only", "--extents", "--save-to", "--max-bytes"],
            examples: vec![
                "kkrow show files --unlinked-only --json",
                "kkrow show files --file-id <ID> --extents --json",
            ],
        },
        ShowCommandCapability {
            command: "pipes",
            category: "io",
            description: "Kernel pipe buffers including unread and residual ring contents",
            output_mode: "list",
            schema: "pipes/v1",
            tables: vec!["pipes"],
            global_filters: vec!["--node"],
            command_filters: vec!["--non-empty"],
            examples: vec!["kkrow show pipes --non-empty --json"],
        },
        ShowCommandCapability {
            command: "sockets",
            category: "network",
            description: "Kernel sockets, socket owners, TIME_WAIT remnants, kTLS state, and attached BPF filters",
            output_mode: "list",
            schema: "sockets/v1",
            tables: vec!["sockets", "socket_owners", "socket_filters"],
            global_filters: vec!["--node", "--pod", "--pid"],
            command_filters: vec!["--protocol", "--state", "--ip", "--port", "--timewait-only", "--ktls-only", "--filters"],
            examples: vec![
                "kkrow show sockets --timewait-only --json",
                "kkrow show sockets --filters --json",
            ],
        },
        ShowCommandCapability {
            command: "conntrack",
            category: "network",
            description: "Netfilter conntrack original and reply tuples with NAT translation flags",
            output_mode: "list",
            schema: "conntrack/v1",
            tables: vec!["conntrack"],
            global_filters: vec!["--node"],
            command_filters: vec!["--protocol", "--ip", "--port", "--translated-only"],
            examples: vec!["kkrow show conntrack --translated-only --json"],
        },
        ShowCommandCapability {
            command: "neighbors",
            category: "network",
            description: "Kernel ARP/NDP neighbor cache entries",
            output_mode: "list",
            schema: "neighbors/v1",
            tables: vec!["neighbors"],
            global_filters: vec!["--node"],
            command_filters: vec!["--ip", "--mac", "--dev", "--state"],
            examples: vec!["kkrow show neighbors --json"],
        },
        ShowCommandCapability {
            command: "buffers",
            category: "io",
            description: "In-flight and residual raw data buffers (socket sk_buffs, pipe unread/residual, syscall/tty/stdio/control-socket buffers)",
            output_mode: "list",
            schema: "data_buffers/v1",
            tables: vec!["data_buffers"],
            global_filters: vec!["--node", "--pod", "--pid"],
            command_filters: vec!["--kind", "--direction", "--state", "--search"],
            examples: vec!["kkrow show buffers --kind socket_skb --json"],
        },
        ShowCommandCapability {
            command: "host-accesses",
            category: "kubernetes",
            description: "Pre-classified host namespace sharing, host mounts, and host control-socket access",
            output_mode: "list",
            schema: "host_accesses/v1",
            tables: vec!["host_accesses"],
            global_filters: vec!["--node", "--pod", "--pid"],
            command_filters: vec!["--kind", "--severity"],
            examples: vec!["kkrow show host-accesses --json"],
        },
        ShowCommandCapability {
            command: "log",
            category: "remnants",
            description: "Kernel ring-buffer (dmesg/printk) log lines",
            output_mode: "list",
            schema: "kernel_log/v1",
            tables: vec!["kernel_log"],
            global_filters: vec!["--node"],
            command_filters: vec!["--level", "--since-seq", "--search"],
            examples: vec!["kkrow show log --search oom --json"],
        },
        ShowCommandCapability {
            command: "carved",
            category: "remnants",
            description: "Physical-memory carved artifacts (CRI/pod metadata, freed skbs, keys, remnants)",
            output_mode: "list",
            schema: "carved_artifacts/v1",
            tables: vec!["carved_artifacts"],
            global_filters: vec!["--node", "--pod"],
            command_filters: vec!["--kind", "--search"],
            examples: vec!["kkrow show carved --json"],
        },
        ShowCommandCapability {
            command: "code",
            category: "runtime",
            description: "Directly inspect reconstructed functions, disassembly, pseudocode, rust-like view, literals, CFG, and call edges regardless of activity linkage",
            output_mode: "list_or_item",
            schema: "code_units/v1",
            tables: vec!["code_units", "code_edges", "content_blobs"],
            global_filters: vec!["--node", "--pod", "--pid", "--target-id"],
            command_filters: vec![
                "--unit",
                "--name",
                "--module",
                "--kind",
                "--dialect",
                "--status",
                "--addr",
                "--edges",
                "--caller",
                "--callee",
                "--edge-kind",
                "--view",
            ],
            examples: vec![
                "kkrow show code --name main. --json",
                "kkrow show code --unit <UNIT_ID> --detail --json",
                "kkrow show code --edges --callee os.Open --json",
            ],
        },
        ShowCommandCapability {
            command: "flow",
            category: "runtime",
            description: "Traverse precomputed function call graph (callers/callees) and inspect per-function CFG branches and argument origins",
            output_mode: "list_or_item",
            schema: "code_units/v1",
            tables: vec!["code_units", "code_edges", "content_blobs"],
            global_filters: vec!["--node", "--pod", "--pid", "--target-id"],
            command_filters: vec!["<FUNCTION>", "--direction", "--depth", "--detail"],
            examples: vec![
                "kkrow show flow main.main --depth 3 --json",
                "kkrow show flow 0x401000 --direction callers --depth 2 --json",
            ],
        },
        ShowCommandCapability {
            command: "goroutines",
            category: "runtime",
            description: "Recovered Go goroutines, statuses, wait reasons, and stack frames",
            output_mode: "list",
            schema: "goroutines/v1",
            tables: vec!["goroutines"],
            global_filters: vec!["--node", "--pod", "--pid", "--target-id"],
            command_filters: vec!["--status", "--waitreason", "--func", "--frames"],
            examples: vec![
                "kkrow show goroutines --status IO --json",
                "kkrow show goroutines --func ServeHTTP --frames",
            ],
        },
        ShowCommandCapability {
            command: "objects",
            category: "runtime",
            description: "Typed runtime heap/stack objects (Go/Native/Rust) with optional boilerplate inclusion and full fields",
            output_mode: "list",
            schema: "runtime_objects/v1",
            tables: vec!["runtime_objects"],
            global_filters: vec!["--node", "--pod", "--pid", "--target-id"],
            command_filters: vec!["--type", "--kind", "--category", "--include-boilerplate", "--search", "--detail"],
            examples: vec!["kkrow show objects --type http.Request --detail --json"],
        },
        ShowCommandCapability {
            command: "roots",
            category: "runtime",
            description: "Runtime GC/stack/global roots pointing into typed runtime objects",
            output_mode: "list",
            schema: "runtime_roots/v1",
            tables: vec!["runtime_roots"],
            global_filters: vec!["--node", "--pod", "--pid", "--target-id"],
            command_filters: vec!["--kind", "--object", "--func"],
            examples: vec!["kkrow show roots --json"],
        },
        ShowCommandCapability {
            command: "links",
            category: "runtime",
            description: "Directed runtime object reference graph edges (struct fields, slices, maps, interfaces)",
            output_mode: "list",
            schema: "runtime_links/v1",
            tables: vec!["runtime_links"],
            global_filters: vec!["--node", "--pod", "--pid", "--target-id"],
            command_filters: vec!["--source", "--dst", "--relationship", "--member"],
            examples: vec!["kkrow show links --source <OBJECT_ID> --json"],
        },
        ShowCommandCapability {
            command: "bindings",
            category: "runtime",
            description: "Kernel resources linked to runtime objects or process FDs. object_backed is true when the object exists on the same node and target.",
            output_mode: "list",
            schema: "resource_bindings/v1",
            tables: vec!["resource_bindings", "runtime_objects"],
            global_filters: vec!["--node", "--pod", "--pid", "--target-id"],
            command_filters: vec!["--runtime", "--resource-kind", "--object", "--object-backed", "--comm"],
            examples: vec!["kkrow show bindings --json", "kkrow show bindings --object-backed --runtime go --resource-kind socket"],
        },
        ShowCommandCapability {
            command: "memory",
            category: "memory",
            description: "Raw memory inventory: regions, capture gaps, stored extents, ELF PT_NOTE records, ELF thread contexts, and ELF file mappings",
            output_mode: "list",
            schema: "memory_regions/v1",
            tables: vec![
                "memory_regions",
                "memory_gaps",
                "memory_extents",
                "elf_notes",
                "elf_threads",
                "elf_file_mappings",
            ],
            global_filters: vec!["--node", "--target-id"],
            command_filters: vec!["--kind", "--input", "--status", "--path"],
            examples: vec![
                "kkrow show memory --kind regions --json",
                "kkrow show memory --kind gaps --json",
                "kkrow show memory --kind threads --json",
            ],
        },
        ShowCommandCapability {
            command: "structure",
            category: "kernel",
            description: "Kernel ISF type layouts, stored kernel structures (with pre-decoded fields), and indexed field reads",
            output_mode: "list_or_item",
            schema: "kernel_structures/v1",
            tables: vec!["kernel_type_layouts", "kernel_structures", "kernel_field_reads", "content_blobs"],
            global_filters: vec!["--node"],
            command_filters: vec!["--layouts", "--type", "--addr", "--owner-kind", "--owner-key", "--field", "--fields"],
            examples: vec![
                "kkrow show structure --layouts --json",
                "kkrow show structure --type task_struct --json",
                "kkrow show structure --type task_struct --addr 0xffff888001234000 --json",
            ],
        },
        ShowCommandCapability {
            command: "secrets",
            category: "kubernetes",
            description: "Recovered unmasked credentials, Kubernetes JWT tokens, holder mismatches, cross-pod spread, and sightings",
            output_mode: "list",
            schema: "secrets/v1",
            tables: vec!["secrets", "secret_sightings"],
            global_filters: vec!["--node", "--pod"],
            command_filters: vec!["--kind", "--mismatch-only", "--cross-pod", "--cross-node", "--sightings"],
            examples: vec![
                "kkrow show secrets --mismatch-only --json",
                "kkrow show secrets --sightings --json",
            ],
        },
        ShowCommandCapability {
            command: "sessions",
            category: "network",
            description: "Recovered application-layer sessions (HTTP/1, HTTP/2, gRPC, TLS/kTLS, CRI, DB, SSH, WebSocket, AEAD-decrypted)",
            output_mode: "list",
            schema: "sessions/v1",
            tables: vec!["sessions"],
            global_filters: vec!["--node", "--pod", "--pid", "--target-id"],
            command_filters: vec!["--protocol", "--source-kind", "--direction", "--state", "--decrypted-only", "--search"],
            examples: vec!["kkrow show sessions --protocol http --json"],
        },
        ShowCommandCapability {
            command: "between",
            category: "kubernetes",
            description: "4-tier intra-node and cross-node pod/peer communication relations",
            output_mode: "list",
            schema: "peer_relations/v1",
            tables: vec!["peer_relations"],
            global_filters: vec!["--node", "--pod"],
            command_filters: vec!["--peer", "--tier", "--kind", "--cross-node-only"],
            examples: vec!["kkrow show between --cross-node-only --json"],
        },
        ShowCommandCapability {
            command: "drift",
            category: "kubernetes",
            description: "Container filesystem drift, memfd/unlinked executables, and AEAD-decrypted recovered files",
            output_mode: "list",
            schema: "drift_files/v1",
            tables: vec!["drift_files"],
            global_filters: vec!["--node", "--pod", "--pid"],
            command_filters: vec!["--kind", "--unlinked-only", "--decrypted-only", "--path"],
            examples: vec!["kkrow show drift --unlinked-only --json"],
        },
        ShowCommandCapability {
            command: "diff",
            category: "kubernetes",
            description: "Precomputed baseline-vs-candidate replica differences across 6 categories",
            output_mode: "list",
            schema: "replica_differences/v1",
            tables: vec!["replica_differences"],
            global_filters: vec!["--node", "--pod"],
            command_filters: vec!["--stem", "--category", "--severity"],
            examples: vec!["kkrow show diff --json"],
        },
        ShowCommandCapability {
            command: "indicators",
            category: "provenance",
            description: "Observed indicators with provenance and any saved VirusTotal reputation for their public IP or domain",
            output_mode: "list",
            schema: "indicators/v1",
            tables: vec!["indicators"],
            global_filters: vec!["--node", "--pod", "--pid"],
            command_filters: vec!["--kind", "--value", "--with-reputation", "--scope", "--distinct"],
            examples: vec!["kkrow show indicators --kind ip --json"],
        },
        ShowCommandCapability {
            command: "activities",
            category: "provenance",
            description: "Materialized KAIROS 9-verb Subject -> Verb(+Data) -> Object provenance graph rows and backing evidence offsets",
            output_mode: "list",
            schema: "activities/v1",
            tables: vec!["activities", "activity_evidence"],
            global_filters: vec!["--node", "--pod"],
            command_filters: vec![
                "--target-only",
                "--exclude-namespace",
                "--verb",
                "--subject",
                "--object",
                "--subject-kind",
                "--object-kind",
                "--state",
                "--certainty",
                "--with-data-only",
                "--evidence",
            ],
            examples: vec![
                "kkrow show activities --state in_progress --json",
                "kkrow show activities --verb send --with-data-only --evidence --json",
            ],
        },
        ShowCommandCapability {
            command: "timeline",
            category: "provenance",
            description: "Chronologically ordered view of activities, kernel logs, and node capture windows",
            output_mode: "list",
            schema: "timeline/v1",
            tables: vec!["activities", "kernel_log", "capture_nodes"],
            global_filters: vec!["--node", "--pod"],
            command_filters: vec!["--target-only", "--exclude-namespace", "--state", "--include-log"],
            examples: vec!["kkrow show timeline --json"],
        },
        ShowCommandCapability {
            command: "find",
            category: "discovery",
            description: "Universal cross-table search across processes, pods, files, sockets, buffers, sessions, secrets, drift, code units, goroutines, objects, activities, indicators, logs, and carved artifacts",
            output_mode: "list",
            schema: "find_hits/v1",
            tables: vec![
                "processes",
                "pods",
                "files",
                "open_files",
                "vmas",
                "sockets",
                "data_buffers",
                "sessions",
                "secrets",
                "drift_files",
                "code_units",
                "goroutines",
                "runtime_objects",
                "activities",
                "indicators",
                "kernel_log",
                "carved_artifacts",
                "host_accesses",
                "peer_relations",
                "code_anomalies",
            ],
            global_filters: vec!["--node", "--pod"],
            command_filters: vec!["<QUERY>"],
            examples: vec!["kkrow show find 10.244. --json", "kkrow show find memfd --json"],
        },
        ShowCommandCapability {
            command: "entity",
            category: "discovery",
            description: "Unified entity inspector returning full record, linked activities, referenced content blobs, related reconstructed code, and resource bindings",
            output_mode: "item",
            schema: "entity_detail/v1",
            tables: vec![
                "processes",
                "pods",
                "files",
                "file_extents",
                "sockets",
                "socket_owners",
                "socket_filters",
                "pipes",
                "data_buffers",
                "sessions",
                "secrets",
                "secret_sightings",
                "drift_files",
                "code_units",
                "code_edges",
                "goroutines",
                "runtime_objects",
                "activities",
                "activity_evidence",
                "kernel_structures",
                "kernel_field_reads",
                "indicators",
                "code_anomalies",
                "carved_artifacts",
                "host_accesses",
                "peer_relations",
                "resource_bindings",
                "content_blobs",
            ],
            global_filters: vec!["--node"],
            command_filters: vec!["<KIND>", "<ID>"],
            examples: vec![
                "kkrow show entity process <PROCESS_KEY> --json",
                "kkrow show entity code_unit <UNIT_ID> --json",
                "kkrow show entity activity 1 --json",
            ],
        },
        ShowCommandCapability {
            command: "bytes",
            category: "memory",
            description: "List shared blobs, read by SHA-256, or read a node's bytes by input ID and address. --node applies to address reads.",
            output_mode: "list_or_item",
            schema: "content_blobs/v1",
            tables: vec!["content_blobs", "memory_regions", "memory_extents"],
            global_filters: vec!["--node"],
            command_filters: vec!["--sha256", "--input", "--addr", "--byte-offset", "--length", "--format", "--list"],
            examples: vec![
                "kkrow show bytes --sha256 <HEX_PREFIX> --format utf8 --json",
                "kkrow show bytes --input <INPUT_ID> --addr 0x401000 --length 256 --format hex --json",
                "kkrow show bytes --list --json",
            ],
        },
    ];

    let mut table_coverage: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for cmd in &commands {
        for &tbl in &cmd.tables {
            let entry = table_coverage.entry(tbl.to_string()).or_default();
            if !entry.iter().any(|c| c == cmd.command) {
                entry.push(cmd.command.to_string());
            }
        }
    }

    CapabilitiesCatalog {
        schema_version: 13,
        total_tables: table_coverage.len(),
        fundamental_verbs: [
            "start", "close", "clone", "open", "exec", "read", "write", "send", "receive",
        ]
        .into_iter()
        .map(String::from)
        .collect(),
        temporal_states: vec!["in_progress", "retained", "residual"],
        commands,
        schema_variants: BTreeMap::from([
            (
                "processes",
                BTreeMap::from([("--candidates", "process_candidates/v1")]),
            ),
            (
                "files",
                BTreeMap::from([
                    ("--save-to", "saved_file/v1"),
                    ("--extents (extent list)", "file_extents/v1"),
                ]),
            ),
            (
                "sockets",
                BTreeMap::from([("--filters", "socket_filters/v1")]),
            ),
            (
                "code",
                BTreeMap::from([
                    (
                        "--edges / --caller / --callee / --edge-kind",
                        "code_edges/v1",
                    ),
                    ("<SELECTOR> / --unit", "code_unit_detail/v1"),
                ]),
            ),
            ("flow", BTreeMap::from([("<FUNCTION>", "call_flow/v1")])),
            (
                "memory",
                BTreeMap::from([
                    ("--kind gaps", "memory_gaps/v1"),
                    ("--kind extents", "memory_extents/v1"),
                    ("--kind notes", "elf_notes/v1"),
                    ("--kind threads", "elf_threads/v1"),
                    ("--kind mappings", "elf_file_mappings/v1"),
                ]),
            ),
            (
                "structure",
                BTreeMap::from([
                    ("--layouts", "kernel_type_layouts/v1"),
                    ("--fields", "kernel_field_reads/v1"),
                    ("--type with --addr", "kernel_structure_detail/v1"),
                ]),
            ),
            (
                "secrets",
                BTreeMap::from([("--sightings", "secret_sightings/v1")]),
            ),
            (
                "bytes",
                BTreeMap::from([("--sha256 / --input with --addr", "bytes/v1")]),
            ),
        ]),
        table_coverage,
        optional_tables: BTreeMap::from([("ioc_reputation", "indicators")]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blob_store::SCHEMA_V13;
    use std::collections::BTreeSet;

    #[test]
    fn capabilities_covers_all_51_schema_v13_tables() {
        let mut schema_tables = BTreeSet::new();
        for line in SCHEMA_V13.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("CREATE TABLE ") {
                let name = rest
                    .split(|c: char| c.is_whitespace() || c == '(')
                    .next()
                    .unwrap_or("")
                    .trim();
                if !name.is_empty() {
                    schema_tables.insert(name.to_string());
                }
            }
        }
        assert_eq!(
            schema_tables.len(),
            51,
            "schema_v13.sql must define exactly 51 tables"
        );

        let catalog = build_capabilities_catalog();
        let covered: BTreeSet<String> = catalog.table_coverage.keys().cloned().collect();
        let missing: Vec<_> = schema_tables.difference(&covered).cloned().collect();
        let extra: Vec<_> = covered.difference(&schema_tables).cloned().collect();
        assert!(
            missing.is_empty(),
            "show capabilities has blind spots for tables: {missing:?}"
        );
        assert!(
            extra.is_empty(),
            "show capabilities lists nonexistent tables: {extra:?}"
        );
        assert_eq!(catalog.total_tables, 51);
    }
}
