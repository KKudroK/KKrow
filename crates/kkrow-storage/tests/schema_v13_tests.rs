//! Comprehensive Schema v13 storage & read-only AnalysisReader integration tests.
//!
//! Verifies:
//! 1. Exact 51 STRICT physical tables, 0 views, 0 FK violations, 0 legacy sidecars/staging DBs.
//! 2. Raw vs LZ4 byte-for-byte parity in `content_blobs`.
//! 3. Standalone moved `analysis.db` operation (without original dump files).
//! 4. Pre-v13 DB rejection, interrupted `view_state='building'` rejection, read-only enforcement.
//! 5. Multi-node 2-node cluster merge with identical PIDs and virtual addresses (`correlate_existing_node_dirs`).
//! 6. Standalone code reconstruction (`code_units`, `code_edges`, disassembly/pseudocode/rust-like/CFG/calls/args)
//!    and recursive SQL CTE `call_flow` (callees/callers/both + cycle safety) with zero activity linkage.
//! 7. Zero-blind-spot direct queries covering ALL 51 physical tables + `find` + `entity` + `bytes` + `save_file`.

use kkrow_storage::{
    addr_to_blob, build_capabilities_catalog, correlate_existing_node_dirs, save_file_with_limit,
    AnalysisReader, FunctionFlowArgument, FunctionFlowBlock, FunctionFlowCall, FunctionFlowEdge,
    QueryFilter, StoredFunctionFlow, SCHEMA_V13,
};
use rusqlite::{params, Connection};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use tempfile::TempDir;

fn put_blob(conn: &Connection, raw: &[u8]) -> Vec<u8> {
    let sha: [u8; 32] = Sha256::digest(raw).into();
    conn.execute(
        "INSERT OR IGNORE INTO content_blobs(sha256, encoding, raw_length, data)
         VALUES (?1, 'raw', ?2, ?3)",
        params![&sha[..], raw.len() as i64, raw],
    )
    .unwrap();
    sha.to_vec()
}

/// Populate a rich, FK-valid Schema v13 `analysis.db` with representative rows across ALL 51 tables.
fn seed_full_v13_catalog(db_path: &Path, node_id: &str, node_name: &str, pod_ip: &str) {
    let conn = Connection::open(db_path).unwrap();
    conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
    conn.execute_batch(SCHEMA_V13).unwrap();

    // 1. Metadata (5 tables)
    conn.execute(
        "INSERT INTO analysis_runs(run_id, schema_version, tool_version, mode, started_at, finished_at, overall_status, view_state, total_nodes, total_pods, total_processes, total_activities, summary_json)
         VALUES ('run-v13-1', 13, '1.0.1', 'single', '2026-12-01T00:00:00Z', '2026-12-01T00:00:05Z', 'complete', 'complete', 1, 1, 2, 2, '{\"test\":true}')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO capture_nodes(node_id, run_id, node_name, boot_id, capture_id, kernel_release, capture_policy, policy_status, policy_note, ram_bytes_total, selected_bytes, excluded_bytes, kaslr_slide_be, root_pgt_phys_be, capture_started_at, capture_ended_at, capture_started_ns, capture_ended_ns, isolation_status, overall_status, isf_path)
         VALUES (?1, 'run-v13-1', ?2, 'boot-1', 'cap:test', '6.8.0', 'full', 'RECOVERED_FULL', '', 1048576, 1048576, 0, ?3, ?4, '2026-12-01T00:00:00Z', '2026-12-01T00:00:01Z', 1000, 2000, 'complete', 'complete', 'kernel.isf.json')",
        params![node_id, node_name, &addr_to_blob(0x1000_0000)[..], &addr_to_blob(0x2000_0000)[..]],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO inputs(node_id, input_id, run_id, input_kind, file_path, sha256, size_bytes, capture_status, address_space, target_id, inventory_status)
         VALUES (?1, 'inp:core1', 'run-v13-1', 'elf_core', 'core.100', 'abcd', 4096, 'complete', 'process_virtual', 'tgt:100', 'complete')",
        params![node_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO diagnostics(node_id, stage, severity, code, target_id, message, detail_json)
         VALUES (?1, 'runtime', 'warning', 'partial_stack', 'tgt:100', 'truncated top frame', '{\"frames\":1}')",
        params![node_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO coverage(node_id, subsystem, scope_kind, item_count, capped, limit_value, omitted_count, status, note)
         VALUES (?1, 'processes', 'node', 2, 0, 10000, 0, 'complete', 'ok')",
        params![node_id],
    )
    .unwrap();

    // 2. Raw Memory & ELF Core Inventory (7 tables)
    let raw_mem = b"ELF_PAGE_PAYLOAD_HELLO_WORLD_1234567890";
    let mem_sha = put_blob(&conn, raw_mem);
    conn.execute(
        "INSERT INTO memory_regions(node_id, input_id, region_index, start_addr_be, byte_length, file_offset, file_length, flags, status, kind, path)
         VALUES (?1, 'inp:core1', 0, ?2, 4096, 64, 4096, 5, 'captured', 'pt_load', '/app/server')",
        params![node_id, &addr_to_blob(0x400000)[..]],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO memory_gaps(node_id, input_id, gap_index, start_addr_be, byte_length, status, reason, errno)
         VALUES (?1, 'inp:core1', 0, ?2, 4096, 'not_captured', 'guard_page', 14)",
        params![node_id, &addr_to_blob(0x500000)[..]],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO memory_extents(node_id, input_id, region_index, extent_offset, byte_length, status, source_file_offset, content_sha256)
         VALUES (?1, 'inp:core1', 0, 0, ?2, 'stored', 64, ?3)",
        params![node_id, raw_mem.len() as i64, &mem_sha[..]],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO elf_notes(node_id, input_id, note_index, note_name, note_type, kind, file_offset, descriptor_length, decode_state, content_sha256, decoded_json)
         VALUES (?1, 'inp:core1', 0, 'CORE', 1, 'NT_PRSTATUS', 128, 336, 'decoded', ?2, '{\"pid\":100}')",
        params![node_id, &mem_sha[..]],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO elf_threads(node_id, input_id, thread_index, tid, pid, ppid, rip_be, rsp_be, regs_json)
         VALUES (?1, 'inp:core1', 0, 100, 100, 1, ?2, ?3, '{\"rip\":\"0x401000\"}')",
        params![node_id, &addr_to_blob(0x401000)[..], &addr_to_blob(0x7fff0000)[..]],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO elf_file_mappings(node_id, input_id, mapping_index, start_va_be, end_va_be, page_offset, perms, path, source)
         VALUES (?1, 'inp:core1', 0, ?2, ?3, 0, 'r-xp', '/app/server', 'nt_file')",
        params![node_id, &addr_to_blob(0x400000)[..], &addr_to_blob(0x410000)[..]],
    )
    .unwrap();

    // 3. Kernel ISF Inventory (3 tables)
    let raw_struct = vec![0x42u8; 64];
    let raw_struct_sha = put_blob(&conn, &raw_struct);
    let dec_struct = serde_json::to_vec(&json!([
        {"name": "pid", "type": "int", "offset": 1200, "value": "100"},
        {"name": "comm", "type": "char[16]", "offset": 1600, "value": "server"}
    ]))
    .unwrap();
    let dec_struct_sha = put_blob(&conn, &dec_struct);
    conn.execute(
        "INSERT INTO kernel_type_layouts(node_id, type_name, size_bytes, fields_json)
         VALUES (?1, 'task_struct', 9216, '[{\"name\":\"pid\",\"offset\":1200,\"type\":\"int\"}]')",
        params![node_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO kernel_structures(node_id, type_name, addr_be, size_bytes, status, available_bytes, fragment_count, owner_kind, owner_key, spans_json, content_sha256, decoded_sha256)
         VALUES (?1, 'task_struct', ?2, 64, 'complete', 64, 1, 'process', '100:1', '[]', ?3, ?4)",
        params![node_id, &addr_to_blob(0xffff_8880_0100_0000)[..], &raw_struct_sha[..], &dec_struct_sha[..]],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO kernel_field_reads(node_id, type_name, addr_be, field_ordinal, field_name, field_type, byte_offset, bit_offset, bit_length, status, decoded_value, raw_hex, pointer_target_be)
         VALUES (?1, 'task_struct', ?2, 0, 'pid', 'int', 1200, 0, 32, 'available', '100', '64000000', NULL)",
        params![node_id, &addr_to_blob(0xffff_8880_0100_0000)[..]],
    )
    .unwrap();

    // 4. Processes, Candidates, Threads, VMAs, Code Anomalies, Namespaces (6 tables)
    let pod_uid = format!("pod-uid-{node_id}");
    conn.execute(
        "INSERT INTO pods(node_id, pod_uid, pod_name, pod_namespace, pod_ip, state, netns_inum, mntns_inum, pause_pid, confidence, live_proc_count, dead_proc_count, target_count, open_socket_count, secret_count, drift_count, activity_count)
         VALUES (?1, ?2, 'api-0', 'prod', ?3, 'running', 4026532200, 4026532201, 99, 'high', 2, 0, 1, 1, 1, 1, 2)",
        params![node_id, &pod_uid, pod_ip],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO processes(node_id, process_key, lifecycle, target_id, host_pid, host_tgid, ppid, comm, exe_path, exe_unlinked, starttime_ticks, start_boottime_ns, task_addr_be, uid, euid, pod_uid, pod_name, pod_namespace, runtime_family, runtime_version, match_status, argv_json, environ_json)
         VALUES (?1, '100:1', 'live', 'tgt:100', 100, 100, 1, 'server', '/app/server', 0, 100, 1000000000, ?2, 0, 0, ?3, 'api-0', 'prod', 'go', 'go1.22.5', 'matched', '[\"/app/server\",\"--port=8080\"]', '[\"API_KEY=raw_unmasked_value_99\"]')",
        params![node_id, &addr_to_blob(0xffff_8880_0100_0000)[..], &pod_uid],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO processes(node_id, process_key, lifecycle, host_pid, ppid, parent_process_key, parent_comm, comm, exe_path, exe_unlinked, starttime_ticks, start_boottime_ns, pod_uid, pod_name, pod_namespace, match_status, argv_json)
         VALUES (?1, '200:2', 'exited_slab', 200, 100, '100:1', 'server', 'worker', '/memfd:payload', 1, 200, 2000000000, ?2, 'api-0', 'prod', 'kernel_only', '[\"/memfd:payload\"]')",
        params![node_id, &pod_uid],
    )
    .unwrap();
    conn.execute("UPDATE processes SET exec_layer='overlay_upper', exec_backing_path='/var/lib/containerd/snapshots/42/fs/app/server' WHERE process_key='100:1'", []).unwrap();
    conn.execute(
        "INSERT INTO process_candidates(node_id, target_id, candidate_key, host_pid, core_starttime_ticks, kernel_process_key, kernel_starttime_ticks, candidate_status, basis)
         VALUES (?1, 'tgt:100', 'cand:1', 100, 100, '100:1', 100, 'selected', 'exact_pid_and_starttime')",
        params![node_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO threads(node_id, process_key, tid, comm, state, on_cpu, syscall_nr, syscall_name, path_arg)
         VALUES (?1, '100:1', 100, 'server', 'RUNNING', 1, 0, 'read', '/etc/secret.conf')",
        params![node_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO vmas(node_id, process_key, start_va_be, end_va_be, perms, flags, file_offset, path, unlinked, is_anonymous, is_exec, is_writable)
         VALUES (?1, '100:1', ?2, ?3, 'rwxp', 7, 0, NULL, 0, 1, 1, 1)",
        params![node_id, &addr_to_blob(0x7f00_0000)[..], &addr_to_blob(0x7f00_1000)[..]],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO code_anomalies(node_id, process_key, vma_start_va_be, page_va_be, anomaly_kind, backing_path, byte_length, diff_bytes, content_sha256)
         VALUES (?1, '100:1', ?2, ?2, 'anon_rwx_code', NULL, 4096, 64, ?3)",
        params![node_id, &addr_to_blob(0x7f00_0000)[..], &mem_sha[..]],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO namespaces(node_id, ns_kind, ns_inum, is_host_init, process_count)
         VALUES (?1, 'net', 4026531992, 1, 10)",
        params![node_id],
    )
    .unwrap();

    // 5. Files, IPC, Network, Host Access (11 tables)
    let file_bytes = b"SECRET_FILE_CONTENT_LINE_1\nSECRET_FILE_CONTENT_LINE_2\n";
    let file_sha = put_blob(&conn, file_bytes);
    let file_sha_hex = hex::encode(&file_sha);
    conn.execute(
        "INSERT INTO open_files(node_id, process_key, fd, kind, path, f_pos, f_mode, unlinked)
         VALUES (?1, '100:1', 3, 'regular', '/etc/secret.conf', 54, 1, 0)",
        params![node_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO files(node_id, file_id, path, fs_type, size_bytes, cached_pages, cached_bytes, unlinked, status, sha256)
         VALUES (?1, 'file:1', '/etc/secret.conf', 'overlay', ?2, 1, ?2, 0, 'complete', ?3)",
        params![node_id, file_bytes.len() as i64, &file_sha_hex],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO file_extents(node_id, file_id, file_offset, phys_addr_be, source_file_offset, byte_length, content_sha256)
         VALUES (?1, 'file:1', 0, ?2, 4096, ?3, ?4)",
        params![node_id, &addr_to_blob(0x10000)[..], file_bytes.len() as i64, &file_sha[..]],
    )
    .unwrap();
    let pipe_bytes = b"pipe_msg_payload";
    let pipe_sha = put_blob(&conn, pipe_bytes);
    conn.execute(
        "INSERT INTO pipes(node_id, pipe_inode_addr_be, ring_size, head, tail, readers, writers, files, unread_bytes, unread_sha256, preview_text)
         VALUES (?1, ?2, 16, 1, 0, 1, 1, 2, ?3, ?4, 'pipe_msg_payload')",
        params![node_id, &addr_to_blob(0xffff_8880_0200_0000)[..], pipe_bytes.len() as i64, &pipe_sha[..]],
    )
    .unwrap();
    let sk_be = addr_to_blob(0xffff_8880_0300_0000);
    conn.execute(
        "INSERT INTO sockets(node_id, sock_addr_be, netns_inum, family, protocol, state, src_ip, src_port, dst_ip, dst_port, is_timewait, has_ktls)
         VALUES (?1, ?2, 4026532200, 'AF_INET', 'tcp', 'ESTABLISHED', ?3, 50000, '10.244.2.9', 443, 0, 1)",
        params![node_id, &sk_be[..], pod_ip],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO socket_owners(node_id, sock_addr_be, process_key, fd, host_pid, pod_uid)
         VALUES (?1, ?2, '100:1', 5, 100, ?3)",
        params![node_id, &sk_be[..], &pod_uid],
    )
    .unwrap();
    let bpf_sha = put_blob(&conn, b"BPF_BYTES");
    conn.execute(
        "INSERT INTO socket_filters(node_id, sock_addr_be, filter_index, filter_kind, insn_count, summary, content_sha256)
         VALUES (?1, ?2, 0, 'cbpf', 4, 'allow tcp port 443', ?3)",
        params![node_id, &sk_be[..], &bpf_sha[..]],
    )
    .unwrap();
    let skb_bytes = b"POST /exfil HTTP/1.1\r\nHost: 10.244.2.9\r\n\r\ntoken=abc";
    let skb_sha = put_blob(&conn, skb_bytes);
    conn.execute(
        "INSERT INTO data_buffers(node_id, buffer_kind, direction, temporal_state, process_key, fd, sock_addr_be, phys_addr_be, source_file_offset, byte_length, content_sha256, preview_text)
         VALUES (?1, 'socket_skb', 'send', 'in_progress', '100:1', 5, ?2, ?3, 8192, ?4, ?5, 'POST /exfil HTTP/1.1')",
        params![node_id, &sk_be[..], &addr_to_blob(0x20000)[..], skb_bytes.len() as i64, &skb_sha[..]],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO conntrack(node_id, ct_addr_be, protocol, orig_src_ip, orig_src_port, orig_dst_ip, orig_dst_port, reply_src_ip, reply_src_port, reply_dst_ip, reply_dst_port, translated)
         VALUES (?1, ?2, 'tcp', ?3, 50000, '10.96.0.1', 443, '10.244.2.9', 443, ?3, 50000, 1)",
        params![node_id, &addr_to_blob(0xffff_8880_0400_0000)[..], pod_ip],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO neighbors(node_id, neigh_addr_be, ip_addr, mac_addr, dev_name, state)
         VALUES (?1, ?2, '10.244.2.9', 'aa:bb:cc:dd:ee:ff', 'eth0', 'REACHABLE')",
        params![node_id, &addr_to_blob(0xffff_8880_0500_0000)[..]],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO host_accesses(access_id, node_id, process_key, host_pid, pod_uid, pod_name, access_kind, severity, status, resource_path, host_path, basis)
         VALUES (?1, ?2, '100:1', 100, ?3, 'api-0', 'host_mount_rw', 'high', 'observed', '/host', '/', 'mnt_root_match')",
        params![format!("ha:{node_id}:1"), node_id, &pod_uid],
    )
    .unwrap();

    // 6. Kernel Remnants (2 tables)
    conn.execute(
        "INSERT INTO kernel_log(node_id, seq, timestamp_ns, level, facility, message)
         VALUES (?1, 1, 500000, 4, 0, 'TCP established from api-0')",
        params![node_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO carved_artifacts(node_id, artifact_kind, phys_addr_be, source_file_offset, byte_length, pod_uid, content_sha256, preview_text)
         VALUES (?1, 'k8s_pod_json', ?2, 16384, 32, ?3, ?4, '{\"kind\":\"Pod\"}')",
        params![node_id, &addr_to_blob(0x30000)[..], &pod_uid, &mem_sha[..]],
    )
    .unwrap();

    // 7. Code Reconstruction & Runtime (7 tables) — NOTE: standalone code NOT linked to any activity!
    let mc_sha = put_blob(
        &conn,
        &[0x55, 0x48, 0x89, 0xe5, 0xe8, 0x10, 0x00, 0x00, 0x00, 0xc3],
    );
    let flow_main = StoredFunctionFlow {
        status: "complete".into(),
        issues: vec![],
        gaps: vec![],
        cfg_closed: Some(true),
        instruction_count: 10,
        disassembly_text: Some(
            "0x401000: push rbp\n0x401004: call main.helper\n0x401009: ret".into(),
        ),
        pseudocode_text: Some(
            "func main.handle(req) {\n  if req.len > 0 { main.helper(\"/etc/secret.conf\") }\n}"
                .into(),
        ),
        pseudocode_mode: Some("structured".into()),
        pseudocode_line_map: vec![json!({"line": 2, "pc": "0x401004"})],
        rust_like_text: Some("fn handle(req: &[u8]) { helper(\"/etc/secret.conf\"); }".into()),
        rust_like_mode: Some("decompiled".into()),
        rust_like_line_map: vec![],
        literals: vec![json!({"addr": "0x480000", "text": "/etc/secret.conf"})],
        machine_code_sha256: Some(hex::encode(&mc_sha)),
        blocks: vec![FunctionFlowBlock {
            start: "0x401000".into(),
            end: "0x40100a".into(),
            instructions: 10,
            terminator: "ret".into(),
            terminator_pc: Some("0x401009".into()),
            condition: Some("rax != 0".into()),
        }],
        edges: vec![FunctionFlowEdge {
            source: "0x401000".into(),
            target: Some("0x40100a".into()),
            kind: "fallthrough".into(),
            status: "resolved".into(),
            in_cycle: false,
        }],
        calls: vec![FunctionFlowCall {
            pc: "0x401004".into(),
            block: Some("0x401000".into()),
            target: Some("0x401100".into()),
            target_name: Some("main.helper".into()),
            kind: "direct".into(),
            target_status: "resolved".into(),
            target_basis: Some("symtab".into()),
            arg_status: "recovered".into(),
            arguments: vec![FunctionFlowArgument {
                name: "path".into(),
                location: "rax".into(),
                status: "resolved".into(),
                value: Some("0x480000".into()),
                captured_text: Some("/etc/secret.conf".into()),
                origin_pcs: vec!["0x401001".into()],
                source: None,
                value_class: Some("string".into()),
                length: Some(16),
                capacity: None,
                width_bits: Some(64),
                whole_return: false,
                input_use: None,
            }],
            legacy_arg_candidates: vec![],
            signature_basis: None,
            target_slot: None,
            reachability: "reachable".into(),
            tail: false,
        }],
        evidence: vec![],
    };
    let flow_bytes = serde_json::to_vec(&flow_main).unwrap();
    let flow_sha = put_blob(&conn, &flow_bytes);

    conn.execute(
        "INSERT INTO code_units(node_id, target_id, unit_id, input_id, module_path, name, kind, dialect, start_addr_be, end_addr_be, source_file, source_line, status, cfg_closed, detail_sha256)
         VALUES (?1, 'tgt:100', 'u:main', 'inp:core1', 'example.com/srv', 'main.handle', 'function', 'go', ?2, ?3, 'server.go', 42, 'complete', 1, ?4)",
        params![node_id, &addr_to_blob(0x401000)[..], &addr_to_blob(0x401050)[..], &flow_sha[..]],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO code_units(node_id, target_id, unit_id, input_id, module_path, name, kind, dialect, start_addr_be, end_addr_be, source_file, source_line, status, cfg_closed)
         VALUES (?1, 'tgt:100', 'u:helper', 'inp:core1', 'example.com/srv', 'main.helper', 'function', 'go', ?2, ?3, 'server.go', 88, 'complete', 1)",
        params![node_id, &addr_to_blob(0x401100)[..], &addr_to_blob(0x401140)[..]],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO code_units(node_id, target_id, unit_id, input_id, module_path, name, kind, dialect, start_addr_be, end_addr_be, status, cfg_closed)
         VALUES (?1, 'tgt:100', 'u:leaf', 'inp:core1', 'os', 'os.Open', 'function', 'go', ?2, ?3, 'complete', 1)",
        params![node_id, &addr_to_blob(0x401200)[..], &addr_to_blob(0x401230)[..]],
    )
    .unwrap();
    // Call chain with a cycle: u:main -> u:helper -> u:leaf -> u:helper
    conn.execute(
        "INSERT INTO code_edges(node_id, target_id, caller_unit_id, call_index, pc_be, callee_unit_id, callee_name, callee_addr_be, edge_kind, target_status, tail)
         VALUES (?1, 'tgt:100', 'u:main', 0, ?2, 'u:helper', 'main.helper', ?3, 'direct', 'resolved', 0)",
        params![node_id, &addr_to_blob(0x401004)[..], &addr_to_blob(0x401100)[..]],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO code_edges(node_id, target_id, caller_unit_id, call_index, pc_be, callee_unit_id, callee_name, callee_addr_be, edge_kind, target_status, tail)
         VALUES (?1, 'tgt:100', 'u:helper', 0, ?2, 'u:leaf', 'os.Open', ?3, 'direct', 'resolved', 0)",
        params![node_id, &addr_to_blob(0x401110)[..], &addr_to_blob(0x401200)[..]],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO code_edges(node_id, target_id, caller_unit_id, call_index, pc_be, callee_unit_id, callee_name, callee_addr_be, edge_kind, target_status, tail)
         VALUES (?1, 'tgt:100', 'u:leaf', 0, ?2, 'u:helper', 'main.helper', ?3, 'direct', 'resolved', 1)",
        params![node_id, &addr_to_blob(0x401210)[..], &addr_to_blob(0x401100)[..]],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO goroutines(node_id, target_id, goid, status_label, waitreason, top_func_name, frame_count, frames_json)
         VALUES (?1, 'tgt:100', 7, 'waiting', 'IO wait', 'runtime.gopark', 2, ?2)",
        params![node_id, json!([
            {"index":0, "function":"runtime.gopark"},
            {"index":1, "function":"main.handle", "source_file":format!("{node_name}/server.go")}
        ]).to_string()],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO runtime_objects(node_id, target_id, object_id, input_id, addr_be, type_name, object_kind, category, is_boilerplate, status, summary_text, fields_json)
         VALUES (?1, 'tgt:100', 'obj:req1', 'inp:core1', ?2, 'net/http.Request', 'struct', 'http', 0, 'complete', 'POST /exfil', '{\"Method\":\"POST\"}')",
        params![node_id, &addr_to_blob(0xc000100000)[..]],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO runtime_roots(node_id, target_id, root_id, input_id, kind, root_name, slot_addr_be, func_name, status, target_object_id, basis)
         VALUES (?1, 'tgt:100', 'root:1', 'inp:core1', 'stack', 'req', ?2, 'main.handle', 'resolved', 'obj:req1', 'dwarf_slot')",
        params![node_id, &addr_to_blob(0xc000050000)[..]],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO runtime_links(node_id, target_id, link_id, source_id, dst_id, relationship, member_name, status, basis)
         VALUES (?1, 'tgt:100', 'lnk:1', 'obj:req1', 'obj:hdr1', 'field', 'Header', 'resolved', 'ptr')",
        params![node_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO resource_bindings(node_id, target_id, process_key, runtime_family, object_id, handle_type, binding_kind, fd, resource_kind, resource_key, sock_addr_be, remote_endpoint, basis)
         VALUES (?1, 'tgt:100', '100:1', 'go', 'obj:req1', 'net.TCPConn', 'fd_exact', 5, 'socket', 'tcp:10.244.2.9:443', ?2, '10.244.2.9:443', 'go_netfd_exact')",
        params![node_id, &sk_be[..]],
    )
    .unwrap();

    // 8. Secrets, Sessions, Peer Relations, Drift, Diff (remaining 6 tables)
    let sec_id = format!("sec:{node_id}:1");
    conn.execute(
        "INSERT INTO secrets(secret_id, secret_kind, key_or_label, sha256_prefix, raw_value, jwt_namespace, jwt_service_account, origin_node_id, origin_pod_uid, origin_pod_name, sighting_count, cross_pod_spread, holder_mismatch)
         VALUES (?1, 'k8s_sa_jwt', 'Authorization', 'deadbeef', 'eyJhbGciOiJSUzI1NiJ9.raw_unmasked_jwt.sig', 'prod', 'api-sa', ?2, ?3, 'api-0', 1, 1, 1)",
        params![&sec_id, node_id, &pod_uid],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO secret_sightings(secret_id, node_id, pod_uid, pod_name, pod_namespace, process_key, host_pid, comm, location_kind, address_or_path, is_origin_pod)
         VALUES (?1, ?2, ?3, 'api-0', 'prod', '100:1', 100, 'server', 'heap_object', '0xc000100000', 1)",
        params![&sec_id, node_id, &pod_uid],
    )
    .unwrap();
    let sess_id = format!("sess:{node_id}:1");
    conn.execute(
        "INSERT INTO sessions(session_id, node_id, process_key, target_id, pod_uid, pod_name, host_pid, comm, source_kind, protocol, direction, temporal_state, fd, sock_addr_be, local_endpoint, remote_endpoint, method, path_or_uri, status_code, decrypted, byte_length, content_sha256, preview_text)
         VALUES (?1, ?2, '100:1', 'tgt:100', ?3, 'api-0', 100, 'server', 'go_tls', 'https', 'outbound', 'in_progress', 5, ?4, ?5, '10.244.2.9:443', 'POST', '/exfil', 200, 1, ?6, ?7, 'POST /exfil HTTP/1.1')",
        params![&sess_id, node_id, &pod_uid, &sk_be[..], format!("{pod_ip}:50000"), skb_bytes.len() as i64, &skb_sha[..]],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO peer_relations(relation_id, relation_kind, tier, src_node_id, src_pod_uid, src_pod_name, src_process_key, src_pid, src_endpoint, dst_node_id, dst_endpoint, service_vip, protocol, state, confidence)
         VALUES (?1, 'pod_to_external', 'tier1_live_socket', ?2, ?3, 'api-0', '100:1', 100, ?4, ?2, '10.244.2.9:443', '10.96.0.1', 'tcp', 'ESTABLISHED', 'high')",
        params![format!("rel:{node_id}:1"), node_id, &pod_uid, format!("{pod_ip}:50000")],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO drift_files(drift_id, node_id, pod_uid, pod_name, process_key, host_pid, drift_kind, backing_source, file_id, path, fs_type, size_bytes, recovered_bytes, unlinked, sha256, content_sha256, preview_text)
         VALUES (?1, ?2, ?3, 'api-0', '200:2', 200, 'memfd_fileless', 'page_cache', 'file:1', '/memfd:payload', 'tmpfs', ?4, ?4, 1, ?5, ?6, 'SECRET_FILE_CONTENT')",
        params![format!("drift:{node_id}:1"), node_id, &pod_uid, file_bytes.len() as i64, &file_sha_hex, &file_sha[..]],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO replica_differences(workload_stem, baseline_node_id, baseline_pod_uid, baseline_pod_name, candidate_node_id, candidate_pod_uid, candidate_pod_name, diff_category, severity, summary)
         VALUES ('api', ?1, ?2, 'api-0', ?1, ?2, 'api-0', 'drift', 'high', 'memfd executable present')",
        params![node_id, &pod_uid],
    )
    .unwrap();

    // 9. Indicators, Activities, Activity Evidence (3 tables)
    conn.execute(
        "INSERT INTO indicators(indicator_kind, indicator_value, node_id, pod_uid, process_key, host_pid, source_table, source_key, file_path)
         VALUES ('ip', '10.244.2.9', ?1, ?2, '100:1', 100, 'sockets', '0xffff888003000000', NULL)",
        params![node_id, &pod_uid],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO activities(node_id, subject_kind, subject_id, subject_label, subject_pod_uid, verb, object_kind, object_id, object_label, temporal_state, certainty, basis, order_ns, time_basis, session_id, content_sha256, data_bytes, data_preview)
         VALUES (?1, 'process', '100:1', 'server (pid=100, pod=api-0)', ?2, 'send', 'endpoint', 'tcp:10.244.2.9:443', 'tcp:10.244.2.9:443', 'in_progress', 'observed', 'socket_skb_and_go_tls', 1500000000, 'capture_window', ?3, ?4, ?5, 'POST /exfil HTTP/1.1')",
        params![node_id, &pod_uid, &sess_id, &skb_sha[..], skb_bytes.len() as i64],
    )
    .unwrap();
    let act1_id = conn.last_insert_rowid();
    conn.execute(
        "INSERT INTO activity_evidence(activity_id, ordinal, source_table, source_key, node_id, address_be, file_offset, byte_length)
         VALUES (?1, 0, 'data_buffers', '1', ?2, ?3, 8192, ?4)",
        params![act1_id, node_id, &addr_to_blob(0x20000)[..], skb_bytes.len() as i64],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO activities(node_id, subject_kind, subject_id, subject_label, subject_pod_uid, verb, object_kind, object_id, object_label, object_pod_uid, temporal_state, certainty, basis, order_ns, time_basis)
         VALUES (?1, 'process', '100:1', 'server (pid=100, pod=api-0)', ?2, 'clone', 'process', '200:2', 'worker (pid=200, pod=api-0)', ?2, 'residual', 'observed', 'exited_slab_ppid', 2000000000, 'start_boottime_ns')",
        params![node_id, &pod_uid],
    )
    .unwrap();

    // Verify 0 foreign key violations in seeded catalog.
    let fk_errors: i64 = conn
        .query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(fk_errors, 0, "Seeded Schema v13 catalog has FK violations");
}

#[test]
fn object_backed_bindings_require_the_same_target_before_paging() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("analysis.db");
    seed_full_v13_catalog(&path, "node:n1", "worker-1", "10.244.1.10");
    let db = Connection::open(&path).unwrap();
    // Sort the reused object ID ahead of the genuine binding to exercise pagination.
    db.execute(
        "INSERT INTO resource_bindings(binding_id, node_id, target_id, runtime_family,
            object_id, handle_type, binding_kind, resource_kind, resource_key, basis)
         VALUES (-1,'node:n1','other-target','go','obj:req1','kernel_fd',
            'process_socket_fd','socket','socket:other','process FD only')",
        [],
    )
    .unwrap();
    drop(db);
    let reader = AnalysisReader::open(dir.path()).unwrap();
    let filter = QueryFilter {
        limit: Some(1),
        ..Default::default()
    };
    let all = reader
        .resource_bindings(&filter, Some("go"), Some("socket"), None)
        .unwrap();
    assert_eq!(all.total, 2);
    assert!(!all.items[0].object_backed);
    let backed = reader
        .resource_bindings_with_object_filter(&filter, Some("go"), Some("socket"), None, true)
        .unwrap();
    assert_eq!(backed.total, 1);
    assert!(backed.items[0].object_backed);
    assert_eq!(backed.items[0].target_id, "tgt:100");
    for (name, total) in [("sErVeR", 1), ("worker", 0), ("port=8080", 0)] {
        let matching = reader
            .bindings(
                &filter,
                kkrow_storage::BindingFilter {
                    comm: Some(name),
                    resource_kind: Some("socket"),
                    object_id: Some("obj:req1"),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(matching.total, total);
        assert!(matching.items.iter().all(|b| b.target_id == "tgt:100"));
    }
}

#[test]
fn reader_covers_all_51_tables_standalone_and_enforces_read_only() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("analysis.db");
    seed_full_v13_catalog(&db_path, "node:n1", "worker-1", "10.244.1.10");

    let conn = Connection::open(&db_path).unwrap();
    let counts: (i64, i64) = conn.query_row(
        "SELECT sum(type='table'), sum(type='view') FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'",
        [], |r| Ok((r.get(0)?, r.get(1)?)),
    ).unwrap();
    assert_eq!(counts, (51, 0));
    assert!(conn
        .execute("UPDATE processes SET exec_layer='invalid_layer'", [])
        .is_err());
    drop(conn);

    // Move standalone analysis.db to a fresh directory to prove zero dump/sidecar dependency.
    let moved_dir = TempDir::new().unwrap();
    let moved_db = moved_dir.path().join("analysis.db");
    fs::copy(&db_path, &moved_db).unwrap();

    let reader = AnalysisReader::open(moved_dir.path()).unwrap();
    let f = QueryFilter::default();

    // Read-only enforcement: write statement must fail!
    assert!(reader
        .connection()
        .execute("DELETE FROM activities", [])
        .is_err());

    // Capabilities self-description covers 51/51 tables.
    let cap = build_capabilities_catalog();
    assert_eq!(cap.total_tables, 51);

    // Summary & metadata
    let sum = reader.summary().unwrap();
    assert_eq!(sum.schema_version, 13);
    assert_eq!(sum.counts.processes, 2);
    assert_eq!(sum.counts.code_units, 3);
    assert_eq!(sum.counts.code_edges, 3);
    assert_eq!(sum.counts.activities, 2);
    assert_eq!(reader.nodes(&f).unwrap().total, 1);
    assert_eq!(reader.inputs(&f, None, None).unwrap().total, 1);
    assert_eq!(reader.coverage(&f, None, false).unwrap().total, 1);
    assert_eq!(reader.diagnostics(&f, None, None, None).unwrap().total, 1);

    // Raw memory & standalone bytes (both by SHA-256 and by input_id + addr)
    assert_eq!(reader.list_blobs(&f).unwrap().total, 9);
    assert_eq!(
        reader.memory_regions(&f, None, None, None).unwrap().total,
        1
    );
    assert_eq!(reader.memory_gaps(&f, None, None).unwrap().total, 1);
    assert_eq!(reader.memory_extents(&f, None, None).unwrap().total, 1);
    assert_eq!(reader.elf_notes(&f, None).unwrap().total, 1);
    assert_eq!(reader.elf_threads(&f, None).unwrap().total, 1);
    assert_eq!(reader.elf_file_mappings(&f, None, None).unwrap().total, 1);

    let at_addr = reader
        .read_bytes_at_addr(None, "inp:core1", "0x400000", 16, "utf8", false)
        .unwrap();
    assert_eq!(at_addr.data, "ELF_PAGE_PAYLOAD");

    // Kernel ISF layouts, structures (with pre-decoded members), field reads
    assert_eq!(reader.kernel_type_layouts(&f, None).unwrap().total, 1);
    assert_eq!(
        reader
            .kernel_structures(&f, Some("task_struct"), None, None, None)
            .unwrap()
            .total,
        1
    );
    let sdetail = reader
        .kernel_structure_detail(None, "task_struct", "0xffff888001000000", None)
        .unwrap();
    assert!(sdetail.decoded_members.is_some());
    assert_eq!(sdetail.field_reads.len(), 1);
    assert_eq!(
        reader
            .kernel_field_reads(&f, Some("task_struct"), None, Some("pid"))
            .unwrap()
            .total,
        1
    );

    // Processes, candidates, threads, VMAs, anomalies, namespaces
    let procs = reader
        .processes(&f, None, None, None, None, None, false, false)
        .unwrap();
    assert_eq!(procs.total, 2);
    // Unmasked env value preserved verbatim!
    let live_proc = procs
        .items
        .iter()
        .find(|p| p.process_key == "100:1")
        .expect("live process 100:1");
    assert_eq!(live_proc.exec_layer.as_deref(), Some("overlay_upper"));
    assert_eq!(
        live_proc.exec_backing_path.as_deref(),
        Some("/var/lib/containerd/snapshots/42/fs/app/server")
    );
    assert!(live_proc
        .environ
        .iter()
        .any(|e| e == "API_KEY=raw_unmasked_value_99"));
    assert_eq!(reader.process_candidates(&f).unwrap().total, 1);
    assert_eq!(
        reader.threads(&f, None, Some("read"), true).unwrap().total,
        1
    );
    assert_eq!(
        reader
            .vmas(&f, None, true, true, true, false, None)
            .unwrap()
            .total,
        1
    );
    assert_eq!(reader.code_anomalies(&f, None, None).unwrap().total, 1);
    assert_eq!(
        reader
            .namespaces(&f, Some("net"), true, None)
            .unwrap()
            .total,
        1
    );

    // Files, file extents, standalone save_file, pipes, sockets + owners + filters, buffers, conntrack, neighbors, host_accesses, log, carved
    assert_eq!(
        reader
            .open_files(&f, None, None, None, false)
            .unwrap()
            .total,
        1
    );
    let files = reader
        .files(&f, None, Some("secret"), None, false, true, true)
        .unwrap();
    assert_eq!(files.total, 1);
    assert_eq!(files.items[0].extents.len(), 1);
    assert_eq!(reader.file_extents(&f, Some("file:1")).unwrap().total, 1);

    let export_dir = TempDir::new().unwrap();
    let saved = save_file_with_limit(
        moved_dir.path(),
        Some("file:1"),
        None,
        export_dir.path(),
        None,
        None,
    )
    .unwrap();
    assert_eq!(saved.recovered_bytes, 54);
    assert_eq!(saved.status, "complete");

    assert_eq!(reader.pipes(&f, true).unwrap().total, 1);
    let socks = reader
        .sockets(&f, Some("tcp"), None, None, Some(443), false, true, true)
        .unwrap();
    assert_eq!(socks.total, 1);
    assert_eq!(socks.items[0].owners.len(), 1);
    assert_eq!(socks.items[0].filters.len(), 1);
    assert_eq!(reader.socket_filters(&f).unwrap().total, 1);
    assert_eq!(
        reader
            .data_buffers(&f, Some("socket_skb"), Some("send"), None, Some("exfil"))
            .unwrap()
            .total,
        1
    );
    assert_eq!(
        reader
            .conntrack(&f, Some("tcp"), Some("10.96.0.1"), None, true)
            .unwrap()
            .total,
        1
    );
    assert_eq!(
        reader
            .neighbors(&f, Some("10.244.2.9"), None, Some("eth0"), None)
            .unwrap()
            .total,
        1
    );
    assert_eq!(
        reader.host_accesses(&f, None, Some("high")).unwrap().total,
        1
    );
    assert_eq!(
        reader
            .kernel_log(&f, None, None, Some("api-0"))
            .unwrap()
            .total,
        1
    );
    assert_eq!(reader.carved_artifacts(&f, None, None).unwrap().total, 1);

    // Code reconstruction (standalone, independent of activities!) & recursive CTE call_flow with cycle safety
    let units = reader
        .code_units(&f, None, Some("main."), None, Some("go"), None, None)
        .unwrap();
    assert_eq!(units.total, 2);
    let cdetail = reader.code_unit_detail(&f, "u:main").unwrap();
    let flow = cdetail.flow.as_ref().unwrap();
    assert!(flow
        .disassembly_text
        .as_deref()
        .unwrap()
        .contains("call main.helper"));
    assert!(flow
        .pseudocode_text
        .as_deref()
        .unwrap()
        .contains("main.helper"));
    assert!(flow
        .rust_like_text
        .as_deref()
        .unwrap()
        .contains("fn handle"));
    assert_eq!(flow.calls.len(), 1);
    assert_eq!(
        flow.calls[0].arguments[0].captured_text.as_deref(),
        Some("/etc/secret.conf")
    );
    assert!(flow.machine_code_sha256.is_some());
    let mc = reader
        .read_bytes_by_sha256(
            flow.machine_code_sha256.as_deref().unwrap(),
            0,
            64,
            "hex",
            false,
        )
        .unwrap();
    assert!(mc.data.starts_with("554889e5"));

    assert_eq!(
        reader
            .code_edges(&f, None, Some("os.Open"), None)
            .unwrap()
            .total,
        1
    );
    let cflow = reader
        .call_flow(&f, "main.handle", "callees", 5, true)
        .unwrap();
    // u:main -> u:helper (d=1), u:helper -> u:leaf (d=2), u:leaf -> u:helper skipped by cycle guard!
    assert_eq!(cflow.graph_edges.len(), 2);

    // Goroutines, objects, roots, links, bindings
    assert_eq!(
        reader.goroutines(&f, None, Some("IO"), None).unwrap().total,
        1
    );
    assert_eq!(
        reader
            .runtime_objects(&f, Some("http.Request"), None, None, false, None, true)
            .unwrap()
            .total,
        1
    );
    assert_eq!(
        reader
            .runtime_roots(&f, None, Some("obj:req1"), None)
            .unwrap()
            .total,
        1
    );
    assert_eq!(
        reader
            .runtime_links(&f, Some("obj:req1"), None, None, None)
            .unwrap()
            .total,
        1
    );
    assert_eq!(
        reader
            .resource_bindings(&f, Some("go"), None, None)
            .unwrap()
            .total,
        1
    );

    // K8s, secrets (unmasked), sessions, between, drift, diff, indicators, activities, timeline
    assert_eq!(reader.pods(&f, Some("prod"), None).unwrap().total, 1);
    let dossier = reader.pod_dossier(None, "prod/api-0").unwrap();
    assert_eq!(dossier.processes.len(), 2);
    assert_eq!(dossier.activities.len(), 2);

    let secs = reader.secrets(&f, None, true, true, false, true).unwrap();
    assert_eq!(secs.total, 1);
    assert_eq!(
        secs.items[0].raw_value,
        "eyJhbGciOiJSUzI1NiJ9.raw_unmasked_jwt.sig"
    );
    assert_eq!(secs.items[0].sightings.len(), 1);
    assert_eq!(reader.secret_sightings(&f, None).unwrap().total, 1);
    assert_eq!(
        reader
            .sessions(&f, Some("https"), None, None, None, true, Some("exfil"))
            .unwrap()
            .total,
        1
    );
    assert_eq!(
        reader
            .peer_relations(&f, Some("10.244.2.9"), None, None, false)
            .unwrap()
            .total,
        1
    );
    assert_eq!(
        reader
            .drift_files(&f, None, true, false, Some("memfd"))
            .unwrap()
            .total,
        1
    );
    assert_eq!(
        reader
            .replica_differences(&f, Some("api"), Some("drift"), None)
            .unwrap()
            .total,
        1
    );
    assert_eq!(
        reader
            .indicators(&f, Some("ip"), Some("10.244.2.9"))
            .unwrap()
            .total,
        1
    );
    let acts = reader
        .activities(
            &f,
            Some("send"),
            None,
            None,
            None,
            None,
            Some("in_progress"),
            None,
            true,
            true,
        )
        .unwrap();
    assert_eq!(acts.total, 1);
    assert_eq!(acts.items[0].evidence.len(), 1);
    assert_eq!(
        reader
            .activity_evidence(&f, Some(acts.items[0].activity_id), None)
            .unwrap()
            .total,
        1
    );
    assert!(reader.timeline(&f, None, true).unwrap().total >= 4);

    // Universal find & unified entity inspector
    let hits = reader.find(&f, "exfil").unwrap();
    assert!(hits.total >= 3); // activity, session, data_buffer, runtime_object
    let ent = reader.entity(None, "process", "100:1").unwrap();
    assert_eq!(ent.activities.len(), 2);
    assert!(!ent.blobs.is_empty());
    assert_eq!(ent.related_code.len(), 3);
    assert_eq!(ent.related_bindings.len(), 1);

    let code_ent = reader.entity(None, "code_unit", "u:main").unwrap();
    assert!(code_ent.blobs.iter().any(|b| b.role == "machine_code"));
}

#[test]
fn reader_rejects_pre_v13_and_interrupted_catalogs() {
    let dir = TempDir::new().unwrap();

    // Case 1: legacy schema v12 DB
    let old_dir = dir.path().join("old_v12");
    fs::create_dir_all(&old_dir).unwrap();
    {
        let conn = Connection::open(old_dir.join("analysis.db")).unwrap();
        conn.execute_batch("PRAGMA user_version = 12;").unwrap();
    }
    let err = AnalysisReader::open(&old_dir)
        .err()
        .expect("v12 must be rejected")
        .to_string();
    assert!(err.contains("schema v12 is not supported"), "got: {err}");

    // Case 2: interrupted v13 DB (`view_state = 'building'`)
    let inc_dir = dir.path().join("incomplete_v13");
    fs::create_dir_all(&inc_dir).unwrap();
    seed_full_v13_catalog(&inc_dir.join("analysis.db"), "node:n1", "n1", "10.244.1.1");
    {
        let conn = Connection::open(inc_dir.join("analysis.db")).unwrap();
        conn.execute("UPDATE analysis_runs SET view_state = 'building'", [])
            .unwrap();
    }
    let err2 = AnalysisReader::open(&inc_dir)
        .err()
        .expect("building DB must be rejected")
        .to_string();
    assert!(err2.contains("view_state='building'"), "got: {err2}");
}

#[test]
fn two_node_cluster_with_identical_pids_and_addrs_merges_without_collision() {
    let dir = TempDir::new().unwrap();
    let n1_dir = dir.path().join("n1");
    let n2_dir = dir.path().join("n2");
    fs::create_dir_all(&n1_dir).unwrap();
    fs::create_dir_all(&n2_dir).unwrap();

    // Both nodes share identical host_pid=100, process_key='100:1', sock_addr=0xffff888003000000, unit_id='u:main'!
    seed_full_v13_catalog(
        &n1_dir.join("analysis.db"),
        "node:worker-1",
        "worker-1",
        "10.244.1.10",
    );
    seed_full_v13_catalog(
        &n2_dir.join("analysis.db"),
        "node:worker-2",
        "worker-2",
        "10.244.2.9",
    );

    let c1 = Connection::open(n1_dir.join("analysis.db")).unwrap();
    c1.execute(
        "INSERT INTO sockets(node_id, sock_addr_be, netns_inum, family, protocol, state, src_ip, src_port, dst_ip, dst_port)
         SELECT node_id, X'FFFF888003000001', netns_inum, family, 'udp', 'ESTABLISHED', src_ip, src_port, dst_ip, dst_port
         FROM sockets WHERE protocol = 'tcp'",
        [],
    ).unwrap();

    // Make worker-2 socket the server side accepting worker-1's connection for cross-node correlation!
    {
        let c2 = Connection::open(n2_dir.join("analysis.db")).unwrap();
        c2.execute(
            "UPDATE sockets SET src_ip = '10.244.2.9', src_port = 443, dst_ip = '10.244.1.10', dst_port = 50000",
            [],
        )
        .unwrap();
    }

    // The second node is a pre-column v13 catalog. It remains readable on its own and in a mixed cluster.
    Connection::open(n2_dir.join("analysis.db"))
        .unwrap()
        .execute_batch(
            "ALTER TABLE processes DROP COLUMN exec_layer;
         ALTER TABLE processes DROP COLUMN exec_backing_path;",
        )
        .unwrap();
    let legacy = AnalysisReader::open(&n2_dir).unwrap();
    let f = QueryFilter::default();
    let rows = legacy
        .processes(&f, None, None, None, None, None, false, false)
        .unwrap();
    assert_eq!(rows.total, 2);
    assert!(rows
        .items
        .iter()
        .all(|p| p.exec_layer.is_none() && p.exec_backing_path.is_none()));
    assert_eq!(
        legacy
            .processes(
                &f,
                None,
                None,
                None,
                None,
                Some("overlay_upper"),
                false,
                false
            )
            .unwrap()
            .total,
        0
    );
    assert!(legacy
        .process(None, "100:1")
        .unwrap()
        .exec_backing_path
        .is_none());
    assert_eq!(
        legacy.pod_dossier(None, "api-0").unwrap().processes.len(),
        2
    );
    drop(legacy);

    let read_stack = |dir: &Path, node: &str| -> (i64, String) {
        Connection::open(dir.join("analysis.db"))
            .unwrap()
            .query_row(
                "SELECT frame_count, frames_json FROM goroutines
                        WHERE node_id=?1 AND target_id='tgt:100' AND goid=7",
                [node],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap()
    };
    let stack1 = read_stack(&n1_dir, "node:worker-1");
    let stack2 = read_stack(&n2_dir, "node:worker-2");
    assert_ne!(stack1, stack2);
    let out_dir = dir.path().join("cluster_out");
    let summary = correlate_existing_node_dirs(
        &out_dir,
        &[
            ("worker-1".to_string(), n1_dir),
            ("worker-2".to_string(), n2_dir),
        ],
    )
    .unwrap();
    assert_eq!(summary.node_count, 2);
    assert_eq!(read_stack(&out_dir, "worker-1"), stack1);
    assert_eq!(read_stack(&out_dir, "worker-2"), stack2);
    assert_eq!(summary.total_pods, 2);
    assert!(
        summary.cross_node_relation_count >= 1,
        "Expected cross-node peer relation between 10.244.1.10:50000 and 10.244.2.9:443"
    );

    let reader = AnalysisReader::open(&out_dir).unwrap();
    let f = QueryFilter::default();
    assert_eq!(reader.nodes(&f).unwrap().total, 2);
    let upper = reader
        .processes(
            &f,
            None,
            None,
            None,
            None,
            Some("OVERLAY_UPPER"),
            false,
            false,
        )
        .unwrap();
    assert_eq!(upper.total, 1);
    assert_eq!(upper.items[0].node_id, "worker-1");
    assert_eq!(
        upper.items[0].exec_backing_path.as_deref(),
        Some("/var/lib/containerd/snapshots/42/fs/app/server")
    );
    assert!(reader
        .process(Some("worker-2"), "100:1")
        .unwrap()
        .exec_layer
        .is_none());
    // Identical PIDs & addresses from both nodes preserved without collision!
    assert_eq!(
        reader
            .processes(&f, None, None, None, None, None, false, false)
            .unwrap()
            .total,
        4
    );
    assert_eq!(
        reader
            .code_units(&f, None, None, None, None, None, None)
            .unwrap()
            .total,
        6
    );
    let cross = reader.peer_relations(&f, None, None, None, true).unwrap();
    assert!(cross
        .items
        .iter()
        .any(|relation| relation.protocol == "tcp"));
    assert!(cross
        .items
        .iter()
        .any(|relation| relation.protocol == "udp"));
}
