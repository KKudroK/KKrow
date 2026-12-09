//! End-to-end Schema v13 CLI & MCP-friendliness integration tests for `kkrow`.
//!
//! Verifies:
//! 1. `analyze --help` exposes zero compression flags and zero legacy `replay`/`mitre`/`control-sockets`/`share-host` commands.
//! 2. `show capabilities --json` works without `-o` and covers all 51/51 Schema v13 tables.
//! 3. Uniform JSON pagination envelope (`schema`, `items`, `total`, `offset`, `limit`, `has_more`, `filters`)
//!    and single-item envelope (`schema`, `item`) across all `show` commands.
//! 4. Strict global filter validation rejects inapplicable flags with non-zero exit + structured JSON error.
//! 5. Standalone code reconstruction (`show code`, `show code --unit ... --detail`, `show code --edges`, `show flow`)
//!    works independently of any activity linkage.
//! 6. `show entity`, `show find`, `show bytes`, `show files --save-to`, `show structure`, `show vmas`,
//!    `show anomalies`, `show namespaces`, `show conntrack`, `show neighbors`, `show log`, `show carved`,
//!    `show roots`, `show links`, `show bindings`, `show inputs`, `show coverage`, `show diagnostics`,
//!    `show indicators`, `show activities`, `show timeline` all work on a moved standalone `analysis.db`.
//! 7. Control sequences in raw unmasked values are escaped in text mode and preserved verbatim in `--json`.
//! 8. Static check: `show.rs` and `kkrow-storage/src/reader/` never import `DumpCase`, `ElfCore`, or `Isf`.

use kkrow_storage::{
    addr_to_blob, FunctionFlowArgument, FunctionFlowBlock, FunctionFlowCall, FunctionFlowEdge,
    StoredFunctionFlow, SCHEMA_V13,
};
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_kkrow")
}

fn show_json(dir: &Path, args: &[&str]) -> Value {
    let out = Command::new(bin())
        .env_remove("KKROW_JSON_PROFILE")
        .env_remove("RRUDROK_JSON_PROFILE")
        .args(["show", "--json", "-o"])
        .arg(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn executable_layer_filter_and_details_support_both_v13_layouts() {
    let dir = TempDir::new().unwrap();
    seed_cli_v13_db(dir.path());
    let db = Connection::open(dir.path().join("analysis.db")).unwrap();
    let backing = "/var/lib/containerd/snapshots/42/fs/app/bin";
    db.execute(
        "UPDATE processes SET exec_layer='overlay_upper', exec_backing_path=? WHERE host_pid=10",
        [backing],
    )
    .unwrap();
    let args = ["processes", "--exec-layer", "overlay_upper"];
    let page = show_json(dir.path(), &args);
    assert_eq!(page["total"], 1);
    assert_eq!(page["items"][0]["host_pid"], 10);
    assert_eq!(page["items"][0]["exec_layer"], "overlay_upper");
    assert_eq!(page["items"][0]["exec_backing_path"], backing);
    let text = |args: &[&str]| {
        let out = Command::new(bin())
            .args(["show", "-o"])
            .arg(dir.path())
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    let list = text(&args);
    assert!(list.contains("exec_layer=overlay_upper") && !list.contains("pid=11"));
    let detail = text(&["process", "10:1"]);
    assert!(
        detail.contains("exec_layer=overlay_upper")
            && detail.contains(&format!("exec_backing_path={backing}"))
    );
    assert!(text(&["pod", "web-0"]).contains("exec_layer=overlay_upper"));
    db.execute_batch("ALTER TABLE processes DROP COLUMN exec_layer; ALTER TABLE processes DROP COLUMN exec_backing_path").unwrap();
    assert_eq!(show_json(dir.path(), &args)["total"], 0);
    assert_eq!(show_json(dir.path(), &["processes"])["total"], 2);
    assert!(text(&["process", "10"]).contains("exec_backing_path=-"));
    assert!(text(&["pod", "web-0"]).contains("exec_layer=-"));
}

#[test]
fn goroutines_show_non_top_frames_in_json_and_on_request_in_text() {
    let dir = TempDir::new().unwrap();
    seed_cli_v13_db(dir.path());
    let frames = json!([
        {"index":0, "function":"runtime.gopark", "pc":"0x10"},
        {"index":1, "function":"main.myHandler", "pc":"0x20", "source_file":"server.go",
         "source_line":42, "sp":"0x30", "fp":"0x40", "method":"gopclntab_pcsp", "frame_status":"valid"}
    ]);
    Connection::open(dir.path().join("analysis.db"))
        .unwrap()
        .execute(
            "INSERT INTO goroutines(node_id,target_id,goid,top_func_name,frame_count,frames_json)
         VALUES ('node:w1','tgt:10',7,'runtime.gopark',2,?1)",
            [frames.to_string()],
        )
        .unwrap();

    let args = ["goroutines", "--func", "myHandler"];
    let page = show_json(dir.path(), &args);
    assert_eq!(page["schema"], "goroutines/v1");
    assert_eq!(page["total"], 1);
    assert_eq!(page["items"][0]["frames"], frames);
    assert_eq!(page["items"][0]["frame_count"], 2);
    let mut cmd = Command::new(bin());
    cmd.args(["show", "-o"]).arg(dir.path()).args(args);
    let summary = cmd.output().unwrap();
    assert!(summary.status.success());
    let summary = String::from_utf8(summary.stdout).unwrap();
    assert!(summary.contains("frames=2  top=runtime.gopark"));
    assert!(!summary.contains("main.myHandler"));
    let detailed = cmd.arg("--frames").output().unwrap();
    assert!(detailed.status.success());
    let detailed = String::from_utf8(detailed.stdout).unwrap();
    assert!(detailed.starts_with(&summary));
    assert!(detailed.contains("#1  main.myHandler  pc=0x20  server.go:42"));
    let agent = cmd
        .arg("--json")
        .env("KKROW_JSON_PROFILE", "rr-agent")
        .output()
        .unwrap();
    assert!(agent.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&agent.stdout).unwrap(),
        page["items"]
    );
    Connection::open(dir.path().join("analysis.db"))
        .unwrap()
        .execute("UPDATE goroutines SET frames_json='[]' WHERE goid=7", [])
        .unwrap();
    let old_catalog = Command::new(bin())
        .args(["show", "-o"])
        .arg(dir.path())
        .args(["goroutines", "--frames"])
        .output()
        .unwrap();
    assert!(old_catalog.status.success());
    assert!(String::from_utf8(old_catalog.stdout)
        .unwrap()
        .contains("details are unavailable"));
}

#[test]
fn daemon_core_validation_precedes_analysis_for_direct_and_case_inputs() {
    let dir = TempDir::new().unwrap();
    // One byte of physical memory in a raw LiME v1 dump.
    let mut lime = [0u8; 33];
    lime[..4].copy_from_slice(&0x4c69_4d45u32.to_le_bytes());
    lime[4] = 1;
    fs::write(dir.path().join("memory.lime"), lime).unwrap();
    fs::write(dir.path().join("isf.json"), b"{}").unwrap();
    let mut core = [0u8; 64];
    core[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    core[16] = 4; // ET_CORE
    core[18] = 62; // EM_X86_64
    core[20] = 1;
    core[52] = 64;
    fs::write(dir.path().join("first.core"), core).unwrap();
    let case = json!({"version": 1, "cluster": "test", "nodes": [{
        "kernel_dump": "memory.lime", "isf": "isf.json", "daemon_cores": ["first.core", "second.core"]
    }]});
    fs::write(dir.path().join("case.json"), case.to_string()).unwrap();
    for inputs in [
        &["--case", "case.json"][..],
        &[
            "--kernel-dump",
            "memory.lime",
            "--isf",
            "isf.json",
            "--daemon-core",
            "first.core",
            "--daemon-core",
            "second.core",
        ],
    ] {
        let analyze = |check: bool| {
            let mut cmd = Command::new(bin());
            cmd.current_dir(dir.path())
                .arg("analyze")
                .args(inputs)
                .args(["-o", "result"]);
            if check {
                cmd.arg("--check-inputs");
            }
            cmd.output().unwrap()
        };
        fs::write(dir.path().join("second.core"), b"{\"version\":1}").unwrap();
        for check in [true, false] {
            let out = analyze(check);
            let err = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(1), "{err}");
            assert!(
                err.contains("Invalid daemon core")
                    && err.contains("second.core")
                    && err.contains("ET_CORE"),
                "{err}"
            );
            assert!(!dir.path().join("result").exists());
        }
        fs::write(dir.path().join("second.core"), core).unwrap();
        let out = analyze(true);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn preflight_reports_missing_poddump_cores_and_still_rejects_duplicate_identities() {
    let dir = TempDir::new().unwrap();
    let mut lime = [0u8; 33];
    lime[..4].copy_from_slice(&0x4c69_4d45u32.to_le_bytes());
    lime[4] = 1;
    fs::write(dir.path().join("memory.lime"), lime).unwrap();
    fs::write(dir.path().join("isf.json"), b"{}").unwrap();
    let manifest = json!({"tool": "PodDump", "schema": 2, "processes": [
        {"identity": {"pid": 20, "starttime": 30}, "status": "complete", "file": "absent.core"}
    ]});
    fs::write(dir.path().join("pod.json"), manifest.to_string()).unwrap();
    fs::write(dir.path().join("other-pod.json"), manifest.to_string()).unwrap();
    let run = |args: &[&str]| {
        Command::new(bin())
            .current_dir(dir.path())
            .args([
                "analyze",
                "--check-inputs",
                "--kernel-dump",
                "memory.lime",
                "--isf",
                "isf.json",
                "--pod-manifest",
                "pod.json",
            ])
            .args(args)
            .output()
            .unwrap()
    };
    let result = run(&["--json", "--verify-hashes"]);
    assert!(
        result.status.success(),
        "{} {}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    let check: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(check["status"], "input_structure_valid");
    assert_eq!(check["declared_complete_pod_cores_available"], false);
    assert_eq!(check["payload_hash_verified"], false);
    assert_eq!(check["missing_pod_cores"][0]["target_id"], "20:30");
    assert_eq!(check["missing_pod_cores"][0]["file_name"], "absent.core");

    let text = run(&[]);
    assert!(text.status.success());
    let text = String::from_utf8(text.stdout).unwrap();
    assert!(text.contains("incomplete") && text.contains("20:30") && text.contains("absent.core"));

    let duplicate = run(&["--pod-manifest", "other-pod.json"]);
    assert!(!duplicate.status.success());
    assert!(String::from_utf8_lossy(&duplicate.stderr)
        .contains("Duplicate Core target identity: 20:30"));
}

#[test]
fn timeline_includes_only_logs_matching_the_state_and_pod_selection() {
    let dir = TempDir::new().unwrap();
    seed_cli_v13_db(dir.path());
    let db = Connection::open(dir.path().join("analysis.db")).unwrap();
    db.execute(
        "INSERT INTO kernel_log(node_id, seq, message) VALUES ('node:w1', 1, 'test log')",
        [],
    )
    .unwrap();
    for (filters, log_count) in [
        (&[][..], 1),
        (&["--state", "residual"], 0),
        (&["--state", "in_progress"], 0),
        (&["--state", "retained"], 1),
        (&["--state", "ReTaInEd"], 1),
        (&["--state", "retained", "--pod", "pod-1"], 0),
        (&["--state", "retained", "--target-only"], 0),
    ] {
        let mut args = vec!["timeline", "--include-log"];
        args.extend_from_slice(filters);
        let page = show_json(dir.path(), &args);
        let items = page["items"].as_array().unwrap();
        let logs: Vec<_> = items
            .iter()
            .filter(|row| row["entry_kind"] == "kernel_log")
            .collect();
        assert_eq!(logs.len(), log_count, "{args:?}");
        assert!(logs.iter().all(|row| row["temporal_state"] == "retained"));
        if filters == ["--state", "residual"] {
            assert_eq!(page["total"], 1);
            assert_eq!(items[0]["temporal_state"], "residual");
        }
    }
}

#[test]
fn indicators_other_scope_selects_only_special_range_ips() {
    let dir = TempDir::new().unwrap();
    seed_cli_v13_db(dir.path());
    let db = Connection::open(dir.path().join("analysis.db")).unwrap();
    for value in ["192.0.2.1", "::", "8.8.8.8", "10.0.0.1", "127.0.0.1"] {
        db.execute("INSERT INTO indicators(node_id, indicator_kind, indicator_value, source_table, source_key)
                    VALUES ('node:w1', 'ip', ?1, 'sockets', ?1)", [value]).unwrap();
    }
    for scope in ["other", "OtHeR"] {
        let page = show_json(dir.path(), &["indicators", "--scope", scope]);
        assert_eq!(page["total"], 2);
        let items = page["items"].as_array().unwrap();
        assert_eq!(items.len(), 2);
        assert!(items.iter().all(|row| row["ip_scope"] == "other"));
        for ip in ["192.0.2.1", "::"] {
            assert!(items.iter().any(|row| row["indicator_value"] == ip));
        }
    }
}

#[test]
fn indicator_value_match_preserves_legacy_and_filters_before_paging() {
    let dir = TempDir::new().unwrap();
    seed_cli_v13_db(dir.path());
    let db = Connection::open(dir.path().join("analysis.db")).unwrap();
    for (index, (kind, value)) in [
        ("ip", "123.245.9.147"),
        ("ip", "45.9.148.108"),
        ("ip", "45.9.150.36"),
        ("ip", "45.9.150.36"),
        ("domain", "a_b.example"),
        ("domain", "axb.example"),
    ]
    .into_iter()
    .enumerate()
    {
        db.execute(
            "INSERT INTO indicators(node_id, indicator_kind, indicator_value, source_table, source_key)
             VALUES ('node:w1', ?1, ?2, 'sockets', ?3)",
            params![kind, value, index.to_string()],
        )
        .unwrap();
    }

    let legacy = show_json(dir.path(), &["indicators", "--kind", "ip", "--value", "45"]);
    assert_eq!(legacy["total"], 4);
    assert!(legacy["filters"].get("value_match").is_none());
    assert_eq!(legacy["items"][0]["indicator_value"], "123.245.9.147");

    let prefix = [
        "indicators",
        "--kind",
        "ip",
        "--value",
        "45.",
        "--value-match",
        "prefix",
        "--distinct",
    ];
    for (offset, expected, occurrences) in [("0", "45.9.148.108", 1), ("1", "45.9.150.36", 2)] {
        let args = [&["--limit", "1", "--offset", offset], prefix.as_slice()].concat();
        let page = show_json(dir.path(), &args);
        assert_eq!(page["total"], 2);
        assert_eq!(page["has_more"], offset == "0");
        assert_eq!(page["filters"]["value_match"], "prefix");
        assert_eq!(page["items"][0]["indicator_value"], expected);
        assert_eq!(page["items"][0]["occurrence_count"], occurrences);
    }

    let exact = show_json(
        dir.path(),
        &[
            "indicators",
            "--value",
            "45.9.150.36",
            "--value-match",
            "eq",
        ],
    );
    assert_eq!(exact["total"], 2);
    let wildcard = show_json(
        dir.path(),
        &["indicators", "--kind", "domain", "--value", "a_b"],
    );
    assert_eq!(wildcard["total"], 2);
    let literal = show_json(
        dir.path(),
        &[
            "indicators",
            "--kind",
            "domain",
            "--value",
            "A_B",
            "--value-match",
            "contains",
        ],
    );
    assert_eq!(literal["total"], 1);
    assert_eq!(literal["items"][0]["indicator_value"], "a_b.example");

    let invalid = Command::new(bin())
        .args(["show", "indicators", "--value-match", "prefix"])
        .output()
        .unwrap();
    assert!(!invalid.status.success());
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("--value"));
}

#[test]
fn conntrack_destination_scope_matches_only_original_destination_before_paging() {
    let dir = TempDir::new().unwrap();
    seed_cli_v13_db(dir.path());
    let db = Connection::open(dir.path().join("analysis.db")).unwrap();
    let tuples = [
        ("8.8.4.4", "10.0.0.1", "1.1.1.1"),
        ("10.0.0.1", "8.8.8.8", "10.0.0.2"),
        ("10.0.0.1", "::ffff:8.8.8.8", "10.0.0.2"),
        ("10.0.0.1", "192.0.2.1", "10.0.0.2"),
        ("10.0.0.1", "169.254.1.1", "10.0.0.2"),
        ("10.0.0.1", "::1", "10.0.0.2"),
    ];
    seed_conntrack_tuples(&db, &tuples);
    for (offset, address) in [("0", "8.8.8.8"), ("1", "::ffff:8.8.8.8")] {
        let page = show_json(
            dir.path(),
            &[
                "--limit",
                "1",
                "--offset",
                offset,
                "conntrack",
                "--destination-scope",
                "Public",
            ],
        );
        assert_eq!(page["total"], 2);
        assert_eq!(page["has_more"], offset == "0");
        assert_eq!(page["filters"]["destination_scope"], "public");
        assert_eq!(page["items"][0]["orig_dst_ip"], address);
    }
    for (scope, address) in [
        ("private", "10.0.0.1"),
        ("other", "192.0.2.1"),
        ("link_local", "169.254.1.1"),
        ("loopback", "::1"),
    ] {
        let page = show_json(dir.path(), &["conntrack", "--destination-scope", scope]);
        assert_eq!(page["total"], 1);
        assert_eq!(page["items"][0]["orig_dst_ip"], address);
    }
    let legacy = show_json(dir.path(), &["conntrack"]);
    assert_eq!(legacy["total"], 6);
    assert!(legacy["filters"].get("destination_scope").is_none());
}

fn seed_conntrack_tuples(db: &Connection, tuples: &[(&str, &str, &str)]) {
    for (index, &(source, destination, reply_source)) in tuples.iter().enumerate() {
        db.execute(
            "INSERT INTO conntrack(node_id, ct_addr_be, protocol, orig_src_ip, orig_src_port,
                                  orig_dst_ip, orig_dst_port, reply_src_ip, reply_src_port,
                                  reply_dst_ip, reply_dst_port, translated)
             VALUES ('node:w1', ?1, 'tcp', ?2, 50000, ?3, 443, ?4, 443, ?2, 50000, 0)",
            params![
                &addr_to_blob(index as u64 + 1)[..],
                source,
                destination,
                reply_source
            ],
        )
        .unwrap();
    }
}

#[test]
fn conntrack_destination_match_filters_only_original_destination_and_groups_entire_result() {
    let dir = TempDir::new().unwrap();
    seed_cli_v13_db(dir.path());
    let db = Connection::open(dir.path().join("analysis.db")).unwrap();
    seed_conntrack_tuples(
        &db,
        &[
            ("8.8.4.4", "1.1.1.1", "8.8.1.1"),
            ("10.0.0.1", "8.8.8.8", "10.0.0.2"),
            ("10.0.0.1", "8.8.8.8", "10.0.0.2"),
            ("10.0.0.1", "8.8.4.4", "10.0.0.2"),
            ("10.0.0.1", "18.8.4.4", "10.0.0.2"),
        ],
    );
    let prefix = show_json(
        dir.path(),
        &[
            "--limit",
            "1",
            "--offset",
            "2",
            "conntrack",
            "--destination-scope",
            "public",
            "--destination-ip",
            "8.8.",
            "--destination-match",
            "prefix",
            "--destination-counts",
        ],
    );
    assert_eq!(prefix["total"], 3);
    assert_eq!(prefix["items"].as_array().unwrap().len(), 1);
    assert_eq!(prefix["filters"]["destination_match"], "prefix");
    assert_eq!(
        prefix["destination_counts"],
        json!({
            "unique_total": 2,
            "buckets": [
                {"destination_ip": "8.8.8.8", "count": 2},
                {"destination_ip": "8.8.4.4", "count": 1},
            ],
            "complete": true,
        })
    );

    let eq = show_json(dir.path(), &["conntrack", "--destination-ip", "8.8.8.8"]);
    assert_eq!(eq["total"], 2);
    assert_eq!(eq["filters"]["destination_match"], "eq");
    assert!(eq.get("destination_counts").is_none());
    let contains = show_json(
        dir.path(),
        &[
            "conntrack",
            "--destination-ip",
            "8.8.",
            "--destination-match",
            "contains",
        ],
    );
    assert_eq!(contains["total"], 4);
    let legacy = show_json(dir.path(), &["conntrack", "--ip", "8.8."]);
    assert_eq!(legacy["total"], 5);
}

#[test]
fn conntrack_destination_counts_cap_bucket_sample_but_preserve_unique_total() {
    let dir = TempDir::new().unwrap();
    seed_cli_v13_db(dir.path());
    let db = Connection::open(dir.path().join("analysis.db")).unwrap();
    let ips: Vec<_> = (1..=102).map(|end| format!("8.8.0.{end}")).collect();
    let tuples: Vec<_> = ips
        .iter()
        .map(|ip| ("10.0.0.1", ip.as_str(), "10.0.0.2"))
        .collect();
    seed_conntrack_tuples(&db, &tuples);
    let result = show_json(
        dir.path(),
        &["--limit", "1", "conntrack", "--destination-counts"],
    );
    assert_eq!(result["total"], 102);
    assert_eq!(result["items"].as_array().unwrap().len(), 1);
    let counts = &result["destination_counts"];
    assert_eq!(counts["unique_total"], 102);
    assert_eq!(counts["buckets"].as_array().unwrap().len(), 100);
    assert_eq!(counts["complete"], false);
}

#[test]
fn pod_priority_and_repeatable_namespace_filters_precede_paging_across_views() {
    let dir = TempDir::new().unwrap();
    seed_cli_v13_db(dir.path());
    let db = Connection::open(dir.path().join("analysis.db")).unwrap();
    // The target sorts last by PID, path and time within its original query.
    db.execute_batch("UPDATE pods SET target_count=1;
        INSERT INTO pods(node_id,pod_uid,pod_namespace,state,confidence) VALUES
          ('node:w1','sys','kube-system','running','high'),('node:w1','infra','kube-flannel','running','high'),
          ('node:w1','app','default','running','high');
        INSERT INTO processes(node_id,process_key,lifecycle,host_pid,comm,pod_uid) VALUES
          ('node:w1','sys','exited_slab',1,'sys','sys'),('node:w1','infra','exited_slab',2,'infra','infra'),
          ('node:w1','app','exited_slab',3,'app','app'),('node:w1','host','exited_slab',4,'host',NULL);
        INSERT INTO files(node_id,file_id,path,fs_type,inode_addr_be,unlinked,status) VALUES
          ('node:w1','target','/z','tmpfs',X'0000000000000030',1,'complete'),
          ('node:w1','app','/b','tmpfs',X'0000000000000020',1,'complete'),
          ('node:w1','sys','/a','tmpfs',X'0000000000000010',1,'complete'),
          ('node:w1','infra','/c','tmpfs',X'0000000000000040',1,'complete'),
          ('node:w1','host','/d','tmpfs',NULL,1,'complete');
        INSERT INTO open_files(node_id,process_key,fd,kind,path,inode_addr_be)
          SELECT node_id,CASE file_id WHEN 'target' THEN '10:1' ELSE file_id END,4,'file',path,inode_addr_be FROM files;
        UPDATE processes SET exe_inode_addr_be=X'0000000000000030' WHERE host_pid=10;
        INSERT INTO activities(node_id,subject_kind,subject_id,subject_label,subject_pod_uid,verb,object_kind,object_id,object_label,temporal_state,certainty,basis)
          SELECT node_id,'process',process_key,comm,pod_uid,'read','file','/x','/x','residual','observed','test'
          FROM processes WHERE host_pid<10;
        INSERT INTO process_candidates(node_id,target_id,candidate_key,host_pid,kernel_process_key,candidate_status,basis)
          VALUES ('node:w1','tgt:10','p',10,'10:1','matched','test');").unwrap();
    for (base, key, target, app) in [
        (
            &["processes", "--lifecycle", "exited_slab"][..],
            "comm",
            "helper",
            "app",
        ),
        (
            &["files", "--unlinked-only"][..],
            "file_id",
            "target",
            "app",
        ),
        (
            &["activities", "--state", "residual"][..],
            "subject_label",
            "web (pid=10)",
            "app",
        ),
        (
            &["timeline", "--state", "residual"][..],
            "subject_label",
            "web (pid=10)",
            "app",
        ),
    ] {
        let query = |more: &[&str]| {
            let mut args = base.to_vec();
            args.extend_from_slice(more);
            show_json(dir.path(), &args)
        };
        let page = query(&["--limit", "2"]);
        assert_eq!(page["total"], 5, "{base:?}");
        assert_eq!(page["items"][0][key], target);
        assert_eq!(page["items"][1][key], app);
        let target_page = query(&["--target-only"]);
        assert_eq!(target_page["total"], 1);
        assert_eq!(target_page["items"][0][key], target);
        assert_eq!(target_page["filters"]["target_only"], true);
        let reduced = query(&[
            "--exclude-namespace",
            "kube-system",
            "--exclude-namespace",
            "kube-flannel",
            "--offset",
            "2",
            "--limit",
            "1",
        ]);
        assert_eq!(reduced["total"], 3);
        assert_eq!(reduced["items"][0][key], "host");
        assert_eq!(
            reduced["filters"]["exclude_namespace"],
            json!(["kube-system", "kube-flannel"])
        );
        assert_eq!(
            query(&["--target-only", "--exclude-namespace", "prod"])["total"],
            0
        );
    }
    assert_eq!(
        show_json(dir.path(), &["timeline", "--target-only", "--include-log"])["total"],
        1
    );
    assert_eq!(
        show_json(dir.path(), &["processes", "--candidates", "--target-only"])["total"],
        1
    );
}

#[test]
fn bindings_comm_matches_only_process_names_and_basenames() {
    let dir = TempDir::new().unwrap();
    seed_cli_v13_db(dir.path());
    let db = Connection::open(dir.path().join("analysis.db")).unwrap();
    db.execute_batch(r#"UPDATE processes SET exe_path='/ignored-directory/Worker-Bin (deleted)',
        argv_json='["/usr/local/Worker-Arg","ignore-this-argument"]' WHERE host_pid=10;
        INSERT INTO resource_bindings(node_id,target_id,process_key,runtime_family,object_id,handle_type,binding_kind,resource_kind,resource_key,basis) VALUES
        ('node:w1','tgt:10','10:1','go','1','fd','file','file','a','fixture'),
        ('node:w1','tgt:10',NULL,'go','2','fd','file','file','b','fixture'),
        ('node:w1','tgt:99',NULL,'go','3','fd','file','file','c','fixture');"#).unwrap();
    for name in ["WeB", "ker-bi", "WORKER-ARG"] {
        let page = show_json(
            dir.path(),
            &[
                "bindings", "--comm", name, "--pid", "10", "--limit", "1", "--offset", "1",
            ],
        );
        assert_eq!(page["total"], 2);
        assert_eq!(page["items"][0]["host_pid"], 10);
        assert_eq!(page["filters"]["comm"], name);
    }
    for name in ["directory", "ignore-this-argument"] {
        assert_eq!(
            show_json(dir.path(), &["bindings", "--comm", name])["total"],
            0
        );
    }
}

#[test]
fn timewait_pod_filters_use_unique_node_evidence_and_never_create_owners() {
    let dir = TempDir::new().unwrap();
    seed_cli_v13_db(dir.path());
    let db = Connection::open(dir.path().join("analysis.db")).unwrap();
    db.execute_batch("UPDATE pods SET netns_inum=101;
        INSERT INTO pods(node_id,pod_uid,pod_ip,netns_inum,state,confidence) VALUES
          ('node:w1','other','10.1.2.3',102,'running','high'),
          ('node:w1','duplicate','10.1.2.3',103,'running','high'),
          ('node:w1','shared','10.1.2.4',103,'running','high');
        INSERT INTO processes(node_id,process_key,lifecycle,host_pid,comm,netns_inum)
          VALUES ('node:w1','init','live',1,'init',999);
        INSERT INTO sockets(node_id,sock_addr_be,family,protocol,state,src_ip,netns_inum,is_timewait) VALUES
          ('node:w1',X'0000000000000001','AF_INET','TCP','TIME_WAIT','10.244.0.5',101,1),
          ('node:w1',X'0000000000000002','AF_INET6','TCP','TIME_WAIT','::ffff:af4:5',NULL,1),
          ('node:w1',X'0000000000000003','AF_INET','TCP','TIME_WAIT','10.244.0.5',999,1),
          ('node:w1',X'0000000000000004','AF_INET','TCP','TIME_WAIT','10.244.0.5',102,1),
          ('node:w1',X'0000000000000005','AF_INET','TCP','TIME_WAIT','10.1.2.3',101,1),
          ('node:w1',X'0000000000000006','AF_INET','TCP','TIME_WAIT','10.244.0.5',103,1),
          ('node:w1',X'0000000000000007','AF_INET','TCP','TIME_WAIT','10.244.0.5',101,1);
        INSERT INTO socket_owners(node_id,sock_addr_be,process_key,host_pid,fd,pod_uid)
          VALUES ('node:w1',X'0000000000000007','10:1',10,4,'other');").unwrap();
    let view = |flags: &[&str]| {
        let mut args = vec!["sockets", "--timewait-only"];
        args.extend_from_slice(flags);
        show_json(dir.path(), &args)
    };
    let page = view(&["--pod", "web-0", "--limit", "1", "--offset", "1"]);
    assert_eq!(page["total"], 2);
    assert_eq!(page["items"][0]["attribution_basis"], "timewait_local_ip");
    assert_eq!(page["items"][0]["owners"], json!([]));
    let rows = view(&[]);
    assert_eq!(rows["items"][0]["attribution_basis"], "timewait_netns");
    for row in &rows["items"].as_array().unwrap()[2..] {
        assert!(row.get("attributed_pod_uid").is_none());
    }
    assert_eq!(view(&["--pod", "web-0", "--pid", "10"])["total"], 0);
    assert_eq!(view(&["--pod", "other", "--pid", "10"])["total"], 1);
}

#[test]
fn coverage_exposes_complete_zero_count_collectors_without_marking_them_capped() {
    let dir = TempDir::new().unwrap();
    seed_cli_v13_db(dir.path());
    let db = Connection::open(dir.path().join("analysis.db")).unwrap();
    for (subsystem, scope, limit) in [
        ("kernel_fds", "live_processes", 65536),
        ("kernel_threads", "live_processes", 16384),
        ("kernel_pipes", "pipe_ring_buffers", 16777216),
        ("kernel_structures", "isf_structs", 8192),
    ] {
        db.execute("INSERT INTO coverage(node_id,subsystem,scope_kind,item_count,capped,limit_value,omitted_count,status)
                    VALUES ('node:w1',?1,?2,0,0,?3,0,'complete_for_policy')", params![subsystem,scope,limit]).unwrap();
        let page = show_json(dir.path(), &["coverage", "--subsystem", subsystem]);
        assert_eq!(page["total"], 1);
        assert_eq!(page["items"][0]["limit_value"], limit);
        assert_eq!(page["items"][0]["status"], "complete_for_policy");
    }
    assert_eq!(
        show_json(dir.path(), &["coverage", "--capped-only"])["total"],
        0
    );
}

#[test]
fn summary_points_to_incomplete_fd_coverage() {
    let dir = TempDir::new().unwrap();
    seed_cli_v13_db(dir.path());
    let db = Connection::open(dir.path().join("analysis.db")).unwrap();
    db.execute("INSERT INTO coverage(node_id,subsystem,scope_kind,item_count,capped,omitted_count,status,note)
                VALUES ('node:w1','kernel_fds','live_processes',3,1,2,'capped','PID 37: 2 unreadable FD slots')", []).unwrap();
    let out = Command::new(bin())
        .args(["show", "-o"])
        .arg(dir.path())
        .arg("summary")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("FD scan incomplete"));
    let rows = show_json(
        dir.path(),
        &["coverage", "--subsystem", "kernel_fds", "--capped-only"],
    );
    assert_eq!(rows["items"][0]["omitted_count"], 2);
    assert_eq!(rows["items"][0]["note"], "PID 37: 2 unreadable FD slots");
}

#[test]
fn ioc_key_rejects_visible_values_and_conflicting_commands() {
    let dir = TempDir::new().unwrap();
    let secret = "fake-key-should-not-be-in-diagnostics";
    let inline = format!("--key={secret}");
    let typo = format!("--key:{secret}");
    for args in [
        &["ioc", "--key", secret][..],
        &["--json", "ioc", &inline],
        &["ioc", "--key", "search"],
        &["ioc", "search", "--key"],
        &["ioc", "search", &inline],
        &["--json", "ioc", secret],
        &["ioc", "search", secret],
        &["ioc", &typo],
        &["ioc", "--width", secret],
        &["help", "ioc", &inline],
        &["help", "ioc", "search", secret],
    ] {
        let mut command = Command::new(bin());
        // Clap may use the Windows executable basename in its usage context.
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.arg0("kkrow.exe");
        }
        let out = command.current_dir(dir.path()).args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(!String::from_utf8_lossy(&out.stdout).contains(secret));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stderr.contains(secret));
        assert!(stderr.contains("kkrow ioc --key"), "{stderr}");
        assert!(stderr.contains("kkrow ioc search"), "{stderr}");
    }
}

#[test]
fn ioc_key_requires_terminal_without_opening_a_database() {
    let dir = TempDir::new().unwrap();
    let out = Command::new(bin())
        .current_dir(dir.path())
        .args(["ioc", "--key", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["error"]["code"], "ioc_key_terminal_required");
    assert!(!dir.path().join("analysis.db").exists());
}

#[test]
fn ioc_search_initializes_selected_result_and_skips_saved_reputation() {
    let dir = TempDir::new().unwrap();
    let stored = dir.path().join("stored");
    let from_env = dir.path().join("from-env");
    let explicit = dir.path().join("explicit");
    for path in [dir.path(), &stored, &from_env, &explicit] {
        fs::create_dir_all(path).unwrap();
        seed_cli_v13_db(path);
    }
    let explicit_db = explicit.join("analysis.db");
    let conn = Connection::open(&explicit_db).unwrap();
    conn.execute_batch(
        "INSERT INTO indicators
            (indicator_kind, indicator_value, node_id, pod_uid, host_pid, source_table, source_key)
         VALUES
            ('domain', 'Docs.Rust-Lang.org.', 'node:w1', 'pod-1', 12, 'sessions', 'sni'),
            ('url', 'https://user:pass@docs.rust-lang.org:443/path?private-query#frag', 'node:w1', 'pod-2', 13, 'sessions', 'url'),
            ('domain', 'docs.rust-lang.org', 'node:w1', 'pod-2', 13, 'sessions', 'host'),
            ('ip', '8.8.4.4', 'node:w1', 'pod-2', 13, 'sockets', 'public'),
            ('ip', '::ffff:8.8.4.4', 'node:w1', NULL, NULL, 'conntrack', 'mapped'),
            ('url', 'https://[2606:4700::1111]/query', 'node:w1', 'pod-2', 13, 'sessions', 'ipv6'),
            ('ip', '10.244.1.2', 'node:w1', 'pod-1', 12, 'sockets', 'private'),
            ('domain', 'db.prod.svc.corp.rust-lang.org', 'node:w1', 'pod-1', 12, 'sessions', 'svc'),
            ('domain', CAST(X'FF' AS TEXT), 'node:w1', 'pod-1', 12, 'sessions', 'invalid-utf8'),
            ('sha256', 'docs.rust-lang.org', 'node:w1', 'pod-1', 12, 'drift_files', 'sha');",
    )
    .unwrap();
    drop(conn);
    let check_search = |env_path: Option<&Path>, opt_path: Option<&Path>, db: &Path, saved| {
        let mut command = Command::new(bin());
        command
            .current_dir(dir.path())
            .env_remove("KKROW_OUT")
            .env_remove("RRUDROK_OUT")
            .args(["ioc", "--json", "--quiet", "--width", "100", "search"]);
        if let Some(path) = env_path {
            command.env("RRUDROK_OUT", path);
        }
        if let Some(path) = opt_path {
            command.arg("-o").arg(path);
        }
        let out = command.output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let output = String::from_utf8(out.stdout).unwrap();
        let json: Value = serde_json::from_str(&output).unwrap();
        assert_eq!(json["status"], "complete");
        let reported_db = Path::new(json["database"].as_str().unwrap());
        assert!(reported_db.is_absolute());
        assert_eq!(
            reported_db.canonicalize().unwrap(),
            db.canonicalize().unwrap()
        );
        assert_eq!(json["already_saved"], saved);
        assert_eq!(json["saved"], 0);
        assert_eq!(json["remaining"], 0);
        assert!(!output.contains("private-query"));
        assert!(!output.contains("docs.rust-lang.org"));
        let reader = kkrow_storage::AnalysisReader::open(db).unwrap();
        assert_eq!(
            reader
                .connection()
                .query_row("SELECT count(*) FROM ioc_reputation", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            saved
        );
    };
    let work_dir = dir.path().canonicalize().unwrap();
    let explicit_before = fs::read(&explicit_db).unwrap();
    check_search(None, None, &work_dir.join("analysis.db"), 0);
    assert!(Command::new(bin())
        .current_dir(&work_dir)
        .arg("use")
        .arg(&stored)
        .output()
        .unwrap()
        .status
        .success());
    check_search(None, None, &work_dir.join("stored/analysis.db"), 0);
    check_search(Some(&from_env), None, &from_env.join("analysis.db"), 0);
    assert_eq!(fs::read(&explicit_db).unwrap(), explicit_before);
    // Seed every eligible candidate before invoking the actual executable so
    // this test exercises cache reuse without keyring access or real HTTP.
    drop(kkrow_storage::ioc::IocStore::open_for_search(&explicit_db).unwrap());
    let conn = Connection::open(&explicit_db).unwrap();
    conn.execute_batch(
        "INSERT INTO ioc_reputation VALUES
            ('domain', 'docs.rust-lang.org', '{\"malicious\":0}', NULL, 42),
            ('ip', '8.8.4.4', '{\"malicious\":0}', NULL, 42),
            ('ip', '2606:4700::1111', '{\"malicious\":0}', NULL, 42);",
    )
    .unwrap();
    drop(conn);
    let saved_bytes = fs::read(&explicit_db).unwrap();
    check_search(Some(&from_env), Some(&explicit_db), &explicit_db, 3);
    assert_eq!(fs::read(&explicit_db).unwrap(), saved_bytes);
}

#[test]
fn show_indicators_reads_saved_reputation_with_original_observations_and_paging() {
    let dir = TempDir::new().unwrap();
    seed_cli_v13_db(dir.path());
    let db = dir.path().join("analysis.db");
    let conn = Connection::open(&db).unwrap();
    conn.execute_batch(
        "INSERT INTO pods(node_id,pod_uid,pod_name,pod_namespace,state,confidence)
         VALUES ('node:w1','pod-2','web-1','prod','running','high');
         INSERT INTO indicators(indicator_kind,indicator_value,node_id,pod_uid,host_pid,source_table,source_key)
         VALUES
            ('domain','Docs.Rust-Lang.org.','node:w1','pod-1',10,'sessions','sni'),
            ('url','https://docs.rust-lang.org/forensics?q=fixture','node:w1','pod-2',20,'sessions','url'),
            ('url','https://[2606:4700::1111]/test','node:w1','pod-2',21,'sessions','ip-url'),
            ('ip','10.244.1.2','node:w1','pod-1',10,'sockets','internal'),
            ('url','http://10.244.1.2/test','node:w1','pod-1',10,'sessions','private-url'),
            ('url','https://downloads.rust-lang.org/tool','node:w1','pod-2',20,'sessions','unlooked');",
    )
    .unwrap();
    drop(conn);

    let show = |db: &Path, args: &[&str], json: bool| {
        let mut command = Command::new(bin());
        command.args(["--color", "never", "--width", "260"]);
        if json {
            command.arg("--json");
        }
        let out = command
            .arg("show")
            .arg("-o")
            .arg(db)
            .arg("indicators")
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    let page = |db: &Path, args: &[&str]| -> Value {
        serde_json::from_str(&show(db, args, true)).unwrap()
    };
    let old_bytes = fs::read(&db).unwrap();
    let old_page = page(&db, &["--kind", "domain", "--all"]);
    assert_eq!(old_page["schema"], "indicators/v1");
    assert!(old_page["items"][0].get("reputation").is_none());
    assert_eq!(fs::read(&db).unwrap(), old_bytes);

    drop(kkrow_storage::ioc::IocStore::open_for_search(&db).unwrap());
    let conn = Connection::open(&db).unwrap();
    conn.execute_batch(
        "INSERT INTO ioc_reputation VALUES
            ('domain','docs.rust-lang.org','{\"malicious\":0,\"undetected\":8}',1735689600,1735776000),
            ('ip','2606:4700::1111','{\"malicious\":2}',NULL,1735776000);",
    )
    .unwrap();
    drop(conn);
    let moved_dir = dir.path().join("moved");
    fs::create_dir(&moved_dir).unwrap();
    let moved = moved_dir.join("analysis.db");
    fs::copy(&db, &moved).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&moved, fs::Permissions::from_mode(0o400)).unwrap();
    }
    let moved_bytes = fs::read(&moved).unwrap();

    let all = page(&moved, &["--kind", "domain", "--all"]);
    assert_eq!(all["total"], 3);
    assert_eq!(all["offset"], 0);
    assert_eq!(all["limit"], 0);
    assert_eq!(all["has_more"], false);
    let items = all["items"].as_array().unwrap();
    let direct = &items[0];
    let url = &items[1];
    assert_eq!(direct["indicator_value"], "Docs.Rust-Lang.org.");
    assert_eq!(direct["pod_uid"], "pod-1");
    assert_eq!(direct["source_key"], "sni");
    assert_eq!(url["indicator_kind"], "url");
    assert_eq!(
        url["indicator_value"],
        "https://docs.rust-lang.org/forensics?q=fixture"
    );
    assert_eq!(url["pod_uid"], "pod-2");
    assert_eq!(url["host_pid"], 20);
    assert_eq!(url["source_table"], "sessions");
    assert_eq!(url["source_key"], "url");
    assert_ne!(url["indicator_id"], direct["indicator_id"]);
    assert_eq!(
        url["lookup_target"],
        json!({"kind":"domain","value":"docs.rust-lang.org"})
    );
    assert_eq!(url["reputation"], direct["reputation"]);
    assert_eq!(
        url["reputation"],
        json!({
            "last_analysis_stats":{"malicious":0,"undetected":8},
            "last_analysis_date":1735689600,"fetched_at":1735776000
        })
    );
    assert_eq!(
        items[2]["lookup_target"]["value"],
        "downloads.rust-lang.org"
    );
    assert!(items[2].get("reputation").is_none());

    let paged = page(
        &moved,
        &["--kind", "DOMAIN", "--limit", "1", "--offset", "1"],
    );
    assert_eq!(paged["total"], 3);
    assert_eq!(paged["has_more"], true);
    assert_eq!(paged["items"], json!([url]));
    let beyond_end = page(&moved, &["--kind", "domain", "--offset", "5"]);
    assert_eq!(beyond_end["total"], 3);
    assert_eq!(beyond_end["items"], json!([]));
    let scoped_args = [
        "--kind",
        "domain",
        "--node",
        "worker-1",
        "--pod",
        "prod/web-1",
        "--pid",
        "20",
        "--value",
        "forensics",
    ];
    let scoped = page(&moved, &scoped_args);
    assert_eq!(scoped["total"], 1);
    assert_eq!(scoped["items"], json!([url]));

    let ips = page(&moved, &["--kind", "ip"]);
    assert_eq!(ips["total"], 2);
    assert!(ips["items"][1].get("reputation").is_none());
    assert_eq!(ips["items"][0]["lookup_target"]["value"], "2606:4700::1111");
    assert_eq!(
        ips["items"][0]["reputation"]["last_analysis_stats"]["malicious"],
        2
    );
    assert_eq!(ips["items"][0]["ip_scope"], "public");
    assert_eq!(ips["items"][1]["ip_scope"], "private");
    assert!(ips["items"][0].get("occurrence_count").is_none());
    assert_eq!(page(&moved, &["--kind", "url"])["total"], 4);

    let text = show(&moved, &scoped_args, false);
    for value in [
        "pod=pod-2",
        "pid=20",
        "sessions:url",
        "malicious=0",
        "docs.rust-lang.org",
    ] {
        assert!(text.contains(value), "{text}");
    }
    assert!(show(&moved, &["--kind", "ip", "--pid", "10"], false).contains("VirusTotal: —"));
    assert_eq!(fs::read(&moved).unwrap(), moved_bytes);
}

#[test]
fn show_reputation_filter_orders_and_pages_the_same_rows_in_both_profiles() {
    let dir = TempDir::new().unwrap();
    seed_cli_v13_db(dir.path());
    let db = dir.path().join("analysis.db");
    let conn = Connection::open(&db).unwrap();
    conn.execute_batch(
        "INSERT INTO indicators(indicator_id,indicator_kind,indicator_value,node_id,source_table,source_key) VALUES
         (11,'domain','docs.rust-lang.org','node:w1','sessions','a'),
         (12,'ip','8.8.8.8','node:w1','sockets','b'),
         (13,'url','https://8.8.8.8/z','node:w1','sessions','c'),
         (14,'url','https://8.8.8.8/a','node:w1','sessions','d'),
         (15,'url','https://8.8.8.8/a','node:w1','sessions','e'),
         (16,'ip','1.1.1.1','node:w1','sockets','f'),
         (17,'ip','9.9.9.9','node:w1','sockets','g');",
    ).unwrap();
    drop(conn);
    let show = |args: &[&str], profile: Option<(&str, &str)>| -> Value {
        let mut cmd = Command::new(bin());
        cmd.env_remove("KKROW_JSON_PROFILE")
            .env_remove("RRUDROK_JSON_PROFILE");
        if let Some((key, value)) = profile {
            cmd.env(key, value);
        }
        let out = cmd
            .args(["show", "--json", "-o"])
            .arg(&db)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };
    let filtered = ["indicators", "--with-reputation"];
    let before = fs::read(&db).unwrap();
    let empty = show(&filtered, None);
    assert_eq!(empty["total"], 0);
    assert_eq!(empty["items"], json!([]));
    let entity = ["entity", "indicator", "14"];
    let old = show(&entity, None);
    assert_eq!(
        old["item"]["entity"]["lookup_target"],
        json!({"kind":"ip","value":"8.8.8.8"})
    );
    assert!(old["item"]["entity"].get("reputation").is_none());
    assert_eq!(fs::read(&db).unwrap(), before);

    drop(kkrow_storage::ioc::IocStore::open_for_search(&db).unwrap());
    Connection::open(&db)
        .unwrap()
        .execute_batch(
            r#"INSERT INTO ioc_reputation VALUES
         ('ip','1.1.1.1','{"malicious":10}',NULL,1),
         ('ip','8.8.8.8','{"malicious":2,"suspicious":3}',NULL,2),
         ('domain','docs.rust-lang.org','{"malicious":2}',1,3);"#,
        )
        .unwrap();
    let before = fs::read(&db).unwrap();
    let page = show(&filtered, None);
    let groups = show(
        &[
            "indicators",
            "--with-reputation",
            "--scope",
            "PUBLIC",
            "--distinct",
            "--limit",
            "1",
            "--offset",
            "2",
        ],
        None,
    );
    assert_eq!(
        groups["filters"],
        json!({"with_reputation": true, "scope":"public", "distinct":true})
    );
    assert_eq!(groups["total"], 4);
    let grouped = &groups["items"][0];
    assert_eq!(grouped["indicator_id"], 14);
    assert_eq!(grouped["occurrence_count"], 2);
    assert_eq!(grouped["source_tables"], json!(["sessions"]));
    assert_eq!(grouped["nodes"], json!(["node:w1"]));
    assert_eq!(grouped["pods"], json!([]));
    assert!(!Command::new(bin())
        .args(["show", "indicators", "--scope", "bogus"])
        .output()
        .unwrap()
        .status
        .success());
    let rows = page["items"].as_array().unwrap();
    let ids: Vec<_> = rows
        .iter()
        .map(|item| item["indicator_id"].as_i64().unwrap())
        .collect();
    assert_eq!(ids, [16, 12, 14, 15, 13, 11]);
    assert_eq!(page["total"], 6);
    assert_eq!(page["filters"], json!({"with_reputation":true}));
    assert_eq!(show(&entity, None)["item"]["entity"], rows[2]);
    let slice = show(
        &[
            "indicators",
            "--with-reputation",
            "--offset",
            "2",
            "--limit",
            "1",
        ],
        None,
    );
    assert_eq!(slice["items"], json!([rows[2]]));
    assert_eq!(slice["total"], 6);
    assert_eq!(slice["has_more"], true);
    for profile in [
        ("KKROW_JSON_PROFILE", "kk-agent"),
        ("RRUDROK_JSON_PROFILE", "rr-agent"),
    ] {
        assert_eq!(show(&filtered, Some(profile)), page["items"]);
        assert_eq!(show(&entity, Some(profile))["entity"], rows[2]);
    }
    assert_eq!(fs::read(&db).unwrap(), before);
}

#[test]
fn both_agent_profiles_read_compact_summary_and_pod_rows() {
    let dir = TempDir::new().unwrap();
    seed_cli_v13_db(dir.path());
    let conn = Connection::open(dir.path().join("analysis.db")).unwrap();
    conn.execute("UPDATE pods SET target_count=2 WHERE pod_uid='pod-1'", [])
        .unwrap();
    drop(conn);
    for (key, profile) in [
        ("KKROW_JSON_PROFILE", "kk-agent"),
        ("KKROW_JSON_PROFILE", "rr-agent"),
        ("RRUDROK_JSON_PROFILE", "rr-agent"),
    ] {
        let read = |view: &[&str]| -> Value {
            let out = Command::new(bin())
                .env_remove("KKROW_JSON_PROFILE")
                .env_remove("RRUDROK_JSON_PROFILE")
                .env(key, profile)
                .args(["--json", "show", "--out"])
                .arg(dir.path())
                .args(["--limit", "1", "--offset", "0", "--all"])
                .args(view)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            serde_json::from_slice(&out.stdout).unwrap()
        };
        let rows = read(&["pods"]);
        assert_eq!(rows.as_array().unwrap().len(), 1);
        assert_eq!(rows[0]["pod_uid"], "pod-1");
        assert_eq!(rows[0]["node_name"], "worker-1");
        assert_eq!(rows[0]["target_dump_count"], 2);
        assert_eq!(read(&["pod", "pod-1"])["pod"], rows[0]);
        assert_eq!(read(&["summary"])["counts"]["nodes"], 1);
        assert_eq!(read(&["fds"]), read(&["open-files"]));
        assert_eq!(read(&["printk"]), read(&["log"]));
    }
    let output = Command::new(bin())
        .env("KKROW_JSON_PROFILE", "native")
        .env("RRUDROK_JSON_PROFILE", "rr-agent")
        .args(["--json", "show", "--out"])
        .arg(dir.path())
        .arg("pods")
        .output()
        .unwrap();
    assert!(output.status.success());
    let native: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(native["items"][0]["pod_uid"], "pod-1");
}

fn put_blob(conn: &Connection, raw: &[u8]) -> Vec<u8> {
    let sha: [u8; 32] = Sha256::digest(raw).into();
    conn.execute(
        "INSERT OR IGNORE INTO content_blobs(sha256, encoding, raw_length, data) VALUES (?1, 'raw', ?2, ?3)",
        params![&sha[..], raw.len() as i64, raw],
    )
    .unwrap();
    sha.to_vec()
}

fn seed_cli_v13_db(dir: &Path) -> (String, String) {
    let db_path = dir.join("analysis.db");
    let conn = Connection::open(&db_path).unwrap();
    conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
    conn.execute_batch(SCHEMA_V13).unwrap();

    conn.execute(
        "INSERT INTO analysis_runs(run_id, schema_version, tool_version, mode, started_at, finished_at, overall_status, view_state, total_nodes, total_pods, total_processes, total_activities)
         VALUES ('cli-run-1', 13, '1.0.1', 'single', '2026-12-01T00:00:00Z', '2026-12-01T00:00:02Z', 'complete', 'complete', 1, 1, 2, 1)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO capture_nodes(node_id, run_id, node_name, boot_id, capture_id, kernel_release, capture_policy, policy_status, overall_status, isf_path)
         VALUES ('node:w1', 'cli-run-1', 'worker-1', 'boot-1', 'cap:1', '6.8.0', 'full', 'RECOVERED_FULL', 'complete', 'isf.json')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO inputs(node_id, input_id, run_id, input_kind, file_path, sha256, size_bytes, capture_status, address_space, target_id)
         VALUES ('node:w1', 'inp:1', 'cli-run-1', 'elf_core', 'core.10', 'aaaa', 4096, 'complete', 'process_virtual', 'tgt:10')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO coverage(node_id, subsystem, scope_kind, item_count, capped, omitted_count, status)
         VALUES ('node:w1', 'code_units', 'node', 2, 0, 0, 'complete')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO diagnostics(node_id, stage, severity, code, message)
         VALUES ('node:w1', 'runtime', 'info', 'ok', 'completed')",
        [],
    )
    .unwrap();

    let payload = b"STANDALONE_BYTES_WITHOUT_DUMP_FILE";
    let payload_sha = put_blob(&conn, payload);
    let payload_sha_hex = hex::encode(&payload_sha);

    conn.execute(
        "INSERT INTO memory_regions(node_id, input_id, region_index, start_addr_be, byte_length, status, kind, path)
         VALUES ('node:w1', 'inp:1', 0, ?1, 4096, 'captured', 'pt_load', '/app/bin')",
        params![&addr_to_blob(0x400000)[..]],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO memory_extents(node_id, input_id, region_index, extent_offset, byte_length, status, content_sha256)
         VALUES ('node:w1', 'inp:1', 0, 0, ?1, 'stored', ?2)",
        params![payload.len() as i64, &payload_sha[..]],
    )
    .unwrap();

    conn.execute(
        "INSERT INTO pods(node_id, pod_uid, pod_name, pod_namespace, pod_ip, state, confidence, live_proc_count)
         VALUES ('node:w1', 'pod-1', 'web-0', 'prod', '10.244.0.5', 'running', 'high', 2)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO processes(node_id, process_key, lifecycle, target_id, host_pid, comm, exe_path, pod_uid, pod_name, pod_namespace, match_status, environ_json)
         VALUES ('node:w1', '10:1', 'live', 'tgt:10', 10, 'web', '/app/bin', 'pod-1', 'web-0', 'prod', 'matched', '[\"SECRET=raw\\u001b]0;pwn\\u0007val\"]')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO processes(node_id, process_key, lifecycle, host_pid, ppid, parent_process_key, comm, pod_uid, pod_name, pod_namespace, match_status)
         VALUES ('node:w1', '11:2', 'exited_slab', 11, 10, '10:1', 'helper', 'pod-1', 'web-0', 'prod', 'kernel_only')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO vmas(node_id, process_key, start_va_be, end_va_be, perms, is_anonymous, is_exec, is_writable)
         VALUES ('node:w1', '10:1', ?1, ?2, 'rwxp', 1, 1, 1)",
        params![&addr_to_blob(0x700000)[..], &addr_to_blob(0x701000)[..]],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO neighbors(node_id, neigh_addr_be, ip_addr, mac_addr, dev_name, state)
         VALUES ('node:w1', ?1, '10.244.0.1', 'aa:bb:cc:dd:ee:01', 'eth0', 'REACHABLE')",
        params![&addr_to_blob(0xffff_8880_0001_0000)[..]],
    )
    .unwrap();

    // Standalone reconstructed code NOT linked to any activity!
    let mc_sha = put_blob(&conn, &[0x55, 0x48, 0x89, 0xe5, 0xc3]);
    let flow = StoredFunctionFlow {
        status: "complete".into(),
        issues: vec![],
        gaps: vec![],
        cfg_closed: Some(true),
        instruction_count: 3,
        disassembly_text: Some("0x401000: push rbp\n0x401001: mov rbp, rsp\n0x401004: ret".into()),
        pseudocode_text: Some("func main.orphan() { main.leaf(\"arg0\") }".into()),
        pseudocode_mode: Some("structured".into()),
        pseudocode_line_map: vec![],
        rust_like_text: Some("fn orphan() { leaf(\"arg0\"); }".into()),
        rust_like_mode: Some("decompiled".into()),
        rust_like_line_map: vec![],
        literals: vec![json!({"text": "arg0"})],
        machine_code_sha256: Some(hex::encode(&mc_sha)),
        blocks: vec![FunctionFlowBlock {
            start: "0x401000".into(),
            end: "0x401005".into(),
            instructions: 3,
            terminator: "ret".into(),
            terminator_pc: Some("0x401004".into()),
            condition: None,
        }],
        edges: vec![FunctionFlowEdge {
            source: "0x401000".into(),
            target: Some("0x401005".into()),
            kind: "fallthrough".into(),
            status: "resolved".into(),
            in_cycle: false,
        }],
        calls: vec![FunctionFlowCall {
            pc: "0x401002".into(),
            block: Some("0x401000".into()),
            target: Some("0x401100".into()),
            target_name: Some("main.leaf".into()),
            kind: "direct".into(),
            target_status: "resolved".into(),
            target_basis: Some("symtab".into()),
            arg_status: "recovered".into(),
            arguments: vec![FunctionFlowArgument {
                name: "s".into(),
                location: "rax".into(),
                status: "resolved".into(),
                value: Some("0x480000".into()),
                captured_text: Some("arg0".into()),
                origin_pcs: vec![],
                source: None,
                value_class: Some("string".into()),
                length: Some(4),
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
    let flow_sha = put_blob(&conn, &serde_json::to_vec(&flow).unwrap());
    conn.execute(
        "INSERT INTO code_units(node_id, target_id, unit_id, input_id, name, kind, dialect, start_addr_be, end_addr_be, status, cfg_closed, detail_sha256)
         VALUES ('node:w1', 'tgt:10', 'u:orphan', 'inp:1', 'main.orphan', 'function', 'go', ?1, ?2, 'complete', 1, ?3)",
        params![&addr_to_blob(0x401000)[..], &addr_to_blob(0x401010)[..], &flow_sha[..]],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO code_units(node_id, target_id, unit_id, input_id, name, kind, dialect, start_addr_be, end_addr_be, status, cfg_closed)
         VALUES ('node:w1', 'tgt:10', 'u:leaf', 'inp:1', 'main.leaf', 'function', 'go', ?1, ?2, 'complete', 1)",
        params![&addr_to_blob(0x401100)[..], &addr_to_blob(0x401110)[..]],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO code_edges(node_id, target_id, caller_unit_id, call_index, pc_be, callee_unit_id, callee_name, callee_addr_be, edge_kind, target_status)
         VALUES ('node:w1', 'tgt:10', 'u:orphan', 0, ?1, 'u:leaf', 'main.leaf', ?2, 'direct', 'resolved')",
        params![&addr_to_blob(0x401002)[..], &addr_to_blob(0x401100)[..]],
    )
    .unwrap();

    // Secret with embedded terminal OSC escape sequence to test display sanitization vs JSON verbatim
    let raw_secret = "tok_\x1b]0;title\x07_unmasked";
    conn.execute(
        "INSERT INTO secrets(secret_id, secret_kind, key_or_label, sha256_prefix, raw_value, origin_node_id, origin_pod_uid, origin_pod_name, sighting_count)
         VALUES ('sec:1', 'bearer_token', 'Authorization', '12345678', ?1, 'node:w1', 'pod-1', 'web-0', 1)",
        params![raw_secret],
    )
    .unwrap();

    // One activity unrelated to u:orphan
    conn.execute(
        "INSERT INTO activities(node_id, subject_kind, subject_id, subject_label, subject_pod_uid, verb, object_kind, object_id, object_label, object_pod_uid, temporal_state, certainty, basis)
         VALUES ('node:w1', 'process', '10:1', 'web (pid=10)', 'pod-1', 'clone', 'process', '11:2', 'helper (pid=11)', 'pod-1', 'residual', 'observed', 'exited_slab_ppid')",
        [],
    )
    .unwrap();

    (payload_sha_hex, raw_secret.to_string())
}

#[test]
fn help_exposes_no_compression_or_legacy_commands() {
    let top = Command::new(bin()).arg("--help").output().unwrap();
    assert!(top.status.success());
    let top_txt = String::from_utf8_lossy(&top.stdout);
    for example in [
        "kkrow init case.json",
        "kkrow analyze --case case.json -o result",
        "kkrow use result && kkrow show summary",
        "kkrow mcp",
    ] {
        assert!(top_txt.contains(example), "Missing help example: {example}");
    }
    assert!(!top_txt.to_ascii_lowercase().contains("replay"));
    assert!(!top_txt.to_ascii_lowercase().contains("mitre"));

    let ana = Command::new(bin())
        .args(["analyze", "--help"])
        .output()
        .unwrap();
    assert!(ana.status.success());
    let ana_txt = String::from_utf8_lossy(&ana.stdout);
    assert!(!ana_txt.to_ascii_lowercase().contains("compress"));
    assert!(!ana_txt.to_ascii_lowercase().contains("lz4"));

    let show = Command::new(bin())
        .args(["show", "--help"])
        .output()
        .unwrap();
    assert!(show.status.success());
    let show_txt = String::from_utf8_lossy(&show.stdout);
    assert!(!show_txt.contains("control-sockets"));
    assert!(!show_txt.contains("share-host"));
    assert!(show_txt.contains("capabilities"));
    assert!(show_txt.contains("activities"));
    assert!(show_txt.contains("code"));

    let files = Command::new(bin())
        .args(["show", "files", "--help"])
        .output()
        .unwrap();
    assert!(files.status.success());
    let help = String::from_utf8_lossy(&files.stdout)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        help.contains("--file-id or a unique exact --path"),
        "{help}"
    );
}

#[test]
fn capabilities_works_without_output_dir_and_covers_all_51_tables() {
    let out = Command::new(bin())
        .args(["--json", "show", "capabilities"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["schema"], "capabilities/v1");
    assert_eq!(v["item"]["schema_version"], 13);
    assert_eq!(v["item"]["total_tables"], 51);
    let verbs =
        json!(["start", "close", "clone", "open", "exec", "read", "write", "send", "receive"]);
    assert_eq!(v["item"]["fundamental_verbs"], verbs);
    let compact = Command::new(bin())
        .env("KKROW_JSON_PROFILE", "kk-agent")
        .args(["show", "capabilities", "--json"])
        .output()
        .unwrap();
    assert!(compact.status.success());
    let catalog: Value = serde_json::from_slice(&compact.stdout).unwrap();
    assert_eq!(catalog["fundamental_verbs"], verbs);
    let indicators = catalog["commands"]
        .as_array()
        .unwrap()
        .iter()
        .find(|cmd| cmd["command"] == "indicators")
        .unwrap();
    assert!(indicators["command_filters"]
        .as_array()
        .unwrap()
        .contains(&json!("--with-reputation")));
    assert!(indicators["command_filters"]
        .as_array()
        .unwrap()
        .contains(&json!("--value-match")));
    let conntrack = catalog["commands"]
        .as_array()
        .unwrap()
        .iter()
        .find(|cmd| cmd["command"] == "conntrack")
        .unwrap();
    let conntrack_filters = conntrack["command_filters"].as_array().unwrap();
    for flag in [
        "--destination-scope",
        "--destination-ip",
        "--destination-match",
        "--destination-counts",
    ] {
        assert!(conntrack_filters.contains(&json!(flag)));
    }
    assert_eq!(v["item"]["table_coverage"].as_object().unwrap().len(), 51);
    assert_eq!(v["item"]["optional_tables"]["ioc_reputation"], "indicators");
    assert_eq!(
        v["item"]["schema_variants"]["flow"]["<FUNCTION>"],
        "call_flow/v1"
    );
}

#[test]
fn pod_dossier_uses_node_evidence_and_preserves_observation_counts() {
    let dir = TempDir::new().unwrap();
    seed_cli_v13_db(dir.path());
    let conn = Connection::open(dir.path().join("analysis.db")).unwrap();
    for i in 0..6 {
        let node = format!("metadata-{i}");
        conn.execute("INSERT INTO capture_nodes(node_id,run_id,node_name,boot_id,capture_id,kernel_release,capture_policy,policy_status,overall_status,isf_path)
            SELECT ?1,run_id,?1,?1,?1,kernel_release,capture_policy,policy_status,overall_status,isf_path FROM capture_nodes WHERE node_id='node:w1'", [&node]).unwrap();
        conn.execute("INSERT INTO pods(node_id,pod_uid,pod_name,pod_namespace,state,confidence) VALUES(?1,'pod-1','web-0','prod','dead','low')", [&node]).unwrap();
    }
    conn.execute_batch("UPDATE processes SET pod_uid='only-in-process';
        UPDATE pods SET pod_name=NULL WHERE node_id='node:w1';
        INSERT INTO pods(node_id,pod_uid,pod_name,pod_namespace,state,confidence) VALUES
          ('metadata-0','other-uid','web-0-long','prod','dead','low'), ('metadata-0','',NULL,NULL,'dead','low');
        UPDATE analysis_runs SET total_pods=9;").unwrap();
    let query = |args: &[&str], agent: bool, success: bool| -> Value {
        let mut cmd = Command::new(bin());
        cmd.env_remove("KKROW_JSON_PROFILE")
            .env_remove("RRUDROK_JSON_PROFILE");
        if agent {
            cmd.env("KKROW_JSON_PROFILE", "kk-agent");
        }
        let out = cmd
            .args(["--json", "show", "-o"])
            .arg(dir.path())
            .args(args)
            .output()
            .unwrap();
        let json: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(out.status.success(), success, "{json}");
        json
    };
    for selector in ["pod-1", "web-0", "prod/web-0"] {
        assert_eq!(
            query(&["pod", selector], false, true)["item"]["pod"]["node_id"],
            "node:w1"
        );
    }
    assert_eq!(
        query(&["pod", "web-0-long"], false, true)["item"]["pod"]["pod_uid"],
        "other-uid"
    );
    assert!(query(&["pod", "web"], false, false)["error"]["message"]
        .as_str()
        .unwrap()
        .contains("Multiple Pod UIDs"));
    assert_eq!(
        query(&["--node", "metadata-0", "pod", "pod-1"], false, true)["item"]["pod"]["node_id"],
        "metadata-0"
    );
    conn.execute(
        "UPDATE pods SET target_count=1 WHERE node_id='metadata-2' AND pod_uid='pod-1'",
        [],
    )
    .unwrap();
    assert!(query(&["pod", "pod-1"], false, false)["error"]["message"]
        .as_str()
        .unwrap()
        .contains("--node"));
    conn.execute(
        "UPDATE pods SET live_proc_count=0 WHERE node_id='node:w1'",
        [],
    )
    .unwrap();
    assert_eq!(
        query(&["pod", "pod-1"], false, true)["item"]["pod"]["node_id"],
        "metadata-2"
    );
    conn.execute("UPDATE pods SET target_count=0", []).unwrap();
    assert!(query(&["pod", "pod-1"], true, false)["error"]["message"]
        .as_str()
        .unwrap()
        .contains("--node"));
    conn.execute(
        "UPDATE pods SET pause_pid=42 WHERE node_id='metadata-3'",
        [],
    )
    .unwrap();
    assert_eq!(
        query(&["pod", "pod-1"], true, true)["pod"]["node_id"],
        "metadata-3"
    );
    let normal = query(&["summary"], false, true);
    assert_eq!(normal["item"]["unique_pods"], 3);
    assert_eq!(normal["item"]["pod_observations"], 9);
    assert_eq!(normal["item"]["total_pods"], 9);
    assert_eq!(normal["item"]["counts"]["pods"], 9);
    let mut old_summary = normal["item"].clone();
    let fields = old_summary.as_object_mut().unwrap();
    fields.remove("unique_pods");
    fields.remove("pod_observations");
    let old: kkrow_storage::RunSummaryView = serde_json::from_value(old_summary).unwrap();
    assert_eq!(old.unique_pods, None);
    assert_eq!(old.pod_observations, None);
    assert_eq!(old.counts.pods, 9);
    let agent = query(&["summary"], true, true);
    assert_eq!(agent["counts"]["pods"], 3);
    assert_eq!(agent["counts"]["pod_observations"], 9);
    assert_eq!(query(&["pods", "--all"], false, true)["total"], 9);
}

#[test]
fn pod_aggregates_precede_paging_and_use_the_same_scope_as_rows() {
    let dir = TempDir::new().unwrap();
    seed_cli_v13_db(dir.path());
    let conn = Connection::open(dir.path().join("analysis.db")).unwrap();
    conn.execute_batch(
        "INSERT INTO capture_nodes(node_id,run_id,node_name,boot_id,capture_id,kernel_release,capture_policy,policy_status,overall_status,isf_path)
         SELECT 'node:w2',run_id,'worker-2','boot-2','cap:2',kernel_release,capture_policy,policy_status,overall_status,isf_path
         FROM capture_nodes WHERE node_id='node:w1';
         INSERT INTO pods(node_id,pod_uid,pod_name,pod_namespace,state,confidence,target_count) VALUES
           ('node:w2','pod-1','web-0','prod','target','high',1),
           ('node:w2','pod-2','job-0','tools','active','high',0),
           ('node:w2','',NULL,'prod','active','low',0);"
    )
    .unwrap();
    let query = |args: &[&str], profile: bool| -> Value {
        let mut cmd = Command::new(bin());
        cmd.env_remove("KKROW_JSON_PROFILE")
            .env_remove("RRUDROK_JSON_PROFILE");
        if profile {
            cmd.env("KKROW_JSON_PROFILE", "kk-agent");
        }
        let output = cmd
            .args(["--json", "show", "-o"])
            .arg(dir.path())
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    };

    let full = query(&["--limit", "1", "pods"], false);
    let counts = json!({"observations": 4, "unique_uids": 2, "active_uids": 2, "target_uids": 1});
    assert_eq!(full["total"], 4);
    assert_eq!(full["items"].as_array().unwrap().len(), 1);
    assert_eq!(full["has_more"], true);
    assert_eq!(full["pod_counts"], counts);
    assert_eq!(
        query(&["--offset", "1", "--limit", "1", "pods"], false)["pod_counts"],
        counts
    );
    assert_eq!(
        query(&["--pod", "pod-1", "pods"], false)["pod_counts"],
        json!({"observations": 2, "unique_uids": 1, "active_uids": 1, "target_uids": 1})
    );
    assert_eq!(
        query(
            &[
                "--node",
                "worker-2",
                "pods",
                "--namespace",
                "PROD",
                "--state",
                "target"
            ],
            false
        )["pod_counts"],
        json!({"observations": 1, "unique_uids": 1, "active_uids": 0, "target_uids": 1})
    );
    assert_eq!(
        query(&["pods", "--namespace", "missing"], false)["pod_counts"],
        json!({"observations": 0, "unique_uids": 0, "active_uids": 0, "target_uids": 0})
    );
    assert_eq!(
        query(&["--limit", "1", "pods"], true)
            .as_array()
            .unwrap()
            .len(),
        1
    );

    conn.execute_batch(
        "INSERT INTO pods(node_id,pod_uid,pod_name,pod_namespace,state,confidence) VALUES
          ('node:w2','pod-3','unknown-0',NULL,'active','low'),
          ('node:w2','pod-4','unknown-1','','active','low');",
    )
    .unwrap();
    let top = query(&["--limit", "1", "pods", "--group-by-namespace"], true);
    assert_eq!(top["schema"], "pod_namespaces/v1");
    assert_eq!(top["total"], 2);
    assert_eq!(top["has_more"], true);
    assert_eq!(
        top["items"],
        json!([{"namespace": "prod", "observations": 3}])
    );
    let second = query(
        &[
            "--limit",
            "1",
            "--offset",
            "1",
            "pods",
            "--group-by-namespace",
        ],
        false,
    );
    assert_eq!(second["total"], 2);
    assert_eq!(second["has_more"], false);
    assert_eq!(
        second["items"],
        json!([{"namespace": "tools", "observations": 1}])
    );
    let restricted = query(
        &[
            "--node",
            "worker-2",
            "--pod",
            "prod/web-0",
            "pods",
            "--group-by-namespace",
            "--namespace",
            "PROD",
            "--state",
            "target",
        ],
        false,
    );
    assert_eq!(restricted["total"], 1);
    assert_eq!(
        restricted["items"],
        json!([{"namespace": "prod", "observations": 1}])
    );
    let empty = query(&["--offset", "2", "pods", "--group-by-namespace"], false);
    assert_eq!(empty["total"], 2);
    assert_eq!(empty["items"], json!([]));
}

#[test]
fn selecting_a_missing_result_names_the_requested_path() {
    let dir = TempDir::new().unwrap();
    let missing = dir.path().join("missing-analysis.db");
    let output = Command::new(bin())
        .args(["--json", "use"])
        .arg(&missing)
        .output()
        .unwrap();
    assert!(!output.status.success());
    let response: Value = serde_json::from_slice(&output.stdout).unwrap();
    let message = response["error"]["message"].as_str().unwrap();
    assert!(message.contains(&format!(
        "Cannot locate analysis result {}",
        missing.display()
    )));
}

#[test]
fn exports_use_the_selected_database_and_node_and_shared_blobs_reject_a_node() {
    let dir = TempDir::new().unwrap();
    seed_cli_v13_db(dir.path());
    let db = dir.path().join("renamed.db");
    std::fs::rename(dir.path().join("analysis.db"), &db).unwrap();
    let conn = rusqlite::Connection::open(&db).unwrap();
    conn.execute("INSERT INTO files(node_id,file_id,path,fs_type,size_bytes,status) VALUES ('node:w1','f:one','/qa.txt','tmpfs',0,'complete')", []).unwrap();
    drop(conn);
    let dest = dir.path().join("export");
    let export = |node: &str| {
        Command::new(bin())
            .args(["--json", "show", "--out"])
            .arg(&db)
            .args(["--node", node, "files", "--file-id", "f:one", "--save-to"])
            .arg(&dest)
            .output()
            .unwrap()
    };
    assert!(!export("missing").status.success());
    assert!(!dest.exists());
    let saved = export("worker-1");
    assert!(
        saved.status.success(),
        "{}",
        String::from_utf8_lossy(&saved.stdout)
    );
    assert!(dest.join("report.json").is_file());
    for mode in [vec!["--list"], vec!["--sha256", "deadbeef"]] {
        let scoped = Command::new(bin())
            .args(["--json", "show", "--out"])
            .arg(&db)
            .args(["--node", "worker-1", "bytes"])
            .args(mode)
            .output()
            .unwrap();
        assert!(!scoped.status.success());
        let error: Value = serde_json::from_slice(&scoped.stdout).unwrap();
        assert_eq!(error["error"]["code"], "unsupported_filter");
    }
}

#[test]
fn directory_local_selection_overrides_a_nearby_database() {
    let workspace = TempDir::new().unwrap();
    let result = TempDir::new().unwrap();
    seed_cli_v13_db(result.path());
    std::fs::write(workspace.path().join("analysis.db"), b"unrelated database").unwrap();
    let run = |args: &[&str], vars: &[(&str, &str)]| {
        Command::new(bin())
            .env_remove("KKROW_OUT")
            .env_remove("RRUDROK_OUT")
            .envs(vars.iter().copied())
            .current_dir(workspace.path())
            .args(args)
            .output()
            .unwrap()
    };
    let good = result.path().to_str().unwrap();
    let bad = workspace.path().to_str().unwrap();
    assert!(run(&["--json", "use", good], &[]).status.success());
    let current = workspace.path().join(".kkrow.json");
    let legacy = workspace.path().join(".rrudrok.json");
    assert!(current.is_file());
    assert!(!legacy.exists());
    let show = ["--json", "show", "nodes"];
    fs::write(&legacy, b"invalid legacy selection").unwrap();
    assert!(run(&show, &[]).status.success());
    fs::copy(&current, &legacy).unwrap();
    fs::write(&current, b"invalid current selection").unwrap();
    assert!(!run(&show, &[]).status.success());
    fs::remove_file(&current).unwrap();
    assert!(run(&show, &[]).status.success());
    assert!(run(&show, &[("KKROW_OUT", good), ("RRUDROK_OUT", bad)])
        .status
        .success());
    assert!(!run(&show, &[("KKROW_OUT", bad), ("RRUDROK_OUT", good)])
        .status
        .success());
    assert!(run(&show, &[("KKROW_OUT", ""), ("RRUDROK_OUT", good)])
        .status
        .success());
}

#[test]
fn show_envelopes_pagination_strict_filters_standalone_code_and_terminal_safety() {
    let dir = TempDir::new().unwrap();
    let (payload_sha, raw_secret) = seed_cli_v13_db(dir.path());
    let out_arg = dir.path().to_str().unwrap();

    // 1. Uniform list JSON envelope + exact pagination (`has_more`)
    let p0 = Command::new(bin())
        .args([
            "--json",
            "show",
            "-o",
            out_arg,
            "--limit",
            "1",
            "--offset",
            "0",
            "processes",
        ])
        .output()
        .unwrap();
    assert!(p0.status.success());
    let v0: Value = serde_json::from_slice(&p0.stdout).unwrap();
    assert_eq!(v0["schema"], "processes/v1");
    assert_eq!(v0["total"], 2);
    assert_eq!(v0["items"].as_array().unwrap().len(), 1);
    assert_eq!(v0["has_more"], true);

    let p1 = Command::new(bin())
        .args([
            "--json",
            "show",
            "-o",
            out_arg,
            "--limit",
            "1",
            "--offset",
            "1",
            "processes",
        ])
        .output()
        .unwrap();
    assert!(p1.status.success());
    let v1: Value = serde_json::from_slice(&p1.stdout).unwrap();
    assert_eq!(v1["items"].as_array().unwrap().len(), 1);
    assert_eq!(v1["has_more"], false);

    let last = Command::new(bin())
        .args(["--json", "show", "-o", out_arg, "nodes", "--offset"])
        .arg(usize::MAX.to_string())
        .output()
        .unwrap();
    assert!(last.status.success());
    let beyond_end: Value = serde_json::from_slice(&last.stdout).unwrap();
    assert!(beyond_end["items"].as_array().unwrap().is_empty());
    assert_eq!(beyond_end["has_more"], false);

    for (pod, has_window) in [("missing-pod", false), ("pod-1", true)] {
        let output = Command::new(bin())
            .args(["--json", "show", "-o", out_arg, "--pod", pod, "timeline"])
            .output()
            .unwrap();
        assert!(output.status.success());
        let view: Value = serde_json::from_slice(&output.stdout).unwrap();
        let rows = view["items"].as_array().unwrap();
        assert_eq!(
            rows.iter().any(|row| row["entry_kind"] == "capture_window"),
            has_window
        );
        if !has_window {
            assert_eq!(view["total"], 0);
        }
    }

    // 2. Strict filter validation: `--pid` on `show neighbors` MUST fail with structured JSON error
    let bad = Command::new(bin())
        .args(["--json", "show", "-o", out_arg, "--pid", "10", "neighbors"])
        .output()
        .unwrap();
    assert!(
        !bad.status.success(),
        "inapplicable --pid must return non-zero exit"
    );
    let verr: Value = serde_json::from_slice(&bad.stdout).unwrap();
    assert_eq!(verr["error"]["code"], "unsupported_filter");
    assert!(verr["error"]["message"].as_str().unwrap().contains("--pid"));

    // 3. Standalone code reconstruction: list, full detail (disasm + pseudocode + calls/args), edges, flow!
    let cdetail = Command::new(bin())
        .args([
            "--json", "show", "-o", out_arg, "code", "--unit", "u:orphan",
        ])
        .output()
        .unwrap();
    assert!(cdetail.status.success());
    let vc: Value = serde_json::from_slice(&cdetail.stdout).unwrap();
    assert_eq!(vc["schema"], "code_unit_detail/v1");
    assert!(vc["item"]["flow"]["disassembly_text"]
        .as_str()
        .unwrap()
        .contains("push rbp"));
    assert!(vc["item"]["flow"]["pseudocode_text"]
        .as_str()
        .unwrap()
        .contains("main.leaf"));
    assert_eq!(vc["item"]["outgoing_edges"].as_array().unwrap().len(), 1);

    let cedges = Command::new(bin())
        .args([
            "--json",
            "show",
            "-o",
            out_arg,
            "code",
            "--edges",
            "--callee",
            "main.leaf",
        ])
        .output()
        .unwrap();
    assert!(cedges.status.success());
    let ve: Value = serde_json::from_slice(&cedges.stdout).unwrap();
    assert_eq!(ve["schema"], "code_edges/v1");
    assert_eq!(ve["total"], 1);

    let cflow = Command::new(bin())
        .args([
            "--json",
            "show",
            "-o",
            out_arg,
            "flow",
            "main.orphan",
            "--depth",
            "3",
        ])
        .output()
        .unwrap();
    assert!(cflow.status.success());
    let vf: Value = serde_json::from_slice(&cflow.stdout).unwrap();
    assert_eq!(vf["schema"], "call_flow/v1");
    assert_eq!(vf["item"]["graph_edges"].as_array().unwrap().len(), 1);

    // 4. Standalone `show bytes` (both by --sha256 prefix and by --input + --addr)
    let bsha = Command::new(bin())
        .args([
            "--json",
            "show",
            "-o",
            out_arg,
            "bytes",
            "--sha256",
            &payload_sha[..16],
            "--format",
            "utf8",
        ])
        .output()
        .unwrap();
    assert!(bsha.status.success());
    let vb: Value = serde_json::from_slice(&bsha.stdout).unwrap();
    assert_eq!(vb["item"]["data"], "STANDALONE_BYTES_WITHOUT_DUMP_FILE");

    let baddr = Command::new(bin())
        .args([
            "--json", "show", "-o", out_arg, "bytes", "--input", "inp:1", "--addr", "0x400000",
            "--length", "16", "--format", "utf8",
        ])
        .output()
        .unwrap();
    assert!(baddr.status.success());
    let vba: Value = serde_json::from_slice(&baddr.stdout).unwrap();
    assert_eq!(vba["item"]["data"], "STANDALONE_BYTES");

    // 5. `show find` & `show entity`
    let fnd = Command::new(bin())
        .args(["--json", "show", "-o", out_arg, "find", "orphan"])
        .output()
        .unwrap();
    assert!(fnd.status.success());
    let vfind: Value = serde_json::from_slice(&fnd.stdout).unwrap();
    assert!(vfind["total"].as_i64().unwrap() >= 1);

    let ent = Command::new(bin())
        .args(["--json", "show", "-o", out_arg, "entity", "process", "10:1"])
        .output()
        .unwrap();
    assert!(ent.status.success());
    let vent: Value = serde_json::from_slice(&ent.stdout).unwrap();
    assert_eq!(vent["schema"], "entity_detail/v1");
    assert_eq!(vent["item"]["activities"].as_array().unwrap().len(), 1);
    assert_eq!(vent["item"]["related_code"].as_array().unwrap().len(), 2);

    // 6. Terminal safety vs JSON raw unmasked values
    let sec_json = Command::new(bin())
        .args(["--json", "show", "-o", out_arg, "secrets"])
        .output()
        .unwrap();
    assert!(sec_json.status.success());
    let vs: Value = serde_json::from_slice(&sec_json.stdout).unwrap();
    assert_eq!(vs["items"][0]["raw_value"], raw_secret);

    let sec_txt = Command::new(bin())
        .args(["--color", "never", "show", "-o", out_arg, "secrets"])
        .output()
        .unwrap();
    assert!(sec_txt.status.success());
    let txt = String::from_utf8_lossy(&sec_txt.stdout);
    assert!(!txt.contains('\x1b'), "raw ESC must never reach terminal");
    assert!(!txt.contains('\x07'), "raw BEL must never reach terminal");
    assert!(
        txt.contains("\\u001b"),
        "ESC should be visibly escaped: {txt}"
    );
}

#[test]
fn show_missing_catalog_uses_not_found_label_in_text_and_structured_code_in_json() {
    let dir = TempDir::new().unwrap();
    let missing = dir.path().join("no_such_run");

    let text_out = Command::new(bin())
        .args(["--color", "never", "show", "diff", "-o"])
        .arg(&missing)
        .output()
        .unwrap();
    assert!(!text_out.status.success());
    let stderr = String::from_utf8_lossy(&text_out.stderr);
    assert!(
        stderr.starts_with("not found: No analysis result at "),
        "unexpected text stderr: {stderr}"
    );
    assert!(
        !stderr.contains("error [query_error]"),
        "missing catalog should not look like a generic query error: {stderr}"
    );
    assert!(
        stderr.contains("hint:"),
        "missing catalog should show actionable hint: {stderr}"
    );

    let json_out = Command::new(bin())
        .args(["--json", "show", "diff", "-o"])
        .arg(&missing)
        .output()
        .unwrap();
    assert!(!json_out.status.success());
    let payload: Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(payload["error"]["code"], "catalog_not_found");
    assert!(payload["error"]["message"]
        .as_str()
        .unwrap()
        .contains("missing analysis.db"));
}

#[test]
fn show_layer_never_imports_raw_dump_or_isf_parsers() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let show_rs = fs::read_to_string(manifest_dir.join("src/show.rs")).unwrap();
    for forbidden in [
        "DumpCase",
        "ElfCore",
        "kkrow_core::isf",
        "kkrow_kernel",
        "kkrow_runtime",
    ] {
        assert!(
            !show_rs.contains(forbidden),
            "show.rs must stay strictly read-only over analysis.db; found '{forbidden}'"
        );
    }

    let reader_dir = manifest_dir.join("../kkrow-storage/src/reader");
    for entry in fs::read_dir(&reader_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            let text = fs::read_to_string(&path).unwrap();
            for forbidden in [
                "DumpCase",
                "ElfCore",
                "Isf",
                "kkrow_kernel",
                "kkrow_runtime",
            ] {
                assert!(
                    !text.contains(forbidden),
                    "{} must stay strictly read-only over analysis.db; found '{forbidden}'",
                    path.display()
                );
            }
        }
    }
}
