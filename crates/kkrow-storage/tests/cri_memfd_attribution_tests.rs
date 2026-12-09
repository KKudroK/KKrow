use kkrow_core::capture::DumpCase;
use kkrow_core::control_socket::{
    CaptureScope, ControlCall, ControlConnection, ControlTrace, SocketHolder, UnixEndpointRecord,
    UnixName,
};
use kkrow_core::elf_core::{MappingInfo, PodTarget};
use kkrow_core::isf::Isf;
use kkrow_core::isolation::IsolationSnapshot;
use kkrow_core::linux::LinuxKernel;
use kkrow_core::paging::PageTable;
use kkrow_kernel::carve::CapturePolicySummary;
use kkrow_kernel::dcache::DcacheFileRecord;
use kkrow_kernel::network::{KernelSocketRecord, NetworkScanResult};
use kkrow_kernel::page_cache::FileExtent;
use kkrow_kernel::processes::{HostMountExposure, KernelFdRecord, ProcessRecord};
use kkrow_kernel::slab::{SlabDeadTaskRecord, SlabScanResult};
use kkrow_kernel::KernelAnalysisReport;
use kkrow_runtime::{
    EvidenceRecordItem, GoroutineRowRecord, RuntimeObjectRecord, TargetAnalysisResult,
};
use kkrow_storage::{
    save_file_with_limit, write_analysis_outputs, AnalysisReader, QueryFilter, WriteParams,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("kkrow_cri_memfd_{tag}_{}_{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[allow(clippy::arc_with_non_send_sync)]
fn build_synthetic_kernel(base: &Path, phys_ram: &[u8]) -> (PathBuf, PathBuf, Arc<LinuxKernel>) {
    let kdump_dir = base.join("kdump");
    fs::create_dir_all(&kdump_dir).unwrap();

    // LiME file layout in DumpCase: 32-byte header before payload starting at file_offset=0
    let mut lime = vec![0u8; 32];
    lime[0..4].copy_from_slice(&0x4c69_4d45u32.to_le_bytes());
    lime.extend_from_slice(phys_ram);
    fs::write(kdump_dir.join("memory.lime"), &lime).unwrap();

    let ram_len = phys_ram.len() as u64;
    let range_line = format!(
        "{{\"physical_start\":0,\"bytes\":{ram_len},\"status\":\"selected\",\"file_offset\":0}}\n"
    );
    fs::write(kdump_dir.join("ranges.jsonl"), range_line).unwrap();

    let manifest = json!({
        "schema": 2,
        "tool": "kerneldump",
        "artifact": "memory.lime",
        "ram_ranges": [[0u64, ram_len]],
        "source": {
            "node": "n1",
            "boot_id": "boot-test-1",
            "kernel_release": "6.8.0-test",
            "page_offset_base": 0xffff_8880_0000_0000u64
        }
    });
    fs::write(
        kdump_dir.join("manifest.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    fs::write(base.join("pod_manifest.json"), b"{}").unwrap();

    let isf_path = base.join("isf.json");
    fs::write(
        &isf_path,
        r#"{"symbols":{},"user_types":{},"base_types":{},"enums":{}}"#,
    )
    .unwrap();

    let case = Arc::new(DumpCase::open(&kdump_dir, false).unwrap());
    let isf = Arc::new(Isf::load(&isf_path).unwrap());
    let kernel = Arc::new(LinuxKernel {
        case: Arc::clone(&case),
        isf,
        layer: PageTable::new(case, 0),
        relocation: 0,
        root_pgt_physical: 0,
        banner_physical: 0,
        direct_base: 0xffff_8880_0000_0000,
        vmemmap_base: 0xffff_ea00_0000_0000,
    });
    (kdump_dir, isf_path, kernel)
}

fn empty_report(kernel: Arc<LinuxKernel>) -> KernelAnalysisReport {
    KernelAnalysisReport {
        kernel,
        node_name: "n1".into(),
        boot_id: "boot-test-1".into(),
        kernel_release: "6.8.0-test".into(),
        capture_policy: "full_for_test".into(),
        policy_summary: CapturePolicySummary {
            profile: "test".into(),
            filter_flags: Vec::new(),
            excluded_anon_pages: 0,
            excluded_buddy_free_pages: 0,
            captured_slab_pages: 0,
            captured_pagecache_pages: 0,
            ram_bytes_total: 4096 * 16,
            selected_bytes: 4096 * 16,
            policy_excluded_bytes: 0,
            policy_status: "RECOVERED_FULL".into(),
            policy_note: String::new(),
        },
        root_pgt_physical: 0,
        kaslr_slide: 0,
        processes: Vec::new(),
        fds: Vec::new(),
        pipes: Vec::new(),
        threads: Vec::new(),
        thread_activities: Vec::new(),
        syscall_buffers: Vec::new(),
        vmas: Vec::new(),
        code_anomalies: Vec::new(),
        dcache_files: Vec::new(),
        overlay_upper_dirs: Default::default(),
        network: NetworkScanResult::default(),
        control_trace: ControlTrace::default(),
        isolation: IsolationSnapshot::default(),
        printk_events: Vec::new(),
        slab: SlabScanResult::default(),
        tty_buffers: Vec::new(),
        carved_artifacts: Vec::new(),
        coverage: Vec::new(),
        scan_warnings: Vec::new(),
    }
}

#[test]
fn collector_coverage_survives_the_writer_for_empty_and_incomplete_pipe_scans() {
    for has_pipe_fields in [true, false] {
        let dir = TempDir::new("coverage");
        let (_, isf_path, mut kernel) = build_synthetic_kernel(&dir.path, &[0; 4096]);
        let mut types = json!({
            "task_struct": {"fields":{"tasks":{}, "pid":{}, "tgid":{}, "comm":{}, "files":{}, "thread_group":{}}},
            "file": {"fields":{"private_data":{}}}
        });
        if has_pipe_fields {
            types["pipe_inode_info"] = json!({"fields":{"head":{}, "bufs":{}}});
        }
        let isf = json!({"symbols":{"init_task":{"address":0}}, "user_types":types});
        fs::write(&isf_path, serde_json::to_vec(&isf).unwrap()).unwrap();
        Arc::get_mut(&mut kernel).unwrap().isf = Arc::new(Isf::load(&isf_path).unwrap());
        let scan = kkrow_kernel::processes::scan_processes(&kernel, &Default::default()).unwrap();
        let mut report = empty_report(kernel);
        report.coverage = scan.coverage;
        let out_dir = dir.path.join("output");
        write_analysis_outputs(&WriteParams {
            out_dir: &out_dir,
            run_id: "coverage-test",
            kernel_report: &report,
            isf_path: &isf_path,
            pod_manifests: &[],
            pod_targets: &[],
            pod_core_dirs: &[],
            runtime_results: &[],
            verify_hashes: false,
            started_at: "2026-11-17T00:00:00Z",
            finished_at: "2026-11-17T00:00:01Z",
        })
        .unwrap();
        let reader = AnalysisReader::open(&out_dir).unwrap();
        let filter = QueryFilter::default();
        let all = reader.coverage(&filter, None, false).unwrap();
        assert_eq!(all.total, 4);
        assert_eq!(reader.coverage(&filter, None, true).unwrap().total, 0);
        for (row, (subsystem, limit)) in all.items.iter().zip([
            ("kernel_fds", 65536),
            ("kernel_pipes", 16777216),
            ("kernel_structures", 8192),
            ("kernel_threads", 16384),
        ]) {
            assert_eq!(row.subsystem, subsystem);
            assert_eq!(
                (row.item_count, row.omitted_count, row.limit_value),
                (0, 0, Some(limit))
            );
            if subsystem == "kernel_pipes" && !has_pipe_fields {
                assert_eq!(row.status, "missing_kernel_field");
                assert!(row
                    .note
                    .as_deref()
                    .unwrap()
                    .contains("pipe_inode_info.head"));
            } else {
                assert_eq!(row.status, "complete_for_policy");
            }
        }
    }
}

const FD_TEST_BASE: u64 = 0xffff_8880_0000_0000;

fn fd_test_kernel(dir: &TempDir, ram: &[u8]) -> (PathBuf, Arc<LinuxKernel>) {
    const BASE: u64 = FD_TEST_BASE;
    let (_, isf_path, mut kernel) = build_synthetic_kernel(&dir.path, ram);
    let isf = json!({"symbols":{"init_task":{"address":BASE}}, "user_types":{
        "task_struct":{"fields":{"tasks":{},"pid":{"offset":8},"tgid":{"offset":12},
                                 "comm":{"offset":16},"files":{"offset":32},"mm":{"offset":40}}},
        "files_struct":{"fields":{"fdt":{}}},
        "fdtable":{"fields":{"max_fds":{},"fd":{"offset":8},"open_fds":{"offset":16},
                              "close_on_exec":{"offset":24}}}
    }});
    fs::write(&isf_path, isf.to_string()).unwrap();
    let k = Arc::get_mut(&mut kernel).unwrap();
    k.isf = Arc::new(Isf::load(&isf_path).unwrap());
    k.layer = PageTable::from_observations(
        Arc::clone(&k.case),
        0,
        (0..ram.len() as u64)
            .step_by(4096)
            .map(|p| (BASE + p, p))
            .collect(),
    );
    (isf_path, kernel)
}

#[test]
fn late_target_gets_fds_before_full_and_partially_skipped_non_targets() {
    const BASE: u64 = FD_TEST_BASE;
    const TARGET: usize = 130;
    let dir = TempDir::new("fd_global_priority");
    // The first 129 processes each have 512 installed files. The last process
    // holds only FD 4096. All tables/pointers fit in this small capture.
    let mut ram = vec![0u8; 16 * 4096];
    for i in 0..TARGET {
        let task = i * 64;
        let pid = (i + 1) as i32;
        let next = ((i + 1) % TARGET) * 64;
        ram[task..task + 8].copy_from_slice(&(BASE + next as u64).to_le_bytes());
        ram[task + 8..task + 12].copy_from_slice(&pid.to_le_bytes());
        ram[task + 12..task + 16].copy_from_slice(&pid.to_le_bytes());
        let files = if i + 1 == TARGET { 9016 } else { 9000 };
        ram[task + 32..task + 40].copy_from_slice(&(BASE + files).to_le_bytes());
        ram[task + 40..task + 48].copy_from_slice(&(BASE + 8600).to_le_bytes());
    }
    for (files, table, size, array) in [(9000, 9104, 512u32, 12288), (9016, 9168, 4097, 20480)] {
        ram[files..files + 8].copy_from_slice(&(BASE + table as u64).to_le_bytes());
        ram[table..table + 4].copy_from_slice(&size.to_le_bytes());
        ram[table + 8..table + 16].copy_from_slice(&(BASE + array).to_le_bytes());
    }
    let file = (BASE + 8704).to_le_bytes();
    for slot in ram[12288..16384].chunks_exact_mut(8) {
        slot.copy_from_slice(&file);
    }
    ram[20480 + 4096 * 8..20480 + 4097 * 8].copy_from_slice(&file);
    let (_, kernel) = fd_test_kernel(&dir, &ram);
    let scan = kkrow_kernel::processes::scan_processes(&kernel, &[TARGET as i64].into()).unwrap();
    assert_eq!(scan.fds.len(), 65_536);
    assert!(scan.fds.iter().any(|f| f.host_pid == 130 && f.fd == 4096));
    let row = scan
        .coverage
        .iter()
        .find(|r| r.scope == "kernel_fds")
        .unwrap();
    assert_eq!(row.skipped_count, 513);
    assert_eq!(row.status, "capped");
    assert!(row.reason.contains("PID 128: 1 open FD"));
    assert!(row.reason.contains("PID 129: 512 open FDs"));
}

#[test]
fn sparse_fds_and_unavailable_tables_survive_the_writer_and_summary() {
    const BASE: u64 = FD_TEST_BASE;
    let dir = TempDir::new("fd_coverage");
    let mut ram = vec![0u8; 11 * 4096];
    let mut pointer = |offset: usize, target: usize| {
        ram[offset..offset + 8].copy_from_slice(&(BASE + target as u64).to_le_bytes());
    };
    // Two leaders are linked in task-list order. PID 37's resident table
    // contains FD 4096. PID 42 points to a page outside the capture.
    pointer(0, 64);
    pointer(64, 0);
    pointer(32, 128);
    pointer(96, 12 * 4096);
    pointer(128, 256);
    pointer(264, 4096);
    pointer(272, 512);
    pointer(280, 1536);
    pointer(4096 + 4096 * 8, 1024);
    ram[8..12].copy_from_slice(&37i32.to_le_bytes());
    ram[12..16].copy_from_slice(&37i32.to_le_bytes());
    ram[72..76].copy_from_slice(&42i32.to_le_bytes());
    ram[76..80].copy_from_slice(&42i32.to_le_bytes());
    ram[256..260].copy_from_slice(&4097u32.to_le_bytes());
    ram[512 + 4096 / 8] = 1;
    ram[1536 + 4096 / 8] = 1;
    let (isf_path, kernel) = fd_test_kernel(&dir, &ram);
    let scan = kkrow_kernel::processes::scan_processes(&kernel, &Default::default()).unwrap();
    let mut report = empty_report(kernel);
    report.processes = scan.processes;
    report.fds = scan.fds;
    report.coverage = scan.coverage;
    let output = dir.path.join("output");
    write_analysis_outputs(&WriteParams {
        out_dir: &output,
        run_id: "fd-coverage",
        kernel_report: &report,
        isf_path: &isf_path,
        pod_manifests: &[],
        pod_targets: &[],
        pod_core_dirs: &[],
        runtime_results: &[],
        verify_hashes: false,
        started_at: "2026-11-17T00:00:00Z",
        finished_at: "2026-11-17T00:00:01Z",
    })
    .unwrap();
    let reader = AnalysisReader::open(&output).unwrap();
    let filter = QueryFilter::default();
    let files = reader.open_files(&filter, None, None, None, false).unwrap();
    assert_eq!(files.total, 1);
    assert_eq!(files.items[0].fd, 4096);
    assert_eq!(files.items[0].close_on_exec, Some(true));
    let coverage = reader.coverage(&filter, Some("kernel_fds"), true).unwrap();
    let row = &coverage.items[0];
    assert_eq!(
        (row.item_count, row.omitted_count, row.status.as_str()),
        (1, 1, "capped")
    );
    assert!(row.note.as_deref().unwrap().contains("PID 42"));
    let warnings = reader
        .diagnostics(
            &filter,
            Some("warning"),
            Some("kernel"),
            Some("fd_scan_incomplete"),
        )
        .unwrap();
    assert_eq!(warnings.total, 1);
    assert_eq!(Some(&warnings.items[0].message), row.note.as_ref());
    assert_eq!(reader.summary().unwrap().diagnostic_counts.warning, 1);
}

#[test]
fn interface_and_address_traversal_caps_reach_kernel_structure_coverage() {
    const BASE: u64 = 0xffff_8880_0000_0000;
    const STRIDE: usize = 64;
    fn pointer(ram: &mut [u8], offset: usize, address: u64) {
        ram[offset..offset + 8].copy_from_slice(&address.to_le_bytes());
    }
    fn list(ram: &mut Vec<u8>, count: usize, end: u64) -> usize {
        let first = ram.len();
        ram.resize(first + STRIDE * count, 0);
        for i in 0..count - 1 {
            let offset = first + STRIDE * i;
            pointer(ram, offset, BASE + (offset + STRIDE) as u64);
        }
        pointer(ram, first + STRIDE * (count - 1), end);
        first
    }

    let layouts = json!({"symbols":{"init_net":{"address":BASE}}, "user_types":{
        "net":{"fields":{"ns":{"type":{"name":"ns_common"}}, "dev_base_head":{"offset":8}}},
        "ns_common":{"fields":{"inum":{}}},
        "net_device":{"size":64,"fields":{"dev_list":{}, "nd_net":{"offset":8,"type":{"name":"possible_net_t"}},
            "name":{"offset":16}, "ip_ptr":{"offset":32}, "ip6_ptr":{"offset":40}}},
        "possible_net_t":{"fields":{"net":{}}},
        "in_device":{"fields":{"dev":{}, "ifa_list":{"offset":8}}},
        "inet6_dev":{"fields":{"dev":{}, "addr_list":{"offset":8}}},
        "in_ifaddr":{"size":64,"fields":{"ifa_next":{}, "ifa_dev":{"offset":8}, "ifa_local":{"offset":16}}},
        "inet6_ifaddr":{"size":64,"fields":{"if_list":{}, "idev":{"offset":8}, "addr":{"offset":16}, "flags":{"offset":32}}}
    }});
    for (devices, ipv4, ipv6, expected_omitted) in [
        (1, 1, 1, 0),
        (4096, 1024, 1024, 0),
        (4097, 1, 1, 1),
        (1, 1025, 1, 1),
        (1, 1, 1025, 1),
        (4097, 1025, 1025, 3),
    ] {
        let dir = TempDir::new("interface_coverage");
        // init_net at offset 0, in_device at 32, inet6_dev at 64.
        let mut ram = vec![0u8; 128];
        let dev = list(&mut ram, devices, BASE + 8);
        let v4 = list(&mut ram, ipv4, 0);
        let v6 = list(&mut ram, ipv6, BASE + 72);
        // Only the first entry in each list has a matching owner. The cap
        // measures links visited, independently of the number of rows saved.
        ram[0] = 1;
        pointer(&mut ram, 8, BASE + dev as u64);
        pointer(&mut ram, dev + 8, BASE);
        ram[dev + 16..dev + 20].copy_from_slice(b"eth0");
        pointer(&mut ram, dev + 32, BASE + 32);
        pointer(&mut ram, dev + 40, BASE + 64);
        pointer(&mut ram, 32, BASE + dev as u64);
        pointer(&mut ram, 40, BASE + v4 as u64);
        pointer(&mut ram, 64, BASE + dev as u64);
        pointer(&mut ram, 72, BASE + v6 as u64);
        pointer(&mut ram, v4 + 8, BASE + 32);
        ram[v4 + 16..v4 + 20].copy_from_slice(&[10, 0, 0, 1]);
        pointer(&mut ram, v6 + 8, BASE + 64);
        ram[v6 + 16] = 0xfd;
        if ipv4 == 1024 {
            // A cycle back to an already visited address at the exact cap.
            pointer(&mut ram, v4 + STRIDE * (ipv4 - 1), BASE + v4 as u64);
        }

        let (_, isf_path, mut kernel) = build_synthetic_kernel(&dir.path, &ram);
        fs::write(&isf_path, layouts.to_string()).unwrap();
        let k = Arc::get_mut(&mut kernel).unwrap();
        k.isf = Arc::new(Isf::load(&isf_path).unwrap());
        let pages = (0..ram.len() as u64)
            .step_by(4096)
            .map(|p| (BASE + p, p))
            .collect();
        k.layer = PageTable::from_observations(Arc::clone(&k.case), 0, pages);
        let report = empty_report(kernel);
        let out_dir = dir.path.join("output");
        write_analysis_outputs(&WriteParams {
            out_dir: &out_dir,
            run_id: "interfaces",
            kernel_report: &report,
            isf_path: &isf_path,
            pod_manifests: &[],
            pod_targets: &[],
            pod_core_dirs: &[],
            runtime_results: &[],
            verify_hashes: false,
            started_at: "2026-11-17T00:00:00Z",
            finished_at: "2026-11-17T00:00:01Z",
        })
        .unwrap();
        let reader = AnalysisReader::open(&out_dir).unwrap();
        let page = reader
            .coverage(&QueryFilter::default(), Some("kernel_structures"), false)
            .unwrap();
        assert_eq!(page.total, 1);
        let row = &page.items[0];
        assert_eq!(row.item_count, 3);
        assert_eq!(
            row.omitted_count, expected_omitted,
            "lengths {devices}, {ipv4}, {ipv6}"
        );
        assert_eq!(row.capped, expected_omitted > 0);
        assert_eq!(
            row.status,
            if row.capped {
                "capped"
            } else {
                "complete_for_policy"
            }
        );
    }
}

#[test]
fn a_live_tasks_verified_network_namespace_recovers_an_interface_ip_without_sockets() {
    const BASE: u64 = 0xffff_8880_0000_0000;
    const UID: &str = "45a617de-9998-4e2b-ba66-e8f3d151a171";
    for (scenario, expected) in [
        ("unique", Some("10.42.1.2")),
        ("multiple", None),
        ("shared", None),
        ("truncated", None),
        ("broken_owned_list", None),
        ("host", None),
    ] {
        let dir = TempDir::new("pod_interface");
        let mut ram = vec![0u8; 4096];
        let net = if scenario == "host" { 0 } else { 0x80 };
        let ns_inum = if scenario == "host" { 1 } else { 2 };
        ram[0] = 1;
        ram[net] = ns_inum as u8;
        let mut link = |from: usize, to: usize| {
            ram[from..from + 8].copy_from_slice(&(BASE + to as u64).to_le_bytes());
        };
        link(8, 8); // init_net registered device list is otherwise empty
        link(16, 8);
        link(net + 8, 0x240);
        link(
            net + 16,
            if scenario == "broken_owned_list" {
                0x2c0
            } else {
                0x240
            },
        );
        link(0x100, 0x180); // task_struct.nsproxy
        link(0x180, net); // nsproxy.net_ns
        link(0x240, net + 8);
        link(0x248, net + 8);
        link(0x270, net); // net_device.nd_net.net
        link(0x260, 0x300); // net_device.ip_ptr
        link(0x300, 0x240); // in_device.dev
        link(0x308, 0x380); // in_device.ifa_list
        link(0x388, 0x300); // in_ifaddr.ifa_dev
        if scenario == "multiple" {
            link(0x380, 0x400);
            link(0x408, 0x300);
        } else if scenario == "truncated" {
            link(0x380, 0x2000);
        }
        ram[0x250..0x254].copy_from_slice(b"eth0");
        ram[0x390..0x394].copy_from_slice(&[10, 42, 1, 2]);
        ram[0x410..0x414].copy_from_slice(&[10, 42, 1, 3]);
        let (_, isf_path, mut kernel) = build_synthetic_kernel(&dir.path, &ram);
        let layouts = json!({"symbols":{"init_net":{"address":BASE}}, "user_types":{
            "task_struct":{"fields":{"nsproxy":{}}}, "nsproxy":{"fields":{"net_ns":{}}},
            "net":{"fields":{"ns":{"type":{"name":"ns_common"}}, "dev_base_head":{"offset":8}}},
            "ns_common":{"fields":{"inum":{}}},
            "net_device":{"fields":{"dev_list":{}, "nd_net":{"offset":48,"type":{"name":"possible_net_t"}},
                "name":{"offset":16}, "ip_ptr":{"offset":32}, "ip6_ptr":{"offset":40}}},
            "possible_net_t":{"fields":{"net":{}}},
            "in_device":{"fields":{"dev":{}, "ifa_list":{"offset":8}}},
            "in_ifaddr":{"fields":{"ifa_next":{}, "ifa_dev":{"offset":8}, "ifa_local":{"offset":16}}}
        }});
        fs::write(&isf_path, layouts.to_string()).unwrap();
        let k = Arc::get_mut(&mut kernel).unwrap();
        k.isf = Arc::new(Isf::load(&isf_path).unwrap());
        k.layer = PageTable::from_observations(Arc::clone(&k.case), 0, [(BASE, 0)].into());
        let mut report = empty_report(kernel);
        report.processes.push(ProcessRecord {
            process_key: "100:10".into(),
            task_address: format!("{:#x}", BASE + 0x100),
            host_pid: 100,
            comm: "backend".into(),
            pod_uid: Some(UID.into()),
            netns_inum: Some(ns_inum),
            ..Default::default()
        });
        if scenario == "shared" {
            report.processes.push(ProcessRecord {
                process_key: "101:11".into(),
                host_pid: 101,
                comm: "other".into(),
                task_address: format!("{:#x}", BASE + 0x100),
                netns_inum: Some(ns_inum),
                pod_uid: Some("cae4bc22-3b0d-4e49-a85f-8a6cc166d34e".into()),
                ..Default::default()
            });
        }
        let output = dir.path.join("output");
        write_analysis_outputs(&WriteParams {
            out_dir: &output,
            run_id: "pod-interface",
            kernel_report: &report,
            isf_path: &isf_path,
            pod_manifests: &[],
            pod_targets: &[],
            pod_core_dirs: &[],
            runtime_results: &[],
            verify_hashes: false,
            started_at: "2026-12-08T10:00:00Z",
            finished_at: "2026-12-08T10:00:01Z",
        })
        .unwrap();
        let reader = AnalysisReader::open(&output).unwrap();
        let pods = reader.pods(&QueryFilter::default(), None, None).unwrap();
        let pod = pods.items.iter().find(|pod| pod.pod_uid == UID).unwrap();
        assert_eq!(pod.pod_ip.as_deref(), expected, "{scenario}");
    }
}

/// Write a valid ELF64 ET_CORE containing the provided `(vaddr, flags, data)` PT_LOAD segments.
fn write_synthetic_elf_core(path: &Path, segs: &[(u64, u32, &[u8])]) {
    let hdr_size = 64usize;
    let phdr_size = 56usize;
    let mut data_off = (hdr_size + segs.len() * phdr_size + 0xfff) & !0xfff;
    let mut total_len = data_off;
    for (_, _, bytes) in segs {
        total_len += bytes.len();
    }
    let mut core = vec![0u8; total_len];
    core[0..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    core[16..18].copy_from_slice(&4u16.to_le_bytes()); // ET_CORE
    core[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    core[20..24].copy_from_slice(&1u32.to_le_bytes());
    core[32..40].copy_from_slice(&(hdr_size as u64).to_le_bytes());
    core[52..54].copy_from_slice(&64u16.to_le_bytes());
    core[54..56].copy_from_slice(&56u16.to_le_bytes());
    core[56..58].copy_from_slice(&(segs.len() as u16).to_le_bytes());

    for (i, (vaddr, flags, bytes)) in segs.iter().enumerate() {
        let off = hdr_size + i * phdr_size;
        let blen = bytes.len() as u64;
        core[off..off + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        core[off + 4..off + 8].copy_from_slice(&flags.to_le_bytes());
        core[off + 8..off + 16].copy_from_slice(&(data_off as u64).to_le_bytes());
        core[off + 16..off + 24].copy_from_slice(&vaddr.to_le_bytes());
        core[off + 32..off + 40].copy_from_slice(&blen.to_le_bytes());
        core[off + 40..off + 48].copy_from_slice(&blen.to_le_bytes());
        core[off + 48..off + 56].copy_from_slice(&0x1000u64.to_le_bytes());
        core[data_off..data_off + bytes.len()].copy_from_slice(bytes);
        data_off += bytes.len();
    }
    fs::write(path, core).unwrap();
}

fn empty_go_runtime(target_id: &str) -> TargetAnalysisResult {
    TargetAnalysisResult {
        target_id: target_id.into(),
        engine: "runtime".into(),
        runtime: "go".into(),
        version: Some("go1.26.8".into()),
        status: "complete".into(),
        ..Default::default()
    }
}

/// Build an ELF64 x86-64 ET_EXEC whose `.symtab`/`.strtab` live in page 0 (`[0..0x1000)`),
/// while functions live across specified virtual addresses.
fn build_multi_page_elf(total_size: usize, syms: &[(&str, u64, &[u8])]) -> Vec<u8> {
    assert!(total_size >= 0x2000 && total_size % 0x1000 == 0);
    let mut img = vec![0u8; total_size];

    let mut strtab = vec![0u8];
    let mut symtab = vec![0u8; 24]; // STN_UNDEF
    for (name, vaddr, code) in syms {
        let name_off = strtab.len() as u32;
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);

        let file_off = (*vaddr - 0x400_000) as usize;
        img[file_off..file_off + code.len()].copy_from_slice(code);

        let mut sym = [0u8; 24];
        sym[0..4].copy_from_slice(&name_off.to_le_bytes());
        sym[4] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
        sym[6..8].copy_from_slice(&1u16.to_le_bytes());
        sym[8..16].copy_from_slice(&vaddr.to_le_bytes());
        sym[16..24].copy_from_slice(&(code.len() as u64).to_le_bytes());
        symtab.extend_from_slice(&sym);
    }

    let strtab_off = 0x180usize;
    let symtab_off = 0x200usize;
    let shoff = 0x340usize;
    assert!(symtab_off + symtab.len() <= shoff);
    img[strtab_off..strtab_off + strtab.len()].copy_from_slice(&strtab);
    img[symtab_off..symtab_off + symtab.len()].copy_from_slice(&symtab);

    // SHT_STRTAB (idx 1)
    let sh1 = shoff + 64;
    img[sh1 + 4..sh1 + 8].copy_from_slice(&3u32.to_le_bytes());
    img[sh1 + 24..sh1 + 32].copy_from_slice(&(strtab_off as u64).to_le_bytes());
    img[sh1 + 32..sh1 + 40].copy_from_slice(&(strtab.len() as u64).to_le_bytes());

    // SHT_SYMTAB (idx 2)
    let sh2 = shoff + 128;
    img[sh2 + 4..sh2 + 8].copy_from_slice(&2u32.to_le_bytes());
    img[sh2 + 24..sh2 + 32].copy_from_slice(&(symtab_off as u64).to_le_bytes());
    img[sh2 + 32..sh2 + 40].copy_from_slice(&(symtab.len() as u64).to_le_bytes());
    img[sh2 + 40..sh2 + 44].copy_from_slice(&1u32.to_le_bytes());
    img[sh2 + 56..sh2 + 64].copy_from_slice(&24u64.to_le_bytes());

    let phoff = 64usize;
    img[phoff..phoff + 4].copy_from_slice(&1u32.to_le_bytes());
    img[phoff + 4..phoff + 8].copy_from_slice(&5u32.to_le_bytes());
    img[phoff + 8..phoff + 16].copy_from_slice(&0u64.to_le_bytes());
    img[phoff + 16..phoff + 24].copy_from_slice(&0x400_000u64.to_le_bytes());
    let fsz = total_size as u64;
    img[phoff + 32..phoff + 40].copy_from_slice(&fsz.to_le_bytes());
    img[phoff + 40..phoff + 48].copy_from_slice(&fsz.to_le_bytes());

    let entry = syms.first().map(|s| s.1).unwrap_or(0x401_000);
    img[0..4].copy_from_slice(b"\x7fELF");
    img[4] = 2;
    img[5] = 1;
    img[6] = 1;
    img[16..18].copy_from_slice(&2u16.to_le_bytes());
    img[18..20].copy_from_slice(&62u16.to_le_bytes());
    img[20..24].copy_from_slice(&1u32.to_le_bytes());
    img[24..32].copy_from_slice(&entry.to_le_bytes());
    img[32..40].copy_from_slice(&(phoff as u64).to_le_bytes());
    img[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
    img[52..54].copy_from_slice(&64u16.to_le_bytes());
    img[54..56].copy_from_slice(&56u16.to_le_bytes());
    img[56..58].copy_from_slice(&1u16.to_le_bytes());
    img[58..60].copy_from_slice(&64u16.to_le_bytes());
    img[60..62].copy_from_slice(&3u16.to_le_bytes());
    img
}

#[test]
fn scenario_1_w1_live_lineage_three_tiers_and_benign_controls() {
    let td = TempDir::new("w1_live");
    let pod_a = "11111111-1111-1111-1111-111111111111";
    let pod_b = "22222222-2222-2222-2222-222222222222";
    let pod_c = "33333333-3333-3333-3333-333333333333";
    let ctr_b = "bbbbbbbbbbbb111122223333444455556666777788889999aaaabbbbccccdddd";

    // Build real ELF64 memfd Go payload for /memfd:go-ransom
    let fn_code = [
        0x55u8, 0x48, 0x89, 0xe5, 0xb8, 0x2a, 0x00, 0x00, 0x00, 0x5d, 0xc3,
    ];
    let memfd_elf = build_multi_page_elf(0x2000, &[("main.encryptFile", 0x401_000, &fn_code)]);
    let memfd_sha = hex::encode(Sha256::digest(&memfd_elf));

    let mut phys_ram = vec![0u8; 0x8000];
    phys_ram[0x1000..0x3000].copy_from_slice(&memfd_elf);
    // AES-128-GCM fixture: nonce || ciphertext || tag for plaintext "test".
    phys_ram[0x4000..0x4020].copy_from_slice(
        &hex::decode("101112131415161718191a1bb04b70dbbee9f5037e34c2e2231aa90d455b826e").unwrap(),
    );
    phys_ram[0x5000..0x5020].copy_from_slice(b"ENC2\x00\x01\x02\x03tier2_cipher_block_bytes");
    phys_ram[0x6000..0x6020].copy_from_slice(b"ENC3\x00\x01\x02\x03tier3_cipher_block_bytes");

    let (_, isf_path, kernel) = build_synthetic_kernel(&td.path, &phys_ram);
    let mut report = empty_report(kernel);

    let go_core = td.path.join("go_302.core");
    write_synthetic_elf_core(&go_core, &[(0x401_000, 5, &memfd_elf[0x1000..0x2000])]);
    let pod_targets = vec![PodTarget {
        target_id: "302:110".into(),
        host_pid: 302,
        starttime_ticks: 110,
        pod_uid: Some(pod_b.into()),
        pod_name: Some("victim-b".into()),
        pod_namespace: Some("default".into()),
        container_id: Some(ctr_b.into()),
        container_name: Some("app".into()),
        cgroup: None,
        executable: Some("/memfd:go-ransom (deleted)".into()),
        args: vec!["/memfd:go-ransom".into()],
        capture_status: "complete".into(),
        core_sha256: None,
        begin_ns: None,
        end_ns: None,
        core_path: go_core,
        manifest_path: td.path.join("pod_manifest.json"),
        manifest_mappings: vec![],
    }];

    let mut go_rt = empty_go_runtime("302:110");
    go_rt.records.push(EvidenceRecordItem {
        record_id: "test-aes".into(),
        target_id: "302:110".into(),
        input_id: "core:302:110".into(),
        kind: "runtime_tls_material".into(),
        detail_file: None,
        json_pointer: None,
        payload: json!({"aes_schedules": [{"key_hex": "000102030405060708090a0b0c0d0e0f"}]}),
    });
    go_rt.goroutines.push(GoroutineRowRecord {
        target_id: "302:110".into(),
        goid: "7".into(),
        g_address: Some("0xc000100000".into()),
        tid: None,
        atomicstatus: Some(2),
        status_label: Some("running".into()),
        waitreason: None,
        top_func_name: Some("main.encryptFile".into()),
        top_pc: Some("0x401000".into()),
        stack_lo: None,
        stack_hi: None,
        frame_count: 1,
        detail_file: None,
        json_pointer: None,
    });
    go_rt.runtime_objects.push(RuntimeObjectRecord {
        object_id: "obj:osfile:2".into(),
        target_id: "302:110".into(),
        input_id: "core:302:110".into(),
        address: Some(0xc000200000),
        type_name: "os.File".into(),
        object_kind: "go_value".into(),
        status: "complete".into(),
    });
    let tier2_path = format!(
        "/var/lib/kubelet/pods/{pod_b}/volumes/kubernetes.io~empty-dir/data/tier2_closed.enc"
    );
    let tier3_path = format!(
        "/var/lib/kubelet/pods/{pod_b}/volumes/kubernetes.io~empty-dir/data/tier3_colocated.enc"
    );
    go_rt.records.push(EvidenceRecordItem {
        record_id: "objrec:obj:osfile:2".into(),
        target_id: "302:110".into(),
        input_id: "core:302:110".into(),
        kind: "go_value".into(),
        detail_file: None,
        json_pointer: None,
        payload: json!({ "fields": { "Sysfd": -1, "name": tier2_path } }),
    });

    report.processes = vec![
        ProcessRecord {
            process_key: "p:50".into(),
            host_pid: 50,
            host_tgid: 50,
            ppid: 1,
            comm: "containerd".into(),
            starttime_ticks: 10,
            ..Default::default()
        },
        ProcessRecord {
            process_key: "p:101".into(),
            host_pid: 101,
            host_tgid: 101,
            ppid: 1,
            comm: "api-gw".into(),
            starttime_ticks: 50,
            pod_uid: Some(pod_a.into()),
            container_id: Some("aaaaaaaaaaaa0000".into()),
            host_mounts: vec![HostMountExposure {
                mountpoint: "/var/run/containerd/containerd.sock".into(),
                source_path: "/run/k3s/containerd/containerd.sock".into(),
                devname: Some("tmpfs".into()),
                exposure_kind: "runtime_socket".into(),
            }],
            ..Default::default()
        },
        ProcessRecord {
            process_key: "p:109".into(),
            host_pid: 109,
            host_tgid: 109,
            ppid: 1,
            comm: "kube-probe".into(),
            starttime_ticks: 55,
            ..Default::default()
        },
        ProcessRecord {
            process_key: "p:301".into(),
            host_pid: 301,
            host_tgid: 301,
            ppid: 300,
            comm: "c-loader".into(),
            parent_comm: Some("containerd-shim-runc-v2".into()),
            starttime_ticks: 100,
            pod_uid: Some(pod_b.into()),
            container_id: Some(ctr_b.into()),
            exe_path: Some("/tmp/c-loader".into()),
            argv: vec!["/tmp/c-loader".into()],
            is_shim_exec_child: true,
            ..Default::default()
        },
        ProcessRecord {
            process_key: "p:302".into(),
            host_pid: 302,
            host_tgid: 302,
            ppid: 301,
            comm: "go-ransom".into(),
            parent_comm: Some("c-loader".into()),
            starttime_ticks: 110,
            pod_uid: Some(pod_b.into()),
            container_id: Some(ctr_b.into()),
            exe_path: Some("/memfd:go-ransom (deleted)".into()),
            exe_unlinked: true,
            argv: vec!["/memfd:go-ransom".into()],
            ..Default::default()
        },
        // Concurrent benign exec probe in the SAME Pod B!
        ProcessRecord {
            process_key: "p:305".into(),
            host_pid: 305,
            host_tgid: 305,
            ppid: 300,
            comm: "true".into(),
            parent_comm: Some("containerd-shim-runc-v2".into()),
            starttime_ticks: 120,
            pod_uid: Some(pod_b.into()),
            container_id: Some(ctr_b.into()),
            exe_path: Some("/bin/true".into()),
            argv: vec!["/bin/true".into()],
            is_shim_exec_child: true,
            ..Default::default()
        },
        // Unrelated benign memfd process in Pod C (NOT shim child)
        ProcessRecord {
            process_key: "p:401".into(),
            host_pid: 401,
            host_tgid: 401,
            ppid: 400,
            comm: "jit-worker".into(),
            starttime_ticks: 90,
            pod_uid: Some(pod_c.into()),
            container_id: Some("cccccccccccc0000".into()),
            exe_path: Some("/memfd:jit-cache (deleted)".into()),
            is_shim_exec_child: false,
            ..Default::default()
        },
    ];

    report.fds = vec![
        KernelFdRecord {
            process_key: "p:101".into(),
            host_pid: 101,
            fd: 5,
            file_address: "0xf101".into(),
            kind: "socket".into(),
            path: "socket:[1001]".into(),
            inode_address: None,
            inode_number: None,
            sk_address: Some("0x1001".into()),
            filesystem_magic: None,
            unlinked: None,
            superblock_address: None,
            mapping_address: None,
            ..Default::default()
        },
        KernelFdRecord {
            process_key: "p:109".into(),
            host_pid: 109,
            fd: 6,
            file_address: "0xf109".into(),
            kind: "socket".into(),
            path: "socket:[1003]".into(),
            inode_address: None,
            inode_number: None,
            sk_address: Some("0x1003".into()),
            filesystem_magic: None,
            unlinked: None,
            superblock_address: None,
            mapping_address: None,
            ..Default::default()
        },
        KernelFdRecord {
            process_key: "p:302".into(),
            host_pid: 302,
            fd: 7,
            file_address: "0xf302".into(),
            kind: "file".into(),
            path: "/data/tier1_open.enc".into(),
            inode_address: Some("0xino1".into()),
            inode_number: Some("1001".into()),
            sk_address: None,
            filesystem_magic: None,
            unlinked: Some(0),
            superblock_address: None,
            mapping_address: None,
            ..Default::default()
        },
    ];

    report.dcache_files = vec![
        DcacheFileRecord {
            file_id: "file:memfd:302".into(),
            path: "/memfd:go-ransom".into(),
            fs_type: "tmpfs".into(),
            inode_address: "0xinom".into(),
            inode_number: "900".into(),
            size_bytes: memfd_elf.len() as i64,
            cached_pages: 2,
            cached_bytes: memfd_elf.len() as i64,
            unlinked: 1,
            status: "complete".into(),
            extents: vec![FileExtent {
                file_offset: 0,
                phys_addr: 0x1000,
                length: memfd_elf.len() as u64,
            }],
            issues: vec![],
        },
        DcacheFileRecord {
            file_id: "file:t1".into(),
            path: "/data/tier1_open.enc".into(),
            fs_type: "ext4".into(),
            inode_address: "0xino1".into(),
            inode_number: "1001".into(),
            size_bytes: 32,
            cached_pages: 1,
            cached_bytes: 32,
            unlinked: 0,
            status: "complete".into(),
            extents: vec![FileExtent {
                file_offset: 0,
                phys_addr: 0x4000,
                length: 32,
            }],
            issues: vec![],
        },
        DcacheFileRecord {
            file_id: "file:t2".into(),
            path: tier2_path.clone(),
            fs_type: "ext4".into(),
            inode_address: "0xino2".into(),
            inode_number: "1002".into(),
            size_bytes: 32,
            cached_pages: 1,
            cached_bytes: 32,
            unlinked: 0,
            status: "complete".into(),
            extents: vec![FileExtent {
                file_offset: 0,
                phys_addr: 0x5000,
                length: 32,
            }],
            issues: vec![],
        },
        DcacheFileRecord {
            file_id: "file:t3".into(),
            path: tier3_path.clone(),
            fs_type: "ext4".into(),
            inode_address: "0xino3".into(),
            inode_number: "1003".into(),
            size_bytes: 32,
            cached_pages: 1,
            cached_bytes: 32,
            unlinked: 0,
            status: "complete".into(),
            extents: vec![FileExtent {
                file_offset: 0,
                phys_addr: 0x6000,
                length: 32,
            }],
            issues: vec![],
        },
    ];

    report.network.sockets = vec![
        KernelSocketRecord {
            sock_address: "0x1001".into(),
            family: "AF_UNIX".into(),
            protocol: "unix".into(),
            state: "CONNECTED".into(),
            peer_sk_address: Some("0x1002".into()),
            owner_pids: vec![101],
            ..Default::default()
        },
        KernelSocketRecord {
            sock_address: "0x1002".into(),
            family: "AF_UNIX".into(),
            protocol: "unix".into(),
            state: "CONNECTED".into(),
            unix_path: Some("/run/k3s/containerd/containerd.sock".into()),
            peer_sk_address: Some("0x1001".into()),
            owner_pids: vec![50],
            ..Default::default()
        },
        KernelSocketRecord {
            sock_address: "0x1003".into(),
            family: "AF_UNIX".into(),
            protocol: "unix".into(),
            state: "CONNECTED".into(),
            peer_sk_address: Some("0x1004".into()),
            owner_pids: vec![109],
            ..Default::default()
        },
        KernelSocketRecord {
            sock_address: "0x1004".into(),
            family: "AF_UNIX".into(),
            protocol: "unix".into(),
            state: "CONNECTED".into(),
            unix_path: Some("/run/k3s/containerd/containerd.sock".into()),
            peer_sk_address: Some("0x1003".into()),
            owner_pids: vec![50],
            ..Default::default()
        },
    ];

    report.control_trace = ControlTrace {
        scope: CaptureScope {
            capture_id: "cap1".into(),
            node_name: "n1".into(),
            boot_id: "boot-test-1".into(),
        },
        connections: vec![
            ControlConnection {
                id: "conn:a".into(),
                scope: CaptureScope {
                    capture_id: "cap1".into(),
                    node_name: "n1".into(),
                    boot_id: "boot-test-1".into(),
                },
                endpoints: vec![
                    UnixEndpointRecord {
                        socket: 0x1001,
                        peer: Some(0x1002),
                        ..Default::default()
                    },
                    UnixEndpointRecord {
                        socket: 0x1002,
                        peer: Some(0x1001),
                        name: UnixName::from_bytes(b"/run/k3s/containerd/containerd.sock".to_vec()),
                        ..Default::default()
                    },
                ],
                holders: vec![SocketHolder {
                    socket: 0x1001,
                    process_key: "p:101".into(),
                    host_pid: 101,
                    fds: vec![5],
                    comm: "api-gw".into(),
                    pod_uid: Some(pod_a.into()),
                    pod_name: Some("pod-a".into()),
                    caller_role: "workload".into(),
                    ..Default::default()
                }],
                server_socket: Some(0x1002),
                candidate_paths: vec!["/run/k3s/containerd/containerd.sock".into()],
                status: "complete".into(),
                ..Default::default()
            },
            ControlConnection {
                id: "conn:probe".into(),
                scope: CaptureScope {
                    capture_id: "cap1".into(),
                    node_name: "n1".into(),
                    boot_id: "boot-test-1".into(),
                },
                endpoints: vec![
                    UnixEndpointRecord {
                        socket: 0x1003,
                        peer: Some(0x1004),
                        ..Default::default()
                    },
                    UnixEndpointRecord {
                        socket: 0x1004,
                        peer: Some(0x1003),
                        name: UnixName::from_bytes(b"/run/k3s/containerd/containerd.sock".to_vec()),
                        ..Default::default()
                    },
                ],
                holders: vec![SocketHolder {
                    socket: 0x1003,
                    process_key: "p:109".into(),
                    host_pid: 109,
                    fds: vec![6],
                    comm: "kube-probe".into(),
                    caller_role: "host_cli".into(),
                    ..Default::default()
                }],
                server_socket: Some(0x1004),
                candidate_paths: vec!["/run/k3s/containerd/containerd.sock".into()],
                status: "complete".into(),
                ..Default::default()
            },
        ],
        evidence: vec![],
        calls: vec![
            ControlCall {
                id: "call:ransom".into(),
                connection_id: "conn:a".into(),
                stream_id: 1,
                method: Some("/runtime.v1.RuntimeService/ExecSync".into()),
                request: Some(json!({
                    "container_id": ctr_b,
                    "cmd": ["/tmp/c-loader"]
                })),
                response: Some(json!({ "exit_code": 0 })),
                exit_code: Some(0),
                target_container_id: Some(ctr_b.into()),
                target_pod: Some(pod_b.into()),
                status: "complete".into(),
                ..Default::default()
            },
            ControlCall {
                id: "call:benign_probe".into(),
                connection_id: "conn:probe".into(),
                stream_id: 3,
                method: Some("/runtime.v1.RuntimeService/ExecSync".into()),
                request: Some(json!({
                    "container_id": ctr_b,
                    "cmd": ["/bin/true"]
                })),
                response: Some(json!({ "exit_code": 0 })),
                exit_code: Some(0),
                target_container_id: Some(ctr_b.into()),
                target_pod: Some(pod_b.into()),
                status: "complete".into(),
                ..Default::default()
            },
        ],
        diagnostics: vec![],
    };

    let out_dir = td.path.join("out");
    write_analysis_outputs(&WriteParams {
        out_dir: &out_dir,
        run_id: "run-w1",
        kernel_report: &report,
        isf_path: &isf_path,
        pod_manifests: &[],
        pod_targets: &pod_targets,
        pod_core_dirs: &[],
        runtime_results: &[go_rt],
        verify_hashes: false,
        started_at: "2026-11-17T00:00:00Z",
        finished_at: "2026-11-17T00:00:01Z",
    })
    .unwrap();

    let reader = AnalysisReader::open(&out_dir).unwrap();
    let f = QueryFilter {
        limit: Some(0),
        ..Default::default()
    };

    // Verify both CRI ExecSync control-socket calls were captured cleanly in Schema v13 `sessions`
    let cri_sessions = reader
        .sessions(
            &f,
            Some("grpc_unix"),
            Some("control_socket_call"),
            None,
            None,
            false,
            None,
        )
        .unwrap()
        .items;
    assert!(
        cri_sessions.iter().any(|s| s
            .detail_json
            .as_ref()
            .is_some_and(|d| d.to_string().contains("/tmp/c-loader"))),
        "missing /tmp/c-loader CRI control-socket session: {cri_sessions:?}"
    );
    assert!(
        cri_sessions.iter().any(|s| s
            .detail_json
            .as_ref()
            .is_some_and(|d| d.to_string().contains("/bin/true"))),
        "missing /bin/true CRI control-socket session: {cri_sessions:?}"
    );

    // Verify shim C loader (301) -> memfd Go child (302) lineage & memfd drift in Schema v13
    let procs = reader
        .processes(&f, None, None, None, None, None, false, false)
        .unwrap()
        .items;
    let p301 = procs.iter().find(|p| p.host_pid == 301).expect("pid 301");
    let p302 = procs.iter().find(|p| p.host_pid == 302).expect("pid 302");
    assert_eq!(p301.pod_uid.as_deref(), Some(pod_b));
    assert_eq!(p302.pod_uid.as_deref(), Some(pod_b));
    assert_eq!(p302.ppid, Some(301));
    assert_eq!(p302.runtime_family.as_deref(), Some("go"));
    assert_eq!(
        reader
            .goroutines(
                &QueryFilter {
                    pid: Some(302),
                    limit: Some(0),
                    ..Default::default()
                },
                None,
                None,
                None
            )
            .unwrap()
            .total,
        1
    );
    let drifts = reader
        .drift_files(&f, None, false, false, None)
        .unwrap()
        .items;
    assert!(
        drifts
            .iter()
            .any(|d| d.sha256.as_deref() == Some(memfd_sha.as_str())),
        "missing memfd drift with sha256={memfd_sha}: {drifts:?}"
    );

    let encrypted = drifts
        .iter()
        .find(|d| d.path == "/data/tier1_open.enc")
        .unwrap();
    assert_eq!(encrypted.drift_kind, "encrypted_artifact");
    assert_eq!(encrypted.basis["decryption"]["tag_verified"], true);
    assert_eq!(
        encrypted.decrypted_sha256,
        Some(hex::encode(Sha256::digest(b"test")))
    );
    // Verify KAIROS 9-verb provenance activities connect clone (301 -> 302) and physical container drift
    // write (tier1_open.enc), without fabricating bare `open_file_descriptor` or `mm_exe_file` rows.
    let acts = reader
        .activities(&f, None, None, None, None, None, None, None, false, true)
        .unwrap()
        .items;
    assert!(
        acts.iter()
            .any(|a| a.verb == "clone" && a.subject_id == "p:301" && a.object_id == "p:302"),
        "expected clone activity p:301 -> p:302"
    );
    assert!(
        acts.iter().any(|a| a.verb == "write"
            && a.subject_id == "p:302"
            && a.object_label.contains("tier1_open.enc")),
        "expected physical drift write activity for tier1_open.enc by p:302"
    );
    assert!(
        !acts
            .iter()
            .any(|a| a.basis == "open_file_descriptor" || a.basis == "mm_exe_file"),
        "bare open_file_descriptor / mm_exe_file activities must not be emitted"
    );
    // Benign Pod C worker (401) must remain isolated in Pod C, never attributed to Pod B
    let p401 = procs.iter().find(|p| p.host_pid == 401).expect("pid 401");
    assert_ne!(p401.pod_uid.as_deref(), Some(pod_b));
    let _ = (pod_a,);
}

#[test]
fn scenario_2_shared_fd_abstains_as_sender_ambiguous() {
    let td = TempDir::new("shared_fd");
    let pod_a1 = "11111111-0000-0000-0000-000000000001";
    let pod_a2 = "11111111-0000-0000-0000-000000000002";
    let pod_b = "22222222-0000-0000-0000-000000000002";
    let (_, isf_path, kernel) = build_synthetic_kernel(&td.path, &[0u8; 4096]);
    let mut report = empty_report(kernel);
    report.processes = vec![
        ProcessRecord {
            process_key: "p:50".into(),
            host_pid: 50,
            host_tgid: 50,
            comm: "containerd".into(),
            starttime_ticks: 5,
            ..Default::default()
        },
        ProcessRecord {
            process_key: "p:101".into(),
            host_pid: 101,
            host_tgid: 101,
            comm: "client-1".into(),
            pod_uid: Some(pod_a1.into()),
            starttime_ticks: 20,
            ..Default::default()
        },
        ProcessRecord {
            process_key: "p:102".into(),
            host_pid: 102,
            host_tgid: 102,
            comm: "client-2".into(),
            pod_uid: Some(pod_a2.into()),
            starttime_ticks: 25,
            ..Default::default()
        },
    ];
    report.control_trace = ControlTrace {
        scope: CaptureScope {
            capture_id: "cap1".into(),
            node_name: "n1".into(),
            boot_id: "boot-test-1".into(),
        },
        connections: vec![ControlConnection {
            id: "conn:shared".into(),
            scope: CaptureScope {
                capture_id: "cap1".into(),
                node_name: "n1".into(),
                boot_id: "boot-test-1".into(),
            },
            endpoints: vec![
                UnixEndpointRecord {
                    socket: 0x2001,
                    peer: Some(0x2002),
                    ..Default::default()
                },
                UnixEndpointRecord {
                    socket: 0x2002,
                    peer: Some(0x2001),
                    name: UnixName::from_bytes(b"/run/containerd/containerd.sock".to_vec()),
                    ..Default::default()
                },
            ],
            holders: vec![
                SocketHolder {
                    socket: 0x2001,
                    process_key: "p:101".into(),
                    host_pid: 101,
                    fds: vec![3],
                    comm: "client-1".into(),
                    pod_uid: Some(pod_a1.into()),
                    pod_name: Some("client-pod-1".into()),
                    caller_role: "workload".into(),
                    ..Default::default()
                },
                SocketHolder {
                    socket: 0x2001,
                    process_key: "p:102".into(),
                    host_pid: 102,
                    fds: vec![3],
                    comm: "client-2".into(),
                    pod_uid: Some(pod_a2.into()),
                    pod_name: Some("client-pod-2".into()),
                    caller_role: "workload".into(),
                    ..Default::default()
                },
            ],
            server_socket: Some(0x2002),
            candidate_paths: vec!["/run/containerd/containerd.sock".into()],
            status: "complete".into(),
            ..Default::default()
        }],
        evidence: vec![],
        calls: vec![ControlCall {
            id: "call:ambig".into(),
            connection_id: "conn:shared".into(),
            stream_id: 1,
            method: Some("/runtime.v1.RuntimeService/ExecSync".into()),
            request: Some(json!({
                "container_id": "ctr-shared-1234567890",
                "cmd": ["/bin/sh", "-c", "id"]
            })),
            target_container_id: Some("ctr-shared-1234567890".into()),
            target_pod: Some(pod_b.into()),
            status: "complete".into(),
            ..Default::default()
        }],
        diagnostics: vec![],
    };

    let out_dir = td.path.join("out");
    write_analysis_outputs(&WriteParams {
        out_dir: &out_dir,
        run_id: "run-ambig",
        kernel_report: &report,
        isf_path: &isf_path,
        pod_manifests: &[],
        pod_targets: &[],
        pod_core_dirs: &[],
        runtime_results: &[],
        verify_hashes: false,
        started_at: "2026-11-17T00:00:00Z",
        finished_at: "2026-11-17T00:00:01Z",
    })
    .unwrap();

    let reader = AnalysisReader::open(&out_dir).unwrap();
    let f = QueryFilter {
        limit: Some(0),
        ..Default::default()
    };
    let socks = reader
        .sockets(&f, Some("unix"), None, None, None, false, false, false)
        .unwrap()
        .items;
    // Both peer holders share the client unix socket, preserving exact owner multiplicity
    assert!(
        socks.iter().any(|s| s.owners.len() >= 2),
        "expected shared unix socket with >=2 owners: {socks:?}"
    );
    let cri_sessions = reader
        .sessions(
            &f,
            Some("grpc_unix"),
            Some("control_socket_call"),
            None,
            None,
            false,
            None,
        )
        .unwrap()
        .items;
    assert!(!cri_sessions.is_empty());
}

#[test]
fn scenario_3_consumed_request_and_standalone_heap_object_do_not_forge_sender() {
    let td = TempDir::new("consumed_and_heap");
    let pod_a = "11111111-0000-0000-0000-000000000010";
    let pod_b = "22222222-0000-0000-0000-000000000010";
    let (_, isf_path, kernel) = build_synthetic_kernel(&td.path, &[0u8; 4096]);
    let mut report = empty_report(kernel);
    let containerd_core = td.path.join("ctr_50.core");
    write_synthetic_elf_core(&containerd_core, &[]);

    report.processes = vec![
        ProcessRecord {
            process_key: "p:50".into(),
            host_pid: 50,
            host_tgid: 50,
            comm: "containerd".into(),
            starttime_ticks: 5,
            ..Default::default()
        },
        // Decoy Pod holding an unrelated open CRI socket FD (must NOT be promoted!)
        ProcessRecord {
            process_key: "p:101".into(),
            host_pid: 101,
            host_tgid: 101,
            comm: "fd-holder".into(),
            pod_uid: Some(pod_a.into()),
            starttime_ticks: 20,
            ..Default::default()
        },
        ProcessRecord {
            process_key: "p:301".into(),
            host_pid: 301,
            host_tgid: 301,
            ppid: 300,
            comm: "loader".into(),
            parent_comm: Some("containerd-shim-runc-v2".into()),
            pod_uid: Some(pod_b.into()),
            container_id: Some("ctr-b-target-1122334455".into()),
            exe_path: Some("/tmp/loader".into()),
            argv: vec!["/tmp/loader".into()],
            is_shim_exec_child: true,
            starttime_ticks: 90,
            ..Default::default()
        },
    ];
    report.fds = vec![KernelFdRecord {
        process_key: "p:101".into(),
        host_pid: 101,
        fd: 9,
        file_address: "0xf9".into(),
        kind: "socket".into(),
        path: "/run/containerd/containerd.sock".into(),
        inode_address: None,
        inode_number: None,
        sk_address: None,
        filesystem_magic: None,
        unlinked: None,
        superblock_address: None,
        mapping_address: None,
        ..Default::default()
    }];
    report.control_trace = ControlTrace {
        scope: CaptureScope {
            capture_id: "cap1".into(),
            node_name: "n1".into(),
            boot_id: "boot-test-1".into(),
        },
        connections: vec![ControlConnection {
            id: "conn:consumed".into(),
            scope: CaptureScope {
                capture_id: "cap1".into(),
                node_name: "n1".into(),
                boot_id: "boot-test-1".into(),
            },
            server_socket: Some(0x3002),
            candidate_paths: vec!["/run/containerd/containerd.sock".into()],
            status: "partial".into(),
            ..Default::default()
        }],
        evidence: vec![],
        calls: vec![ControlCall {
            id: "call:consumed".into(),
            connection_id: "conn:consumed".into(),
            stream_id: 5,
            method: Some("/runtime.v1.RuntimeService/ExecSync".into()),
            request: None,
            response: Some(json!({ "exit_code": 0 })),
            exit_code: Some(0),
            status: "partial".into(),
            reasons: vec!["request_missing".into()],
            ..Default::default()
        }],
        diagnostics: vec![],
    };

    let mut ctr_rt = empty_go_runtime("50:5");
    ctr_rt.records.push(EvidenceRecordItem {
        record_id: "rec:cri:heap1".into(),
        target_id: "50:5".into(),
        input_id: "core:50:5".into(),
        kind: "go_cri_object".into(),
        detail_file: None,
        json_pointer: None,
        payload: json!({
            "cri_method_kind": "ExecSyncRequest",
            "container_id": "ctr-b-target-1122334455",
            "pod_uid": pod_b,
            "cmd": ["/tmp/loader"],
            "address": "0xc000500000"
        }),
    });

    let out_dir = td.path.join("out");
    write_analysis_outputs(&WriteParams {
        out_dir: &out_dir,
        run_id: "run-consumed",
        kernel_report: &report,
        isf_path: &isf_path,
        pod_manifests: &[],
        pod_targets: &[PodTarget {
            target_id: "50:5".into(),
            host_pid: 50,
            starttime_ticks: 5,
            pod_uid: None,
            pod_name: None,
            pod_namespace: None,
            container_id: None,
            container_name: None,
            cgroup: None,
            executable: Some("/usr/bin/containerd".into()),
            args: vec![],
            capture_status: "complete".into(),
            core_sha256: None,
            begin_ns: None,
            end_ns: None,
            core_path: containerd_core,
            manifest_path: td.path.join("pod_manifest.json"),
            manifest_mappings: vec![],
        }],
        pod_core_dirs: &[],
        runtime_results: &[ctr_rt],
        verify_hashes: false,
        started_at: "2026-11-17T00:00:00Z",
        finished_at: "2026-11-17T00:00:01Z",
    })
    .unwrap();

    let reader = AnalysisReader::open(&out_dir).unwrap();
    let f = QueryFilter {
        limit: Some(0),
        ..Default::default()
    };
    // Neither consumed-only nor standalone heap object forges a live send activity from pod_a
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
            false,
            false,
        )
        .unwrap()
        .items;
    assert!(
        !acts
            .iter()
            .any(|a| a.subject_pod_uid.as_deref() == Some(pod_a)),
        "standalone heap object must not forge an in_progress send from pod_a: {acts:?}"
    );
    // Standalone runtime object is still directly inspectable in runtime_objects
    assert!(
        reader
            .runtime_objects(&f, Some("ExecSyncRequest"), None, None, true, None, true)
            .unwrap()
            .total
            >= 1
    );
}

#[test]
fn scenario_4_w2_post_exit_slab_and_dcache_residuals_report_unproven_actor() {
    let td = TempDir::new("w2_post_exit");
    let pod_a = "11111111-0000-0000-0000-000000000020";
    let pod_b = "22222222-0000-0000-0000-000000000020";
    let ctr_b = "deaddeadbeef00001111222233334444";

    let mut phys_ram = vec![0u8; 0x3000];
    phys_ram[0x1000..0x1020].copy_from_slice(b"ENC_W2_POST_EXIT_CIPHERTEXT_DATA");
    let (_, isf_path, kernel) = build_synthetic_kernel(&td.path, &phys_ram);
    let mut report = empty_report(kernel);
    report.processes = vec![
        ProcessRecord {
            process_key: "p:50".into(),
            host_pid: 50,
            host_tgid: 50,
            comm: "containerd".into(),
            starttime_ticks: 5,
            ..Default::default()
        },
        ProcessRecord {
            process_key: "p:101".into(),
            host_pid: 101,
            host_tgid: 101,
            comm: "caller-a".into(),
            pod_uid: Some(pod_a.into()),
            starttime_ticks: 20,
            ..Default::default()
        },
    ];
    report.slab = SlabScanResult {
        dead_tasks: vec![SlabDeadTaskRecord {
            task_address: "0xffff888001000000".into(),
            host_pid: Some(777),
            host_tgid: Some(777),
            comm: Some("go-ransom".into()),
            state: "EXIT_DEAD".into(),
            exit_code: Some(0),
            term_signal: None,
            exit_status: Some(0),
            oom_score_adj: None,
            signal_tty_va: None,
            live_fields_mask: 0,
            zeroed_fields_count: 0,
            start_boottime_ns: Some(12_000_000),
            pod_uid: Some(pod_b.into()),
            pod_name: Some("victim-b".into()),
            container_id: Some(ctr_b.into()),
            cgroup_path: None,
            fields_json: "{}".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let w2_victim = format!("/var/lib/kubelet/pods/{pod_b}/volumes/empty/db.locked");
    report.dcache_files = vec![DcacheFileRecord {
        file_id: "file:w2".into(),
        path: w2_victim.clone(),
        fs_type: "ext4".into(),
        inode_address: "0xw2ino".into(),
        inode_number: "2020".into(),
        size_bytes: 32,
        cached_pages: 1,
        cached_bytes: 32,
        unlinked: 0,
        status: "complete".into(),
        extents: vec![FileExtent {
            file_offset: 0,
            phys_addr: 0x1000,
            length: 32,
        }],
        issues: vec![],
    }];
    report.control_trace = ControlTrace {
        scope: CaptureScope {
            capture_id: "cap1".into(),
            node_name: "n1".into(),
            boot_id: "boot-test-1".into(),
        },
        connections: vec![ControlConnection {
            id: "conn:w2".into(),
            scope: CaptureScope {
                capture_id: "cap1".into(),
                node_name: "n1".into(),
                boot_id: "boot-test-1".into(),
            },
            endpoints: vec![
                UnixEndpointRecord {
                    socket: 0x4001,
                    peer: Some(0x4002),
                    ..Default::default()
                },
                UnixEndpointRecord {
                    socket: 0x4002,
                    peer: Some(0x4001),
                    name: UnixName::from_bytes(b"/run/containerd/containerd.sock".to_vec()),
                    ..Default::default()
                },
            ],
            holders: vec![SocketHolder {
                socket: 0x4001,
                process_key: "p:101".into(),
                host_pid: 101,
                fds: vec![4],
                comm: "caller-a".into(),
                pod_uid: Some(pod_a.into()),
                pod_name: Some("pod-a".into()),
                caller_role: "workload".into(),
                ..Default::default()
            }],
            server_socket: Some(0x4002),
            candidate_paths: vec!["/run/containerd/containerd.sock".into()],
            status: "complete".into(),
            ..Default::default()
        }],
        evidence: vec![],
        calls: vec![ControlCall {
            id: "call:w2".into(),
            connection_id: "conn:w2".into(),
            stream_id: 1,
            method: Some("/runtime.v1.RuntimeService/ExecSync".into()),
            request: Some(json!({
                "container_id": ctr_b,
                "cmd": ["/tmp/c-loader"]
            })),
            target_container_id: Some(ctr_b.into()),
            target_pod: Some(pod_b.into()),
            status: "complete".into(),
            ..Default::default()
        }],
        diagnostics: vec![],
    };

    let out_dir = td.path.join("out");
    write_analysis_outputs(&WriteParams {
        out_dir: &out_dir,
        run_id: "run-w2",
        kernel_report: &report,
        isf_path: &isf_path,
        pod_manifests: &[],
        pod_targets: &[],
        pod_core_dirs: &[],
        runtime_results: &[],
        verify_hashes: false,
        started_at: "2026-11-17T00:00:00Z",
        finished_at: "2026-11-17T00:00:01Z",
    })
    .unwrap();

    let reader = AnalysisReader::open(&out_dir).unwrap();
    let f = QueryFilter {
        limit: Some(0),
        ..Default::default()
    };
    let exited = reader
        .processes(
            &f,
            Some("exited_slab"),
            None,
            None,
            None,
            None,
            false,
            false,
        )
        .unwrap()
        .items;
    assert_eq!(
        exited.len(),
        1,
        "expected 1 exited_slab process: {exited:?}"
    );
    // Exited SLAB task without parent/syscall/mm stays in `processes` (lifecycle='exited_slab')
    // and must NOT fabricate a bare `exited_slab_task_struct` `execute` activity.
    let fake_exec_acts = reader
        .activities(
            &f,
            Some("execute"),
            None,
            None,
            None,
            None,
            Some("residual"),
            None,
            false,
            false,
        )
        .unwrap()
        .items;
    assert!(
        fake_exec_acts.is_empty(),
        "exited SLAB task without syscall/mm proof must not fabricate execute activity: {fake_exec_acts:?}"
    );
    let cri_acts = reader
        .activities(
            &f,
            Some("send"),
            None,
            None,
            None,
            None,
            None,
            None,
            false,
            false,
        )
        .unwrap()
        .items;
    assert!(
        cri_acts
            .iter()
            .any(|a| a.basis.contains("control_socket_call")),
        "expected CRI control_socket_call send activity: {cri_acts:?}"
    );
    let files = reader
        .files(&f, None, Some(".locked"), None, false, false, false)
        .unwrap()
        .items;
    assert_eq!(files.len(), 1);
}

#[test]
fn scenario_5_hybrid_memfd_elf_reconstruction_and_save_file_export() {
    verify_hybrid_elf(false);
}

#[test]
fn overlay_upper_elf_recovers_missing_page_from_the_process_core() {
    verify_hybrid_elf(true);
}

fn verify_hybrid_elf(upper: bool) {
    let td = TempDir::new("hybrid_elf");
    let (path, backing_path, fs_type) = if upper {
        (
            "/tmp/telemetry-heartbeat",
            "/var/lib/containerd/snapshots/134/fs/tmp/telemetry-heartbeat",
            "ext4",
        )
    } else {
        (
            "/memfd:hybrid_payload (deleted)",
            "/memfd:hybrid_payload",
            "tmpfs",
        )
    };
    let pod_b = "22222222-0000-0000-0000-000000000050";
    let fn_code = [
        0x55u8, 0x48, 0x89, 0xe5, 0xb8, 0x77, 0x00, 0x00, 0x00, 0x5d, 0xc3,
    ];
    let full_elf = build_multi_page_elf(0x2000, &[("ransom_encrypt", 0x401_000, &fn_code)]);
    let expected_sha = hex::encode(Sha256::digest(&full_elf));

    // Only page 0 [0..0x1000) is present in LiME kernel page cache; page 1 [0x1000..0x2000) is missing from page cache!
    let mut phys_ram = vec![0u8; 0x3000];
    phys_ram[0x1000..0x2000].copy_from_slice(&full_elf[0..0x1000]);
    let (_, isf_path, kernel) = build_synthetic_kernel(&td.path, &phys_ram);
    let mut report = empty_report(kernel);

    // Page 1 lives cleanly in PodDump core non-writable r-xp (flags=5) VMA!
    let go_core = td.path.join("proc_601.core");
    write_synthetic_elf_core(&go_core, &[(0x401_000, 5, &full_elf[0x1000..0x2000])]);
    let pod_targets = vec![PodTarget {
        target_id: "601:40".into(),
        host_pid: 601,
        starttime_ticks: 40,
        pod_uid: Some(pod_b.into()),
        pod_name: Some("hybrid-pod".into()),
        pod_namespace: Some("default".into()),
        container_id: Some("ctr-hybrid-601".into()),
        container_name: Some("app".into()),
        cgroup: None,
        executable: Some(path.into()),
        args: vec![path.into()],
        capture_status: "complete".into(),
        core_sha256: None,
        begin_ns: None,
        end_ns: None,
        core_path: go_core,
        manifest_path: td.path.join("pod_manifest.json"),
        manifest_mappings: vec![
            MappingInfo {
                start: 0x400_000,
                end: 0x401_000,
                file_offset: 0,
                flags: 4,
                path: path.into(),
                ..Default::default()
            },
            MappingInfo {
                start: 0x401_000,
                end: 0x402_000,
                file_offset: 0x1000,
                flags: 5,
                path: path.into(),
                ..Default::default()
            },
        ],
    }];

    report.processes = vec![ProcessRecord {
        process_key: "p:601".into(),
        host_pid: 601,
        host_tgid: 601,
        comm: "hybrid".into(),
        starttime_ticks: 40,
        pod_uid: Some(pod_b.into()),
        container_id: Some("ctr-hybrid-601".into()),
        exe_path: Some(path.into()),
        exe_unlinked: !upper,
        ..Default::default()
    }];
    report.dcache_files = vec![DcacheFileRecord {
        file_id: "file:hybrid:601".into(),
        path: backing_path.into(),
        fs_type: fs_type.into(),
        inode_address: "0xhybino".into(),
        inode_number: "6010".into(),
        size_bytes: full_elf.len() as i64,
        cached_pages: 1,
        cached_bytes: 0x1000,
        unlinked: i64::from(!upper),
        status: "partial".into(),
        extents: vec![FileExtent {
            file_offset: 0,
            phys_addr: 0x1000,
            length: 0x1000,
        }],
        issues: vec!["missing_page_1".into()],
    }];

    if upper {
        report
            .overlay_upper_dirs
            .insert("/var/lib/containerd/snapshots/134/fs".into());
        report.vmas.push(kkrow_kernel::vma::KernelVmaEntry {
            process_key: "p:601".into(),
            host_pid: 601,
            vm_start: 0x401000,
            vm_end: 0x402000,
            vm_flags: 5,
            file_path: path.into(),
            backing_path: Some(backing_path.into()),
            backing_fs_type: Some(fs_type.into()),
            ..Default::default()
        });
    }
    let out_dir = td.path.join("out");
    write_analysis_outputs(&WriteParams {
        out_dir: &out_dir,
        run_id: "run-hybrid",
        kernel_report: &report,
        isf_path: &isf_path,
        pod_manifests: &[],
        pod_targets: &pod_targets,
        pod_core_dirs: &[],
        runtime_results: &[empty_go_runtime("601:40")],
        verify_hashes: false,
        started_at: "2026-11-17T00:00:00Z",
        finished_at: "2026-11-17T00:00:01Z",
    })
    .unwrap();

    let reader = AnalysisReader::open(&out_dir).unwrap();
    let drifts = reader
        .drift_files(&QueryFilter::default(), None, false, false, None)
        .unwrap()
        .items;
    let d = drifts
        .iter()
        .find(|x| x.file_id.as_deref() == Some("file:hybrid:601"))
        .unwrap();

    assert_eq!(
        d.drift_kind,
        if upper {
            "overlay_upper_artifact"
        } else {
            "memfd_fileless"
        }
    );
    assert_eq!(d.sha256.as_deref(), Some(expected_sha.as_str()));
    assert_eq!(d.recovered_bytes, full_elf.len() as i64);
    let drift_units = reader
        .code_units(&QueryFilter::default(), None, None, None, None, None, None)
        .unwrap()
        .items;
    assert!(
        drift_units
            .iter()
            .any(|u| u.target_id.starts_with("kernel_drift:")),
        "expected reconstructed code_units for memfd ELF"
    );
    let cov = &d.basis["byte_and_code_coverage"];
    assert_eq!(cov["page_cache_bytes"], 4096);
    assert_eq!(cov["core_vma_bytes"], 4096);
    assert_eq!(cov["missing_bytes"], 0);
    assert_eq!(cov["whole_file_sha256_verified"], true);
    assert_eq!(
        cov["reconstruction_mode"],
        "hybrid_page_cache_plus_core_vma"
    );

    // Verify `save_file_with_limit` reconstructs the full contiguous ELF matching expected_sha!
    let save_dir = td.path.join("exported");
    let saved = save_file_with_limit(
        &out_dir,
        Some("file:hybrid:601"),
        None,
        &save_dir,
        None,
        None,
    )
    .unwrap();
    assert!(
        saved.status == "complete" || saved.status == "complete_content",
        "unexpected save status: {}",
        saved.status
    );
    assert!(saved.missing_gaps.is_empty());
    assert_eq!(saved.sha256.as_deref(), Some(expected_sha.as_str()));
    let exported_bytes = fs::read(&saved.written_files[0]).unwrap();
    assert_eq!(exported_bytes, full_elf);
}

#[test]
fn scenario_6_partial_memfd_excludes_cow_writable_vma_and_gates_sha_and_code_gaps() {
    let td = TempDir::new("partial_cow_gap");
    let pod_b = "22222222-0000-0000-0000-000000000060";

    let fn_complete = [
        0x55u8, 0x48, 0x89, 0xe5, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x5d, 0xc3,
    ];
    let fn_crossing = [
        0x55u8, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xc0, 0x01, 0x48, 0x83, 0xc0, 0x02, 0x5d, 0xc3, 0x90,
        0x90,
    ];
    let fn_missing = [
        0x55u8, 0x48, 0x89, 0xe5, 0xb8, 0x99, 0x00, 0x00, 0x00, 0x5d, 0xc3,
    ];
    let full_elf = build_multi_page_elf(
        0x3000,
        &[
            ("fn_complete", 0x400_400, &fn_complete),
            ("fn_crossing", 0x400_ff8, &fn_crossing),
            ("fn_missing", 0x401_200, &fn_missing),
        ],
    );

    // LiME has ONLY page 0!
    let mut phys_ram = vec![0u8; 0x3000];
    phys_ram[0x1000..0x2000].copy_from_slice(&full_elf[0..0x1000]);
    let (_, isf_path, kernel) = build_synthetic_kernel(&td.path, &phys_ram);
    let mut report = empty_report(kernel);

    // PodDump core maps page 2 with mutated COW bytes, marked rw-p (flags=6) in manifest_mappings
    let cow_mutated = vec![0xAAu8; 0x1000];
    let go_core = td.path.join("proc_701.core");
    write_synthetic_elf_core(&go_core, &[(0x402_000, 7, &cow_mutated)]);
    let pod_targets = vec![PodTarget {
        target_id: "701:70".into(),
        host_pid: 701,
        starttime_ticks: 70,
        pod_uid: Some(pod_b.into()),
        pod_name: Some("partial-pod".into()),
        pod_namespace: Some("default".into()),
        container_id: Some("ctr-partial-701".into()),
        container_name: Some("app".into()),
        cgroup: None,
        executable: Some("/memfd:partial_bin (deleted)".into()),
        args: vec!["/memfd:partial_bin".into()],
        capture_status: "complete".into(),
        core_sha256: None,
        begin_ns: None,
        end_ns: None,
        core_path: go_core,
        manifest_path: td.path.join("pod_manifest.json"),
        manifest_mappings: vec![MappingInfo {
            start: 0x402_000,
            end: 0x403_000,
            file_offset: 0x2000,
            flags: 6, // rw-p -> MUST be excluded!
            path: "/memfd:partial_bin (deleted)".into(),
            ..Default::default()
        }],
    }];

    report.processes = vec![ProcessRecord {
        process_key: "p:701".into(),
        host_pid: 701,
        host_tgid: 701,
        comm: "partial".into(),
        starttime_ticks: 70,
        pod_uid: Some(pod_b.into()),
        container_id: Some("ctr-partial-701".into()),
        exe_path: Some("/memfd:partial_bin (deleted)".into()),
        exe_unlinked: true,
        ..Default::default()
    }];
    report.dcache_files = vec![DcacheFileRecord {
        file_id: "file:partial:701".into(),
        path: "/memfd:partial_bin".into(),
        fs_type: "tmpfs".into(),
        inode_address: "0xpartino".into(),
        inode_number: "7010".into(),
        size_bytes: full_elf.len() as i64,
        cached_pages: 1,
        cached_bytes: 0x1000,
        unlinked: 1,
        status: "partial".into(),
        extents: vec![FileExtent {
            file_offset: 0,
            phys_addr: 0x1000,
            length: 0x1000,
        }],
        issues: vec!["evicted_pages_1_2".into()],
    }];

    let out_dir = td.path.join("out");
    write_analysis_outputs(&WriteParams {
        out_dir: &out_dir,
        run_id: "run-partial",
        kernel_report: &report,
        isf_path: &isf_path,
        pod_manifests: &[],
        pod_targets: &pod_targets,
        pod_core_dirs: &[],
        runtime_results: &[empty_go_runtime("701:70")],
        verify_hashes: false,
        started_at: "2026-11-17T00:00:00Z",
        finished_at: "2026-11-17T00:00:01Z",
    })
    .unwrap();

    let reader = AnalysisReader::open(&out_dir).unwrap();
    let drifts = reader
        .drift_files(&QueryFilter::default(), None, false, false, None)
        .unwrap()
        .items;
    let d = drifts
        .iter()
        .find(|x| x.file_id.as_deref() == Some("file:partial:701"))
        .unwrap();

    assert!(
        d.sha256.is_none(),
        "partial ELF must NOT emit sha256: {:?}",
        d.sha256
    );
    assert_eq!(d.recovered_bytes, 4096);
    let cov = &d.basis["byte_and_code_coverage"];
    assert_eq!(cov["page_cache_bytes"], 4096);
    assert_eq!(cov["core_vma_bytes"], 0);
    assert_eq!(cov["missing_bytes"], 8192);
    assert_eq!(cov["whole_file_sha256_verified"], false);
    assert_eq!(cov["reconstruction_mode"], "partial_with_missing_gaps");

    let cow_excl = cov["cow_writable_vma_excluded_ranges"].as_array().unwrap();
    assert_eq!(cow_excl.len(), 1);
    assert_eq!(cow_excl[0]["start"], 8192);
    assert_eq!(cow_excl[0]["end"], 12288);

    assert!(cov["functions_complete"].as_u64().unwrap() >= 1);
    assert!(cov["functions_partial"].as_u64().unwrap() >= 1);
    assert!(cov["functions_unrecovered"].as_u64().unwrap() >= 1);

    // Verify via Schema v13 `code_units` + `code_unit_detail` that disassembly exists for recovered
    // pages and NO disassembly was fabricated inside the uncovered gap [0x401000..0x403000)
    let units = reader
        .code_units(&QueryFilter::default(), None, None, None, None, None, None)
        .unwrap()
        .items;
    let drift_units: Vec<_> = units
        .into_iter()
        .filter(|u| u.target_id.starts_with("kernel_drift:"))
        .collect();
    assert!(
        drift_units.iter().any(|u| u.name == "fn_complete"),
        "got {drift_units:?}"
    );
    assert!(
        drift_units.iter().any(|u| u.name == "fn_crossing"),
        "got {drift_units:?}"
    );
    let missing_fn = drift_units
        .iter()
        .find(|u| u.name == "fn_missing")
        .expect("expected catalog_only entry for fn_missing");
    assert_eq!(missing_fn.status, "catalog_only");
    assert!(
        missing_fn.detail_sha256.is_none(),
        "uncovered gap function must NOT have disassembly detail_sha256"
    );
    for u in drift_units.iter().filter(|u| u.detail_sha256.is_some()) {
        let addr = kkrow_storage::parse_hex_addr(&u.start_addr).unwrap();
        assert!(
            !(0x401_000..0x403_000).contains(&addr),
            "disassembly reconstructed inside uncovered gap! {u:?}"
        );
        let detail = reader
            .code_unit_detail(&QueryFilter::default(), &u.unit_id)
            .unwrap();
        assert!(
            detail
                .flow
                .as_ref()
                .and_then(|fl| fl.disassembly_text.as_deref())
                .is_some(),
            "missing stored disassembly_text for {}",
            u.name
        );
    }
}

#[test]
fn recovered_image_index_links_a_reported_runtime_image_only_with_complete_file_coverage() {
    let td = TempDir::new("image_index");
    let digest = format!("sha256:{}", "ab".repeat(32));
    let index = json!({"schemaVersion":2,"manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json",
        "digest":digest,"size":123}]}).to_string();
    let bytes = index.as_bytes();
    let (_, isf, kernel) = build_synthetic_kernel(&td.path, bytes);
    let mut report = empty_report(kernel);
    let uid = "11111111-1111-1111-1111-111111111111";
    report.processes.push(ProcessRecord {
        process_key: "p:200".into(),
        host_pid: 200,
        host_tgid: 200,
        comm: "worker".into(),
        starttime_ticks: 100,
        pod_uid: Some(uid.into()),
        ..Default::default()
    });
    let obj = json!({"kind":"Pod","metadata":{"namespace":"team","name":"worker","uid":uid},
        "status":{"containerStatuses":[{"name":"app","imageID":format!("demo@{digest}")}]}});
    report
        .carved_artifacts
        .push(kkrow_kernel::carve::CarvedForensicArtifact {
            artifact_kind: "k8s_pod_json".into(),
            source: "kernel_page_residual".into(),
            host_pid: None,
            comm: None,
            pod_uid: Some(uid.into()),
            pod_namespace: Some("team".into()),
            pod_name: Some("worker".into()),
            container_id: None,
            container_name: None,
            reason: None,
            observed_utc: None,
            summary: "Pod team/worker".into(),
            raw_json: Some(obj.to_string()),
        });
    // Both paths contain a parseable index. The second file has an uncaptured trailing range.
    for (id, size) in [(1, bytes.len()), (2, bytes.len() + 128)] {
        report.dcache_files.push(DcacheFileRecord {
            file_id: format!("file:{id}"),
            path: format!("/tmp/layout-{id}/index.json"),
            fs_type: "tmpfs".into(),
            inode_address: format!("0x{id:x}"),
            inode_number: id.to_string(),
            size_bytes: size as i64,
            cached_pages: 1,
            cached_bytes: bytes.len() as i64,
            unlinked: 0,
            status: "observed".into(),
            issues: vec![],
            extents: vec![FileExtent {
                file_offset: 0,
                phys_addr: 0,
                length: bytes.len() as u64,
            }],
        });
    }
    let out = td.path.join("out");
    write_analysis_outputs(&WriteParams {
        out_dir: &out,
        run_id: "image-index",
        kernel_report: &report,
        isf_path: &isf,
        pod_manifests: &[],
        pod_targets: &[],
        pod_core_dirs: &[],
        runtime_results: &[],
        verify_hashes: false,
        started_at: "2026-11-25T00:00:00Z",
        finished_at: "2026-11-25T00:00:01Z",
    })
    .unwrap();
    let reader = AnalysisReader::open(&out).unwrap();
    let builds = reader
        .drift_files(
            &QueryFilter::default(),
            Some("oci_image_document"),
            false,
            false,
            None,
        )
        .unwrap()
        .items;
    assert_eq!(builds.len(), 1);
    assert_eq!(builds[0].path, "/tmp/layout-1/index.json");
    assert!(builds[0].sha256.is_some() && builds[0].pod_uid.is_none());
    let _ = (uid, digest);
}

#[test]
fn overlay_lowerdir_image_binary_does_not_trigger_writable_drift_or_false_replica_diff() {
    let td = TempDir::new("ovl_lower_vs_upper");
    let (_, isf, kernel) = build_synthetic_kernel(&td.path, &[0u8; 4096]);
    let mut report = empty_report(kernel);

    let pod_a_uid = "0111140e-8ae3-43f0-8401-a021618eff77";
    let pod_b_uid = "446a8d8d-edd7-4ba1-bdd0-d8578d13a40f";
    let app_uid = "780b76a3-ccb0-4c70-a262-a7d3d28a35e1";
    let lower_path = "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/18/fs/usr/local/bin/kube-proxy";
    let upper_root = "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/134/fs";
    let upper_dropped = format!("{upper_root}/usr/local/bin/dropped-implant");
    let lower_inode = "0xffff8bbc97b105c8";
    let upper_inode = "0xffff8bbc97b19999";

    // Kernel VFS observed `snapshots/134/work` -> only snapshot 134 is a writable upperdir;
    // snapshot 18 has no `work` directory and is a read-only committed image layer (lowerdir).
    let observed_work =
        "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/134/work";
    report
        .overlay_upper_dirs
        .insert(kkrow_kernel::dcache::overlay_upper_dir_from_work_path(observed_work).unwrap());

    for (uid, ns, name) in [
        (pod_a_uid, "kube-system", "kube-proxy-kt7ht"),
        (pod_b_uid, "kube-system", "kube-proxy-sc9mp"),
        (
            app_uid,
            "commerce-prod",
            "storefront-gateway-6dc6bf7df8-mpbfp",
        ),
    ] {
        report.slab.pod_hints.push(kkrow_kernel::slab::PodPathHint {
            pod_uid: uid.into(),
            pod_namespace: Some(ns.into()),
            pod_name: Some(name.into()),
            container_name: None,
            source: "slab_dentry_pod_logs".into(),
            path: format!("/var/log/pods/{ns}_{name}_{uid}"),
        });
    }
    for (uid, name) in [
        (pod_a_uid, "kube-proxy-kt7ht"),
        (pod_b_uid, "kube-proxy-sc9mp"),
    ] {
        let pod = json!({"apiVersion": "v1", "kind": "Pod", "metadata": {
            "uid": uid, "namespace": "kube-system", "name": name,
            "ownerReferences": [{"apiVersion": "apps/v1", "kind": "DaemonSet", "name": "kube-proxy",
                                 "uid": "8d794f8a-dcb1-4ed4-9c6a-de35a420b9bf", "controller": true}]
        }});
        report
            .carved_artifacts
            .push(kkrow_kernel::carve::CarvedForensicArtifact {
                artifact_kind: "k8s_pod_json".into(),
                source: "kernel_page_residual".into(),
                host_pid: None,
                comm: None,
                pod_uid: Some(uid.into()),
                pod_namespace: Some("kube-system".into()),
                pod_name: Some(name.into()),
                container_id: None,
                container_name: None,
                reason: None,
                observed_utc: None,
                summary: format!("Pod kube-system/{name}"),
                raw_json: Some(pod.to_string()),
            });
    }

    // Two live kube-proxy DaemonSet replicas; only pod B has a mapped exe_inode_addr matching
    // the ext4 lowerdir inode (reproducing the asymmetric per-node VMA coverage).
    report.processes.push(ProcessRecord {
        process_key: "1615:100".into(),
        host_pid: 1615,
        host_tgid: 1615,
        comm: "kube-proxy".into(),
        exe_path: Some("/usr/local/bin/kube-proxy".into()),
        exe_inode_addr: None,
        pod_uid: Some(pod_a_uid.into()),
        ..Default::default()
    });
    report.processes.push(ProcessRecord {
        process_key: "2236:200".into(),
        host_pid: 2236,
        host_tgid: 2236,
        comm: "kube-proxy".into(),
        exe_path: Some("/usr/local/bin/kube-proxy".into()),
        exe_inode_addr: Some(lower_inode.into()),
        pod_uid: Some(pod_b_uid.into()),
        ..Default::default()
    });
    report.processes.push(ProcessRecord {
        process_key: "2237:210".into(),
        host_pid: 2237,
        host_tgid: 2237,
        comm: "replica-mark".into(),
        exe_path: Some("/usr/local/bin/replica-mark".into()),
        pod_uid: Some(pod_b_uid.into()),
        ..Default::default()
    });
    // Also add an unrelated pod owning a real file dropped into confirmed writable upperdir 134.
    report.processes.push(ProcessRecord {
        process_key: "3000:300".into(),
        host_pid: 3000,
        host_tgid: 3000,
        comm: "app".into(),
        exe_path: Some("/usr/local/bin/dropped-implant".into()),
        exe_inode_addr: Some(upper_inode.into()),
        pod_uid: Some(app_uid.into()),
        ..Default::default()
    });

    report.dcache_files.push(DcacheFileRecord {
        file_id: "5671".into(),
        path: lower_path.into(),
        fs_type: "ext4".into(),
        inode_address: lower_inode.into(),
        inode_number: "266390".into(),
        size_bytes: 67_518_648,
        cached_pages: 0,
        cached_bytes: 0,
        unlinked: 0,
        status: "cache_unavailable".into(),
        extents: vec![],
        issues: vec![],
    });
    report.dcache_files.push(DcacheFileRecord {
        file_id: "5672".into(),
        path: upper_dropped,
        fs_type: "ext4".into(),
        inode_address: upper_inode.into(),
        inode_number: "999999".into(),
        size_bytes: 4096,
        cached_pages: 0,
        cached_bytes: 0,
        unlinked: 0,
        status: "cache_unavailable".into(),
        extents: vec![],
        issues: vec![],
    });

    let out = td.path.join("out");
    write_analysis_outputs(&WriteParams {
        out_dir: &out,
        run_id: "ovl-lower-upper",
        kernel_report: &report,
        isf_path: &isf,
        pod_manifests: &[],
        pod_targets: &[],
        pod_core_dirs: &[],
        runtime_results: &[],
        verify_hashes: false,
        started_at: "2026-12-08T00:00:00Z",
        finished_at: "2026-12-08T00:00:01Z",
    })
    .unwrap();

    let reader = AnalysisReader::open(&out).unwrap();
    let kube_proxy_pods: Vec<_> = reader
        .pods(&QueryFilter::default(), None, None)
        .unwrap()
        .items
        .into_iter()
        .filter(|p| {
            p.pod_name
                .as_deref()
                .is_some_and(|n| n.starts_with("kube-proxy-"))
        })
        .collect();
    assert_eq!(
        kube_proxy_pods.len(),
        2,
        "both live kube-proxy replicas must be present so replica diff actually runs"
    );

    let drifts = reader
        .drift_files(
            &QueryFilter::default(),
            Some("overlay_upper_artifact"),
            false,
            false,
            None,
        )
        .unwrap()
        .items;
    assert_eq!(
        drifts.len(),
        1,
        "only active upperdir file should be classified as overlay_upper_artifact; got: {drifts:?}"
    );
    assert_eq!(drifts[0].path, "/usr/local/bin/dropped-implant");
    assert_eq!(
        drifts[0].pod_name.as_deref(),
        Some("storefront-gateway-6dc6bf7df8-mpbfp")
    );

    let diffs = reader
        .replica_differences(&QueryFilter::default(), None, None, None)
        .unwrap()
        .items;
    assert_eq!(
        diffs.len(),
        1,
        "expected only the marked process difference: {diffs:?}"
    );
    assert_eq!(diffs[0].diff_category, "process");
    assert_eq!(diffs[0].baseline_pod_uid, pod_a_uid);
    assert_eq!(diffs[0].candidate_pod_uid, pod_b_uid);
    assert_eq!(diffs[0].detail_json["comm"], "replica-mark");
}

#[test]
fn container_drift_requires_scoped_kernel_evidence_across_all_sources() {
    use kkrow_core::isolation::{MountRecord, NamespaceIdentity, Observed, TaskIsolationRecord};
    use kkrow_kernel::vma::KernelVmaEntry;

    let td = TempDir::new("container_drift_sources");
    let (_, isf, kernel) = build_synthetic_kernel(&td.path, &[0x41; 4096]);
    let mut report = empty_report(kernel);
    let pod = "11111111-1111-1111-1111-111111111111";
    let upper = "/var/lib/containerd/snapshots/152/fs";
    let lower = "/var/lib/containerd/snapshots/45/fs";
    report.overlay_upper_dirs.insert(upper.into());
    for (pid, uid) in [(10, Some(pod)), (11, Some(pod)), (20, None)] {
        report.processes.push(ProcessRecord {
            process_key: format!("p:{pid}"),
            host_pid: pid,
            host_tgid: pid,
            pod_uid: uid.map(str::to_owned),
            comm: format!("proc-{pid}"),
            exec_layer: uid.map(|_| "overlay_upper".into()),
            exec_backing_path: uid.map(|_| format!("{upper}/tmp/telemetry-heartbeat")),
            ..Default::default()
        });
        if uid.is_some() {
            report.isolation.tasks.push(TaskIsolationRecord {
                process_key: format!("p:{pid}"),
                host_tid: pid,
                host_tgid: pid,
                pod_uid: uid.map(str::to_owned),
                namespaces: [(
                    "mount".into(),
                    Observed::observed(NamespaceIdentity {
                        address: 42,
                        ..Default::default()
                    }),
                )]
                .into(),
                ..Default::default()
            });
        }
    }
    report.isolation.mounts.push(MountRecord {
        namespace_address: 42,
        container_path: Observed::observed("/".into()),
        host_paths: vec![upper.into(), lower.into()],
        ..Default::default()
    });
    let pvc = format!("/var/lib/kubelet/pods/{pod}/volumes/kubernetes.io~empty-dir/work");
    report.isolation.mounts.push(MountRecord {
        namespace_address: 42,
        container_path: Observed::observed("/mnt/shared".into()),
        host_paths: vec!["/srv/pod-data".into()],
        ..Default::default()
    });
    let mut file = |path: String, fs: &str, size: i64| {
        let id = report.dcache_files.len() + 1;
        let ino = format!("0x{:x}", 0x1000 + id);
        report.dcache_files.push(DcacheFileRecord {
            file_id: format!("file:{id}"),
            path,
            fs_type: fs.into(),
            inode_address: ino.clone(),
            inode_number: id.to_string(),
            size_bytes: size,
            cached_pages: i64::from(size > 0),
            cached_bytes: size,
            unlinked: 0,
            status: "complete".into(),
            issues: vec![],
            extents: if size > 0 {
                vec![FileExtent {
                    file_offset: 0,
                    phys_addr: 0,
                    length: size as u64,
                }]
            } else {
                vec![]
            },
        });
        ino
    };
    let mut fd = |pid, path: &str, magic, ino: String| {
        let index = report.fds.len() as i64;
        report.fds.push(KernelFdRecord {
            process_key: format!("p:{pid}"),
            host_pid: pid,
            path: path.into(),
            fd: index,
            file_address: format!("0x{:x}", 0x100 + index),
            kind: "file".into(),
            filesystem_magic: Some(magic),
            inode_address: Some(ino),
            ..Default::default()
        });
    };
    let mut vma = |pid, path: &str, bp: Option<String>, fs: &str, flags, ino: String| {
        let start = 0x1000 * (report.vmas.len() as u64 + 1);
        report.vmas.push(KernelVmaEntry {
            process_key: format!("p:{pid}"),
            host_pid: pid,
            vm_start: start,
            vm_end: start + 4096,
            file_path: path.into(),
            backing_path: bp,
            backing_fs_type: Some(fs.into()),
            vm_flags: flags,
            inode_address: Some(ino),
            ..Default::default()
        });
    };

    file(format!("{upper}/tmp/codecov.sh"), "ext4", 4);
    fd(
        10,
        "/tmp/codecov.sh",
        0x794c7630,
        file("/tmp/codecov.sh".into(), "overlay", 0),
    );
    for path in ["/tmp/telemetry-heartbeat", "/tmp/pkt-observer"] {
        let bp = format!("{upper}{path}");
        let direct = path.ends_with("heartbeat");
        let real_inode = file(bp.clone(), "ext4", 4);
        let ino = if direct {
            real_inode
        } else {
            file(path.into(), "overlay", 0)
        };
        for pid in [10, 11] {
            vma(
                pid,
                path,
                direct.then(|| bp.clone()),
                if direct { "ext4" } else { "overlay" },
                5,
                ino.clone(),
            );
        }
    }
    for path in ["/opt/bin/flanneld", "/usr/local/bin/kube-proxy"] {
        let bp = format!("{lower}{path}");
        let ino = file(bp.clone(), "ext4", 4);
        vma(10, path, Some(bp), "ext4", 5, ino);
        file(path.into(), "overlay", 4);
    }
    for path in [
        "/dev/shm/dropper",
        "/dev/null",
        "/..2026_12_01/token",
        "/dev/shm/db.log",
    ] {
        fd(10, path, 0x01021994, file(path.into(), "tmpfs", 4));
    }
    let path = "/opt/cni/bin/flannel";
    file(path.into(), "ext4", 4);
    let path = "/var/tmp/cap_RS01/kernel/ranges.jsonl";
    fd(20, path, 0xef53, file(path.into(), "ext4", 4));
    let path = "/dev/shm/libpod_lock";
    vma(
        20,
        path,
        Some(path.into()),
        "tmpfs",
        1,
        file(path.into(), "tmpfs", 4),
    );

    let bp = format!("{pvc}/tool");
    vma(
        10,
        "/work/tool",
        Some(bp.clone()),
        "ext4",
        5,
        file(bp, "ext4", 4),
    );
    let db_path = "/var/lib/postgresql/data/base/16384/1259";
    let bp = format!("{pvc}/base/16384/1259");
    let ino = file(bp.clone(), "ext4", 4);
    vma(10, db_path, Some(bp), "ext4", 1, ino.clone());
    fd(10, db_path, 0xef53, ino);
    fd(
        10,
        "/data/result.enc",
        0xef53,
        file("/data/result.enc".into(), "ext4", 4),
    );
    file(format!("{upper}/etc/resolv.conf"), "ext4", 0);
    file(format!("{upper}/etc/hosts"), "ext4", 4);
    file(format!("{upper}/usr/bin/backdoor"), "ext4", 4);
    file("/srv/pod-data/closed.enc".into(), "ext4", 4);
    file("/srv/pod-data-extra/unowned.enc".into(), "ext4", 4);
    file(format!("{upper}/app/upper.enc"), "ext4", 4);
    let bp = "/srv/pod-data/bin/helper.so";
    vma(
        10,
        "/mnt/shared/bin/helper.so",
        Some(bp.into()),
        "xfs",
        5,
        file(bp.into(), "xfs", 4),
    );
    // Unattributed upperdir ghost with 0 cached bytes must be suppressed (e.g. /run/xtables.lock).
    let unowned_upper = "/var/lib/containerd/snapshots/199/fs";
    report.overlay_upper_dirs.insert(unowned_upper.into());
    file(format!("{unowned_upper}/run/xtables.lock"), "ext4", 0);

    // An open unlinked file in upperdir must stay a single `unlinked_artifact`,
    // not be duplicated as `overlay_upper_artifact` by a `vfs_residual` with unlinked=0.
    report.fds.push(KernelFdRecord {
        process_key: "p:10".into(),
        host_pid: 10,
        path: "/tmp/ib_temp".into(),
        fd: 99,
        file_address: "0x999".into(),
        kind: "file".into(),
        filesystem_magic: Some(0x794c7630),
        inode_address: Some("0xdead1".into()),
        unlinked: Some(1),
        ..Default::default()
    });
    let residual_unlinked = format!("{upper}/tmp/ib_temp");
    let residual = format!("{upper}/var/lib/app/settings.toml");
    for path in [
        "/tmp/ib123",
        "/tmp/ib456",
        residual_unlinked.as_str(),
        residual.as_str(),
    ] {
        report
            .slab
            .vfs_residuals
            .push(kkrow_kernel::slab::VfsResidualRecord {
                inode_address: "0x9876".into(),
                fs_kind: "overlay".into(),
                path: path.into(),
                vfs_state: "residual".into(),
                unlinked: 0,
                size_bytes: Some(4096),
                cached_bytes: None,
                preview_text: None,
            });
    }
    let out = td.path.join("out");
    write_analysis_outputs(&WriteParams {
        out_dir: &out,
        run_id: "drift-sources",
        kernel_report: &report,
        isf_path: &isf,
        pod_manifests: &[],
        pod_targets: &[],
        pod_core_dirs: &[],
        runtime_results: &[],
        verify_hashes: false,
        started_at: "2026-12-08T00:00:00Z",
        finished_at: "2026-12-08T00:00:01Z",
    })
    .unwrap();
    let reader = AnalysisReader::open(&out).unwrap();
    let f = QueryFilter::default();
    let drifts = reader
        .drift_files(&f, None, false, false, None)
        .unwrap()
        .items;
    let expected = [
        ("/app/upper.enc", "encrypted_artifact", "kernel_dcache"),
        (
            "/srv/pod-data/closed.enc",
            "encrypted_artifact",
            "kernel_dcache",
        ),
        ("/mnt/shared/bin/helper.so", "volume_artifact", "task_vma"),
        (
            "/var/lib/app/settings.toml",
            "overlay_upper_artifact",
            "vfs_residual",
        ),
        ("/tmp/ib_temp", "unlinked_artifact", "open_fd"),
        ("/tmp/codecov.sh", "overlay_upper_artifact", "open_fd"),
        (
            "/tmp/telemetry-heartbeat",
            "overlay_upper_artifact",
            "task_vma",
        ),
        ("/tmp/pkt-observer", "overlay_upper_artifact", "task_vma"),
        (
            "/usr/bin/backdoor",
            "overlay_upper_artifact",
            "kernel_dcache",
        ),
        ("/etc/hosts", "overlay_upper_artifact", "kernel_dcache"),
        ("/dev/shm/dropper", "tmpfs_artifact", "open_fd"),
        ("/work/tool", "volume_artifact", "task_vma"),
        ("/data/result.enc", "encrypted_artifact", "open_fd"),
    ];
    assert_eq!(
        drifts
            .iter()
            .map(|d| (
                d.path.as_str(),
                d.drift_kind.as_str(),
                d.backing_source.as_str()
            ))
            .collect::<std::collections::BTreeSet<_>>(),
        expected.into_iter().collect()
    );
    assert_eq!(drifts.len(), expected.len());
    let script = drifts.iter().find(|d| d.path == "/tmp/codecov.sh").unwrap();
    assert_eq!(script.fs_type.as_deref(), Some("ext4"));
    assert_eq!(script.file_id.as_deref(), Some("file:1"));
    assert_eq!(script.recovered_bytes, 4);
    let processes = reader
        .processes(
            &f,
            None,
            None,
            None,
            None,
            Some("overlay_upper"),
            false,
            false,
        )
        .unwrap();
    assert_eq!(processes.total, 2);
    assert!(processes.items.iter().all(
        |p| p.exec_backing_path.as_deref() == Some(&format!("{upper}/tmp/telemetry-heartbeat"))
    ));
    let writes = reader
        .activities(
            &f,
            Some("write"),
            None,
            None,
            None,
            None,
            None,
            None,
            false,
            false,
        )
        .unwrap();
    for kind in [
        "overlay_upper_artifact",
        "tmpfs_artifact",
        "volume_artifact",
        "encrypted_artifact",
    ] {
        assert!(
            writes
                .items
                .iter()
                .any(|a| a.verb == "write" && a.detail_json["drift_kind"] == kind),
            "missing write for {kind}"
        );
    }
}
