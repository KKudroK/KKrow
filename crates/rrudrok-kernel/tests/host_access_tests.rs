use rrudrok_kernel::isolation::host_access;
use rrudrok_kernel::isolation::reader;
#[test]
fn held_fd_modes_do_not_claim_completed_io() {
    assert_eq!(host_access::fd_access(0), "read");
    assert_eq!(host_access::fd_access(0x200000), "path_only");
    assert_eq!(host_access::fd_access(2), "read_write");
}
use reader::{BoundedReader, IsolationMemory};
use rrudrok_core::{control_socket::CaptureScope, isolation::*};
use std::collections::BTreeMap;
struct Mem(BTreeMap<u64, u8>);
impl IsolationMemory for Mem {
    fn read_bytes(&self, a: u64, n: usize) -> Result<Vec<u8>, String> {
        (0..n)
            .map(|i| {
                self.0
                    .get(&(a + i as u64))
                    .copied()
                    .ok_or("missing_page".into())
            })
            .collect()
    }
    fn field_offset(&self, t: &str, f: &str) -> Option<u64> {
        match (t, f) {
            ("files_struct", "fdt") => Some(32),
            ("fdtable", "max_fds") => Some(0),
            ("fdtable", "fd") => Some(8),
            ("file", "f_path") => Some(152),
            ("file", "f_flags") => Some(72),
            ("file", "f_mode") => Some(20),
            ("file", "f_inode") => Some(168),
            ("path", "mnt") => Some(0),
            ("path", "dentry") => Some(8),
            ("mount", "mnt") => Some(32),
            ("inode", "i_private") => Some(624),
            ("inode", "i_sb") => Some(40),
            ("super_block", "s_type") => Some(40),
            ("file_system_type", "name") => Some(0),
            ("file", "private_data") => Some(200),
            ("socket", "file") => Some(0),
            ("socket", "sk") => Some(8),
            ("inode", "i_mode") => Some(0),
            ("inode", "i_rdev") => Some(92),
            ("ns_common", "ops") => Some(8),
            ("ns_common", "inum") => Some(16),
            ("proc_ns_operations", "type") => Some(16),
            ("mnt_namespace", "ns") => Some(0),
            _ => None,
        }
    }
    fn type_size(&self, _: &str) -> Option<u64> {
        None
    }
    fn symbol(&self, _: &str) -> Option<u64> {
        None
    }
}
fn put(m: &mut Mem, a: u64, b: &[u8]) {
    for (i, v) in b.iter().enumerate() {
        m.0.insert(a + i as u64, *v);
    }
}
#[test]
fn inherited_detached_fd_retains_each_holder_and_missing_flags() {
    let mut m = Mem(BTreeMap::new());
    for (a, v) in [
        (1032, 2000u64),
        (2008, 3000),
        (3000, 4000),
        (4152, 5032),
        (4160, 6000),
        (4168, 7000),
    ] {
        put(&mut m, a, &v.to_le_bytes());
    }
    put(&mut m, 2000, &2u32.to_le_bytes());
    put(&mut m, 4020, &1u32.to_le_bytes()); // flags missing is not O_RDONLY.
    let scope = CaptureScope::default();
    let tasks = ["parent", "child"].map(|id| TaskIsolationRecord {
        id: id.into(),
        scope: scope.clone(),
        files: Observed::observed(1000),
        ..Default::default()
    });
    let mut r = BoundedReader::new(&m, 1000);
    let records = host_access::collect_accesses(
        &mut r,
        &scope,
        &HostReference::default(),
        &tasks,
        &[],
        &[],
        &IsolationOptions::default(),
    );
    assert_eq!(records.len(), 2);
    assert_ne!(records[0].task_id, records[1].task_id);
    for v in records {
        assert_eq!(v.file, Some(4000));
        assert_eq!(v.inode, Some(7000));
        assert_eq!(v.path.value.as_ref().unwrap().dentry, 6000);
        assert!(v.fd_flags.value.is_none());
        assert!(v
            .fd_flags
            .evidence
            .iter()
            .any(|e| e.address == 4072 && e.length == 4));
        assert!(v
            .path
            .evidence
            .iter()
            .any(|e| e.address == 4152 && e.length == 8));
        assert!(!v.facts.iter().any(|f| f.starts_with("fd_access_mode:")));
        assert!(v.reasons.iter().any(|f| f.contains("fd_slot:1")));
        assert!(v.facts.contains(&"fd_held".into()));
    }
}

#[test]
fn nsfd_attachment_is_verified_without_setns_claim() {
    let mut m = Mem(BTreeMap::new());
    put(&mut m, 1624, &2000u64.to_le_bytes());
    put(&mut m, 2008, &3000u64.to_le_bytes());
    put(&mut m, 2016, &402u32.to_le_bytes());
    put(&mut m, 3016, &0x20000u32.to_le_bytes());
    let mut r = BoundedReader::new(&m, 30);
    let (kind, target) = host_access::namespace_attachment(&mut r, 1000);
    assert_eq!(kind.value.as_deref(), Some("mount"));
    assert_eq!(target.value.as_ref().unwrap().address, 2000);
    for v in [&kind.evidence, &target.evidence] {
        assert!(v.iter().any(|e| e.address == 1624 && e.length == 8));
        assert!(v.iter().any(|e| e.address == 3016 && e.length == 4));
    }
}

#[test]
fn empty_unreadable_fd_table_reports_partial_and_global_files_are_bounded() {
    let scope = CaptureScope::default();
    let task = TaskIsolationRecord {
        files: Observed::observed(1000),
        ..Default::default()
    };
    let m = Mem(BTreeMap::new());
    let mut r = BoundedReader::new(&m, 100);
    let (records, diagnostics) = host_access::collect_accesses_detailed(
        &mut r,
        &scope,
        &HostReference::default(),
        &[task],
        &[],
        &[],
        &Default::default(),
    );
    assert!(records.is_empty());
    assert!(!diagnostics.is_empty());
    let mut m = Mem(BTreeMap::new());
    for (a, v) in [(1032, 2000u64), (2008, 3000), (3000, 4000), (3008, 5000)] {
        put(&mut m, a, &v.to_le_bytes());
    }
    put(&mut m, 2000, &2u32.to_le_bytes());
    let task = TaskIsolationRecord {
        files: Observed::observed(1000),
        ..Default::default()
    };
    let mut r = BoundedReader::new(&m, 100);
    let opts = IsolationOptions {
        max_files: 1,
        ..Default::default()
    };
    let (records, diagnostics) = host_access::collect_accesses_detailed(
        &mut r,
        &scope,
        &HostReference::default(),
        &[task],
        &[],
        &[],
        &opts,
    );
    assert_eq!(records.len(), 1);
    assert!(!diagnostics.is_empty());
}

#[test]
fn device_node_and_o_path_do_not_imply_device_authorization_or_io() {
    let mut m = Mem(BTreeMap::new());
    for (a, v) in [
        (1032, 2000u64),
        (2008, 3000),
        (3000, 4000),
        (4152, 5032),
        (4160, 6000),
        (4168, 7000),
    ] {
        put(&mut m, a, &v.to_le_bytes());
    }
    put(&mut m, 2000, &1u32.to_le_bytes());
    put(&mut m, 4072, &0x200000u32.to_le_bytes());
    put(&mut m, 4020, &0u32.to_le_bytes());
    put(&mut m, 7000, &0x2000u16.to_le_bytes());
    put(&mut m, 7092, &((8u32 << 20) | 3).to_le_bytes());
    let task = TaskIsolationRecord {
        files: Observed::observed(1000),
        ..Default::default()
    };
    let mut r = BoundedReader::new(&m, 100);
    let records = host_access::collect_accesses(
        &mut r,
        &Default::default(),
        &Default::default(),
        &[task],
        &[],
        &[],
        &Default::default(),
    );
    assert_eq!(records[0].device_major.value, Some(8));
    assert_eq!(records[0].device_minor.value, Some(3));
    assert!(records[0]
        .inode_mode
        .evidence
        .iter()
        .any(|e| e.address == 7000 && e.length == 2));
    assert!(records[0]
        .device_major
        .evidence
        .iter()
        .any(|e| e.address == 7092 && e.length == 4));
    assert!(records[0]
        .device_minor
        .evidence
        .iter()
        .any(|e| e.address == 7092 && e.length == 4));
    assert!(records[0]
        .facts
        .contains(&"fd_access_mode:path_only".into()));
    assert!(records[0]
        .reasons
        .contains(&"device_policy_authorization_unknown".into()));
    assert!(records[0]
        .reasons
        .contains(&"completed_io_not_observed".into()));
}

#[test]
fn verified_socket_attachment_keeps_backlink_and_filesystem_read_evidence() {
    let mut m = Mem(BTreeMap::new());
    for (a, v) in [
        (1032, 2000u64),
        (2008, 3000),
        (3000, 4000),
        (4152, 5032),
        (4160, 6000),
        (4168, 7000),
        (4200, 9000),
        (9000, 4000),
        (9008, 10000),
        (7040, 11000),
        (11040, 12000),
        (12000, 13000),
    ] {
        put(&mut m, a, &v.to_le_bytes());
    }
    put(&mut m, 2000, &1u32.to_le_bytes());
    put(&mut m, 4020, &0u32.to_le_bytes());
    put(&mut m, 4072, &0u32.to_le_bytes());
    put(&mut m, 7000, &0xc000u16.to_le_bytes());
    put(&mut m, 13000, b"sockfs\0");
    let task = TaskIsolationRecord {
        files: Observed::observed(1000),
        ..Default::default()
    };
    let mut r = BoundedReader::new(&m, 1000);
    let records = host_access::collect_accesses(
        &mut r,
        &Default::default(),
        &Default::default(),
        &[task],
        &[],
        &[],
        &Default::default(),
    );
    let record = &records[0];
    assert_eq!(record.sk, Some(10000));
    assert_eq!(record.filesystem.value.as_deref(), Some("sockfs"));
    assert!(record
        .filesystem
        .evidence
        .iter()
        .any(|e| e.address == 7040 && e.length == 8));
    let value = serde_json::to_value(record).unwrap();
    let evidence = value["socket_attachment"]["evidence"]
        .as_array()
        .expect("verified attachment must keep its reads");
    for address in [4200, 9000, 9008] {
        assert!(evidence
            .iter()
            .any(|e| e["address"] == address && e["length"] == 8));
    }
    put(&mut m, 9000, &4001u64.to_le_bytes());
    let mut r = BoundedReader::new(&m, 1000);
    let records = host_access::collect_accesses(
        &mut r,
        &Default::default(),
        &Default::default(),
        &[TaskIsolationRecord {
            files: Observed::observed(1000),
            ..Default::default()
        }],
        &[],
        &[],
        &Default::default(),
    );
    assert_eq!(records[0].sk, None);
    assert_eq!(
        serde_json::to_value(&records[0]).unwrap()["socket_attachment"]["state"],
        "inconsistent"
    );
}
