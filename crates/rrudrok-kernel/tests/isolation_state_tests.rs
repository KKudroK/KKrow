use reader::{BoundedReader, IsolationMemory};
use rrudrok_kernel::isolation::{
    credentials, enumerate_threads, namespaces, reader, scan_isolation_memory,
};
use std::collections::HashMap;
#[derive(Default)]
struct Fixture {
    bytes: HashMap<u64, u8>,
    fields: HashMap<(String, String), u64>,
    field_types: HashMap<(String, String), String>,
    field_sizes: HashMap<(String, String), u64>,
    sizes: HashMap<String, u64>,
    symbols: HashMap<String, u64>,
}
impl Fixture {
    fn field(&mut self, t: &str, f: &str, o: u64) {
        self.fields.insert((t.into(), f.into()), o);
    }
    fn u64(&mut self, a: u64, v: u64) {
        for (i, b) in v.to_le_bytes().iter().enumerate() {
            self.bytes.insert(a + i as u64, *b);
        }
    }
    fn u32(&mut self, a: u64, v: u32) {
        for (i, b) in v.to_le_bytes().iter().enumerate() {
            self.bytes.insert(a + i as u64, *b);
        }
    }
}
impl IsolationMemory for Fixture {
    fn read_bytes(&self, a: u64, n: usize) -> Result<Vec<u8>, String> {
        (0..n)
            .map(|i| {
                self.bytes
                    .get(&(a + i as u64))
                    .copied()
                    .ok_or("missing page".into())
            })
            .collect()
    }
    fn field_offset(&self, t: &str, f: &str) -> Option<u64> {
        self.fields.get(&(t.into(), f.into())).copied()
    }
    fn type_size(&self, t: &str) -> Option<u64> {
        self.sizes.get(t).copied()
    }
    fn symbol(&self, name: &str) -> Option<u64> {
        self.symbols.get(name).copied()
    }
    fn verified_constant(&self, n: &str) -> Option<i64> {
        self.sizes.get(n).map(|n| *n as i64)
    }
    fn field_size(&self, t: &str, f: &str) -> Option<u64> {
        self.field_sizes
            .get(&(t.into(), f.into()))
            .copied()
            .or_else(|| self.sizes.get(&format!("{t}.{f}")).copied())
            .or_else(|| {
                if t == "uid_gid_map" && f == "extent" {
                    Some(60)
                } else {
                    None
                }
            })
    }
    fn field_type_name(&self, t: &str, f: &str) -> Option<String> {
        self.field_types.get(&(t.into(), f.into())).cloned()
    }
}
#[test]
fn active_pid_namespace_is_not_children_namespace() {
    let mut m = Fixture::default();
    for (t, f, o) in [
        ("task_struct", "thread_pid", 0),
        ("pid", "level", 0),
        ("pid", "numbers", 8),
        ("upid", "ns", 8),
    ] {
        m.field(t, f, o)
    }
    m.sizes.insert("upid".into(), 16);
    m.u64(100, 200);
    m.u32(200, 1);
    m.u64(232, 900);
    let mut r = BoundedReader::new(&m, 100);
    assert_eq!(namespaces::active_pid_namespace(&mut r, 100).unwrap(), 900);
}
#[test]
fn userns_root_is_not_host_uid_zero() {
    let mut m = Fixture::default();
    for (t, f, o) in [
        ("uid_gid_map", "nr_extents", 0),
        ("uid_gid_map", "extent", 8),
        ("uid_gid_extent", "first", 0),
        ("uid_gid_extent", "lower_first", 4),
        ("uid_gid_extent", "count", 8),
    ] {
        m.field(t, f, o)
    }
    m.sizes.insert("uid_gid_extent".into(), 12);
    m.u32(100, 1);
    m.u32(108, 0);
    m.u32(112, 100000);
    m.u32(116, 65536);
    let mut r = BoundedReader::new(&m, 100);
    let map = credentials::read_id_map(&mut r, 100, 512).unwrap();
    assert_eq!(credentials::namespace_id(100000, &map), Some(0));
    assert_eq!(credentials::namespace_id(0, &map), None);
}
#[test]
fn missing_host_reference_stays_unavailable() {
    let m = Fixture::default();
    let mut r = BoundedReader::new(&m, 100);
    assert!(namespaces::namespace_identity(&mut r, "pid", 900)
        .value
        .is_none());
}

fn cred_fixture() -> Fixture {
    let mut m = Fixture::default();
    for (t, f, o) in [
        ("task_struct", "cred", 0),
        ("task_struct", "real_cred", 8),
        ("cred", "user_ns", 0),
        ("cred", "euid", 8),
        ("kuid_t", "val", 0),
        ("user_namespace", "parent", 0),
    ] {
        m.field(t, f, o)
    }
    m.u64(100, 1000);
    m.u64(108, 1100);
    m.u64(200, 2000);
    m.u64(208, 2000);
    m.u64(1000, 3000);
    m.u64(2000, 3000);
    m.u64(3000, 0);
    m.u32(1008, 100000);
    m.u32(2008, 100001);
    m
}
#[test]
fn thread_state_is_not_leader_state() {
    let m = cred_fixture();
    let mut r = BoundedReader::new(&m, 100);
    let o = Default::default();
    let leader = credentials::credentials(&mut r, 100, &o);
    let thread = credentials::credentials(&mut r, 200, &o);
    assert_eq!(leader.euid.value, Some(100000));
    assert_eq!(thread.euid.value, Some(100001));
}
#[test]
fn cred_pointer_conflict_is_retained() {
    let m = cred_fixture();
    let mut r = BoundedReader::new(&m, 100);
    let c = credentials::credentials(&mut r, 100, &Default::default());
    assert_eq!(c.cred.value, Some(1000));
    assert_eq!(c.real_cred.value, Some(1100));
    assert!(c.reasons.iter().any(|s| s.contains("differs")));
    assert_eq!(c.no_new_privs.state, "unsupported");
    assert_eq!(c.no_new_privs.value, None);
    assert_eq!(c.uid.value, None);
    assert_ne!(c.uid.state, "observed");
}
#[test]
fn foreign_thread_list_node_is_not_attributed_to_leader() {
    let mut m = Fixture::default();
    for (t, f, o) in [
        ("task_struct", "signal", 0),
        ("signal_struct", "thread_head", 0),
        ("task_struct", "thread_node", 8),
        ("list_head", "next", 0),
    ] {
        m.field(t, f, o)
    }
    m.u64(100, 1000);
    m.u64(1000, 208);
    m.u64(200, 2000);
    m.u64(208, 1000);
    let mut r = BoundedReader::new(&m, 100);
    let (tasks, complete) = enumerate_threads(&mut r, 100, 10);
    assert_eq!(tasks, vec![100]);
    assert!(!complete);
}
#[test]
fn empty_selection_is_reported_partial() {
    let m = Fixture::default();
    let result = scan_isolation_memory(
        &m,
        &Default::default(),
        &[],
        &Default::default(),
        &Default::default(),
    );
    assert_eq!(result.feature_status, "partial");
    assert_eq!(result.host.root.value, None);
    assert_eq!(result.stats["observed_tasks"], 0);
}

#[test]
fn external_uidmap_uses_isf_inline_capacity_and_global_lower_ids() {
    let mut m = Fixture::default();
    for (t, f, o) in [
        ("uid_gid_map", "nr_extents", 0),
        ("uid_gid_map", "extent", 8),
        ("uid_gid_map", "forward", 8),
        ("uid_gid_extent", "first", 0),
        ("uid_gid_extent", "lower_first", 4),
        ("uid_gid_extent", "count", 8),
    ] {
        m.field(t, f, o)
    }
    m.sizes.insert("uid_gid_extent".into(), 12);
    m.sizes.insert("uid_gid_map.extent".into(), 24);
    m.u32(100, 3);
    m.u64(108, 1000);
    for i in 0..3u64 {
        m.u32(1000 + i * 12, (i * 10) as u32);
        m.u32(1004 + i * 12, 100000 + (i * 10) as u32);
        m.u32(1008 + i * 12, 10)
    }
    let mut r = BoundedReader::new(&m, 100);
    let map = credentials::read_id_map(&mut r, 100, 512).unwrap();
    assert_eq!(credentials::namespace_id(100021, &map), Some(21));
}
#[test]
fn partially_missing_uidmap_is_not_an_empty_map() {
    let mut m = Fixture::default();
    m.field("uid_gid_map", "nr_extents", 0);
    m.field("uid_gid_map", "extent", 8);
    m.sizes.insert("uid_gid_extent".into(), 12);
    m.u32(100, 1);
    let mut r = BoundedReader::new(&m, 100);
    assert!(credentials::read_id_map(&mut r, 100, 512).is_err());
}

#[test]
fn zero_seccomp_and_false_nnp_are_observed_not_missing() {
    let mut m = cred_fixture();
    m.field("task_struct", "seccomp", 16);
    m.field("seccomp", "mode", 0);
    m.field("task_struct", "atomic_flags", 24);
    m.sizes.insert("PFA_NO_NEW_PRIVS".into(), 0);
    m.u32(116, 0);
    m.u64(124, 0);
    let mut r = BoundedReader::new(&m, 100);
    let c = credentials::credentials(&mut r, 100, &Default::default());
    assert_eq!(c.seccomp_mode.value, Some(0));
    assert_eq!(c.no_new_privs.value, Some(false));
    m.u64(124, 1);
    let mut r = BoundedReader::new(&m, 100);
    let c = credentials::credentials(&mut r, 100, &Default::default());
    assert_eq!(c.no_new_privs.value, Some(true));
}
#[test]
fn cyclic_thread_list_is_partial_and_bounded() {
    let mut m = Fixture::default();
    for (t, f, o) in [
        ("task_struct", "signal", 0),
        ("signal_struct", "thread_head", 0),
        ("task_struct", "thread_node", 8),
        ("list_head", "next", 0),
    ] {
        m.field(t, f, o)
    }
    m.u64(100, 1000);
    m.u64(1000, 208);
    m.u64(200, 1000);
    m.u64(208, 208);
    let mut r = BoundedReader::new(&m, 100);
    let (tasks, complete) = enumerate_threads(&mut r, 100, 10);
    assert_eq!(tasks, vec![100, 200]);
    assert!(!complete);
    assert!(r.reads < 10);
}
#[test]
fn capability_names_use_public_set_names_and_keep_unknown_bits() {
    let mut m = cred_fixture();
    m.field("cred", "cap_effective", 16);
    m.sizes.insert("kernel_cap_t".into(), 8);
    m.u64(1016, (1u64 << 21) | (1u64 << 63));
    let mut r = BoundedReader::new(&m, 100);
    let c = credentials::credentials(&mut r, 100, &Default::default());
    assert_eq!(
        c.capabilities.names.get("effective"),
        Some(&vec!["CAP_SYS_ADMIN".into(), "UNKNOWN_CAP_BIT_63".into()])
    );
    assert_eq!(c.capabilities.user_namespace.value, Some(3000));
}

#[test]
fn validated_pid1_root_and_conflicting_initial_mount_baselines_are_preserved() {
    let mut m = cred_fixture();
    for (t, f, o) in [
        ("task_struct", "pid", 32),
        ("task_struct", "thread_pid", 40),
        ("pid", "level", 0),
        ("pid", "numbers", 8),
        ("upid", "ns", 8),
        ("upid", "nr", 0),
        ("pid_namespace", "ns", 0),
        ("mnt_namespace", "ns", 0),
        ("user_namespace", "ns", 8),
        ("ns_common", "inum", 0),
        ("task_struct", "nsproxy", 48),
        ("nsproxy", "mnt_ns", 0),
        ("task_struct", "fs", 64),
        ("fs_struct", "root", 0),
        ("path", "mnt", 0),
        ("path", "dentry", 8),
    ] {
        m.field(t, f, o)
    }
    m.sizes.insert("upid".into(), 16);
    m.symbols.insert("init_pid_ns".into(), 4000);
    m.symbols.insert("init_user_ns".into(), 3000);
    m.symbols.insert("init_nsproxy".into(), 6000);
    m.u32(132, 1);
    m.u64(140, 5000);
    m.u32(5000, 0);
    m.u32(5008, 1);
    m.u64(5016, 4000);
    m.u32(4000, 11);
    m.u32(3008, 33);
    m.u64(6000, 7000);
    m.u32(7000, 22);
    m.u64(148, 6100);
    m.u64(6100, 7100);
    m.u32(7100, 23);
    m.u64(164, 6300);
    m.u64(6300, 7200);
    m.u64(6308, 7300);
    let p = rrudrok_kernel::processes::ProcessRecord {
        host_pid: 1,
        task_address: "0x64".into(),
        ..Default::default()
    };
    let s = scan_isolation_memory(
        &m,
        &Default::default(),
        &[p],
        &Default::default(),
        &Default::default(),
    );
    assert_eq!(s.host.source_task.value, Some(100));
    assert_eq!(s.host.root.value.as_ref().unwrap().mnt, 7200);
    assert_eq!(
        s.host.namespaces["mount"].value.as_ref().unwrap().address,
        7000
    );
    assert_eq!(
        s.host.namespaces["pid1_mount"]
            .value
            .as_ref()
            .unwrap()
            .address,
        7100
    );
    assert!(s
        .host
        .reasons
        .iter()
        .any(|s| s == "initial_and_pid1_mount_namespace_conflict"));
    assert_eq!(s.feature_status, "partial");
}

#[test]
fn requested_selection_and_discovered_excluded_failed_counts_are_retained() {
    let processes = [1, 2].map(|host_pid| rrudrok_kernel::processes::ProcessRecord {
        host_pid,
        ..Default::default()
    });
    let s = scan_isolation_memory(
        &Fixture::default(),
        &Default::default(),
        &processes,
        &[999, 2].into_iter().collect(),
        &Default::default(),
    );
    assert_eq!(
        serde_json::to_value(&s).unwrap()["requested_host_pids"],
        serde_json::json!([2, 999])
    );
    assert_eq!(s.stats["discovered_processes"], 2);
    assert_eq!(s.stats["selected_processes"], 1);
    assert_eq!(s.stats["excluded_processes"], 1);
    assert_eq!(s.stats["skipped_selected_processes"], 1);
    assert_eq!(s.stats["requested_pids_not_discovered"], 1);
}

#[test]
fn anonymous_cred_id_and_cap_struct_types_are_resolved() {
    let mut m = Fixture::default();
    for (t, f, o) in [
        ("task_struct", "cred", 0),
        ("task_struct", "real_cred", 8),
        ("cred", "user_ns", 0),
        ("cred", "uid", 8),
        ("cred", "euid", 16),
        ("cred", "cap_effective", 64),
        ("unnamed_86", "val", 0),
        ("unnamed_114", "val", 0),
        ("user_namespace", "parent", 0),
        ("uid_gid_map", "nr_extents", 0),
        ("uid_gid_map", "extent", 8),
        ("uid_gid_extent", "first", 0),
        ("uid_gid_extent", "lower_first", 4),
        ("uid_gid_extent", "count", 8),
    ] {
        m.field(t, f, o);
    }
    m.field_types
        .insert(("cred".into(), "uid".into()), "unnamed_86".into());
    m.field_types
        .insert(("cred".into(), "euid".into()), "unnamed_86".into());
    m.field_types.insert(
        ("cred".into(), "cap_effective".into()),
        "unnamed_114".into(),
    );
    m.field_sizes
        .insert(("cred".into(), "cap_effective".into()), 8);
    m.sizes.insert("uid_gid_extent".into(), 12);

    m.u64(100, 1000);
    m.u64(108, 1000);
    m.u64(1000, 3000);
    m.u32(1008, 1000);
    m.u32(1016, 0);
    m.u64(1064, 0xa80425fb);
    m.u64(3000, 0);

    let mut r = BoundedReader::new(&m, 100);
    let c = credentials::credentials(&mut r, 100, &Default::default());
    assert_eq!(c.uid.value, Some(1000));
    assert_eq!(c.euid.value, Some(0));
    assert_eq!(c.capabilities.effective.value, Some(0xa80425fb));
}
