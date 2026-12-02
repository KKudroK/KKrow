use rrudrok_kernel::isolation::mounts;
use rrudrok_kernel::isolation::reader;

use reader::{BoundedReader, IsolationMemory};
use rrudrok_core::isolation::PathIdentity;
use std::collections::BTreeMap;
struct Mem(BTreeMap<u64, u8>);
impl IsolationMemory for Mem {
    fn read_bytes(&self, a: u64, n: usize) -> Result<Vec<u8>, String> {
        (0..n)
            .map(|i| {
                self.0
                    .get(&(a + i as u64))
                    .copied()
                    .ok_or("missing page".into())
            })
            .collect()
    }
    fn field_offset(&self, t: &str, f: &str) -> Option<u64> {
        match (t, f) {
            ("mount", "mnt") => Some(32),
            ("files_struct", "fdt") => Some(32),
            ("fdtable", "max_fds") => Some(0),
            ("fdtable", "fd") => Some(8),
            ("file", "f_path") => Some(152),
            ("file", "f_flags") => Some(72),
            ("file", "f_mode") => Some(20),
            ("path", "mnt") => Some(0),
            ("path", "dentry") => Some(8),
            ("mnt_namespace", "root") => Some(24),
            ("mount", "mnt_mounts") => Some(96),
            ("mount", "mnt_child") => Some(112),
            ("mount", "mnt_group_id") => Some(312),
            ("mount", "mnt_master") => Some(232),
            ("vfsmount", "mnt_flags") => Some(16),
            ("vfsmount", "mnt_sb") => Some(8),
            ("super_block", "s_flags") => Some(80),
            ("mount", "mnt_parent") => Some(16),
            ("mount", "mnt_mountpoint") => Some(24),
            ("vfsmount", "mnt_root") => Some(0),
            ("dentry", "d_parent") => Some(24),
            ("dentry", "d_name") => Some(32),
            ("qstr", "name") => Some(8),
            ("qstr", "len") => Some(4),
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
fn p(m: &mut Mem, a: u64, v: u64) {
    put(m, a, &v.to_le_bytes());
}
#[test]
fn bind_mount_crosses_mountpoint_and_chroot_is_respected() {
    let mut m = Mem(BTreeMap::new());
    // Host mount 1000/root 2000; child mount 1100/root 2100 attached at /bind.
    p(&mut m, 1032, 2000);
    p(&mut m, 1016, 1000);
    p(&mut m, 1132, 2100);
    p(&mut m, 1116, 1000);
    p(&mut m, 1124, 2200);
    p(&mut m, 2224, 2000);
    p(&mut m, 2240, 3000);
    put(&mut m, 2236, &4u32.to_le_bytes());
    put(&mut m, 3000, b"bind");
    let mut r = BoundedReader::new(&m, 100);
    let root = PathIdentity {
        mnt: 1032,
        dentry: 2000,
    };
    let child = PathIdentity {
        mnt: 1132,
        dentry: 2100,
    };
    assert_eq!(
        mounts::resolve_path(&mut r, &child, &root, 32)
            .value
            .as_deref(),
        Some("/bind")
    );
    assert_eq!(
        mounts::resolve_path(&mut r, &child, &child, 32)
            .value
            .as_deref(),
        Some("/")
    );
    assert!(mounts::resolve_path(&mut r, &root, &child, 32)
        .value
        .is_none());
}
#[test]
fn missing_page_is_partial_not_root() {
    let m = Mem(BTreeMap::new());
    let mut r = BoundedReader::new(&m, 100);
    assert!(mounts::resolve_path(
        &mut r,
        &PathIdentity {
            mnt: 10,
            dentry: 20
        },
        &PathIdentity {
            mnt: 30,
            dentry: 40
        },
        8
    )
    .value
    .is_none());
}
#[test]
fn same_superblock_or_same_name_is_not_host_exposure() {
    let mut m = Mem(BTreeMap::new());
    p(&mut m, 1032, 2000);
    p(&mut m, 1016, 1000);
    // Unrelated dentry self-parent; matching inode/superblock is deliberately insufficient.
    p(&mut m, 2124, 2100);
    p(&mut m, 2140, 3000);
    put(&mut m, 2136, &4u32.to_le_bytes());
    put(&mut m, 3000, b"bind");
    let mut r = BoundedReader::new(&m, 100);
    let host = rrudrok_core::isolation::MountRecord {
        vfsmount: 1032,
        ..Default::default()
    };
    assert!(mounts::host_aliases(
        &mut r,
        2100,
        &PathIdentity {
            mnt: 1032,
            dentry: 2000
        },
        &[host],
        32
    )
    .is_empty());
}
#[test]
fn cyclic_dentry_walk_stops_with_inconsistent_state() {
    let mut m = Mem(BTreeMap::new());
    p(&mut m, 1032, 2000);
    p(&mut m, 2124, 2200);
    p(&mut m, 2224, 2100);
    for d in [2100, 2200] {
        p(&mut m, d + 40, 3000);
        put(&mut m, d + 36, &1u32.to_le_bytes());
    }
    put(&mut m, 3000, b"x");
    let mut r = BoundedReader::new(&m, 100);
    let v = mounts::resolve_path(
        &mut r,
        &PathIdentity {
            mnt: 1032,
            dentry: 2100,
        },
        &PathIdentity {
            mnt: 1032,
            dentry: 2000,
        },
        16,
    );
    assert_eq!(v.state, "inconsistent");
}

#[test]
fn ro_parent_does_not_override_rw_submount_and_missing_child_is_partial() {
    let mut m = Mem(BTreeMap::new());
    p(&mut m, 524, 1000);
    p(&mut m, 1032, 2000);
    p(&mut m, 1040, 4000);
    put(&mut m, 1048, &0x40u32.to_le_bytes());
    p(&mut m, 4080, 0);
    p(&mut m, 1096, 1212);
    p(&mut m, 1212, 1096); // child 1100 mnt_child
    p(&mut m, 1132, 2100);
    p(&mut m, 1140, 4100);
    put(&mut m, 1148, &0u32.to_le_bytes());
    p(&mut m, 4180, 0);
    p(&mut m, 1196, 1196);
    let mut r = BoundedReader::new(&m, 200);
    let (ms, ds) =
        mounts::collect_mounts(&mut r, &Default::default(), 500, None, &Default::default());
    assert_eq!(ms.len(), 2);
    assert!(ds.is_empty());
    assert_eq!(ms[0].flags.value, Some(0x40));
    assert!(ms[0]
        .flags
        .evidence
        .iter()
        .any(|e| e.address == 1048 && e.length == 4));
    assert_eq!(ms[1].flags.value, Some(0));
    m.0.remove(&1196);
    let mut r = BoundedReader::new(&m, 200);
    let (ms, ds) =
        mounts::collect_mounts(&mut r, &Default::default(), 500, None, &Default::default());
    assert_eq!(ms.len(), 2);
    assert!(!ds.is_empty());
}

#[test]
fn shared_host_mount_namespace_has_structural_mappings() {
    use rrudrok_core::isolation::*;
    let mut m = Mem(BTreeMap::new());
    p(&mut m, 524, 1000);
    p(&mut m, 1032, 2000);
    p(&mut m, 1016, 1000);
    p(&mut m, 1096, 1096);
    p(&mut m, 1040, 4000);
    put(&mut m, 1048, &0u32.to_le_bytes());
    p(&mut m, 4080, 0);
    let mut host = HostReference {
        root: Observed::observed(PathIdentity {
            mnt: 1032,
            dentry: 2000,
        }),
        ..Default::default()
    };
    host.namespaces.insert(
        "mount".into(),
        Observed::observed(NamespaceIdentity {
            address: 500,
            ..Default::default()
        }),
    );
    let task = TaskIsolationRecord {
        id: "t".into(),
        namespaces: host.namespaces.clone(),
        root: host.root.clone(),
        ..Default::default()
    };
    let mut r = BoundedReader::new(&m, 200);
    let (ms, access, _) = mounts::scan_mounts_and_access(
        &mut r,
        &Default::default(),
        &host,
        &[task],
        &Default::default(),
    );
    assert_eq!(ms[0].host_paths, vec!["/"]);
    assert!(access
        .iter()
        .any(|a| a.facts.contains(&"host_path_mapped".into())));
}
#[test]
fn review_overmount_does_not_create_current_host_alias() {
    use rrudrok_core::isolation::*;
    let mut m = Mem(BTreeMap::new());
    // Host root mnt 1000, with an unrelated filesystem mounted over /covered.
    p(&mut m, 1032, 2000);
    p(&mut m, 1016, 1000);
    p(&mut m, 1132, 5000);
    p(&mut m, 1116, 1000);
    p(&mut m, 1124, 2200);
    // Hidden lower filesystem dentry /covered/secret.
    for (d, parent, name, ptr) in [(2200, 2000, "covered", 6000), (2300, 2200, "secret", 6100)] {
        p(&mut m, d + 24, parent);
        p(&mut m, d + 40, ptr);
        put(&mut m, d + 36, &(name.len() as u32).to_le_bytes());
        put(&mut m, ptr, name.as_bytes());
    }
    let mounts = vec![
        MountRecord {
            vfsmount: 1032,
            ..Default::default()
        },
        MountRecord {
            vfsmount: 1132,
            ..Default::default()
        },
    ];
    let mut r = BoundedReader::new(&m, 100);
    let aliases = mounts::host_aliases(
        &mut r,
        2300,
        &PathIdentity {
            mnt: 1032,
            dentry: 2000,
        },
        &mounts,
        32,
    );
    println!("hidden lower dentry current host aliases: {aliases:?}");
    assert!(
        aliases.is_empty(),
        "hidden lower dentry is not reachable at /covered/secret"
    );
}
#[test]
fn review_chroot_outside_mount_is_not_exposure() {
    use rrudrok_core::isolation::*;
    let mut m = Mem(BTreeMap::new());
    p(&mut m, 1032, 2000);
    p(&mut m, 1016, 1000);
    let root = PathIdentity {
        mnt: 1032,
        dentry: 2000,
    };
    let task = TaskIsolationRecord {
        id: "t".into(),
        root: Observed::observed(PathIdentity {
            mnt: 1032,
            dentry: 2100,
        }),
        namespaces: [(
            "mount".into(),
            Observed::observed(NamespaceIdentity {
                address: 500,
                ..Default::default()
            }),
        )]
        .into(),
        ..Default::default()
    };
    let mounts = vec![MountRecord {
        namespace_address: 500,
        mount_address: 1000,
        vfsmount: 1032,
        root_dentry: Observed::observed(2000),
        host_paths: vec!["/".into()],
        ..Default::default()
    }];
    let host = HostReference {
        root: Observed::observed(root),
        ..Default::default()
    };
    let mut r = BoundedReader::new(&m, 100);
    let records = rrudrok_kernel::isolation::host_access::collect_accesses(
        &mut r,
        &Default::default(),
        &host,
        &[task],
        &mounts,
        &mounts,
        &Default::default(),
    );
    println!("chroot records: {records:?}");
    assert!(
        !records
            .iter()
            .any(|r| r.facts.iter().any(|f| f == "host_path_mapped")),
        "mount outside task root was exposed"
    );
}

#[test]
fn ambiguous_same_mountpoint_stack_has_no_current_host_alias() {
    use rrudrok_core::isolation::*;
    let mut m = Mem(BTreeMap::new());
    for (a, v) in [
        (1032, 2000),
        (1016, 1000),
        (1132, 5000),
        (1116, 1000),
        (1124, 2200),
        (1232, 5100),
        (1216, 1000),
        (1224, 2200),
        (2224, 2000),
        (2240, 6000),
    ] {
        p(&mut m, a, v);
    }
    put(&mut m, 2236, &7u32.to_le_bytes());
    put(&mut m, 6000, b"covered");
    let graph = [1032, 1132, 1232].map(|vfsmount| MountRecord {
        vfsmount,
        ..Default::default()
    });
    let mut r = BoundedReader::new(&m, 1000);
    assert!(mounts::host_aliases(
        &mut r,
        5000,
        &PathIdentity {
            mnt: 1032,
            dentry: 2000
        },
        &graph,
        32
    )
    .is_empty());
}

#[test]
fn held_fd_outside_chroot_keeps_reference_separate_from_mounted_exposure() {
    use rrudrok_core::isolation::*;
    let mut m = Mem(BTreeMap::new());
    for (a, v) in [
        (1032, 2000),
        (1016, 1000),
        (10032, 11000),
        (11008, 12000),
        (12000, 13000),
        (13152, 1032),
        (13160, 2000),
    ] {
        p(&mut m, a, v);
    }
    put(&mut m, 11000, &1u32.to_le_bytes());
    put(&mut m, 13072, &0u32.to_le_bytes());
    put(&mut m, 13020, &1u32.to_le_bytes());
    let host = HostReference {
        root: Observed::observed(PathIdentity {
            mnt: 1032,
            dentry: 2000,
        }),
        ..Default::default()
    };
    let task = TaskIsolationRecord {
        id: "t".into(),
        files: Observed::observed(10000),
        root: Observed::observed(PathIdentity {
            mnt: 1032,
            dentry: 2100,
        }),
        namespaces: [(
            "mount".into(),
            Observed::observed(NamespaceIdentity {
                address: 500,
                ..Default::default()
            }),
        )]
        .into(),
        ..Default::default()
    };
    let graph = [MountRecord {
        namespace_address: 500,
        mount_address: 1000,
        vfsmount: 1032,
        root_dentry: Observed::observed(2000),
        host_paths: vec!["/".into()],
        ..Default::default()
    }];
    let mut r = BoundedReader::new(&m, 1000);
    let records = rrudrok_kernel::isolation::host_access::collect_accesses(
        &mut r,
        &Default::default(),
        &host,
        &[task],
        &graph,
        &graph,
        &Default::default(),
    );
    assert_eq!(records.len(), 1);
    let record = &records[0];
    assert_eq!(record.fd, Some(0));
    assert_eq!(record.file, Some(13000));
    assert_eq!(record.host_paths, vec!["/"]);
    assert!(record.container_path.value.is_none());
    assert!(record.facts.contains(&"fd_held".into()));
    assert!(record
        .facts
        .contains(&"fd_reference_outside_current_root".into()));
    assert!(record.facts.contains(&"host_object_alias_observed".into()));
    assert!(!record.facts.contains(&"host_path_mapped".into()));
}

#[test]
fn review_container_overmount_does_not_expose_hidden_lower_host_bind() {
    use rrudrok_core::isolation::*;
    let mut m = Mem(BTreeMap::new());
    // Container root and a host bind at /covered, subsequently overmounted.
    p(&mut m, 1032, 2000);
    p(&mut m, 1016, 1000);
    p(&mut m, 1132, 2100);
    p(&mut m, 1116, 1000);
    p(&mut m, 1124, 2200);
    p(&mut m, 1232, 5000);
    p(&mut m, 1216, 1100);
    p(&mut m, 1224, 2100);
    p(&mut m, 2224, 2000);
    p(&mut m, 2240, 6000);
    put(&mut m, 2236, &7u32.to_le_bytes());
    put(&mut m, 6000, b"covered");
    let records = vec![
        MountRecord {
            namespace_address: 500,
            mount_address: 1000,
            vfsmount: 1032,
            root_dentry: Observed::observed(2000),
            ..Default::default()
        },
        MountRecord {
            namespace_address: 500,
            mount_address: 1100,
            vfsmount: 1132,
            root_dentry: Observed::observed(2100),
            host_paths: vec!["/host/export".into()],
            ..Default::default()
        },
        MountRecord {
            namespace_address: 500,
            mount_address: 1200,
            vfsmount: 1232,
            root_dentry: Observed::observed(5000),
            ..Default::default()
        },
    ];
    let task = TaskIsolationRecord {
        id: "t".into(),
        root: Observed::observed(PathIdentity {
            mnt: 1032,
            dentry: 2000,
        }),
        namespaces: [(
            "mount".into(),
            Observed::observed(NamespaceIdentity {
                address: 500,
                ..Default::default()
            }),
        )]
        .into(),
        ..Default::default()
    };
    let mut r = BoundedReader::new(&m, 100);
    let a = rrudrok_kernel::isolation::host_access::collect_accesses(
        &mut r,
        &Default::default(),
        &Default::default(),
        &[task],
        &records,
        &[],
        &Default::default(),
    );
    println!("hidden container bind records: {a:?}");
    assert!(
        !a.iter()
            .any(|a| a.facts.iter().any(|f| f == "host_path_mapped")),
        "container overmount obscures mapped lower bind"
    );
}

#[test]
fn hidden_container_fd_keeps_host_alias_without_current_path_claim() {
    use rrudrok_core::isolation::*;
    let mut m = Mem(BTreeMap::new());
    // The lower host bind is held through an FD after another mount covers it.
    for (a, v) in [
        (1032, 2000),
        (1016, 1000),
        (1132, 2100),
        (1116, 1000),
        (1124, 2200),
        (1232, 5000),
        (1216, 1100),
        (1224, 2100),
        (2224, 2000),
        (2240, 6000),
        (14032, 2100),
        (14016, 14000),
        (10032, 11000),
        (11008, 12000),
        (12000, 13000),
        (13152, 1132),
        (13160, 2100),
    ] {
        p(&mut m, a, v);
    }
    put(&mut m, 2236, &7u32.to_le_bytes());
    put(&mut m, 6000, b"covered");
    put(&mut m, 11000, &1u32.to_le_bytes());
    put(&mut m, 13072, &0u32.to_le_bytes());
    put(&mut m, 13020, &1u32.to_le_bytes());
    let graph = [(1000, 2000), (1100, 2100), (1200, 5000)].map(|(mount_address, d)| MountRecord {
        namespace_address: 500,
        mount_address,
        vfsmount: mount_address + 32,
        root_dentry: Observed::observed(d),
        host_paths: if mount_address == 1100 {
            vec!["/".into()]
        } else {
            vec![]
        },
        ..Default::default()
    });
    let host = HostReference {
        root: Observed::observed(PathIdentity {
            mnt: 14032,
            dentry: 2100,
        }),
        ..Default::default()
    };
    let host_graph = [MountRecord {
        mount_address: 14000,
        vfsmount: 14032,
        root_dentry: Observed::observed(2100),
        ..Default::default()
    }];
    let task = TaskIsolationRecord {
        id: "t".into(),
        files: Observed::observed(10000),
        root: Observed::observed(PathIdentity {
            mnt: 1032,
            dentry: 2000,
        }),
        namespaces: [(
            "mount".into(),
            Observed::observed(NamespaceIdentity {
                address: 500,
                ..Default::default()
            }),
        )]
        .into(),
        ..Default::default()
    };
    let mut r = BoundedReader::new(&m, 1000);
    let records = rrudrok_kernel::isolation::host_access::collect_accesses(
        &mut r,
        &Default::default(),
        &host,
        &[task],
        &graph,
        &host_graph,
        &Default::default(),
    );
    assert_eq!(records.len(), 1);
    let record = &records[0];
    assert_eq!(record.fd, Some(0));
    assert_eq!(record.host_paths, vec!["/"]);
    assert!(record.facts.contains(&"fd_held".into()));
    assert!(record.facts.contains(&"host_object_alias_observed".into()));
    assert!(!record.facts.contains(&"host_path_mapped".into()));
    assert_eq!(record.container_path.value, None);
    assert!(record
        .container_path
        .reasons
        .contains(&"hidden_by_current_mount".into()));
}

#[test]
fn current_container_paths_accept_top_mount_and_reject_ambiguous_or_incomplete_graphs() {
    use rrudrok_core::isolation::*;
    let mut m = Mem(BTreeMap::new());
    for (a, v) in [
        (1032, 2000),
        (1016, 1000),
        (1132, 2100),
        (1116, 1000),
        (1124, 2200),
        (1232, 5000),
        (1216, 1100),
        (1224, 2100),
        (2224, 2000),
        (2240, 6000),
    ] {
        p(&mut m, a, v);
    }
    put(&mut m, 2236, &7u32.to_le_bytes());
    put(&mut m, 6000, b"covered");
    let root = PathIdentity {
        mnt: 1032,
        dentry: 2000,
    };
    let top = PathIdentity {
        mnt: 1232,
        dentry: 5000,
    };
    let mut graph: Vec<_> = [1000, 1100, 1200]
        .into_iter()
        .map(|mount_address| MountRecord {
            mount_address,
            vfsmount: mount_address + 32,
            ..Default::default()
        })
        .collect();
    let mut r = BoundedReader::new(&m, 1000);
    assert_eq!(
        mounts::resolve_current_path(&mut r, &top, &root, &graph, 32)
            .value
            .as_deref(),
        Some("/covered")
    );
    graph[0]
        .reasons
        .push("namespace_mount_graph_incomplete".into());
    let v = mounts::resolve_current_path(&mut r, &top, &root, &graph, 32);
    assert_eq!(v.value, None);
    assert!(v
        .reasons
        .contains(&"namespace_mount_graph_incomplete".into()));
    graph[0].reasons.clear();
    // A second sibling attached to the lower bind's root has unknown top order.
    p(&mut m, 1332, 5100);
    p(&mut m, 1316, 1100);
    p(&mut m, 1324, 2100);
    graph.push(MountRecord {
        mount_address: 1300,
        vfsmount: 1332,
        ..Default::default()
    });
    let mut r = BoundedReader::new(&m, 1000);
    let v = mounts::resolve_current_path(&mut r, &top, &root, &graph, 32);
    assert_eq!(v.value, None);
    assert_eq!(v.state, "inconsistent");
    assert!(v.reasons.contains(&"ambiguous_mount_stack".into()));
}
