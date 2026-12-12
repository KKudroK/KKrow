use kkrow_core::{
    capture::DumpCase,
    isf::{Isf, IsfEnum, IsfField, IsfSymbol, IsfUserType},
    linux::LinuxKernel,
    paging::PageTable,
};
use kkrow_kernel::{
    dcache::scan_dcache_files,
    vma::{resolve_process_exec_backing, walk_mm_vmas, KernelVmaEntry},
};
use serde_json::json;
use std::{collections::HashMap, fs, path::PathBuf, sync::Arc};

const BASE: u64 = 0xffff_8880_0000_0000;

struct Ram(Vec<u8>);

impl Ram {
    fn alloc(&mut self, bytes: usize) -> u64 {
        let pos = self.0.len().next_multiple_of(8);
        self.0.resize(pos + bytes, 0);
        BASE + pos as u64
    }

    fn words(&mut self, words: &[u64]) -> u64 {
        let addr = self.alloc(words.len() * 8);
        for (i, w) in words.iter().enumerate() {
            self.write(addr + i as u64 * 8, *w);
        }
        addr
    }

    fn write(&mut self, addr: u64, value: u64) {
        let pos = (addr - BASE) as usize;
        self.0[pos..pos + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn string(&mut self, name: &str) -> u64 {
        let addr = self.alloc(name.len() + 1);
        let pos = (addr - BASE) as usize;
        self.0[pos..pos + name.len()].copy_from_slice(name.as_bytes());
        addr
    }

    fn dentry(&mut self, parent: Option<u64>, name: &str) -> u64 {
        let name = self.string(name);
        let addr = self.words(&[0, name, 0]); // parent, qstr.name, alias
        self.write(addr, parent.unwrap_or(addr));
        addr
    }

    fn path(&mut self, root: u64, path: &str) -> u64 {
        path.split('/')
            .fold(root, |parent, name| self.dentry(Some(parent), name))
    }

    fn superblock(&mut self, name: &str, magic: u64) -> u64 {
        let name = self.string(name);
        let ty = self.words(&[name]);
        self.words(&[ty, magic, 0, 0])
    }
}

struct LimeFile(PathBuf);
impl Drop for LimeFile {
    fn drop(&mut self) {
        fs::remove_file(&self.0).unwrap();
    }
}

fn isf(sb_head: u64) -> Isf {
    let mut types = HashMap::new();
    let mut layout = |name: &str, fields: &[(&str, u64)]| {
        types.insert(
            name.to_string(),
            IsfUserType {
                kind: "struct".into(),
                size: 64,
                fields: fields
                    .iter()
                    .map(|&(field, offset)| {
                        (
                            field.into(),
                            IsfField {
                                offset,
                                anonymous: false,
                                type_info: if field == "d_name" {
                                    json!({"name":"qstr"})
                                } else {
                                    json!(null)
                                },
                            },
                        )
                    })
                    .collect(),
            },
        );
    };
    layout("mm_struct", &[("mmap", 0), ("mm_mt", 8), ("context", 16)]);
    layout("mm_context_t", &[("vdso", 0)]);
    layout("maple_tree", &[("ma_root", 0)]);
    layout(
        "vm_area_struct",
        &[
            ("vm_start", 0),
            ("vm_end", 8),
            ("vm_flags", 16),
            ("vm_file", 24),
            ("vm_next", 32),
            ("vm_ops", 40),
            ("vm_private_data", 48),
        ],
    );
    layout("vm_special_mapping", &[("name", 0)]);
    layout("file", &[("f_path", 0), ("f_inode", 16), ("f_mode", 24)]);
    layout("backing_file", &[("file", 0), ("user_path", 32)]);
    layout("path", &[("mnt", 0), ("dentry", 8)]);
    layout("vfsmount", &[("mnt_root", 0)]);
    layout("dentry", &[("d_parent", 0), ("d_name", 8), ("d_alias", 16)]);
    layout("qstr", &[("name", 0)]);
    layout(
        "inode",
        &[
            ("i_sb", 0),
            ("i_nlink", 8),
            ("i_sb_list", 16),
            ("i_dentry", 24),
            ("i_mode", 32),
        ],
    );
    layout(
        "super_block",
        &[
            ("s_type", 0),
            ("s_magic", 8),
            ("s_list", 16),
            ("s_inodes", 24),
        ],
    );
    layout("file_system_type", &[("name", 0)]);
    // Link mm_struct.context to mm_context_t so nested_offset("mm_struct", "context.vdso") resolves.
    types
        .get_mut("mm_struct")
        .unwrap()
        .fields
        .get_mut("context")
        .unwrap()
        .type_info = json!({"kind": "struct", "name": "mm_context_t"});
    Isf {
        user_types: types,
        sorted_symbols: vec![],
        base_types: HashMap::new(),
        symbols: [(
            "super_blocks".into(),
            IsfSymbol {
                address: sb_head,
                type_info: None,
            },
        )]
        .into(),
        enums: [(
            "fmode".into(),
            IsfEnum {
                size: 4,
                constants: [("FMODE_BACKING".into(), 1 << 25)].into(),
            },
        )]
        .into(),
    }
}

#[test]
#[allow(clippy::arc_with_non_send_sync)]
fn raw_lime_distinguishes_user_and_private_mount_paths_in_both_walkers() {
    let mut ram = Ram(vec![]);
    let host = ram.dentry(None, "/");
    let snapshot = ram.path(host, "var/lib/containerd/snapshots/97/fs");
    let real = ram.path(snapshot, "usr/local/bin/tool");
    let private_mount = ram.words(&[snapshot]);
    let container = ram.dentry(None, "/");
    let visible = ram.path(container, "usr/local/bin/tool");
    let user_mount = ram.words(&[container]);

    let sb = ram.superblock("ext4", 0xef53);
    let sb_head = ram.words(&[sb + 16, 0]);
    ram.write(sb + 16, sb_head);
    ram.write(sb + 24, sb + 24); // readable but empty inode list
    let empty_lower_work = ram.path(host, "var/lib/containerd/snapshots/96/work");
    let work_inner = ram.path(host, "var/lib/containerd/snapshots/97/work/work");
    let writable_sb = ram.superblock("ext4", 0xef53);
    let writable_head = ram.words(&[writable_sb + 16]);
    let lower_work_inode = ram.words(&[writable_sb, 2, 0, empty_lower_work + 16, 0o040000]);
    let active_work_inode =
        ram.words(&[writable_sb, 2, writable_sb + 24, work_inner + 16, 0o040000]);
    ram.write(lower_work_inode + 16, active_work_inode + 16);
    ram.write(writable_sb + 16, writable_head);
    ram.write(writable_sb + 24, lower_work_inode + 16);
    let raw_inode = ram.words(&[sb, 0]); // unlinked copy-up
    let backing = ram.words(&[private_mount, real, raw_inode, 1 << 25, user_mount, visible]);
    let overlay = ram.superblock("overlay", 0x794c_7630);
    let overlay_inode = ram.words(&[overlay, 1]);
    let exe_file = ram.words(&[user_mount, visible, overlay_inode, 0]);
    let exec_vma = ram.words(&[0x2000, 0x3000, 5, backing, 0, 0, 0]);
    let nonexec_vma = ram.words(&[0x1000, 0x2000, 3, exe_file, exec_vma, 0, 0]);
    let mm = ram.words(&[nonexec_vma, exec_vma, 0]); // single-entry maple root
    let vdso_str = ram.string("[vdso]");
    let vdso_spec = ram.words(&[vdso_str]);
    let spec_ops = ram.words(&[0]);
    let anon_exec_vma = ram.words(&[0x7f12_3456_0000, 0x7f12_3456_1000, 5, 0, 0, 0, 0]);
    let vdso_vma = ram.words(&[
        0x7ffd_5c9f_0000,
        0x7ffd_5c9f_2000,
        5,
        0,
        anon_exec_vma,
        spec_ops,
        vdso_spec,
    ]);
    let vdso_mm = ram.words(&[vdso_vma, 0, 0x7ffd_5c9f_0000]);
    let torn_root = ram.dentry(Some(BASE + 0x100000), "var");
    let torn_path = ram.path(torn_root, "lib/kubelet/pods/p/bin/tool");
    let torn_file = ram.words(&[private_mount, torn_path, raw_inode, 0]);

    let shm = ram.path(container, "dev/shm/tool");
    let shm_root = ram.dentry(None, "/");
    let shm_mount = ram.words(&[shm_root]);
    let shm_raw = ram.dentry(Some(shm_root), "tool");
    let tmpfs = ram.superblock("", 0x0102_1994);
    let shm_inode = ram.words(&[tmpfs, 1]);
    let shm_file = ram.words(&[shm_mount, shm_raw, shm_inode, 1 << 25, user_mount, shm]);
    let shm_vma = ram.words(&[0x9000, 0xa000, 5, shm_file, 0, 0, 0]);
    let shm_mm = ram.words(&[shm_vma, shm_vma, 0]);

    let len = ram.0.len().next_multiple_of(4096);
    ram.0.resize(len, 0);
    let mut image = vec![0u8; 32];
    image[..4].copy_from_slice(&0x4c69_4d45u32.to_le_bytes());
    image[4..8].copy_from_slice(&1u32.to_le_bytes());
    image[16..24].copy_from_slice(&(len as u64 - 1).to_le_bytes());
    image.extend(ram.0);
    let path = std::env::current_exe()
        .unwrap()
        .with_file_name(format!("exec-backing-{}.lime", std::process::id()));
    fs::write(&path, image).unwrap();
    let fixture = LimeFile(path);
    let case = Arc::new(DumpCase::open_raw_lime_file(&fixture.0).unwrap());
    let pages = (0..len as u64)
        .step_by(4096)
        .map(|p| (BASE + p, p))
        .collect();
    let mut kernel = LinuxKernel {
        layer: PageTable::from_observations(case.clone(), 0, pages),
        case,
        isf: Arc::new(isf(sb_head)),
        relocation: 0,
        root_pgt_physical: 0,
        banner_physical: 0,
        direct_base: BASE,
        vmemmap_base: 0,
    };

    let visible_path = "/usr/local/bin/tool";
    for linked_list in [false, true] {
        if linked_list {
            Arc::get_mut(&mut kernel.isf)
                .unwrap()
                .user_types
                .get_mut("mm_struct")
                .unwrap()
                .fields
                .remove("mm_mt");
        }
        let full = walk_mm_vmas(&kernel, "1", 1, mm);
        let vma = full.last().unwrap();
        assert_eq!(full.len(), if linked_list { 2 } else { 1 });
        assert_eq!(
            vma.file_path_basis.as_deref(),
            Some("backing_file.user_path")
        );
        assert_eq!(vma.file_path, visible_path);
        let targeted =
            resolve_process_exec_backing(&kernel, mm, Some(visible_path), Some(exe_file), &[]);
        let reused =
            resolve_process_exec_backing(&kernel, mm, Some(visible_path), Some(exe_file), &full);
        assert_eq!(targeted, reused);
        assert_eq!(
            targeted.backing_path.as_deref(),
            Some("/var/lib/containerd/snapshots/97/fs/usr/local/bin/tool")
        );
        assert_eq!(targeted.backing_fs_type.as_deref(), Some("ext4"));
        assert_eq!(targeted.s_magic, Some(0xef53));
        assert!(targeted.unlinked);
    }
    let direct = resolve_process_exec_backing(&kernel, 0, Some(visible_path), Some(exe_file), &[]);
    assert_eq!(direct.backing_fs_type.as_deref(), Some("overlay"));
    assert_eq!(direct.backing_path.as_deref(), Some(visible_path));
    assert!(!direct.unlinked);
    let torn = resolve_process_exec_backing(&kernel, 0, None, Some(torn_file), &[]);
    assert!(torn.backing_path.is_none());
    assert_eq!(torn.backing_fs_type.as_deref(), Some("ext4"));
    let candidates =
        [(3, "/late"), (1, "/lib/ld.so.2"), (2, "/early")].map(|(vm_start, path)| KernelVmaEntry {
            vm_flags: 5,
            vm_start,
            file_path: path.into(),
            backing_path: Some(path.into()),
            ..Default::default()
        });
    let fallback = resolve_process_exec_backing(&kernel, 0, None, None, &candidates);
    assert_eq!(fallback.backing_path.as_deref(), Some("/early"));
    let tmp = resolve_process_exec_backing(&kernel, shm_mm, None, None, &[]);
    assert_eq!(tmp.backing_path.as_deref(), Some("/dev/shm/tool"));
    assert_eq!(tmp.backing_fs_type.as_deref(), Some("tmpfs"));
    let scanned = scan_dcache_files(&kernel).unwrap();
    assert!(
        scanned.dcache_scanned && scanned.files.is_empty() && scanned.overlay_upper_dirs.is_empty()
    );
    kernel.relocation = writable_head - sb_head;
    let writable = scan_dcache_files(&kernel).unwrap();
    assert!(writable.dcache_scanned && writable.files.is_empty());
    assert!(
        !writable
            .overlay_upper_dirs
            .contains("/var/lib/containerd/snapshots/96/fs"),
        "empty unpinned lower-layer work/ must not be classified as overlay upper"
    );
    assert!(writable
        .overlay_upper_dirs
        .contains("/var/lib/containerd/snapshots/97/fs"));

    // Verify ASLR [vdso] is classified as "[vdso]" with is_anonymous_exec=false while true
    // anonymous executable mappings retain is_anonymous_exec=true.
    Arc::get_mut(&mut kernel.isf).unwrap().symbols.insert(
        "special_mapping_vmops".into(),
        IsfSymbol {
            address: spec_ops,
            type_info: None,
        },
    );
    kernel.relocation = 0;
    let vdso_vmas = walk_mm_vmas(&kernel, "vdso", 42, vdso_mm);
    assert_eq!(vdso_vmas.len(), 2);
    assert_eq!(vdso_vmas[0].vm_start, 0x7f12_3456_0000);
    assert!(vdso_vmas[0].is_anonymous_exec);
    assert_eq!(vdso_vmas[1].vm_start, 0x7ffd_5c9f_0000);
    assert_eq!(vdso_vmas[1].file_path, "[vdso]");
    assert!(!vdso_vmas[1].is_anonymous_exec);
    kernel.relocation = 8; // unreadable/invalid first list link
    assert!(!scan_dcache_files(&kernel).unwrap().dcache_scanned);
    kernel.relocation = 0;
    Arc::get_mut(&mut kernel.isf)
        .unwrap()
        .user_types
        .remove("qstr");
    assert!(!scan_dcache_files(&kernel).unwrap().dcache_scanned);
    Arc::get_mut(&mut kernel.isf).unwrap().symbols.clear();
    assert!(!scan_dcache_files(&kernel).unwrap().dcache_scanned);
}
