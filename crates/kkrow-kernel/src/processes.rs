use crate::vma::{
    inspect_exec_vmas, resolve_process_exec_backing, vma_containing, walk_mm_vmas,
    KernelCodeAnomalyRecord, KernelVmaEntry,
};
use anyhow::Result;
use kkrow_core::elf_core::extract_pod_uid_from_cgroup;
use kkrow_core::linux::LinuxKernel;
use kkrow_core::paging::PageTable;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostMountExposure {
    pub mountpoint: String,
    pub source_path: String,
    pub devname: Option<String>,
    pub exposure_kind: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CoverageRecord {
    pub scope: String,
    pub subject: String,
    pub status: String,
    pub observed_count: i64,
    pub skipped_count: i64,
    #[serde(default)]
    pub limit_value: Option<i64>,
    pub reason: String,
}

impl CoverageRecord {
    fn budget(
        scope: &str,
        subject: &str,
        observed: usize,
        skipped: i64,
        limit: usize,
        units: &str,
    ) -> Self {
        Self {
            scope: scope.into(),
            subject: subject.into(),
            status: if skipped > 0 {
                "budget_exceeded"
            } else {
                "complete_for_policy"
            }
            .into(),
            observed_count: observed as i64,
            skipped_count: skipped,
            limit_value: Some(limit as i64),
            reason: units.into(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KernelPipeRecord {
    pub pipe_inode_addr: String,
    pub readers: Option<u32>,
    pub writers: Option<u32>,
    pub files: Option<u32>,
    pub ring_size: Option<u32>,
    pub head: Option<u32>,
    pub tail: Option<u32>,
    pub holder_pids: Vec<i64>,
    #[serde(skip)]
    pub unread_bytes: Vec<u8>,
    #[serde(skip)]
    pub residual_bytes: Vec<u8>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProcessRecord {
    pub process_key: String,
    pub task_address: String,
    pub host_pid: i64,
    pub host_tgid: i64,
    pub ppid: i64,
    #[serde(default)]
    pub ns_pid: Option<i64>,
    #[serde(default)]
    pub tracer_pid: Option<i64>,
    pub comm: String,
    pub starttime_ticks: i64,
    pub cgroup_path: Option<String>,
    pub pod_uid: Option<String>,
    pub container_id: Option<String>,
    pub mm_address: u64,
    pub mm_pgd_phys: Option<u64>,
    pub exe_path: Option<String>,
    pub exe_inode_addr: Option<String>,
    pub exe_unlinked: bool,
    #[serde(default)]
    pub exec_layer: Option<String>,
    #[serde(default)]
    pub exec_backing_path: Option<String>,
    #[serde(default)]
    pub exec_backing_fs_type: Option<String>,
    #[serde(default)]
    pub exec_backing_magic: Option<u64>,
    pub spoofed_comm: bool,
    pub argv: Vec<String>,
    pub environ: Vec<String>,
    pub uts_nodename: Option<String>,
    pub netns_inum: Option<i64>,
    pub mntns_inum: Option<i64>,
    #[serde(default)]
    pub userns_inum: Option<i64>,
    #[serde(default)]
    pub pidns_inum: Option<i64>,
    #[serde(default)]
    pub ipcns_inum: Option<i64>,
    #[serde(default)]
    pub utsns_inum: Option<i64>,
    #[serde(default)]
    pub cgroupns_inum: Option<i64>,
    #[serde(default)]
    pub cred_address: Option<String>,
    #[serde(default)]
    pub real_cred_address: Option<String>,
    #[serde(default)]
    pub cred_differs: bool,
    #[serde(default)]
    pub uid: Option<u32>,
    #[serde(default)]
    pub euid: Option<u32>,
    #[serde(default)]
    pub suid: Option<u32>,
    #[serde(default)]
    pub gid: Option<u32>,
    #[serde(default)]
    pub egid: Option<u32>,
    #[serde(default)]
    pub cap_effective: Option<u64>,
    #[serde(default)]
    pub cap_permitted: Option<u64>,
    #[serde(default)]
    pub cap_bounding: Option<u64>,
    #[serde(default)]
    pub loginuid: Option<u32>,
    #[serde(default)]
    pub sessionid: Option<u32>,
    #[serde(default)]
    pub task_state: Option<u32>,
    #[serde(default)]
    pub exit_state: Option<u32>,
    #[serde(default)]
    pub task_flags: Option<u32>,
    #[serde(default)]
    pub utime_ns: Option<u64>,
    #[serde(default)]
    pub stime_ns: Option<u64>,
    #[serde(default)]
    pub sum_exec_runtime_ns: Option<u64>,
    pub parent_comm: Option<String>,
    pub is_shim_exec_child: bool,
    pub delta_ticks_after_sandbox: Option<i64>,
    pub host_mounts: Vec<HostMountExposure>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KernelThreadActivityRecord {
    pub process_key: String,
    pub tid: i64,
    pub syscall_nr: Option<i64>,
    pub syscall_name: Option<String>,
    #[serde(default)]
    pub ret_ax: Option<i64>,
    #[serde(default)]
    pub arg0: Option<u64>,
    #[serde(default)]
    pub arg1: Option<u64>,
    #[serde(default)]
    pub arg2: Option<u64>,
    #[serde(default)]
    pub arg3: Option<u64>,
    #[serde(default)]
    pub arg4: Option<u64>,
    #[serde(default)]
    pub arg5: Option<u64>,
    #[serde(default)]
    pub path_arg: Option<String>,
    #[serde(default)]
    pub argv_args: Vec<String>,
    #[serde(default)]
    pub sockaddr_arg: Option<String>,
    pub wait_channel: Option<String>,
    pub fd_hint: Option<i64>,
    pub vma_path: Option<String>,
    pub vma_perms: Option<String>,
    pub is_anonymous_exec: bool,
    pub target_fd: Option<i64>,
    pub target_file_address: Option<String>,
    pub target_path: Option<String>,
    pub kernel_frames: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KernelSyscallBufferRecord {
    pub process_key: String,
    pub tid: i64,
    pub syscall_nr: i64,
    pub direction: String,
    pub fd: Option<i64>,
    #[serde(default)]
    pub buffer_va: Option<u64>,
    pub requested_bytes: i64,
    pub preview_text: String,
    pub data_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_hex: Option<String>,
    #[serde(skip)]
    pub raw_bytes: Vec<u8>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KernelFdRecord {
    pub process_key: String,
    pub host_pid: i64,
    pub fd: i64,
    pub file_address: String,
    pub kind: String,
    pub path: String,
    pub inode_address: Option<String>,
    pub inode_number: Option<String>,
    pub sk_address: Option<String>,
    pub filesystem_magic: Option<u64>,
    pub unlinked: Option<i64>,
    pub superblock_address: Option<String>,
    pub mapping_address: Option<String>,
    #[serde(default)]
    pub f_pos: Option<u64>,
    #[serde(default)]
    pub f_flags: Option<u32>,
    #[serde(default)]
    pub f_mode: Option<u32>,
    #[serde(default)]
    pub f_cred_uid: Option<u32>,
    #[serde(default)]
    pub close_on_exec: Option<bool>,
    #[serde(default)]
    pub pipe_inode_addr: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KernelThreadRecord {
    pub process_key: String,
    pub tid: i64,
    pub task_address: String,
    pub comm: String,
    pub rip: Option<String>,
    pub rsp: Option<String>,
    pub rbp: Option<String>,
    #[serde(default)]
    pub ax: Option<u64>,
    #[serde(default)]
    pub orig_ax: Option<i64>,
    #[serde(default)]
    pub di: Option<u64>,
    #[serde(default)]
    pub si: Option<u64>,
    #[serde(default)]
    pub dx: Option<u64>,
    #[serde(default)]
    pub r10: Option<u64>,
    #[serde(default)]
    pub r8: Option<u64>,
    #[serde(default)]
    pub r9: Option<u64>,
}

pub struct ProcessScanResult {
    pub processes: Vec<ProcessRecord>,
    pub fds: Vec<KernelFdRecord>,
    pub(crate) workload_socket_fds: Vec<KernelFdRecord>,
    pub threads: Vec<KernelThreadRecord>,
    pub thread_activities: Vec<KernelThreadActivityRecord>,
    pub syscall_buffers: Vec<KernelSyscallBufferRecord>,
    pub pipes: Vec<KernelPipeRecord>,
    pub vmas: Vec<KernelVmaEntry>,
    pub code_anomalies: Vec<KernelCodeAnomalyRecord>,
    pub coverage: Vec<CoverageRecord>,
    pub live_task_addrs: HashSet<u64>,
    pub live_nsproxy_addrs: HashSet<u64>,
}

pub fn scan_processes(
    kernel: &LinuxKernel,
    target_pids: &HashSet<i64>,
) -> Result<ProcessScanResult> {
    let init_va = kernel.init_task_va()?;
    let tasks_off = kernel.field_off("task_struct", "tasks")?;
    let pid_off = kernel.field_off("task_struct", "pid")?;
    let tgid_off = kernel.field_off("task_struct", "tgid")?;
    let comm_off = kernel.field_off("task_struct", "comm")?;
    let real_parent_off = kernel.field_off("task_struct", "real_parent").ok();
    let parent_off = kernel.field_off("task_struct", "parent").ok();
    let cred_off = kernel.field_off("task_struct", "cred").ok();
    let real_cred_off = kernel.field_off("task_struct", "real_cred").ok();
    let loginuid_off = kernel.field_off("task_struct", "loginuid").ok();
    let sessionid_off = kernel.field_off("task_struct", "sessionid").ok();
    let task_state_off = kernel
        .field_off("task_struct", "__state")
        .or_else(|_| kernel.field_off("task_struct", "state"))
        .ok();
    let exit_state_off = kernel.field_off("task_struct", "exit_state").ok();
    let task_flags_off = kernel.field_off("task_struct", "flags").ok();
    let utime_off = kernel.field_off("task_struct", "utime").ok();
    let stime_off = kernel.field_off("task_struct", "stime").ok();
    let se_exec_off = kernel
        .isf
        .nested_offset("task_struct", "se.sum_exec_runtime");
    let thread_pid_off = kernel.field_off("task_struct", "thread_pid").ok();
    let pid_level_off = kernel.isf.field_offset("pid", "level");
    let pid_numbers_off = kernel.isf.field_offset("pid", "numbers");
    let upid_size = kernel.isf.type_size("upid").unwrap_or(16);
    let upid_nr_off = kernel.isf.field_offset("upid", "nr").unwrap_or(0);
    let upid_ns_off = kernel.isf.field_offset("upid", "ns").unwrap_or(8);
    let pidns_inum_off = kernel.isf.nested_offset("pid_namespace", "ns.inum");

    let cred_uid_off = kernel.isf.field_offset("cred", "uid");
    let cred_euid_off = kernel.isf.field_offset("cred", "euid");
    let cred_suid_off = kernel.isf.field_offset("cred", "suid");
    let cred_gid_off = kernel.isf.field_offset("cred", "gid");
    let cred_egid_off = kernel.isf.field_offset("cred", "egid");
    let cred_cap_eff_off = kernel.isf.field_offset("cred", "cap_effective");
    let cred_cap_perm_off = kernel.isf.field_offset("cred", "cap_permitted");
    let cred_cap_bset_off = kernel.isf.field_offset("cred", "cap_bset");
    let cred_userns_off = kernel.isf.field_offset("cred", "user_ns");
    let userns_inum_off = kernel.isf.nested_offset("user_namespace", "ns.inum");

    let start_boot_off = kernel
        .field_off("task_struct", "start_boottime")
        .or_else(|_| kernel.field_off("task_struct", "real_start_time"))
        .ok();
    let mm_off = kernel.field_off("task_struct", "mm").ok();
    let files_off = kernel.field_off("task_struct", "files").ok();
    let cgroups_off = kernel.field_off("task_struct", "cgroups").ok();
    let nsproxy_off = kernel.field_off("task_struct", "nsproxy").ok();
    let signal_off = kernel.field_off("task_struct", "signal").ok();
    let sig_thread_head_off = kernel.isf.field_offset("signal_struct", "thread_head");
    let thread_group_off = kernel
        .field_off("task_struct", "thread_node")
        .or_else(|_| kernel.field_off("task_struct", "thread_group"))
        .ok();
    let stack_off = kernel.field_off("task_struct", "stack").ok();

    let uts_off = kernel.isf.field_offset("nsproxy", "uts_ns");
    let uts_nodename_off = kernel.isf.nested_offset("uts_namespace", "name.nodename");
    let uts_inum_off = kernel.isf.nested_offset("uts_namespace", "ns.inum");
    let ns_ipc_off = kernel.isf.field_offset("nsproxy", "ipc_ns");
    let ipc_inum_off = kernel.isf.nested_offset("ipc_namespace", "ns.inum");
    let ns_cgroup_off = kernel.isf.field_offset("nsproxy", "cgroup_ns");
    let cgroup_inum_off = kernel.isf.nested_offset("cgroup_namespace", "ns.inum");
    let ns_net_off = kernel.isf.field_offset("nsproxy", "net_ns");
    let ns_mnt_off = kernel.isf.field_offset("nsproxy", "mnt_ns");
    let net_inum_off = kernel.isf.nested_offset("net", "ns.inum");
    let mnt_inum_off = kernel.isf.nested_offset("mnt_namespace", "ns.inum");

    let mm_pgd_off = kernel.isf.field_offset("mm_struct", "pgd");
    let mm_arg_start_off = kernel.isf.field_offset("mm_struct", "arg_start");
    let mm_arg_end_off = kernel.isf.field_offset("mm_struct", "arg_end");
    let mm_env_start_off = kernel.isf.field_offset("mm_struct", "env_start");
    let mm_env_end_off = kernel.isf.field_offset("mm_struct", "env_end");
    let mm_exe_file_off = kernel.isf.field_offset("mm_struct", "exe_file");
    let f_path_off = kernel.isf.field_offset("file", "f_path");
    let f_path_dentry_off = kernel.isf.nested_offset("file", "f_path.dentry");
    let f_path_mnt_off = kernel.isf.nested_offset("file", "f_path.mnt");
    let f_inode_off = kernel.isf.field_offset("file", "f_inode");
    let i_nlink_off = kernel.isf.field_offset("inode", "i_nlink");

    let syscall_table = build_syscall_table(kernel);

    const MAX_TOTAL_LIVE_THREADS: usize = 16_384;

    let mut processes = Vec::new();
    let mut task_addresses = Vec::new();
    let workload_socket_fds = Vec::new();
    let mut threads = Vec::new();
    let mut thread_activities = Vec::new();
    let mut syscall_buffers = Vec::new();
    let mut all_vmas = Vec::new();
    let mut code_anomalies = Vec::new();
    let mut coverage = Vec::new();
    let mut live_task_addrs = HashSet::new();
    let mut live_nsproxy_addrs = HashSet::new();
    let mut pod_mount_cache: HashMap<i64, Vec<HostMountExposure>> = HashMap::new();
    let mut skipped_thread_procs = 0i64;

    let mut seen = HashSet::new();
    let mut cur = init_va;
    let max_tasks = 16384usize;

    for _ in 0..max_tasks {
        if !seen.insert(cur) {
            break;
        }
        live_task_addrs.insert(cur);

        let pid = kernel.layer.read_i32(cur + pid_off).unwrap_or(-1) as i64;
        let tgid = kernel.layer.read_i32(cur + tgid_off).unwrap_or(-1) as i64;
        let comm = kernel
            .layer
            .read_cstring(cur + comm_off, 16)
            .unwrap_or_default();

        let ns_va = nsproxy_off
            .and_then(|o| kernel.layer.read_u64(cur + o).ok())
            .filter(|&v| is_kvaddr(v));
        if let Some(nv) = ns_va {
            live_nsproxy_addrs.insert(nv);
        }

        if pid > 0 && pid == tgid {
            collect_live_thread_addrs(
                kernel,
                cur,
                signal_off,
                sig_thread_head_off,
                thread_group_off,
                &mut live_task_addrs,
            );
            let real_parent_va = real_parent_off
                .and_then(|o| kernel.layer.read_u64(cur + o).ok())
                .filter(|&p| is_kvaddr(p));
            let ppid = real_parent_va
                .and_then(|p| kernel.layer.read_i32(p + tgid_off).ok())
                .unwrap_or(0) as i64;
            let parent_va = parent_off
                .and_then(|o| kernel.layer.read_u64(cur + o).ok())
                .filter(|&p| is_kvaddr(p));
            let tracer_pid = match (parent_va, real_parent_va) {
                (Some(pv), Some(rpv)) if pv != rpv => kernel
                    .layer
                    .read_i32(pv + tgid_off)
                    .ok()
                    .filter(|&p| p > 0)
                    .map(|p| p as i64),
                _ => None,
            };

            let cred_va = cred_off
                .and_then(|o| kernel.layer.read_u64(cur + o).ok())
                .filter(|&p| is_kvaddr(p));
            let real_cred_va = real_cred_off
                .and_then(|o| kernel.layer.read_u64(cur + o).ok())
                .filter(|&p| is_kvaddr(p));
            let cred_differs = matches!((cred_va, real_cred_va), (Some(c), Some(rc)) if c != rc);
            let uid = cred_va
                .zip(cred_uid_off)
                .and_then(|(cv, o)| kernel.layer.read_u32(cv + o).ok());
            let euid = cred_va
                .zip(cred_euid_off)
                .and_then(|(cv, o)| kernel.layer.read_u32(cv + o).ok());
            let suid = cred_va
                .zip(cred_suid_off)
                .and_then(|(cv, o)| kernel.layer.read_u32(cv + o).ok());
            let gid = cred_va
                .zip(cred_gid_off)
                .and_then(|(cv, o)| kernel.layer.read_u32(cv + o).ok());
            let egid = cred_va
                .zip(cred_egid_off)
                .and_then(|(cv, o)| kernel.layer.read_u32(cv + o).ok());
            let cap_effective = cred_va
                .zip(cred_cap_eff_off)
                .and_then(|(cv, o)| kernel.layer.read_u64(cv + o).ok());
            let cap_permitted = cred_va
                .zip(cred_cap_perm_off)
                .and_then(|(cv, o)| kernel.layer.read_u64(cv + o).ok());
            let cap_bounding = cred_va
                .zip(cred_cap_bset_off)
                .and_then(|(cv, o)| kernel.layer.read_u64(cv + o).ok());
            let userns_inum = cred_va
                .zip(cred_userns_off)
                .and_then(|(cv, o)| kernel.layer.read_u64(cv + o).ok())
                .filter(|&u| is_kvaddr(u))
                .and_then(|u| userns_inum_off.and_then(|io| kernel.layer.read_u32(u + io).ok()))
                .map(|v| v as i64);

            let loginuid = loginuid_off
                .and_then(|o| kernel.layer.read_u32(cur + o).ok())
                .filter(|&v| v != u32::MAX);
            let sessionid = sessionid_off
                .and_then(|o| kernel.layer.read_u32(cur + o).ok())
                .filter(|&v| v != u32::MAX);
            let task_state = task_state_off.and_then(|o| kernel.layer.read_u32(cur + o).ok());
            let exit_state = exit_state_off.and_then(|o| kernel.layer.read_u32(cur + o).ok());
            let task_flags = task_flags_off.and_then(|o| kernel.layer.read_u32(cur + o).ok());
            let utime_ns = utime_off.and_then(|o| kernel.layer.read_u64(cur + o).ok());
            let stime_ns = stime_off.and_then(|o| kernel.layer.read_u64(cur + o).ok());
            let sum_exec_runtime_ns = se_exec_off.and_then(|o| kernel.layer.read_u64(cur + o).ok());

            let (ns_pid, pidns_inum) = thread_pid_off
                .and_then(|o| kernel.layer.read_u64(cur + o).ok())
                .filter(|&pva| is_kvaddr(pva))
                .and_then(|pva| {
                    let level = pid_level_off.and_then(|o| kernel.layer.read_u32(pva + o).ok())?;
                    let nums = pid_numbers_off?;
                    if level > 8 {
                        return None;
                    }
                    let upid_va = pva + nums + (level as u64) * upid_size;
                    let nr = kernel
                        .layer
                        .read_i32(upid_va + upid_nr_off)
                        .ok()
                        .map(|v| v as i64);
                    let ns_inum = kernel
                        .layer
                        .read_u64(upid_va + upid_ns_off)
                        .ok()
                        .filter(|&n| is_kvaddr(n))
                        .and_then(|n| {
                            pidns_inum_off.and_then(|io| kernel.layer.read_u32(n + io).ok())
                        })
                        .map(|v| v as i64);
                    Some((nr, ns_inum))
                })
                .unwrap_or((None, None));

            let starttime_ns = start_boot_off
                .and_then(|o| kernel.layer.read_u64(cur + o).ok())
                .unwrap_or(0);
            let starttime_ticks = (starttime_ns / 10_000_000) as i64;

            let mm_address = mm_off
                .and_then(|o| kernel.layer.read_u64(cur + o).ok())
                .unwrap_or(0);

            let cgroup_path = cgroups_off
                .and_then(|o| kernel.layer.read_u64(cur + o).ok())
                .filter(|&p| is_kvaddr(p))
                .and_then(|css_set| read_cgroup_path(kernel, css_set));

            let pod_uid = cgroup_path.as_deref().and_then(extract_pod_uid_from_cgroup);
            let container_id = cgroup_path
                .as_deref()
                .and_then(extract_container_id_from_cgroup);

            let uts_ns_va = ns_va
                .and_then(|nv| uts_off.and_then(|o| kernel.layer.read_u64(nv + o).ok()))
                .filter(|&uv| is_kvaddr(uv));
            let uts_nodename = uts_ns_va
                .and_then(|uv| {
                    uts_nodename_off.and_then(|o| kernel.layer.read_cstring(uv + o, 65).ok())
                })
                .filter(|s| !s.is_empty());
            let utsns_inum = uts_ns_va
                .and_then(|uv| uts_inum_off.and_then(|o| kernel.layer.read_u32(uv + o).ok()))
                .map(|v| v as i64);
            let ipcns_inum = ns_va
                .and_then(|nv| ns_ipc_off.and_then(|o| kernel.layer.read_u64(nv + o).ok()))
                .filter(|&v| is_kvaddr(v))
                .and_then(|v| ipc_inum_off.and_then(|o| kernel.layer.read_u32(v + o).ok()))
                .map(|v| v as i64);
            let cgroupns_inum = ns_va
                .and_then(|nv| ns_cgroup_off.and_then(|o| kernel.layer.read_u64(nv + o).ok()))
                .filter(|&v| is_kvaddr(v))
                .and_then(|v| cgroup_inum_off.and_then(|o| kernel.layer.read_u32(v + o).ok()))
                .map(|v| v as i64);
            let netns_inum = ns_va
                .and_then(|nv| ns_net_off.and_then(|o| kernel.layer.read_u64(nv + o).ok()))
                .filter(|&v| is_kvaddr(v))
                .and_then(|v| net_inum_off.and_then(|o| kernel.layer.read_u32(v + o).ok()))
                .map(|v| v as i64);
            let mnt_ns_va = ns_va
                .and_then(|nv| ns_mnt_off.and_then(|o| kernel.layer.read_u64(nv + o).ok()))
                .filter(|&v| is_kvaddr(v));
            let mntns_inum = mnt_ns_va
                .and_then(|v| mnt_inum_off.and_then(|o| kernel.layer.read_u32(v + o).ok()))
                .map(|v| v as i64);

            let mut mm_pgd_phys = None;
            let mut exe_path = None;
            let mut exe_inode_addr = None;
            let mut exe_unlinked = false;
            let mut argv = Vec::new();
            let mut environ = Vec::new();

            if is_kvaddr(mm_address) {
                if let Some(exe_off) = mm_exe_file_off {
                    if let Ok(exe_file_va) = kernel.layer.read_u64(mm_address + exe_off) {
                        if is_kvaddr(exe_file_va) {
                            let (dentry_va, mnt_va) = resolve_file_dentry_and_mnt(
                                kernel,
                                exe_file_va,
                                f_path_off,
                                f_path_dentry_off,
                                f_path_mnt_off,
                            );
                            if let Some(dv) = dentry_va {
                                let p = resolve_dentry_path(kernel, dv, mnt_va);
                                if !p.is_empty() {
                                    exe_path = Some(p);
                                }
                            }
                            if let Some(ino_va) = f_inode_off
                                .and_then(|o| kernel.layer.read_u64(exe_file_va + o).ok())
                                .filter(|&v| is_kvaddr(v))
                            {
                                exe_inode_addr = Some(format!("{ino_va:#x}"));
                                if let Some(nl) =
                                    i_nlink_off.and_then(|o| kernel.layer.read_u32(ino_va + o).ok())
                                {
                                    if nl == 0 {
                                        exe_unlinked = true;
                                    }
                                }
                            }
                            if let Some(ref ep) = exe_path {
                                if is_memfd_path(ep) || ep.ends_with(" (deleted)") {
                                    exe_unlinked = true;
                                }
                            }
                        }
                    }
                }
                if let Some(pgd_off) = mm_pgd_off {
                    if let Ok(pgd_va) = kernel.layer.read_u64(mm_address + pgd_off) {
                        if is_kvaddr(pgd_va) {
                            if let Ok(phys) = kernel.layer.translate(pgd_va) {
                                mm_pgd_phys = Some(phys);
                                let pt = PageTable::new(Arc::clone(&kernel.case), phys);
                                if let (Some(as_off), Some(ae_off)) =
                                    (mm_arg_start_off, mm_arg_end_off)
                                {
                                    let a0 =
                                        kernel.layer.read_u64(mm_address + as_off).unwrap_or(0);
                                    let a1 =
                                        kernel.layer.read_u64(mm_address + ae_off).unwrap_or(0);
                                    argv = read_nul_strings(&pt, a0, a1, 32768);
                                }
                                if let (Some(es_off), Some(ee_off)) =
                                    (mm_env_start_off, mm_env_end_off)
                                {
                                    let e0 =
                                        kernel.layer.read_u64(mm_address + es_off).unwrap_or(0);
                                    let e1 =
                                        kernel.layer.read_u64(mm_address + ee_off).unwrap_or(0);
                                    environ = read_nul_strings(&pt, e0, e1, 65536);
                                }
                            }
                        }
                    }
                }
            }

            let process_key = format!("{pid}:{starttime_ticks}");
            let spoofed_comm = is_comm_spoofed(&comm, exe_path.as_deref(), &argv, mm_address);
            let host_mounts = if pod_uid.is_some() && comm != "pause" {
                if let (Some(inum), Some(mns_va)) = (mntns_inum, mnt_ns_va) {
                    pod_mount_cache
                        .entry(inum)
                        .or_insert_with(|| inspect_pod_mount_namespace(kernel, mns_va))
                        .clone()
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            };

            task_addresses.push(cur);
            processes.push(ProcessRecord {
                process_key,
                task_address: format!("{cur:#x}"),
                host_pid: pid,
                host_tgid: tgid,
                ppid,
                ns_pid,
                tracer_pid,
                comm,
                starttime_ticks,
                cgroup_path,
                pod_uid,
                container_id,
                mm_address,
                mm_pgd_phys,
                exe_path,
                exe_inode_addr,
                exe_unlinked,
                exec_layer: None,
                exec_backing_path: None,
                exec_backing_fs_type: None,
                exec_backing_magic: None,
                spoofed_comm,
                argv,
                environ,
                uts_nodename,
                netns_inum,
                mntns_inum,
                userns_inum,
                pidns_inum,
                ipcns_inum,
                utsns_inum,
                cgroupns_inum,
                cred_address: cred_va.map(|v| format!("{v:#x}")),
                real_cred_address: real_cred_va.map(|v| format!("{v:#x}")),
                cred_differs,
                uid,
                euid,
                suid,
                gid,
                egid,
                cap_effective,
                cap_permitted,
                cap_bounding,
                loginuid,
                sessionid,
                task_state,
                exit_state,
                task_flags,
                utime_ns,
                stime_ns,
                sum_exec_runtime_ns,
                parent_comm: None,
                is_shim_exec_child: false,
                delta_ticks_after_sandbox: None,
                host_mounts,
            });
        }

        let next_list = match kernel.layer.read_u64(cur + tasks_off) {
            Ok(v) if is_kvaddr(v) => v,
            _ => break,
        };
        let next_task = next_list.wrapping_sub(tasks_off);
        if next_task == init_va || !is_kvaddr(next_task) {
            break;
        }
        cur = next_task;
    }

    let (by_process, fd_coverage) =
        collect_live_fds(kernel, &processes, &task_addresses, target_pids, files_off);
    let mut fds = Vec::with_capacity(fd_coverage.observed_count as usize);
    coverage.push(fd_coverage);
    // Thread budgets, host mounts and downstream consumers retain task-list order.
    for ((p, cur), proc_fds) in processes.iter_mut().zip(task_addresses).zip(by_process) {
        let start = fds.len();
        fds.extend(proc_fds);
        let proc_fds = &fds[start..];
        let pid = p.host_pid;
        let is_target = target_pids.is_empty() || target_pids.contains(&pid);
        let is_userspace = is_kvaddr(p.mm_address);
        if !is_target && !is_userspace {
            continue;
        }
        let proc_vmas = if is_target && is_userspace {
            walk_mm_vmas(kernel, &p.process_key, pid, p.mm_address)
        } else {
            Vec::new()
        };
        if p.pod_uid.is_some() && is_userspace {
            let exe_file =
                mm_exe_file_off.and_then(|o| kernel.layer.read_u64(p.mm_address + o).ok());
            let backing = resolve_process_exec_backing(
                kernel,
                p.mm_address,
                p.exe_path.as_deref(),
                exe_file,
                &proc_vmas,
            );
            p.exec_backing_path = backing.backing_path;
            p.exec_backing_fs_type = backing.backing_fs_type;
            p.exec_backing_magic = backing.s_magic;
            p.exe_unlinked |= backing.unlinked;
        }
        if is_target && is_userspace {
            let mut anomalies = inspect_exec_vmas(
                kernel,
                &p.process_key,
                pid,
                &p.comm,
                p.mm_pgd_phys,
                &proc_vmas,
            );
            if p.exe_unlinked
                && !anomalies
                    .iter()
                    .any(|a| a.anomaly_kind == "UNLINKED_EXEC_ACTIVE")
            {
                anomalies.push(KernelCodeAnomalyRecord {
                    process_key: p.process_key.clone(),
                    host_pid: pid,
                    comm: p.comm.clone(),
                    anomaly_kind: "UNLINKED_EXEC_ACTIVE".to_string(),
                    vm_start: 0,
                    vm_end: 0,
                    perms: "r-xp".to_string(),
                    path: p.exe_path.clone().unwrap_or_default(),
                    page_va: None,
                    page_sha256: None,
                    preview_hex: None,
                    note: "Process mm_exe_file refers to an unlinked/memfd inode".to_string(),
                });
            }
            code_anomalies.extend(anomalies);
        }

        if threads.len() < MAX_TOTAL_LIVE_THREADS {
            if let Some(tg_off) = thread_group_off {
                let sig_head = signal_off.zip(sig_thread_head_off).and_then(|(so, tho)| {
                    kernel
                        .layer
                        .read_u64(cur + so)
                        .ok()
                        .filter(|&sv| is_kvaddr(sv))
                        .map(|sv| sv + tho)
                });
                let thread_cap = if is_target { 512 } else { 64 };
                collect_process_threads(
                    kernel,
                    &syscall_table,
                    &p.process_key,
                    cur,
                    pid,
                    &p.comm,
                    sig_head,
                    tg_off,
                    pid_off,
                    tgid_off,
                    comm_off,
                    stack_off,
                    p.mm_pgd_phys,
                    proc_fds,
                    &proc_vmas,
                    thread_cap.min(MAX_TOTAL_LIVE_THREADS.saturating_sub(threads.len())),
                    &mut threads,
                    &mut thread_activities,
                    &mut syscall_buffers,
                );
            }
        } else {
            skipped_thread_procs += 1;
        }

        if p.pod_uid.is_some() {
            for fd_rec in proc_fds {
                if crate::cri_wire::is_cri_socket_path(Some(&fd_rec.path))
                    && !p.host_mounts.iter().any(|hm| hm.mountpoint == fd_rec.path)
                {
                    p.host_mounts.push(HostMountExposure {
                        mountpoint: fd_rec.path.clone(),
                        source_path: fd_rec.path.clone(),
                        devname: None,
                        exposure_kind: "runtime_socket".to_string(),
                    });
                }
            }
        }
        all_vmas.extend(proc_vmas);
    }

    // Collect pipe metadata & full ring buffers across ALL observed live processes.
    let pipes = collect_all_pipe_buffers(kernel, &fds, &mut syscall_buffers, &mut coverage);
    coverage.push(CoverageRecord::budget(
        "kernel_threads",
        "live_processes",
        threads.len(),
        skipped_thread_procs,
        MAX_TOTAL_LIVE_THREADS,
        "Observed threads; omitted processes",
    ));

    finalize_process_lineage(&mut processes);

    Ok(ProcessScanResult {
        processes,
        fds,
        workload_socket_fds,
        threads,
        thread_activities,
        syscall_buffers,
        pipes,
        vmas: all_vmas,
        code_anomalies,
        coverage,
        live_task_addrs,
        live_nsproxy_addrs,
    })
}

pub fn is_journal_executable(path: Option<&str>) -> bool {
    matches!(
        path,
        Some("/usr/lib/systemd/systemd-journald" | "/lib/systemd/systemd-journald")
    )
}

fn strip_syscall_symbol_prefix(sym: &str) -> Option<String> {
    let trimmed = sym
        .strip_prefix("__x64_sys_")
        .or_else(|| sym.strip_prefix("__ia32_sys_"))
        .or_else(|| sym.strip_prefix("__arm64_sys_"))
        .or_else(|| sym.strip_prefix("sys_"))?;
    if trimmed.is_empty() || trimmed == "ni_syscall" {
        return None;
    }
    Some(trimmed.to_string())
}

fn build_syscall_table(kernel: &LinuxKernel) -> HashMap<i64, String> {
    let mut table = HashMap::new();
    let Some(sct_va) = kernel.symbol_va("sys_call_table") else {
        return table;
    };
    let Ok(raw) = kernel.layer.read(sct_va, 512 * 8) else {
        return table;
    };
    let sorted = &kernel.isf.sorted_symbols;
    for (nr, chunk) in raw.chunks_exact(8).enumerate() {
        let ptr = u64::from_le_bytes(chunk.try_into().unwrap());
        if !is_kvaddr(ptr) {
            continue;
        }
        let unreloc = ptr.wrapping_sub(kernel.relocation);
        let idx = sorted.partition_point(|(addr, _)| *addr < unreloc);
        if let Some((addr, name)) = sorted.get(idx) {
            if *addr == unreloc {
                if let Some(sc) = strip_syscall_symbol_prefix(name) {
                    table.insert(nr as i64, sc);
                }
            }
        }
    }
    table
}

fn read_nul_strings(pt: &PageTable, start: u64, end: u64, cap: usize) -> Vec<String> {
    if start == 0 || end <= start {
        return Vec::new();
    }
    let len = (end - start).min(cap as u64) as usize;
    let Ok(bytes) = pt.read(start, len) else {
        return Vec::new();
    };
    bytes
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}

fn syscall_name_x64(nr: i64) -> Option<&'static str> {
    Some(match nr {
        0 => "read",
        1 => "write",
        2 => "open",
        3 => "close",
        7 => "poll",
        16 => "ioctl",
        17 => "pread64",
        18 => "pwrite64",
        19 => "readv",
        20 => "writev",
        23 => "select",
        35 => "nanosleep",
        42 => "connect",
        43 => "accept",
        44 => "sendto",
        45 => "recvfrom",
        46 => "sendmsg",
        47 => "recvmsg",
        59 => "execve",
        61 => "wait4",
        202 => "futex",
        230 => "clock_nanosleep",
        232 => "epoll_wait",
        257 => "openat",
        281 => "epoll_pwait",
        288 => "accept4",
        _ => return None,
    })
}

pub fn read_cgroup_path(kernel: &LinuxKernel, css_set_va: u64) -> Option<String> {
    let kn_off = kernel.isf.field_offset("cgroup", "kn")?;
    let v2_path = kernel
        .isf
        .field_offset("css_set", "dfl_cgrp")
        .and_then(|off| kernel.layer.read_u64(css_set_va + off).ok())
        .filter(|&v| is_kvaddr(v))
        .and_then(|cgrp_va| kernel.layer.read_u64(cgrp_va + kn_off).ok())
        .filter(|&v| is_kvaddr(v))
        .and_then(|kn_va| read_kernfs_path(kernel, kn_va));

    if let Some(ref p) = v2_path {
        if extract_pod_uid_from_cgroup(p).is_some() || extract_container_id_from_cgroup(p).is_some()
        {
            return v2_path;
        }
    }

    // Fallback to cgroup v1 subsystem controllers (`css_set.subsys[]->cgroup->kn`)
    if let (Some(subsys_off), Some(css_cgrp_off)) = (
        kernel.isf.field_offset("css_set", "subsys"),
        kernel.isf.field_offset("cgroup_subsys_state", "cgroup"),
    ) {
        let mut best = v2_path.clone();
        for idx in 0..12u64 {
            let Ok(css_va) = kernel.layer.read_u64(css_set_va + subsys_off + idx * 8) else {
                continue;
            };
            if !is_kvaddr(css_va) {
                continue;
            }
            let Ok(cgrp_va) = kernel.layer.read_u64(css_va + css_cgrp_off) else {
                continue;
            };
            if !is_kvaddr(cgrp_va) {
                continue;
            }
            let Ok(kn_va) = kernel.layer.read_u64(cgrp_va + kn_off) else {
                continue;
            };
            if !is_kvaddr(kn_va) {
                continue;
            }
            if let Some(p) = read_kernfs_path(kernel, kn_va) {
                if extract_pod_uid_from_cgroup(&p).is_some()
                    || extract_container_id_from_cgroup(&p).is_some()
                {
                    return Some(p);
                }
                if best.as_ref().is_none_or(|b| p.len() > b.len()) {
                    best = Some(p);
                }
            }
        }
        return best;
    }

    v2_path
}

pub fn read_kernfs_path(kernel: &LinuxKernel, mut kn_va: u64) -> Option<String> {
    let name_off = kernel.isf.field_offset("kernfs_node", "name")?;
    let parent_off = kernel
        .isf
        .field_offset("kernfs_node", "parent")
        .or_else(|| kernel.isf.field_offset("kernfs_node", "__parent"))?;
    let mut parts = Vec::new();
    let mut seen = HashSet::new();
    for _ in 0..32 {
        if !is_kvaddr(kn_va) || !seen.insert(kn_va) {
            break;
        }
        let name_ptr = kernel.layer.read_u64(kn_va + name_off).unwrap_or(0);
        if is_kvaddr(name_ptr) {
            if let Ok(name) = kernel.layer.read_cstring(name_ptr, 256) {
                if !name.is_empty() && name != "/" {
                    parts.push(name);
                }
            }
        }
        let parent = kernel.layer.read_u64(kn_va + parent_off).unwrap_or(0) & !3u64;
        if !is_kvaddr(parent) || parent == kn_va {
            break;
        }
        kn_va = parent;
    }
    if parts.is_empty() {
        return Some("/".to_string());
    }
    parts.reverse();
    Some(format!("/{}", parts.join("/")))
}

fn resolve_file_dentry_and_mnt(
    kernel: &LinuxKernel,
    file_va: u64,
    f_path_off: Option<u64>,
    f_path_dentry_off: Option<u64>,
    f_path_mnt_off: Option<u64>,
) -> (Option<u64>, Option<u64>) {
    let base = crate::file_path::mapped_path_address(kernel, file_va)
        .map(|(pa, _)| pa)
        .ok();
    let (dentry_off, mnt_off) = match (base, f_path_off, f_path_dentry_off, f_path_mnt_off) {
        (Some(path_va), Some(po), Some(doff), Some(moff)) if doff >= po && moff >= po => {
            return (
                kernel
                    .layer
                    .read_u64(path_va + (doff - po))
                    .ok()
                    .filter(|&v| is_kvaddr(v)),
                kernel
                    .layer
                    .read_u64(path_va + (moff - po))
                    .ok()
                    .filter(|&v| is_kvaddr(v)),
            );
        }
        _ => (f_path_dentry_off, f_path_mnt_off),
    };
    (
        dentry_off
            .and_then(|o| kernel.layer.read_u64(file_va + o).ok())
            .filter(|&v| is_kvaddr(v)),
        mnt_off
            .and_then(|o| kernel.layer.read_u64(file_va + o).ok())
            .filter(|&v| is_kvaddr(v)),
    )
}

fn collect_live_thread_addrs(
    kernel: &LinuxKernel,
    leader_va: u64,
    signal_off: Option<u64>,
    sig_thread_head_off: Option<u64>,
    thread_group_off: Option<u64>,
    live_task_addrs: &mut HashSet<u64>,
) {
    let (Some(so), Some(tho), Some(tg_off)) = (signal_off, sig_thread_head_off, thread_group_off)
    else {
        return;
    };
    let Ok(sig_va) = kernel.layer.read_u64(leader_va + so) else {
        return;
    };
    if !is_kvaddr(sig_va) {
        return;
    }
    let sig_head = sig_va + tho;
    let mut cur = leader_va;
    for _ in 0..1024 {
        let Ok(next_tg) = kernel.layer.read_u64(cur + tg_off) else {
            break;
        };
        if !is_kvaddr(next_tg) || next_tg == sig_head {
            break;
        }
        let next_task = next_tg.wrapping_sub(tg_off);
        if !is_kvaddr(next_task) || !live_task_addrs.insert(next_task) {
            break;
        }
        cur = next_task;
    }
}

// The budgets count installed files. The independent slot bound also limits
// fallback work when a damaged table advertises an implausible capacity.
pub(crate) const MAX_TOTAL_LIVE_FDS: usize = 65_536;
pub(crate) const PROCESS_FD_LIMIT: usize = 4096;
const OTHER_FD_LIMIT: usize = 512;
const FD_SLOT_LIMIT: usize = 1 << 20;

fn collect_live_fds(
    kernel: &LinuxKernel,
    processes: &[ProcessRecord],
    tasks: &[u64],
    targets: &HashSet<i64>,
    files_off: Option<u64>,
) -> (Vec<Vec<KernelFdRecord>>, CoverageRecord) {
    let mut by_process = vec![Vec::new(); processes.len()];
    let mut coverage = LiveFdCoverage::default();
    let mut observed = 0;
    let mut order: Vec<_> = processes
        .iter()
        .enumerate()
        .map(|(i, p)| (fd_priority(p, targets), i))
        .collect();
    order.sort_unstable();
    for (priority, i) in order {
        let p = &processes[i];
        let per_process = if priority <= 1 {
            PROCESS_FD_LIMIT
        } else {
            OTHER_FD_LIMIT
        };
        let files = files_off
            .and_then(|off| tasks[i].checked_add(off))
            .and_then(|addr| kernel.layer.read_u64(addr).ok());
        let omissions = match files {
            Some(0) => continue, // A task can legitimately have no files_struct.
            Some(addr) if is_kvaddr(addr) => collect_process_fds(
                kernel,
                &p.process_key,
                p.host_pid,
                addr,
                FdBudget {
                    per_process,
                    remaining: MAX_TOTAL_LIVE_FDS - observed,
                },
                &mut by_process[i],
            ),
            _ => FdOmissions::unknown_table("task_struct.files"),
        };
        observed += by_process[i].len();
        coverage.record(p.host_pid, per_process, &omissions);
    }
    (by_process, coverage.finish(observed))
}

fn fd_priority(p: &ProcessRecord, targets: &HashSet<i64>) -> u8 {
    if targets.is_empty() || targets.contains(&p.host_pid) {
        0
    } else if is_journal_executable(p.exe_path.as_deref()) {
        1
    } else if is_kvaddr(p.mm_address) {
        2
    } else {
        3
    }
}

#[derive(Clone, Copy)]
pub(crate) struct FdBudget {
    pub per_process: usize,
    pub remaining: usize,
}

#[derive(Default)]
pub(crate) struct FdOmissions {
    process_cap: usize,
    global_cap: usize,
    slot_cap: usize,
    budget_uninspected: Option<std::ops::Range<usize>>,
    unreadable: usize,
    without_bitmap: usize,
    unreadable_ranges: Vec<std::ops::Range<usize>>,
    conflicts: usize,
    conflict_ranges: Vec<std::ops::Range<usize>>,
    table: Option<&'static str>,
}

impl FdOmissions {
    fn unknown_table(field: &'static str) -> Self {
        Self {
            table: Some(field),
            ..Self::default()
        }
    }

    fn unreadable_slot(&mut self, fd: usize, missing_bitmap: bool) {
        self.unreadable += 1;
        self.without_bitmap += usize::from(missing_bitmap);
        record_fd_range(&mut self.unreadable_ranges, fd);
    }
}

fn record_fd_range(ranges: &mut Vec<std::ops::Range<usize>>, fd: usize) {
    if let Some(range) = ranges.last_mut().filter(|r| r.end == fd) {
        range.end += 1;
    } else {
        ranges.push(fd..fd + 1);
    }
}

fn format_fd_ranges(ranges: &[std::ops::Range<usize>]) -> String {
    let mut labels: Vec<_> = ranges
        .iter()
        .take(8)
        .map(|r| {
            if r.len() == 1 {
                r.start.to_string()
            } else {
                format!("{}-{}", r.start, r.end - 1)
            }
        })
        .collect();
    if ranges.len() > labels.len() {
        labels.push(format!("and {} more ranges", ranges.len() - labels.len()));
    }
    labels.join(", ")
}

#[derive(Default)]
struct LiveFdCoverage {
    omitted: i64,
    details: Vec<String>,
}

impl LiveFdCoverage {
    fn record(&mut self, pid: i64, per_process: usize, o: &FdOmissions) {
        let mut reasons = Vec::new();
        if o.process_cap > 0 {
            reasons.push(format!(
                "{} open FDs over the per-process budget of {per_process}",
                o.process_cap
            ));
        }
        if o.global_cap > 0 {
            reasons.push(format!(
                "{} open FDs over the node budget of {MAX_TOTAL_LIVE_FDS}",
                o.global_cap
            ));
        }
        if o.slot_cap > 0 {
            reasons.push(format!(
                "{} uninspected slots starting at FD {FD_SLOT_LIMIT} (safety limit)",
                o.slot_cap
            ));
        }
        let uninspected = o.budget_uninspected.as_ref().map_or(0, |r| {
            reasons.push(format!(
                "{} uninspected slots starting at FD {} (budget exhausted)",
                r.len(),
                r.start
            ));
            r.len()
        });
        if o.conflicts > 0 {
            reasons.push(format!(
                "{} FD slots [{}] with a file pointer but a clear open_fds bit",
                o.conflicts,
                format_fd_ranges(&o.conflict_ranges)
            ));
        }
        if o.unreadable > 0 {
            reasons.push(format!("{} unreadable FD slots [{}] ({} marked open, {} without a readable open_fds bitmap)",
                o.unreadable, format_fd_ranges(&o.unreadable_ranges), o.unreadable - o.without_bitmap, o.without_bitmap));
        }
        if let Some(field) = o.table {
            reasons.push(format!("one unavailable FD table ({field}, size unknown)"));
        }
        if !reasons.is_empty() {
            self.omitted += (o.process_cap
                + o.global_cap
                + o.slot_cap
                + uninspected
                + o.conflicts
                + o.unreadable) as i64
                + i64::from(o.table.is_some());
            self.details
                .push(format!("PID {pid}: {}", reasons.join(", ")));
        }
    }

    fn finish(self, observed: usize) -> CoverageRecord {
        let mut row = CoverageRecord::budget(
            "kernel_fds",
            "live_processes",
            observed,
            self.omitted,
            MAX_TOTAL_LIVE_FDS,
            "Observed open FDs",
        );
        if self.omitted > 0 {
            row.status = "capped".into();
            row.reason = format!("FD scan incomplete. Affected processes: {}. Omissions count skipped open FDs, unverified slots, and one per unavailable table. {}",
                self.details.len(), self.details.join("; "));
        }
        row
    }
}

// Each table is an array of aligned 64-bit words on the supported x86-64
// kernels. Cache only the part of one virtual page that belongs to the array,
// including failed reads, so holes never invalidate neighboring pages.
struct FdWords<'a, R> {
    read: &'a R,
    base: Option<u64>,
    words: usize,
    page: Option<u64>,
    start: u64,
    data: Vec<u8>,
}

impl<'a, R: Fn(u64, usize) -> Option<Vec<u8>>> FdWords<'a, R> {
    fn new(read: &'a R, base: Option<u64>, words: usize) -> Self {
        Self {
            read,
            base: base.filter(|a| is_kvaddr(*a) && a % 8 == 0),
            words,
            page: None,
            start: 0,
            data: Vec::new(),
        }
    }

    fn get(&mut self, index: usize) -> Option<u64> {
        let base = self.base?;
        let address = base.checked_add((index * 8) as u64)?;
        let page = address & !4095;
        if self.page != Some(page) {
            self.page = Some(page);
            self.start = page.max(base);
            let consumed = ((self.start - base) / 8) as usize;
            let bytes = ((self.words - consumed) * 8).min(4096 - (self.start % 4096) as usize);
            self.data = (self.read)(self.start, bytes).unwrap_or_default();
        }
        let i = (address - self.start) as usize;
        Some(u64::from_le_bytes(
            self.data.get(i..i + 8)?.try_into().ok()?,
        ))
    }
}

fn scan_fd_slots(
    size: usize,
    fd_array: Option<u64>,
    open_bitmap: Option<u64>,
    budget: FdBudget,
    read: impl Fn(u64, usize) -> Option<Vec<u8>>,
) -> (Vec<(usize, u64)>, FdOmissions) {
    let slots = size.min(FD_SLOT_LIMIT);
    let words = slots.div_ceil(64);
    let mut pointers = FdWords::new(&read, fd_array, slots);
    let mut bitmap = FdWords::new(&read, open_bitmap, words);
    let mut found = Vec::new();
    let mut omissions = FdOmissions {
        slot_cap: size - slots,
        ..Default::default()
    };
    let mut installed = 0;
    for word in 0..words {
        let first = word * 64;
        // Still count exact omissions in small tails. Reading a large table
        // after the output budget is spent would only refine diagnostics.
        if slots - first > PROCESS_FD_LIMIT
            && (installed >= budget.per_process || found.len() >= budget.remaining)
        {
            omissions.budget_uninspected = Some(first..slots);
            break;
        }
        let open = bitmap.get(word);
        for bit in 0..(slots - first).min(64) {
            let fd = first + bit;
            let marked_open = open.map(|mask| mask & (1 << bit) != 0);
            match pointers.get(fd) {
                Some(0) => (), // A reserved FD can have a set bit before installation.
                Some(ptr) if is_kvaddr(ptr) && ptr.checked_add(4096).is_some() => {
                    if fd >= budget.per_process && marked_open == Some(false) {
                        // A torn snapshot can capture a pointer after its bit
                        // was cleared. Outside the legacy window, report the
                        // conflict without treating it as an installed FD.
                        omissions.conflicts += 1;
                        record_fd_range(&mut omissions.conflict_ranges, fd);
                        continue;
                    }
                    if installed >= budget.per_process {
                        omissions.process_cap += 1;
                    } else if found.len() >= budget.remaining {
                        omissions.global_cap += 1;
                    } else {
                        found.push((fd, ptr));
                    }
                    installed += 1;
                }
                _ if marked_open != Some(false) => {
                    omissions.unreadable_slot(fd, marked_open.is_none())
                }
                _ => (),
            }
        }
    }
    (found, omissions)
}

pub(crate) fn collect_process_fds(
    kernel: &LinuxKernel,
    process_key: &str,
    host_pid: i64,
    files_va: u64,
    budget: FdBudget,
    out: &mut Vec<KernelFdRecord>,
) -> FdOmissions {
    let field_ptr = |base: u64, offset: Option<u64>| {
        base.checked_add(offset?)
            .and_then(|a| kernel.layer.read_u64(a).ok())
            .filter(|&a| is_kvaddr(a))
    };
    let Some(fdt) = field_ptr(files_va, kernel.isf.field_offset("files_struct", "fdt")) else {
        return FdOmissions::unknown_table("files_struct.fdt");
    };
    let max_offset = kernel.isf.field_offset("fdtable", "max_fds").unwrap_or(0);
    let Some(size) = fdt
        .checked_add(max_offset)
        .and_then(|a| kernel.layer.read_u32(a).ok())
    else {
        return FdOmissions::unknown_table("fdtable.max_fds");
    };
    let read = |addr, len| kernel.layer.read(addr, len).ok();
    let ptrs = field_ptr(
        fdt,
        Some(kernel.isf.field_offset("fdtable", "fd").unwrap_or(8)),
    );
    let bitmap = field_ptr(fdt, kernel.isf.field_offset("fdtable", "open_fds"));
    let (installed, omissions) = scan_fd_slots(size as usize, ptrs, bitmap, budget, read);
    if installed.is_empty() {
        return omissions;
    }
    let mut close_on_exec_bits = FdWords::new(
        &read,
        field_ptr(fdt, kernel.isf.field_offset("fdtable", "close_on_exec")),
        (size as usize).min(FD_SLOT_LIMIT).div_ceil(64),
    );

    let f_path_off = kernel.isf.field_offset("file", "f_path");
    let f_path_dentry_off = kernel.isf.nested_offset("file", "f_path.dentry");
    let f_path_mnt_off = kernel.isf.nested_offset("file", "f_path.mnt");
    let f_inode_off = kernel.isf.field_offset("file", "f_inode");
    let inode_mode_off = kernel.isf.field_offset("inode", "i_mode");
    let f_mapping_off = kernel.isf.field_offset("file", "f_mapping");
    let f_priv_off = kernel.isf.field_offset("file", "private_data");
    let f_pos_off = kernel.isf.field_offset("file", "f_pos");
    let f_flags_off = kernel.isf.field_offset("file", "f_flags");
    let f_mode_off = kernel.isf.field_offset("file", "f_mode");
    let f_cred_off = kernel.isf.field_offset("file", "f_cred");
    let cred_uid_off = kernel.isf.field_offset("cred", "uid");

    let mut dentry_cache: HashMap<(u64, Option<u64>), String> = HashMap::new();

    for (fd, file_va) in installed {
        let inode_va = f_inode_off
            .and_then(|o| kernel.layer.read_u64(file_va + o).ok())
            .filter(|&v| is_kvaddr(v));
        let inode_mode = inode_va
            .zip(inode_mode_off)
            .and_then(|(inode, off)| kernel.layer.read_u16(inode + off).ok());
        let socket_inode = inode_mode.map(|mode| (mode & 0o170000) == 0o140000);
        let pipe_inode = inode_mode.map(|mode| (mode & 0o170000) == 0o010000);
        let (dentry_va, mnt_va) = resolve_file_dentry_and_mnt(
            kernel,
            file_va,
            f_path_off,
            f_path_dentry_off,
            f_path_mnt_off,
        );

        let path = if let Some(d_va) = dentry_va {
            let key = (d_va, mnt_va);
            if let Some(cached) = dentry_cache.get(&key) {
                cached.clone()
            } else {
                let p = resolve_dentry_path(kernel, d_va, mnt_va);
                dentry_cache.insert(key, p.clone());
                p
            }
        } else {
            String::new()
        };

        let is_sock = socket_inode.unwrap_or(false) || path.starts_with("socket:[");
        let is_pipe = pipe_inode.unwrap_or(false) || path.starts_with("pipe:[");
        let sk_address = if is_sock {
            f_priv_off
                .and_then(|o| kernel.layer.read_u64(file_va + o).ok())
                .filter(|&sock_va| is_kvaddr(sock_va))
                .and_then(|sock_va| {
                    let sk_off = kernel.isf.field_offset("socket", "sk")?;
                    kernel
                        .layer
                        .read_u64(sock_va + sk_off)
                        .ok()
                        .filter(|&sk| is_kvaddr(sk))
                        .map(|sk| format!("{sk:#x}"))
                })
        } else {
            None
        };
        let pipe_inode_addr = if is_pipe {
            f_priv_off
                .and_then(|o| kernel.layer.read_u64(file_va + o).ok())
                .filter(|&p| is_kvaddr(p))
                .map(|p| format!("{p:#x}"))
        } else {
            None
        };

        let (inode_number, i_nlink, sb_va, s_magic) = if let Some(ino_va) = inode_va {
            let ino = kernel
                .isf
                .field_offset("inode", "i_ino")
                .and_then(|o| kernel.layer.read_u64(ino_va + o).ok());
            let nlink = kernel
                .isf
                .field_offset("inode", "i_nlink")
                .and_then(|o| kernel.layer.read_u32(ino_va + o).ok());
            let sb = kernel
                .isf
                .field_offset("inode", "i_sb")
                .and_then(|o| kernel.layer.read_u64(ino_va + o).ok())
                .filter(|&v| is_kvaddr(v));
            let magic = sb.and_then(|s| {
                kernel
                    .isf
                    .field_offset("super_block", "s_magic")
                    .and_then(|o| kernel.layer.read_u64(s + o).ok())
            });
            (ino, nlink, sb, magic)
        } else {
            (None, None, None, None)
        };

        let kind = if is_sock {
            "socket"
        } else if is_pipe {
            "pipe"
        } else if path.starts_with("anon_inode:") {
            "anon_inode"
        } else {
            "file"
        }
        .to_string();

        let mapping_va = f_mapping_off
            .and_then(|o| kernel.layer.read_u64(file_va + o).ok())
            .filter(|&v| is_kvaddr(v));
        let f_pos = f_pos_off.and_then(|o| kernel.layer.read_u64(file_va + o).ok());
        let f_flags = f_flags_off.and_then(|o| kernel.layer.read_u32(file_va + o).ok());
        let f_mode = f_mode_off.and_then(|o| kernel.layer.read_u32(file_va + o).ok());
        let f_cred_uid = f_cred_off
            .and_then(|o| kernel.layer.read_u64(file_va + o).ok())
            .filter(|&cv| is_kvaddr(cv))
            .and_then(|cv| cred_uid_off.and_then(|uo| kernel.layer.read_u32(cv + uo).ok()));
        let close_on_exec = close_on_exec_bits
            .get(fd / 64)
            .map(|word| word & (1 << (fd % 64)) != 0);

        out.push(KernelFdRecord {
            process_key: process_key.to_string(),
            host_pid,
            fd: fd as i64,
            file_address: format!("{file_va:#x}"),
            kind,
            path,
            inode_address: inode_va.map(|v| format!("{v:#x}")),
            inode_number: inode_number.map(|v| v.to_string()),
            sk_address,
            filesystem_magic: s_magic,
            unlinked: i_nlink.map(|n| if n == 0 { 1 } else { 0 }),
            superblock_address: sb_va.map(|v| format!("{v:#x}")),
            mapping_address: mapping_va.map(|v| format!("{v:#x}")),
            f_pos,
            f_flags,
            f_mode,
            f_cred_uid,
            close_on_exec,
            pipe_inode_addr,
        });
    }
    omissions
}

pub fn resolve_dentry_path(kernel: &LinuxKernel, dentry_va: u64, mnt_va: Option<u64>) -> String {
    walk_dentry_path(kernel, dentry_va, mnt_va, false)
}

/// A partial dentry suffix is useful for display, but cannot identify a host
/// snapshot or bind mount. Walk to the underlying root without a vfsmount.
pub(crate) fn underlying_dentry_path(kernel: &LinuxKernel, dentry_va: u64) -> String {
    walk_dentry_path(kernel, dentry_va, None, true)
}

fn walk_dentry_path(
    kernel: &LinuxKernel,
    mut dentry_va: u64,
    mut mnt_va: Option<u64>,
    require_root: bool,
) -> String {
    if let Some(special) = crate::file_path::special_dentry(kernel, dentry_va, mnt_va) {
        return special.unwrap_or_else(|e| format!("[special_path_unrendered: {e}]"));
    }
    let d_parent_off = match kernel.isf.field_offset("dentry", "d_parent") {
        Some(o) => o,
        None => return String::new(),
    };
    let d_name_name_off = match kernel.isf.nested_offset("dentry", "d_name.name") {
        Some(o) => o,
        None => return String::new(),
    };
    let mount_mnt_off = kernel.isf.field_offset("mount", "mnt");
    let mount_parent_off = kernel.isf.field_offset("mount", "mnt_parent");
    let mount_mp_off = kernel.isf.field_offset("mount", "mnt_mountpoint");
    let vfsmnt_root_off = kernel.isf.field_offset("vfsmount", "mnt_root");

    let mut parts = Vec::new();
    let mut reached_root = false;
    let mut seen: HashSet<(u64, Option<u64>)> = HashSet::new();
    for _ in 0..96 {
        if !is_kvaddr(dentry_va) || !seen.insert((dentry_va, mnt_va)) {
            break;
        }
        let mnt_root = mnt_va
            .zip(vfsmnt_root_off)
            .and_then(|(mv, off)| kernel.layer.read_u64(mv + off).ok())
            .filter(|&r| is_kvaddr(r));
        let parent = kernel.layer.read_u64(dentry_va + d_parent_off).unwrap_or(0);
        if require_root && !is_kvaddr(parent) {
            return String::new();
        }
        let at_mount_root =
            mnt_root == Some(dentry_va) || parent == dentry_va || !is_kvaddr(parent);

        if at_mount_root {
            if let (Some(mv), Some(m_off), Some(p_off), Some(mp_off)) =
                (mnt_va, mount_mnt_off, mount_parent_off, mount_mp_off)
            {
                if let Some(mount_va) = mv.checked_sub(m_off).filter(|&v| is_kvaddr(v)) {
                    let parent_mount = kernel.layer.read_u64(mount_va + p_off).unwrap_or(0);
                    let mountpoint = kernel.layer.read_u64(mount_va + mp_off).unwrap_or(0);
                    if is_kvaddr(parent_mount) && parent_mount != mount_va && is_kvaddr(mountpoint)
                    {
                        dentry_va = mountpoint;
                        mnt_va = Some(parent_mount.saturating_add(m_off));
                        continue;
                    }
                }
            }
        }

        let name_ptr = kernel
            .layer
            .read_u64(dentry_va + d_name_name_off)
            .unwrap_or(0);
        let name = if is_kvaddr(name_ptr) {
            kernel.layer.read_cstring(name_ptr, 256).unwrap_or_default()
        } else {
            String::new()
        };
        if require_root && name.is_empty() {
            return String::new();
        }
        if !name.is_empty() && name != "/" {
            parts.push(name);
        }
        if at_mount_root {
            reached_root = true;
            break;
        }
        dentry_va = parent;
    }
    if require_root && !reached_root {
        return String::new();
    }
    if parts.is_empty() {
        return "/".to_string();
    }
    parts.reverse();
    format!("/{}", parts.join("/"))
}

fn is_comm_spoofed(comm: &str, exe_path: Option<&str>, argv: &[String], mm_address: u64) -> bool {
    if comm.starts_with('[') && comm.ends_with(']') && is_kvaddr(mm_address) {
        return true;
    }
    let Some(exe) = exe_path else {
        return false;
    };
    let exe_base = exe
        .trim_end_matches(" (deleted)")
        .rsplit('/')
        .next()
        .unwrap_or("");
    if exe_base.is_empty() {
        return false;
    }
    let exe_prefix: String = exe_base.chars().take(15).collect();
    if comm == exe_prefix || exe_base.starts_with(comm) {
        return false;
    }
    // Interpreters / multicall ELF binaries legitimately overwrite comm via argv[0] or prctl
    if matches!(
        exe_base,
        "busybox" | "toybox" | "python3" | "python" | "bash" | "sh" | "dash" | "node" | "java"
    ) {
        return false;
    }
    if let Some(arg0) = argv.first() {
        let arg0_base = arg0.rsplit('/').next().unwrap_or(arg0.as_str());
        let arg0_pref: String = arg0_base.chars().take(15).collect();
        if comm == arg0_pref || arg0_base.starts_with(comm) {
            return false;
        }
    }
    true
}

fn unwind_kernel_frames(
    kernel: &LinuxKernel,
    stack_va: u64,
    regs_va: u64,
    text_bounds: Option<(u64, u64)>,
) -> Vec<String> {
    let Some((stext, etext)) = text_bounds else {
        return Vec::new();
    };
    let span = regs_va.saturating_sub(stack_va).min(16384) as usize;
    let Ok(stack_bytes) = kernel.layer.read(stack_va, span) else {
        return Vec::new();
    };
    let mut frames = Vec::new();
    let mut seen = HashSet::new();
    // Scan downward from top of stack just below pt_regs for kernel text return addresses
    for chunk in stack_bytes.chunks_exact(8).rev() {
        let addr = u64::from_le_bytes(chunk.try_into().unwrap());
        if addr >= stext && addr < etext {
            if let Some(sym) = kernel.resolve_symbol(addr) {
                let fn_base = sym.split('+').next().unwrap_or(&sym).to_string();
                if matches!(
                    fn_base.as_str(),
                    "__schedule"
                        | "schedule"
                        | "schedule_timeout"
                        | "schedule_hrtimeout_range"
                        | "do_syscall_64"
                        | "entry_SYSCALL_64_after_hwframe"
                ) {
                    continue;
                }
                if seen.insert(fn_base) {
                    frames.push(sym);
                    if frames.len() >= 10 {
                        break;
                    }
                }
            }
        }
    }
    frames
}

#[allow(clippy::too_many_arguments)]
fn collect_process_threads(
    kernel: &LinuxKernel,
    syscall_table: &HashMap<i64, String>,
    process_key: &str,
    leader_va: u64,
    leader_pid: i64,
    leader_comm: &str,
    sig_head: Option<u64>,
    tg_off: u64,
    pid_off: u64,
    tgid_off: u64,
    comm_off: u64,
    stack_off: Option<u64>,
    mm_pgd_phys: Option<u64>,
    proc_fds: &[KernelFdRecord],
    proc_vmas: &[KernelVmaEntry],
    max_threads: usize,
    out: &mut Vec<KernelThreadRecord>,
    activities: &mut Vec<KernelThreadActivityRecord>,
    syscall_buffers: &mut Vec<KernelSyscallBufferRecord>,
) {
    let regs_off = kernel.task_regs_offset();
    let rip_off = kernel.isf.field_offset("pt_regs", "ip").unwrap_or(128);
    let rsp_off = kernel.isf.field_offset("pt_regs", "sp").unwrap_or(152);
    let rbp_off = kernel.isf.field_offset("pt_regs", "bp").unwrap_or(32);
    let ax_off = kernel.isf.field_offset("pt_regs", "ax").unwrap_or(80);
    let orig_ax_off = kernel.isf.field_offset("pt_regs", "orig_ax").unwrap_or(120);
    let di_off = kernel.isf.field_offset("pt_regs", "di").unwrap_or(112);
    let si_off = kernel.isf.field_offset("pt_regs", "si").unwrap_or(104);
    let dx_off = kernel.isf.field_offset("pt_regs", "dx").unwrap_or(96);
    let r10_off = kernel.isf.field_offset("pt_regs", "r10").unwrap_or(56);
    let r8_off = kernel.isf.field_offset("pt_regs", "r8").unwrap_or(72);
    let r9_off = kernel.isf.field_offset("pt_regs", "r9").unwrap_or(64);
    let cs_off = kernel.isf.field_offset("pt_regs", "cs").unwrap_or(136);
    let text_bounds = kernel.text_bounds();

    let pt_opt = mm_pgd_phys.map(|pgd| PageTable::new(Arc::clone(&kernel.case), pgd));
    let fd_map: HashMap<i64, &KernelFdRecord> = proc_fds.iter().map(|f| (f.fd, f)).collect();

    let mut seen = HashSet::new();
    let mut cur = leader_va;
    for _ in 0..max_threads.min(512) {
        if !seen.insert(cur) {
            break;
        }
        let tid = kernel.layer.read_i32(cur + pid_off).unwrap_or(0) as i64;
        let tgid = kernel.layer.read_i32(cur + tgid_off).unwrap_or(0) as i64;
        if tid <= 0 || tid > 4_194_304 || tgid != leader_pid {
            break;
        }
        let comm = kernel
            .layer
            .read_cstring(cur + comm_off, 16)
            .unwrap_or_else(|_| leader_comm.to_string());

        let mut rip = None;
        let mut rsp = None;
        let mut rbp = None;
        let mut ax_opt = None;
        let mut orig_ax_opt = None;
        let mut di_opt = None;
        let mut si_opt = None;
        let mut dx_opt = None;
        let mut r10_opt = None;
        let mut r8_opt = None;
        let mut r9_opt = None;

        if let Some(s_off) = stack_off {
            if let Ok(stack_va) = kernel.layer.read_u64(cur + s_off) {
                if is_kvaddr(stack_va) {
                    let regs_va = stack_va + regs_off;
                    let rip_u = kernel.layer.read_u64(regs_va + rip_off).ok();
                    let rsp_u = kernel.layer.read_u64(regs_va + rsp_off).ok();
                    let rbp_u = kernel.layer.read_u64(regs_va + rbp_off).ok();
                    ax_opt = kernel.layer.read_u64(regs_va + ax_off).ok();
                    let cs = kernel.layer.read_u64(regs_va + cs_off).unwrap_or(0);
                    orig_ax_opt = kernel
                        .layer
                        .read_u64(regs_va + orig_ax_off)
                        .ok()
                        .map(|v| v as i64);
                    di_opt = kernel.layer.read_u64(regs_va + di_off).ok();
                    si_opt = kernel.layer.read_u64(regs_va + si_off).ok();
                    dx_opt = kernel.layer.read_u64(regs_va + dx_off).ok();
                    r10_opt = kernel.layer.read_u64(regs_va + r10_off).ok();
                    r8_opt = kernel.layer.read_u64(regs_va + r8_off).ok();
                    r9_opt = kernel.layer.read_u64(regs_va + r9_off).ok();

                    let (vma_path, vma_perms, is_anonymous_exec) = rip_u
                        .and_then(|r| vma_containing(proc_vmas, r))
                        .map(|v| {
                            let vp = if v.file_path.is_empty() {
                                "[anon]".to_string()
                            } else {
                                v.file_path.clone()
                            };
                            (
                                Some(vp),
                                Some(v.perms.clone()),
                                v.is_anonymous_exec || v.is_unlinked_exec,
                            )
                        })
                        .unwrap_or((None, None, false));

                    let kernel_frames =
                        unwind_kernel_frames(kernel, stack_va, regs_va, text_bounds);
                    let wait_channel = kernel_frames.first().cloned();

                    let is_user_regs = (cs & 0xffff) == 0x33
                        && rip_u.is_some_and(|v| v > 0x1000 && v < 0x8000_0000_0000);
                    if is_user_regs {
                        if let Some(nr) = orig_ax_opt.filter(|&n| (0..=512).contains(&n)) {
                            let di = di_opt.unwrap_or(0);
                            let si = si_opt.unwrap_or(0);
                            let dx = dx_opt.unwrap_or(0);
                            let r10 = r10_opt.unwrap_or(0);
                            let r8 = r8_opt.unwrap_or(0);
                            let r9 = r9_opt.unwrap_or(0);
                            let sc_name = syscall_table
                                .get(&nr)
                                .cloned()
                                .or_else(|| syscall_name_x64(nr).map(str::to_string));
                            let sc_str = sc_name.as_deref().unwrap_or("");
                            let fd_hint = match sc_str {
                                "read" | "write" | "close" | "ioctl" | "pread64" | "pwrite64"
                                | "readv" | "writev" | "preadv" | "pwritev" | "preadv2"
                                | "pwritev2" | "connect" | "accept" | "accept4" | "bind"
                                | "listen" | "sendto" | "recvfrom" | "sendmsg" | "recvmsg"
                                | "openat" | "openat2" | "unlinkat" | "newfstatat" | "fstat"
                                | "execveat" | "fchmodat" | "fchownat"
                                    if (di as i64) >= 0 && di < 65536 =>
                                {
                                    Some(di as i64)
                                }
                                _ => None,
                            };
                            let target_fd_rec = fd_hint.and_then(|fd| fd_map.get(&fd).copied());

                            let mut path_arg = None;
                            let mut argv_args = Vec::new();
                            let mut sockaddr_arg = None;
                            if let Some(ref pt) = pt_opt {
                                match sc_str {
                                    "open" | "unlink" | "chmod" | "chown" | "stat" | "lstat"
                                    | "access" | "chdir" | "mkdir" | "rmdir" | "truncate"
                                    | "readlink" => {
                                        path_arg = read_user_cstring(pt, di, 512);
                                    }
                                    "openat" | "openat2" | "unlinkat" | "newfstatat"
                                    | "faccessat" | "faccessat2" | "fchmodat" | "fchownat"
                                    | "mkdirat" | "readlinkat" => {
                                        path_arg = read_user_cstring(pt, si, 512);
                                    }
                                    "execve" => {
                                        path_arg = read_user_cstring(pt, di, 512);
                                        argv_args = read_user_argv(pt, si, 16);
                                    }
                                    "execveat" => {
                                        path_arg = read_user_cstring(pt, si, 512);
                                        argv_args = read_user_argv(pt, dx, 16);
                                    }
                                    "connect" | "bind" => {
                                        sockaddr_arg = read_user_sockaddr(pt, si, dx);
                                    }
                                    "sendto" => {
                                        sockaddr_arg = read_user_sockaddr(pt, r8, r9);
                                    }
                                    _ => {}
                                }

                                if matches!(
                                    sc_str,
                                    "read"
                                        | "write"
                                        | "pread64"
                                        | "pwrite64"
                                        | "sendto"
                                        | "recvfrom"
                                ) && si > 0x1000
                                    && dx > 0
                                    && dx <= 16 * 1024 * 1024
                                {
                                    if let Ok(bytes) = pt.read(si, (dx as usize).min(65_536)) {
                                        push_syscall_buf(
                                            syscall_buffers,
                                            process_key,
                                            tid,
                                            nr,
                                            if matches!(sc_str, "write" | "pwrite64" | "sendto") {
                                                "write"
                                            } else {
                                                "read"
                                            },
                                            fd_hint,
                                            Some(si),
                                            dx as i64,
                                            &bytes,
                                        );
                                    }
                                } else if matches!(
                                    sc_str,
                                    "readv"
                                        | "writev"
                                        | "preadv"
                                        | "pwritev"
                                        | "preadv2"
                                        | "pwritev2"
                                ) && si > 0x1000
                                    && (1..=64).contains(&dx)
                                {
                                    let dir = if matches!(sc_str, "writev" | "pwritev" | "pwritev2")
                                    {
                                        "write"
                                    } else {
                                        "read"
                                    };
                                    capture_iovec_buffers(
                                        pt,
                                        process_key,
                                        tid,
                                        nr,
                                        dir,
                                        fd_hint,
                                        si,
                                        dx as usize,
                                        syscall_buffers,
                                    );
                                } else if matches!(sc_str, "sendmsg" | "recvmsg") && si > 0x1000 {
                                    let dir = if sc_str == "sendmsg" { "write" } else { "read" };
                                    capture_msghdr_buffers(
                                        pt,
                                        process_key,
                                        tid,
                                        nr,
                                        dir,
                                        fd_hint,
                                        si,
                                        syscall_buffers,
                                    );
                                }
                            }

                            activities.push(KernelThreadActivityRecord {
                                process_key: process_key.to_string(),
                                tid,
                                syscall_nr: Some(nr),
                                syscall_name: sc_name,
                                ret_ax: ax_opt.map(|v| v as i64),
                                arg0: Some(di),
                                arg1: Some(si),
                                arg2: Some(dx),
                                arg3: Some(r10),
                                arg4: Some(r8),
                                arg5: Some(r9),
                                path_arg,
                                argv_args,
                                sockaddr_arg,
                                wait_channel,
                                fd_hint,
                                vma_path,
                                vma_perms,
                                is_anonymous_exec,
                                target_fd: fd_hint,
                                target_file_address: target_fd_rec.map(|f| f.file_address.clone()),
                                target_path: target_fd_rec.map(|f| f.path.clone()),
                                kernel_frames,
                            });
                        }
                    }
                    rip = rip_u.map(|v| format!("{v:#x}"));
                    rsp = rsp_u.map(|v| format!("{v:#x}"));
                    rbp = rbp_u.map(|v| format!("{v:#x}"));
                }
            }
        }

        out.push(KernelThreadRecord {
            process_key: process_key.to_string(),
            tid,
            task_address: format!("{cur:#x}"),
            comm,
            rip,
            rsp,
            rbp,
            ax: ax_opt,
            orig_ax: orig_ax_opt,
            di: di_opt,
            si: si_opt,
            dx: dx_opt,
            r10: r10_opt,
            r8: r8_opt,
            r9: r9_opt,
        });

        let next_tg = match kernel.layer.read_u64(cur + tg_off) {
            Ok(v) if is_kvaddr(v) => v,
            _ => break,
        };
        if let Some(sh) = sig_head {
            if next_tg == sh {
                break;
            }
        }
        let next_task = next_tg.wrapping_sub(tg_off);
        if next_task == leader_va || !is_kvaddr(next_task) {
            break;
        }
        cur = next_task;
    }
}

fn read_user_cstring(pt: &PageTable, va: u64, cap: usize) -> Option<String> {
    if va <= 0x1000 || va >= 0x8000_0000_0000 {
        return None;
    }
    let bytes = pt.read(va, cap).ok()?;
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    if end == 0 {
        return None;
    }
    let slice = &bytes[..end];
    if slice.iter().any(|&b| b < 0x09 || (b > 0x0d && b < 0x20)) {
        return None;
    }
    Some(String::from_utf8_lossy(slice).into_owned())
}

fn read_user_argv(pt: &PageTable, argv_va: u64, max_args: usize) -> Vec<String> {
    if argv_va <= 0x1000 || argv_va >= 0x8000_0000_0000 {
        return Vec::new();
    }
    let Ok(ptrs) = pt.read(argv_va, max_args * 8) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for chunk in ptrs.chunks_exact(8) {
        let p = u64::from_le_bytes(chunk.try_into().unwrap());
        if p == 0 {
            break;
        }
        if let Some(s) = read_user_cstring(pt, p, 512) {
            out.push(s);
        }
    }
    out
}

fn parse_sockaddr_bytes(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 2 {
        return None;
    }
    let family = u16::from_le_bytes([bytes[0], bytes[1]]);
    match family {
        1 => {
            // AF_UNIX: sun_path starts at offset 2
            let path = &bytes[2..bytes.len().min(110)];
            if path.is_empty() {
                return None;
            }
            if path[0] == 0 {
                let rest = &path[1..];
                let nul = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
                (nul > 0).then(|| format!("unix:@{}", String::from_utf8_lossy(&rest[..nul])))
            } else {
                let nul = path.iter().position(|&b| b == 0).unwrap_or(path.len());
                (nul > 0).then(|| format!("unix:{}", String::from_utf8_lossy(&path[..nul])))
            }
        }
        2 if bytes.len() >= 8 => {
            // AF_INET: port at +2..4 BE, ip at +4..8
            let port = u16::from_be_bytes([bytes[2], bytes[3]]);
            let ip = std::net::Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]);
            Some(format!("{ip}:{port}"))
        }
        10 if bytes.len() >= 24 => {
            // AF_INET6: port at +2..4 BE, ip at +8..24
            let port = u16::from_be_bytes([bytes[2], bytes[3]]);
            let raw: [u8; 16] = bytes[8..24].try_into().ok()?;
            let ip = std::net::Ipv6Addr::from(raw);
            if let Some(v4) = ip.to_ipv4_mapped() {
                Some(format!("{v4}:{port}"))
            } else {
                Some(format!("[{ip}]:{port}"))
            }
        }
        _ => None,
    }
}

fn read_user_sockaddr(pt: &PageTable, addr_va: u64, addrlen: u64) -> Option<String> {
    if addr_va <= 0x1000 || addr_va >= 0x8000_0000_0000 || !(2..=256).contains(&addrlen) {
        return None;
    }
    let bytes = pt.read(addr_va, addrlen as usize).ok()?;
    parse_sockaddr_bytes(&bytes)
}

#[allow(clippy::too_many_arguments)]
fn push_syscall_buf(
    out: &mut Vec<KernelSyscallBufferRecord>,
    process_key: &str,
    tid: i64,
    syscall_nr: i64,
    direction: &str,
    fd: Option<i64>,
    buffer_va: Option<u64>,
    requested_bytes: i64,
    bytes: &[u8],
) {
    if bytes.is_empty() {
        return;
    }
    let preview: String = String::from_utf8_lossy(&bytes[..bytes.len().min(256)]).into_owned();
    let digest = hex::encode(Sha256::digest(bytes));
    let raw_hex = Some(hex::encode(&bytes[..bytes.len().min(4096)]));
    out.push(KernelSyscallBufferRecord {
        process_key: process_key.to_string(),
        tid,
        syscall_nr,
        direction: direction.to_string(),
        fd,
        buffer_va,
        requested_bytes,
        preview_text: preview,
        data_sha256: digest,
        raw_hex,
        raw_bytes: bytes[..bytes.len().min(65_536)].to_vec(),
    });
}

#[allow(clippy::too_many_arguments)]
fn capture_iovec_buffers(
    pt: &PageTable,
    process_key: &str,
    tid: i64,
    nr: i64,
    dir: &str,
    fd: Option<i64>,
    iov_va: u64,
    iovcnt: usize,
    out: &mut Vec<KernelSyscallBufferRecord>,
) {
    let take = iovcnt.min(16);
    let Ok(raw) = pt.read(iov_va, take * 16) else {
        return;
    };
    let mut combined = Vec::new();
    let mut total_req = 0i64;
    let mut first_base = None;
    for pair in raw.chunks_exact(16) {
        let base = u64::from_le_bytes(pair[0..8].try_into().unwrap());
        let len = u64::from_le_bytes(pair[8..16].try_into().unwrap());
        if base <= 0x1000 || len == 0 || len > 1024 * 1024 {
            continue;
        }
        if first_base.is_none() {
            first_base = Some(base);
        }
        total_req = total_req.saturating_add(len as i64);
        let need = (65_536usize.saturating_sub(combined.len())).min(len as usize);
        if need == 0 {
            break;
        }
        if let Ok(chunk) = pt.read(base, need) {
            combined.extend_from_slice(&chunk);
        }
    }
    if !combined.is_empty() {
        push_syscall_buf(
            out,
            process_key,
            tid,
            nr,
            dir,
            fd,
            first_base,
            total_req,
            &combined,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn capture_msghdr_buffers(
    pt: &PageTable,
    process_key: &str,
    tid: i64,
    nr: i64,
    dir: &str,
    fd: Option<i64>,
    msg_va: u64,
    out: &mut Vec<KernelSyscallBufferRecord>,
) {
    // x86-64 struct user_msghdr: msg_name(+0), msg_namelen(+8), msg_iov(+16), msg_iovlen(+24)
    let Ok(hdr) = pt.read(msg_va, 32) else {
        return;
    };
    let iov_va = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
    let iovcnt = u64::from_le_bytes(hdr[24..32].try_into().unwrap());
    if iov_va > 0x1000 && (1..=64).contains(&iovcnt) {
        capture_iovec_buffers(
            pt,
            process_key,
            tid,
            nr,
            dir,
            fd,
            iov_va,
            iovcnt as usize,
            out,
        );
    }
}

fn collect_all_pipe_buffers(
    kernel: &LinuxKernel,
    all_fds: &[KernelFdRecord],
    out_syscall_bufs: &mut Vec<KernelSyscallBufferRecord>,
    coverage: &mut Vec<CoverageRecord>,
) -> Vec<KernelPipeRecord> {
    const MAX_TOTAL_PIPE_BYTES: usize = 16 * 1024 * 1024;
    let pipe_coverage = |count, truncated| {
        CoverageRecord::budget(
            "kernel_pipes",
            "pipe_ring_buffers",
            count,
            truncated,
            MAX_TOTAL_PIPE_BYTES,
            "Observed pipes; omitted count is pipe rings truncated by the byte budget",
        )
    };
    let mut required_offset = |ty, field| {
        let offset = kernel.isf.field_offset(ty, field);
        if offset.is_none() {
            let mut record = pipe_coverage(0, 0);
            record.status = "missing_kernel_field".into();
            record.reason = format!("Missing {ty}.{field}");
            coverage.push(record);
        }
        offset
    };
    let Some(f_priv_off) = required_offset("file", "private_data") else {
        return Vec::new();
    };
    let Some(head_off) = required_offset("pipe_inode_info", "head") else {
        return Vec::new();
    };
    let Some(bufs_off) = required_offset("pipe_inode_info", "bufs") else {
        return Vec::new();
    };
    let tail_off = kernel
        .isf
        .field_offset("pipe_inode_info", "tail")
        .unwrap_or(head_off + 4);
    let rsz_off = kernel
        .isf
        .field_offset("pipe_inode_info", "ring_size")
        .unwrap_or(tail_off + 8);
    let readers_off = kernel.isf.field_offset("pipe_inode_info", "readers");
    let writers_off = kernel.isf.field_offset("pipe_inode_info", "writers");
    let files_off = kernel.isf.field_offset("pipe_inode_info", "files");
    let pbuf_size = kernel.isf.type_size("pipe_buffer").unwrap_or(40);
    let pb_page_off = kernel.isf.field_offset("pipe_buffer", "page").unwrap_or(0);
    let pb_off_off = kernel
        .isf
        .field_offset("pipe_buffer", "offset")
        .unwrap_or(8);
    let pb_len_off = kernel.isf.field_offset("pipe_buffer", "len").unwrap_or(12);
    let page_struct_size = kernel.isf.type_size("page").unwrap_or(64).max(64);
    let mask = (1u64 << 57) - 1;

    const MAX_BYTES_PER_PIPE: usize = 1024 * 1024;

    let mut pipes_by_va: HashMap<u64, KernelPipeRecord> = HashMap::new();
    let mut total_pipe_bytes = 0usize;
    let mut budget_truncated = 0i64;

    for fd_rec in all_fds {
        if fd_rec.kind != "pipe" {
            continue;
        }
        let pipe_va = fd_rec
            .pipe_inode_addr
            .as_deref()
            .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            .or_else(|| {
                let file_va =
                    u64::from_str_radix(fd_rec.file_address.trim_start_matches("0x"), 16).ok()?;
                kernel.layer.read_u64(file_va + f_priv_off).ok()
            })
            .filter(|&v| is_kvaddr(v));
        let Some(pipe_va) = pipe_va else {
            continue;
        };

        let rec = pipes_by_va.entry(pipe_va).or_insert_with(|| {
            let head = kernel.layer.read_u32(pipe_va + head_off).ok();
            let tail = kernel.layer.read_u32(pipe_va + tail_off).ok();
            let ring_size = kernel.layer.read_u32(pipe_va + rsz_off).ok();
            let readers = readers_off.and_then(|o| kernel.layer.read_u32(pipe_va + o).ok());
            let writers = writers_off.and_then(|o| kernel.layer.read_u32(pipe_va + o).ok());
            let files = files_off.and_then(|o| kernel.layer.read_u32(pipe_va + o).ok());
            let bufs_va = kernel.layer.read_u64(pipe_va + bufs_off).unwrap_or(0);

            let mut unread = Vec::new();
            let mut residual = Vec::new();

            if let (Some(h), Some(t), Some(rsz)) = (head, tail, ring_size) {
                if rsz > 0 && rsz.is_power_of_two() && rsz <= 256 && is_kvaddr(bufs_va) {
                    let used_slots = h.wrapping_sub(t).min(rsz);
                    for step in 0..rsz {
                        if total_pipe_bytes >= MAX_TOTAL_PIPE_BYTES {
                            budget_truncated += 1;
                            break;
                        }
                        let slot = t.wrapping_add(step) & (rsz - 1);
                        let pb_va = bufs_va + (slot as u64) * pbuf_size;
                        let page_va = kernel.layer.read_u64(pb_va + pb_page_off).unwrap_or(0);
                        let off = kernel.layer.read_u32(pb_va + pb_off_off).unwrap_or(0);
                        let len = kernel.layer.read_u32(pb_va + pb_len_off).unwrap_or(0);
                        if !is_kvaddr(page_va) || len == 0 || len > 1024 * 1024 {
                            continue;
                        }
                        let Some(delta) = (page_va & mask).checked_sub(kernel.vmemmap_base & mask)
                        else {
                            continue;
                        };
                        if delta % page_struct_size != 0 {
                            continue;
                        }
                        let phys = (delta / page_struct_size) * 4096 + off as u64;
                        let target_vec = if step < used_slots {
                            &mut unread
                        } else {
                            &mut residual
                        };
                        let wanted = MAX_BYTES_PER_PIPE
                            .saturating_sub(target_vec.len())
                            .min(len as usize);
                        let avail =
                            wanted.min(MAX_TOTAL_PIPE_BYTES.saturating_sub(total_pipe_bytes));
                        if avail == 0 {
                            continue;
                        }
                        if let Ok(bytes) = kernel.case.read_physical(phys, avail) {
                            total_pipe_bytes += bytes.len();
                            target_vec.extend_from_slice(&bytes);
                            if avail < wanted && total_pipe_bytes == MAX_TOTAL_PIPE_BYTES {
                                budget_truncated += 1;
                                break;
                            }
                        }
                    }
                }
            }

            KernelPipeRecord {
                pipe_inode_addr: format!("{pipe_va:#x}"),
                readers,
                writers,
                files,
                ring_size,
                head,
                tail,
                holder_pids: Vec::new(),
                unread_bytes: unread,
                residual_bytes: residual,
            }
        });

        if !rec.holder_pids.contains(&fd_rec.host_pid) {
            rec.holder_pids.push(fd_rec.host_pid);
        }

        if !rec.unread_bytes.is_empty() {
            push_syscall_buf(
                out_syscall_bufs,
                &fd_rec.process_key,
                fd_rec.host_pid,
                -1,
                "pipe_unread",
                Some(fd_rec.fd),
                Some(pipe_va),
                rec.unread_bytes.len() as i64,
                &rec.unread_bytes,
            );
        }
        if !rec.residual_bytes.is_empty() {
            push_syscall_buf(
                out_syscall_bufs,
                &fd_rec.process_key,
                fd_rec.host_pid,
                -1,
                "pipe_residual",
                Some(fd_rec.fd),
                Some(pipe_va),
                rec.residual_bytes.len() as i64,
                &rec.residual_bytes,
            );
        }
    }

    coverage.push(pipe_coverage(pipes_by_va.len(), budget_truncated));

    let mut pipes: Vec<KernelPipeRecord> = pipes_by_va.into_values().collect();
    pipes.sort_by(|a, b| a.pipe_inode_addr.cmp(&b.pipe_inode_addr));
    pipes
}

pub fn extract_container_id_from_cgroup(cg: &str) -> Option<String> {
    for part in cg.split('/') {
        if let Some(rest) = part.strip_prefix("cri-containerd-") {
            let cid = rest.trim_end_matches(".scope");
            if cid.len() >= 12 {
                return Some(cid.to_string());
            }
        }
        if let Some(rest) = part.strip_prefix("docker-") {
            let cid = rest.trim_end_matches(".scope");
            if cid.len() >= 12 {
                return Some(cid.to_string());
            }
        }
        if let Some(rest) = part.strip_prefix("libpod-") {
            if !rest.starts_with("conmon-") {
                let cid = rest
                    .strip_prefix("payload-")
                    .unwrap_or(rest)
                    .trim_end_matches(".scope");
                if cid.len() >= 12 && cid.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Some(cid.to_string());
                }
            }
        }
    }
    None
}

#[inline]
pub fn is_kvaddr(addr: u64) -> bool {
    addr >= 0xFFFF_0000_0000_0000 && addr != u64::MAX
}

fn is_shim_comm(comm: &str) -> bool {
    let lower = comm.to_ascii_lowercase();
    lower.contains("containerd-shim")
        || lower.contains("conmon")
        || lower.contains("docker-containerd")
}

pub(crate) fn is_memfd_path(path: &str) -> bool {
    path.strip_prefix('/').unwrap_or(path).starts_with("memfd:")
}

fn path_at_or_below(path: &str, root: &str) -> bool {
    path.strip_prefix(root)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

fn is_host_volume_root(root: &str) -> bool {
    root.starts_with('/')
        && root != "/"
        && !["/proc", "/sys", "/dev"]
            .iter()
            .any(|p| path_at_or_below(root, p))
}

fn process_exec_layer(
    p: &ProcessRecord,
    upper_dirs: &BTreeSet<String>,
    dcache_scanned: bool,
    mount_paths: Option<&HashSet<&str>>,
) -> &'static str {
    let bp = p.exec_backing_path.as_deref().unwrap_or_default();
    if p.exe_path.as_deref().is_some_and(is_memfd_path) || is_memfd_path(bp) {
        return "memfd";
    }
    let fs = p.exec_backing_fs_type.as_deref();
    let overlay = crate::vma::is_virtual_overlay(fs, p.exec_backing_magic);
    let snapshot = crate::dcache::extract_overlay_snapshot_path(bp);
    if let Some((root, _)) = snapshot.filter(|_| !overlay) {
        if upper_dirs.contains(root) {
            return "overlay_upper";
        }
        if dcache_scanned {
            return "overlay_lower";
        }
    }
    if fs == Some("tmpfs") || p.exec_backing_magic == Some(crate::vma::TMPFS_MAGIC) {
        return "tmpfs";
    }
    if !overlay
        && snapshot.is_none()
        && !matches!(
            fs,
            None | Some("" | "proc" | "sysfs" | "cgroup" | "cgroup2")
        )
        && is_host_volume_root(bp)
        && (bp.starts_with("/var/lib/kubelet/pods/")
            || mount_paths.is_some_and(|roots| roots.iter().any(|root| path_at_or_below(bp, root)))
            || p.host_mounts.iter().any(|m| {
                let root = m.source_path.trim_end_matches('/');
                is_host_volume_root(root) && path_at_or_below(bp, root)
            }))
    {
        return "volume";
    }
    if p.exe_unlinked {
        "unlinked"
    } else {
        "unknown"
    }
}

pub fn finalize_process_exec_layers(
    processes: &mut [ProcessRecord],
    overlay_upper_dirs: &BTreeSet<String>,
    isolation: &kkrow_core::isolation::IsolationSnapshot,
    dcache_scanned: bool,
) {
    let mut leader_ns = HashMap::new();
    let mut ns_by_inum = HashMap::new();
    for task in isolation
        .tasks
        .iter()
        .filter(|t| t.scope == isolation.scope)
    {
        if let Some(ns) = task.namespaces.get("mount").and_then(|v| v.value.as_ref()) {
            if task.host_tid == task.host_tgid {
                leader_ns.insert(task.host_tid, ns.address);
            }
            if let Some(inum) = ns.inum {
                ns_by_inum.insert(inum, ns.address);
            }
        }
    }
    // host_access emits mapped_mount for visible mounts after checking for
    // overlay. MountRecord itself contains aliases but no filesystem type.
    let mapped_mounts: HashSet<_> = isolation
        .accesses
        .iter()
        .filter(|a| a.scope == isolation.scope && a.resource_kind == "mapped_mount")
        .filter_map(|a| a.mount_address)
        .collect();
    let mut roots: HashMap<u64, HashSet<&str>> = HashMap::new();
    for mount in isolation
        .mounts
        .iter()
        .filter(|m| m.scope == isolation.scope && mapped_mounts.contains(&m.mount_address))
    {
        for root in &mount.host_paths {
            let root = root.trim_end_matches('/');
            if is_host_volume_root(root) {
                roots
                    .entry(mount.namespace_address)
                    .or_default()
                    .insert(root);
            }
        }
    }
    for p in processes.iter_mut().filter(|p| p.pod_uid.is_some()) {
        let ns = leader_ns
            .get(&p.host_pid)
            .or_else(|| ns_by_inum.get(&u64::try_from(p.mntns_inum?).ok()?));
        let layer = process_exec_layer(
            p,
            overlay_upper_dirs,
            dcache_scanned,
            ns.and_then(|ns| roots.get(ns)),
        );
        if layer == "memfd" && p.exec_backing_path.is_none() {
            p.exec_backing_path.clone_from(&p.exe_path);
        }
        p.exec_layer = Some(layer.into());
    }
}

pub fn finalize_process_lineage(processes: &mut [ProcessRecord]) {
    let pid_to_comm: HashMap<i64, String> = processes
        .iter()
        .map(|p| (p.host_pid, p.comm.clone()))
        .collect();
    for p in processes.iter_mut() {
        p.parent_comm = pid_to_comm.get(&p.ppid).cloned();
    }

    let mut pod_pause_start: HashMap<String, i64> = HashMap::new();
    let mut pod_any_start: HashMap<String, i64> = HashMap::new();
    let mut container_shim_earliest: HashMap<(String, String), (i64, i64)> = HashMap::new();

    for p in processes.iter() {
        let Some(ref uid) = p.pod_uid else {
            continue;
        };
        if p.starttime_ticks > 0 {
            if p.comm == "pause" {
                pod_pause_start
                    .entry(uid.clone())
                    .and_modify(|s| *s = (*s).min(p.starttime_ticks))
                    .or_insert(p.starttime_ticks);
            }
            pod_any_start
                .entry(uid.clone())
                .and_modify(|s| *s = (*s).min(p.starttime_ticks))
                .or_insert(p.starttime_ticks);
        }
        if p.comm != "pause" && p.parent_comm.as_deref().is_some_and(is_shim_comm) {
            if let Some(ref cid) = p.container_id {
                let cand = (p.starttime_ticks, p.host_pid);
                container_shim_earliest
                    .entry((uid.clone(), cid.clone()))
                    .and_modify(|cur| {
                        if cand < *cur {
                            *cur = cand;
                        }
                    })
                    .or_insert(cand);
            }
        }
    }

    for p in processes.iter_mut() {
        let Some(ref uid) = p.pod_uid else {
            continue;
        };
        let base_tick = pod_pause_start
            .get(uid)
            .or_else(|| pod_any_start.get(uid))
            .copied();
        if let Some(base) = base_tick {
            if p.starttime_ticks >= base {
                p.delta_ticks_after_sandbox = Some(p.starttime_ticks - base);
            }
        }
        if p.comm != "pause" && p.parent_comm.as_deref().is_some_and(is_shim_comm) {
            p.is_shim_exec_child = if let Some(ref cid) = p.container_id {
                container_shim_earliest
                    .get(&(uid.clone(), cid.clone()))
                    .is_some_and(|&(first_tick, first_pid)| {
                        (p.starttime_ticks, p.host_pid) != (first_tick, first_pid)
                    })
            } else {
                p.delta_ticks_after_sandbox.is_some_and(|d| d >= 100)
            };
        }
    }
}

fn inspect_pod_mount_namespace(kernel: &LinuxKernel, mnt_ns_va: u64) -> Vec<HostMountExposure> {
    let Some(ns_root_off) = kernel.isf.field_offset("mnt_namespace", "root") else {
        return Vec::new();
    };
    let Some(mnt_mountpoint_off) = kernel.isf.field_offset("mount", "mnt_mountpoint") else {
        return Vec::new();
    };
    let Some(mnt_off) = kernel.isf.field_offset("mount", "mnt") else {
        return Vec::new();
    };
    let Some(mnt_mounts_off) = kernel.isf.field_offset("mount", "mnt_mounts") else {
        return Vec::new();
    };
    let Some(mnt_child_off) = kernel.isf.field_offset("mount", "mnt_child") else {
        return Vec::new();
    };
    let Some(vfsmount_root_off) = kernel.isf.field_offset("vfsmount", "mnt_root") else {
        return Vec::new();
    };
    let mnt_devname_off = kernel.isf.field_offset("mount", "mnt_devname");

    let Ok(root_mnt_va) = kernel.layer.read_u64(mnt_ns_va + ns_root_off) else {
        return Vec::new();
    };
    if !is_kvaddr(root_mnt_va) {
        return Vec::new();
    }

    let mut exposures = Vec::new();
    let mut seen_mounts = HashSet::new();
    let mut seen_exposures = HashSet::new();
    let mut queue = VecDeque::new();
    seen_mounts.insert(root_mnt_va);
    queue.push_back((root_mnt_va, "/".to_string()));

    while let Some((mnt_va, mnt_path)) = queue.pop_front() {
        if seen_mounts.len() >= 256 {
            break;
        }
        let parent_root_dentry = kernel
            .layer
            .read_u64(mnt_va + mnt_off + vfsmount_root_off)
            .ok()
            .filter(|&d| is_kvaddr(d));

        let head = mnt_va + mnt_mounts_off;
        let Ok(mut cur_list) = kernel.layer.read_u64(head) else {
            continue;
        };
        let mut seen_list = HashSet::new();
        for _ in 0..256 {
            if !is_kvaddr(cur_list) || cur_list == head || !seen_list.insert(cur_list) {
                break;
            }
            let child_mnt = cur_list.wrapping_sub(mnt_child_off);
            let next_list = kernel.layer.read_u64(cur_list).unwrap_or(head);
            cur_list = next_list;

            if !is_kvaddr(child_mnt) || !seen_mounts.insert(child_mnt) {
                continue;
            }

            let mp_dentry = kernel
                .layer
                .read_u64(child_mnt + mnt_mountpoint_off)
                .ok()
                .filter(|&d| is_kvaddr(d));
            let rel_mp = mp_dentry
                .map(|d| resolve_mount_dentry_relative(kernel, d, parent_root_dentry))
                .unwrap_or_default();
            let child_mountpoint = join_mount_paths(&mnt_path, &rel_mp);

            let child_root_dentry = kernel
                .layer
                .read_u64(child_mnt + mnt_off + vfsmount_root_off)
                .ok()
                .filter(|&d| is_kvaddr(d));
            let source_path = child_root_dentry
                .map(|d| resolve_dentry_path(kernel, d, None))
                .unwrap_or_default();
            let devname = mnt_devname_off
                .and_then(|o| kernel.layer.read_u64(child_mnt + o).ok())
                .filter(|&p| is_kvaddr(p))
                .and_then(|p| kernel.layer.read_cstring(p, 128).ok());

            if let Some(exposure_kind) =
                classify_host_mount_exposure(&child_mountpoint, &source_path, devname.as_deref())
            {
                let key = (
                    child_mountpoint.clone(),
                    source_path.clone(),
                    exposure_kind.clone(),
                );
                if seen_exposures.insert(key) {
                    exposures.push(HostMountExposure {
                        mountpoint: child_mountpoint.clone(),
                        source_path,
                        devname,
                        exposure_kind,
                    });
                }
            }

            queue.push_back((child_mnt, child_mountpoint));
        }
    }

    exposures
}

fn resolve_mount_dentry_relative(
    kernel: &LinuxKernel,
    mut dentry_va: u64,
    stop_dentry: Option<u64>,
) -> String {
    let Some(d_parent_off) = kernel.isf.field_offset("dentry", "d_parent") else {
        return String::new();
    };
    let Some(d_name_name_off) = kernel.isf.nested_offset("dentry", "d_name.name") else {
        return String::new();
    };
    let mut parts = Vec::new();
    let mut seen = HashSet::new();
    for _ in 0..64 {
        if !is_kvaddr(dentry_va) || !seen.insert(dentry_va) || Some(dentry_va) == stop_dentry {
            break;
        }
        let parent = kernel.layer.read_u64(dentry_va + d_parent_off).unwrap_or(0);
        let name_ptr = kernel
            .layer
            .read_u64(dentry_va + d_name_name_off)
            .unwrap_or(0);
        let name = if is_kvaddr(name_ptr) {
            kernel.layer.read_cstring(name_ptr, 256).unwrap_or_default()
        } else {
            String::new()
        };
        if parent == dentry_va || !is_kvaddr(parent) {
            if !name.is_empty() && name != "/" && stop_dentry.is_none() {
                parts.push(name);
            }
            break;
        }
        if !name.is_empty() && name != "/" {
            parts.push(name);
        }
        dentry_va = parent;
    }
    if parts.is_empty() {
        return "/".to_string();
    }
    parts.reverse();
    format!("/{}", parts.join("/"))
}

fn join_mount_paths(parent: &str, rel: &str) -> String {
    let p = parent.trim_end_matches('/');
    let r = rel.trim_start_matches('/');
    if r.is_empty() {
        if p.is_empty() {
            "/".to_string()
        } else {
            p.to_string()
        }
    } else if p.is_empty() {
        format!("/{r}")
    } else {
        format!("{p}/{r}")
    }
}

pub fn classify_host_mount_exposure(
    mountpoint: &str,
    source_path: &str,
    devname: Option<&str>,
) -> Option<String> {
    let mp = mountpoint.to_ascii_lowercase();
    let sp = source_path.to_ascii_lowercase();
    if crate::cri_wire::is_cri_socket_path(Some(&mp))
        || crate::cri_wire::is_cri_socket_path(Some(&sp))
        || mp.contains("/run/containerd")
        || sp.contains("/run/containerd")
        || mp.contains("/run/k3s/containerd")
        || sp.contains("/run/k3s/containerd")
        || mp == "/containerd"
        || mp.ends_with("/containerd")
        || mp.ends_with("/crio")
        || sp == "/containerd"
        || sp == "/containerd/containerd.sock"
        || sp == "/k3s/containerd"
        || sp == "/k3s/containerd/containerd.sock"
        || sp == "/crio"
        || sp == "/crio/crio.sock"
    {
        return Some("runtime_socket".to_string());
    }
    if mp.contains("/var/lib/kubelet")
        || sp.contains("/var/lib/kubelet")
        || mp.contains("/etc/kubernetes")
        || sp.contains("/etc/kubernetes")
        || mp.contains("/etc/rancher/k3s")
        || sp.contains("/etc/rancher/k3s")
    {
        return Some("kubelet_dir".to_string());
    }
    if mp != "/" && sp == "/" {
        if let Some(dev) = devname {
            let dl = dev.to_ascii_lowercase();
            let is_block_dev = dl.starts_with("/dev/")
                && !dl.starts_with("/dev/pts")
                && !dl.starts_with("/dev/shm")
                && !dl.starts_with("/dev/mqueue");
            let is_pod_injected_single = mp.starts_with("/var/run/secrets/")
                || mp.starts_with("/proc")
                || mp.starts_with("/sys")
                || mp.starts_with("/dev");
            if is_block_dev && !is_pod_injected_single {
                return Some("host_root".to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pod_exec(path: Option<&str>, fs: Option<&str>) -> ProcessRecord {
        ProcessRecord {
            pod_uid: Some("pod".into()),
            exe_path: Some("/usr/local/bin/tool".into()),
            exec_backing_path: path.map(str::to_owned),
            exec_backing_fs_type: fs.map(str::to_owned),
            ..Default::default()
        }
    }

    #[test]
    fn snapshot_layers_require_scan_or_positive_upper_evidence() {
        let root = "/var/lib/containerd/snapshots/97/fs";
        let path = format!("{root}/usr/local/bin/tool");
        let mut p = pod_exec(Some(&path), Some("ext4"));
        for (scanned, upper, deleted, fs, expected) in [
            (true, false, false, "ext4", "overlay_lower"),
            (false, false, false, "ext4", "unknown"),
            (true, true, false, "ext4", "overlay_upper"),
            (true, true, true, "ext4", "overlay_upper"),
            (false, true, false, "ext4", "overlay_upper"),
            (true, true, false, "overlay", "unknown"),
        ] {
            let dirs = if upper {
                BTreeSet::from([root.to_string()])
            } else {
                BTreeSet::new()
            };
            p.exe_unlinked = deleted;
            p.exec_backing_fs_type = Some(fs.into());
            finalize_process_exec_layers(
                std::slice::from_mut(&mut p),
                &dirs,
                &Default::default(),
                scanned,
            );
            assert_eq!(p.exec_layer.as_deref(), Some(expected));
            assert_eq!(p.exe_unlinked, deleted);
        }
    }

    #[test]
    fn tmpfs_memfd_volume_and_unlinked_keep_independent_deletion_state() {
        let mut ps = [
            pod_exec(Some("/dev/shm/tool"), Some("tmpfs")),
            pod_exec(Some("/tool"), None),
            pod_exec(None, Some("tmpfs")),
            pod_exec(Some("/memfd:code (deleted)"), Some("tmpfs")),
            pod_exec(
                Some("/var/lib/kubelet/pods/p/volumes/kubernetes.io~empty-dir/v/bin"),
                Some("ext4"),
            ),
            pod_exec(
                Some("/var/lib/kubelet/pods/p/volumes/kubernetes.io~csi/pvc/mount/bin"),
                Some("xfs"),
            ),
            pod_exec(None, None),
            pod_exec(Some("/tmp/tool"), Some("overlay")),
            pod_exec(Some("/tmp/tool"), Some("ext4")),
            pod_exec(Some("/var/lib/kubelet/pods/p/bin"), None),
            pod_exec(Some("/tmp/memfd:ordinary-file"), Some("ext4")),
            ProcessRecord::default(),
        ];
        ps[0].exe_unlinked = true;
        ps[1].exec_backing_magic = Some(crate::vma::TMPFS_MAGIC);
        ps[2].exe_path = Some("memfd:code (deleted)".into());
        ps[4].exe_unlinked = true;
        ps[6].exe_unlinked = true;
        finalize_process_exec_layers(&mut ps, &Default::default(), &Default::default(), true);
        assert_eq!(
            ps.each_ref().map(|p| p.exec_layer.as_deref()),
            [
                Some("tmpfs"),
                Some("tmpfs"),
                Some("memfd"),
                Some("memfd"),
                Some("volume"),
                Some("volume"),
                Some("unlinked"),
                Some("unknown"),
                Some("unknown"),
                Some("unknown"),
                Some("unknown"),
                None,
            ]
        );
        assert_eq!(ps[2].exec_backing_path, ps[2].exe_path);
        assert!(ps[0].exe_unlinked && ps[4].exe_unlinked);
    }

    #[test]
    fn bind_mount_evidence_is_scoped_to_namespace_and_whole_path_components() {
        use kkrow_core::isolation::{
            HostAccessRecord, IsolationSnapshot, MountRecord, NamespaceIdentity, Observed,
            TaskIsolationRecord,
        };
        let mut isolation = IsolationSnapshot::default();
        isolation.tasks.push(TaskIsolationRecord {
            host_tid: 10,
            host_tgid: 10,
            namespaces: [(
                "mount".into(),
                Observed::observed(NamespaceIdentity {
                    address: 42,
                    inum: Some(82),
                    ..Default::default()
                }),
            )]
            .into(),
            ..Default::default()
        });
        isolation.mounts.push(MountRecord {
            namespace_address: 42,
            mount_address: 64,
            host_paths: vec!["/data/bind/".into(), "/".into(), "/dev".into()],
            ..Default::default()
        });
        isolation.accesses.push(HostAccessRecord {
            resource_kind: "mapped_mount".into(),
            mount_address: Some(64),
            ..Default::default()
        });
        let mut ps = [
            (10, "/data/bind/tool", "xfs"),
            (11, "/data/bind/tool", "ext4"),
            (12, "/data/bind", "ext4"),
            (10, "/data/bind-other/tool", "ext4"),
            (10, "/host/bin/tool", "ext4"),
            (10, "/proc/self/exe", "ext4"),
            (10, "/dev/tool", "ext4"),
            (10, "/sys/tool", "ext4"),
            (10, "/unrelated", "ext4"),
            (10, "/data/bind/tool", "overlay"),
        ]
        .map(|(pid, path, fs)| ProcessRecord {
            host_pid: pid,
            host_mounts: ["/host/bin", "/", "/proc", "/sys"]
                .map(|p| HostMountExposure {
                    source_path: p.into(),
                    ..Default::default()
                })
                .into(),
            ..pod_exec(Some(path), Some(fs))
        });
        ps[2].mntns_inum = Some(82);
        finalize_process_exec_layers(&mut ps, &Default::default(), &isolation, true);
        assert_eq!(
            ps.each_ref().map(|p| p.exec_layer.as_deref().unwrap()),
            [
                "volume", "unknown", "volume", "unknown", "volume", "unknown", "unknown",
                "unknown", "unknown", "unknown",
            ]
        );
    }

    #[test]
    fn finalize_lineage_flags_only_subsequent_shim_children_in_container() {
        let uid = "11111111-1111-1111-1111-111111111111".to_string();
        let cid = "abcdef0123456789".to_string();
        let mut procs = vec![
            ProcessRecord {
                process_key: "100:10".to_string(),
                host_pid: 100,
                host_tgid: 100,
                ppid: 1,
                comm: "containerd-shim".to_string(),
                starttime_ticks: 10,
                ..Default::default()
            },
            ProcessRecord {
                process_key: "101:20".to_string(),
                host_pid: 101,
                host_tgid: 101,
                ppid: 100,
                comm: "pause".to_string(),
                starttime_ticks: 20,
                pod_uid: Some(uid.clone()),
                ..Default::default()
            },
            ProcessRecord {
                process_key: "102:30".to_string(),
                host_pid: 102,
                host_tgid: 102,
                ppid: 100,
                comm: "report-api".to_string(),
                starttime_ticks: 30,
                pod_uid: Some(uid.clone()),
                container_id: Some(cid.clone()),
                ..Default::default()
            },
            ProcessRecord {
                process_key: "150:450".to_string(),
                host_pid: 150,
                host_tgid: 150,
                ppid: 100,
                comm: "sh".to_string(),
                starttime_ticks: 450,
                pod_uid: Some(uid.clone()),
                container_id: Some(cid.clone()),
                ..Default::default()
            },
        ];
        finalize_process_lineage(&mut procs);
        assert_eq!(procs[2].parent_comm.as_deref(), Some("containerd-shim"));
        assert!(!procs[2].is_shim_exec_child);
        assert_eq!(procs[2].delta_ticks_after_sandbox, Some(10));

        assert_eq!(procs[3].parent_comm.as_deref(), Some("containerd-shim"));
        assert!(procs[3].is_shim_exec_child);
        assert_eq!(procs[3].delta_ticks_after_sandbox, Some(430));
    }

    #[test]
    fn classifies_host_mounts_without_flagging_normal_pod_paths() {
        assert_eq!(
            classify_host_mount_exposure(
                "/host/run/containerd/containerd.sock",
                "/containerd/containerd.sock",
                Some("tmpfs")
            )
            .as_deref(),
            Some("runtime_socket")
        );
        assert_eq!(
            classify_host_mount_exposure("/host-run/containerd", "/k3s/containerd", Some("tmpfs"))
                .as_deref(),
            Some("runtime_socket")
        );
        assert_eq!(
            classify_host_mount_exposure("/hostfs", "/", Some("/dev/vda1")).as_deref(),
            Some("host_root")
        );
        assert_eq!(
            classify_host_mount_exposure("/", "/", Some("overlay")),
            None
        );
        assert_eq!(
            classify_host_mount_exposure(
                "/var/run/secrets/kubernetes.io/serviceaccount",
                "/",
                Some("tmpfs")
            ),
            None
        );
    }

    #[test]
    fn syscall_symbol_prefix_and_sockaddr_decoders() {
        assert_eq!(
            strip_syscall_symbol_prefix("__x64_sys_openat").as_deref(),
            Some("openat")
        );
        assert_eq!(
            strip_syscall_symbol_prefix("__ia32_sys_execve").as_deref(),
            Some("execve")
        );
        assert_eq!(strip_syscall_symbol_prefix("__x64_sys_ni_syscall"), None);

        // AF_INET 192.0.2.10:8443
        let mut inet = vec![0u8; 16];
        inet[0..2].copy_from_slice(&2u16.to_le_bytes());
        inet[2..4].copy_from_slice(&8443u16.to_be_bytes());
        inet[4..8].copy_from_slice(&[192, 0, 2, 10]);
        assert_eq!(
            parse_sockaddr_bytes(&inet).as_deref(),
            Some("192.0.2.10:8443")
        );

        // AF_INET6 ::ffff:198.51.100.7:443
        let mut inet6 = vec![0u8; 28];
        inet6[0..2].copy_from_slice(&10u16.to_le_bytes());
        inet6[2..4].copy_from_slice(&443u16.to_be_bytes());
        inet6[18..20].copy_from_slice(&[0xff, 0xff]);
        inet6[20..24].copy_from_slice(&[198, 51, 100, 7]);
        assert_eq!(
            parse_sockaddr_bytes(&inet6).as_deref(),
            Some("198.51.100.7:443")
        );

        // AF_UNIX pathname and abstract
        let mut unix_path = vec![0u8; 32];
        unix_path[0..2].copy_from_slice(&1u16.to_le_bytes());
        unix_path[2..16].copy_from_slice(b"/tmp/test.sock");
        assert_eq!(
            parse_sockaddr_bytes(&unix_path).as_deref(),
            Some("unix:/tmp/test.sock")
        );
        let mut unix_abs = vec![0u8; 16];
        unix_abs[0..2].copy_from_slice(&1u16.to_le_bytes());
        unix_abs[2] = 0;
        unix_abs[3..10].copy_from_slice(b"service");
        assert_eq!(
            parse_sockaddr_bytes(&unix_abs).as_deref(),
            Some("unix:@service")
        );
    }
}

#[cfg(test)]
mod coverage_tests {
    use super::CoverageRecord;

    #[test]
    fn budget_status_tracks_actual_omissions_including_empty_scans() {
        for (observed, skipped, status) in [
            (0, 0, "complete_for_policy"),
            (42, 0, "complete_for_policy"),
            (65536, 2, "budget_exceeded"),
        ] {
            let row = CoverageRecord::budget(
                "kernel_fds",
                "live_processes",
                observed,
                skipped,
                65536,
                "FDs / processes",
            );
            assert_eq!(row.status, status);
            assert_eq!(row.limit_value, Some(65536));
            assert_eq!(
                (row.observed_count, row.skipped_count),
                (observed as i64, skipped)
            );
        }
    }
}

#[cfg(test)]
mod fd_scan_tests {
    use super::*;

    // Both arrays start inside a page. A read crossing a page or the end of an
    // allocation fails, just as a filtered capture would at a missing neighbor.
    const POINTERS: u64 = 0xffff_8880_0000_0010;
    const BITMAP: u64 = 0xffff_8880_0200_0018;
    const FILE: u64 = 0xffff_8880_0300_0000;

    struct Table {
        pointers: Vec<u8>,
        bitmap: Vec<u8>,
        holes: Vec<u64>,
        reads: std::cell::Cell<usize>,
    }

    impl Table {
        fn new(slots: usize, installed: &[usize]) -> Self {
            let mut table = Self {
                pointers: vec![0; slots * 8],
                bitmap: vec![0; slots.div_ceil(64) * 8],
                holes: Vec::new(),
                reads: Default::default(),
            };
            for &fd in installed {
                table.pointers[fd * 8..fd * 8 + 8].copy_from_slice(&FILE.to_le_bytes());
                table.bitmap[fd / 8] |= 1 << (fd % 8);
            }
            table
        }

        fn read(&self, addr: u64, len: usize) -> Option<Vec<u8>> {
            self.reads.set(self.reads.get() + 1);
            assert_eq!(addr / 4096, (addr + len as u64 - 1) / 4096);
            if self.holes.contains(&(addr & !4095)) {
                return None;
            }
            let (base, bytes) = if addr >= BITMAP {
                (BITMAP, &self.bitmap)
            } else {
                (POINTERS, &self.pointers)
            };
            let i = (addr - base) as usize;
            Some(bytes.get(i..i + len)?.to_vec())
        }

        fn scan(
            &self,
            size: usize,
            bitmap: Option<u64>,
            per_process: usize,
            remaining: usize,
        ) -> (Vec<usize>, CoverageRecord) {
            let (installed, omitted) = scan_fd_slots(
                size,
                Some(POINTERS),
                bitmap,
                FdBudget {
                    per_process,
                    remaining,
                },
                |a, n| self.read(a, n),
            );
            let mut coverage = LiveFdCoverage::default();
            coverage.record(37, per_process, &omitted);
            let row = coverage.finish(installed.len());
            (
                installed
                    .into_iter()
                    .map(|(fd, ptr)| {
                        assert_eq!(ptr, FILE);
                        fd
                    })
                    .collect(),
                row,
            )
        }
    }

    #[test]
    fn sparse_target_and_non_target_fds_cross_the_old_boundaries() {
        let fds = [10, 511, 512, 4095, 4096, 8192, 65535];
        for cap in [OTHER_FD_LIMIT, PROCESS_FD_LIMIT] {
            let mut t = Table::new(65536, &fds);
            t.bitmap[1] = 0; // clear bit while fd[10] still has the historical pointer
            t.bitmap[2] = 1; // reserved but not installed
            let (actual, row) = t.scan(65536, Some(BITMAP), cap, MAX_TOTAL_LIVE_FDS);
            assert_eq!(actual, fds);
            assert_eq!(
                (row.skipped_count, row.status.as_str()),
                (0, "complete_for_policy")
            );
            // The scanner checks each table page once, including those whose
            // bitmap is clear, so a high pointer cannot silently disappear.
            assert!(t.reads.get() <= 132);
        }
    }

    #[test]
    fn clear_bitmap_with_a_high_file_pointer_reports_the_conflicting_slot() {
        for cap in [OTHER_FD_LIMIT, PROCESS_FD_LIMIT] {
            let mut t = Table::new(cap + 2, &[cap - 1, cap, cap + 1]);
            t.bitmap[cap / 8] &= !1;
            let (actual, row) = t.scan(cap + 2, Some(BITMAP), cap, MAX_TOTAL_LIVE_FDS);
            assert_eq!(actual, [cap - 1, cap + 1]);
            assert_eq!((row.skipped_count, row.status.as_str()), (1, "capped"));
            assert!(row.reason.contains(&format!(
                "PID 37: 1 FD slots [{cap}] with a file pointer but a clear open_fds bit"
            )));
        }
    }

    #[test]
    fn missing_null_and_partly_unreadable_bitmaps_fall_back_to_pointer_pages() {
        let fds = [10, 512, 4096, 32768, 65535];
        let mut t = Table::new(65536, &fds);
        t.holes.push((BITMAP & !4095) + 4096);
        // Prove fallback for just the missing bitmap page by clearing a high bit
        // there; the following readable bitmap page must also still be used.
        t.bitmap[32768 / 8] = 0;
        for bitmap in [None, Some(0), Some(BITMAP)] {
            let (actual, row) = t.scan(65536, bitmap, OTHER_FD_LIMIT, MAX_TOTAL_LIVE_FDS);
            assert_eq!(actual, fds);
            assert_eq!(row.skipped_count, 0);
        }
    }

    #[test]
    fn a_missing_pointer_page_preserves_both_neighbors_and_reports_exact_slots() {
        let mut t = Table::new(8193, &[509, 510, 513, 1022, 8192]);
        t.holes.push((POINTERS & !4095) + 4096); // FD 510..=1021
        for (bitmap, count, details) in [
            (Some(BITMAP), 2, "2 marked open"),
            (None, 512, "512 without a readable open_fds bitmap"),
        ] {
            let (actual, row) = t.scan(8193, bitmap, OTHER_FD_LIMIT, MAX_TOTAL_LIVE_FDS);
            assert_eq!(actual, [509, 1022, 8192]);
            assert_eq!(row.status, "capped");
            assert_eq!(row.skipped_count, count);
            assert!(row.reason.contains(details) && row.reason.contains("PID 37"));
            assert!(row.reason.contains(if bitmap.is_some() {
                "[510, 513]"
            } else {
                "[510-1021]"
            }));
        }
    }

    #[test]
    fn process_budgets_count_installed_files_and_only_warn_on_overflow() {
        for (cap, count) in [(OTHER_FD_LIMIT, 600), (PROCESS_FD_LIMIT, 4100)] {
            let fds: Vec<_> = (0..count).map(|i| i * 2).collect();
            let t = Table::new(count * 2, &fds);
            let (actual, row) = t.scan(count * 2, Some(BITMAP), cap, MAX_TOTAL_LIVE_FDS);
            assert_eq!(actual, fds[..cap]);
            assert_eq!(row.status, "capped");
            assert_eq!(row.skipped_count, (count - cap) as i64);
            assert!(row.reason.contains("per-process budget"));
            let (_, exact) = t.scan(cap * 2, Some(BITMAP), cap, cap);
            assert_eq!(exact.skipped_count, 0);
        }
    }

    #[test]
    fn corrupt_table_size_is_bounded_and_reports_uninspected_slots_separately() {
        let t = Table::new(FD_SLOT_LIMIT, &[0, FD_SLOT_LIMIT - 1]);
        let (actual, row) = t.scan(
            u32::MAX as usize,
            Some(BITMAP),
            OTHER_FD_LIMIT,
            MAX_TOTAL_LIVE_FDS,
        );
        assert_eq!(actual, [0, FD_SLOT_LIMIT - 1]);
        assert_eq!(
            row.skipped_count,
            i64::from(u32::MAX) - FD_SLOT_LIMIT as i64
        );
        assert_eq!(row.status, "capped");
        assert!(row
            .reason
            .contains("uninspected slots starting at FD 1048576"));
        assert!(t.reads.get() <= 2082);
    }

    #[test]
    fn exhausted_budgets_bound_large_sparse_table_reads_and_report_uninspected_slots() {
        let t = Table::new(FD_SLOT_LIMIT, &[0, 1, FD_SLOT_LIMIT - 1]);
        for (bitmap, per_process, remaining, first_uninspected) in [
            (Some(BITMAP), OTHER_FD_LIMIT, 0, 0),
            (None, OTHER_FD_LIMIT, 1, 64),
            (Some(BITMAP), 1, MAX_TOTAL_LIVE_FDS, 64),
        ] {
            let before = t.reads.get();
            let (actual, row) = t.scan(FD_SLOT_LIMIT, bitmap, per_process, remaining);
            assert_eq!(actual, [0][..remaining.min(1)]);
            assert_eq!(
                row.skipped_count,
                (FD_SLOT_LIMIT - first_uninspected) as i64 + i64::from(first_uninspected != 0)
            );
            assert!(row.reason.contains(&format!(
                "uninspected slots starting at FD {first_uninspected} (budget exhausted)"
            )));
            assert!(t.reads.get() - before <= 2);
        }
    }

    #[test]
    fn global_budget_mid_process_and_whole_process_count_only_installed_fds() {
        let t = Table::new(100, &[0, 2, 95]);
        for (remaining, count) in [(2, 1), (0, 3)] {
            let (actual, row) = t.scan(100, Some(BITMAP), OTHER_FD_LIMIT, remaining);
            assert_eq!(actual.len(), remaining);
            assert_eq!(
                (row.observed_count, row.skipped_count),
                (remaining as i64, count)
            );
            assert_eq!(row.status, "capped");
            assert!(row.reason.contains("open FDs over the node budget"));
        }
        let (_, empty) = Table::new(100, &[]).scan(100, Some(BITMAP), OTHER_FD_LIMIT, 0);
        assert_eq!(empty.skipped_count, 0);
    }
}
