use crate::processes::{
    extract_container_id_from_cgroup, is_kvaddr, read_cgroup_path, read_kernfs_path,
    resolve_dentry_path,
};
use anyhow::Result;
use rrudrok_core::capture::RangeStatus;
use rrudrok_core::elf_core::extract_pod_uid_from_cgroup;
use rrudrok_core::linux::LinuxKernel;
use rrudrok_core::tls_crypto::carve_tls_ciphertext_records;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SlabDeadTaskRecord {
    pub task_address: String,
    pub host_pid: Option<i64>,
    pub host_tgid: Option<i64>,
    #[serde(default)]
    pub ppid: Option<i64>,
    pub comm: Option<String>,
    pub state: String,
    pub exit_code: Option<i64>,
    pub term_signal: Option<i64>,
    pub exit_status: Option<i64>,
    pub oom_score_adj: Option<i64>,
    pub signal_tty_va: Option<String>,
    pub live_fields_mask: i64,
    pub zeroed_fields_count: i64,
    pub start_boottime_ns: Option<i64>,
    #[serde(default)]
    pub uid: Option<u32>,
    #[serde(default)]
    pub euid: Option<u32>,
    #[serde(default)]
    pub cap_effective: Option<u64>,
    #[serde(default)]
    pub mm_address: Option<u64>,
    pub pod_uid: Option<String>,
    pub pod_name: Option<String>,
    pub container_id: Option<String>,
    pub cgroup_path: Option<String>,
    pub fields_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlabNamespaceRecord {
    pub nsproxy_address: String,
    pub nodename: Option<String>,
    pub netns_inum: Option<i64>,
    pub mntns_inum: Option<i64>,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VfsResidualRecord {
    pub inode_address: String,
    pub fs_kind: String,
    pub path: String,
    pub vfs_state: String,
    pub unlinked: i64,
    pub size_bytes: Option<i64>,
    pub cached_bytes: Option<i64>,
    pub preview_text: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PodPathHint {
    pub pod_uid: String,
    pub pod_namespace: Option<String>,
    pub pod_name: Option<String>,
    pub container_name: Option<String>,
    pub source: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResidualTlsSkbRecord {
    pub skb_address: String,
    pub src_ip: Option<String>,
    pub src_port: Option<i64>,
    pub dst_ip: Option<String>,
    pub dst_port: Option<i64>,
    #[serde(skip)]
    pub raw_bytes: Vec<u8>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SlabScanResult {
    pub dead_tasks: Vec<SlabDeadTaskRecord>,
    pub namespaces: Vec<SlabNamespaceRecord>,
    pub vfs_residuals: Vec<VfsResidualRecord>,
    pub pod_hints: Vec<PodPathHint>,
    pub residual_tls_skbs: Vec<ResidualTlsSkbRecord>,
}

pub fn parse_var_log_pods_path(path: &str) -> Option<(String, String, String, Option<String>)> {
    // Pattern: /var/log/pods/<namespace>_<pod_name>_<uid>/<container_name>/...
    let marker = "/var/log/pods/";
    let idx = path.find(marker)?;
    let rest = &path[idx + marker.len()..];
    let mut segs = rest.split('/');
    let pod_dir = segs.next()?;
    let parts: Vec<&str> = pod_dir.rsplitn(3, '_').collect();
    if parts.len() != 3 {
        return None;
    }
    let uid = parts[0].to_string();
    let pod_name = parts[1].to_string();
    let namespace = parts[2].to_string();
    if uid.len() < 32 {
        return None;
    }
    let container_name = segs.next().filter(|s| !s.is_empty()).map(str::to_string);
    Some((namespace, pod_name, uid, container_name))
}

pub fn scan_slab(
    kernel: &LinuxKernel,
    live_tasks: &HashSet<u64>,
    live_nsproxies: &HashSet<u64>,
) -> Result<SlabScanResult> {
    scan_slab_with_live_skbs(kernel, live_tasks, live_nsproxies, &HashSet::new())
}

pub fn scan_slab_with_live_skbs(
    kernel: &LinuxKernel,
    live_tasks: &HashSet<u64>,
    live_nsproxies: &HashSet<u64>,
    live_skbs: &HashSet<u64>,
) -> Result<SlabScanResult> {
    let mut dead_tasks = Vec::new();
    let mut namespaces = Vec::new();
    let mut vfs_residuals = Vec::new();
    let mut pod_hints = Vec::new();
    let mut residual_tls_skbs = Vec::new();
    let mut seen_hint_keys: HashSet<(String, Option<String>)> = HashSet::new();

    let slab_caches_va = match kernel.symbol_va("slab_caches") {
        Some(va) => va,
        None => {
            return Ok(SlabScanResult::default());
        }
    };

    let skb_offs = SlabSkbOffsets::from_kernel(kernel);

    let list_off = kernel.isf.field_offset("kmem_cache", "list").unwrap_or(0);
    let name_off = kernel.isf.field_offset("kmem_cache", "name").unwrap_or(0);
    let size_off = kernel.isf.field_offset("kmem_cache", "size").unwrap_or(0);
    let slab_size = kernel
        .isf
        .type_size("slab")
        .or_else(|| kernel.isf.type_size("page"))
        .unwrap_or(64);
    let slab_cache_off = kernel
        .isf
        .field_offset("slab", "slab_cache")
        .or_else(|| kernel.isf.field_offset("page", "slab_cache"))
        .unwrap_or(if kernel.isf.type_size("slab").is_none() {
            24
        } else {
            8
        }) as usize;
    let slab_oo_off = kernel.isf.nested_offset("kmem_cache", "oo.x");
    let page_compound_head_off = kernel
        .isf
        .field_offset("page", "compound_head")
        .unwrap_or(8) as usize;

    let d_name_name_off = kernel.isf.nested_offset("dentry", "d_name.name");
    let d_name_len_off = kernel.isf.nested_offset("dentry", "d_name.len");
    let d_inode_off = kernel.isf.field_offset("dentry", "d_inode");
    let kn_name_off = kernel.isf.field_offset("kernfs_node", "name");

    let mut cur = match kernel.layer.read_u64(slab_caches_va) {
        Ok(v) if is_kvaddr(v) => v,
        _ => {
            return Ok(SlabScanResult::default());
        }
    };

    let mut seen_caches = HashSet::new();
    let mut target_caches: HashMap<u64, (String, u64, u64, u64)> = HashMap::new();

    for _ in 0..1024 {
        if cur == slab_caches_va || !is_kvaddr(cur) {
            break;
        }
        let cache_va = cur.wrapping_sub(list_off);
        if !seen_caches.insert(cache_va) {
            break;
        }

        let name_ptr = kernel.layer.read_u64(cache_va + name_off).unwrap_or(0);
        let cache_name = if is_kvaddr(name_ptr) {
            kernel.layer.read_cstring(name_ptr, 64).unwrap_or_default()
        } else {
            String::new()
        };

        if matches!(
            cache_name.as_str(),
            "task_struct"
                | "nsproxy"
                | "dentry"
                | "kernfs_node_cache"
                | "skbuff_head_cache"
                | "skbuff_fclone_cache"
        ) {
            let obj_size = kernel.layer.read_u32(cache_va + size_off).unwrap_or(0) as u64;
            let oo_x = slab_oo_off
                .and_then(|o| kernel.layer.read_u32(cache_va + o).ok())
                .unwrap_or(0);
            let objs_oo = (oo_x & 0xffff) as u64;
            let order = (oo_x >> 16) & 0xf;
            let slab_bytes = (4096u64 << order.min(6)).max(objs_oo * obj_size);
            if obj_size > 0 && obj_size <= slab_bytes {
                let objs_per_slab = if objs_oo > 0 {
                    objs_oo
                } else {
                    slab_bytes / obj_size
                };
                target_caches.insert(cache_va, (cache_name, obj_size, slab_bytes, objs_per_slab));
            }
        }

        cur = match kernel.layer.read_u64(cur) {
            Ok(v) if is_kvaddr(v) => v,
            _ => break,
        };
    }

    if target_caches.is_empty() {
        return Ok(SlabScanResult::default());
    }

    let mut seen_objs = HashSet::new();
    let mut seen_pfns = HashSet::new();
    let step = 16384u64;
    let s_size = slab_size as usize;

    for r in &kernel.case.ranges {
        if r.status != RangeStatus::Selected {
            continue;
        }
        let pfn0 = r.start >> 12;
        let pfn1 = (r.end.saturating_sub(1)) >> 12;
        let count = pfn1.saturating_sub(pfn0) + 1;
        let mut base_idx = 0u64;
        while base_idx < count {
            let take = (count - base_idx).min(step);
            let va = kernel.vmemmap_base + (pfn0 + base_idx) * slab_size;
            if let Ok(buf) = kernel.layer.read(va, (take as usize) * s_size) {
                for (i, chunk) in buf.chunks_exact(s_size).enumerate() {
                    let mut kc_ptr = u64::from_le_bytes(
                        chunk[slab_cache_off..slab_cache_off + 8]
                            .try_into()
                            .unwrap(),
                    );
                    let mut hpfn = pfn0 + base_idx + (i as u64);

                    // Compound slab tail page propagation to head PFN
                    if !target_caches.contains_key(&kc_ptr)
                        && page_compound_head_off + 8 <= chunk.len()
                    {
                        let chead = u64::from_le_bytes(
                            chunk[page_compound_head_off..page_compound_head_off + 8]
                                .try_into()
                                .unwrap(),
                        );
                        if (chead & 1) != 0 {
                            let head_struct_va = chead - 1;
                            if head_struct_va >= kernel.vmemmap_base {
                                let delta = head_struct_va - kernel.vmemmap_base;
                                if delta % slab_size == 0 {
                                    let head_pfn = delta / slab_size;
                                    if !seen_pfns.contains(&head_pfn) {
                                        if let Ok(hk) = kernel
                                            .layer
                                            .read_u64(head_struct_va + slab_cache_off as u64)
                                        {
                                            kc_ptr = hk;
                                            hpfn = head_pfn;
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if let Some((cname, obj_size, _slab_bytes, objs_per_slab)) =
                        target_caches.get(&kc_ptr)
                    {
                        if !seen_pfns.insert(hpfn) {
                            continue;
                        }
                        let page_va = kernel.direct_base + (hpfn << 12);
                        for idx in 0..*objs_per_slab {
                            let obj_va = page_va + idx * obj_size;
                            if !seen_objs.insert(obj_va) {
                                continue;
                            }
                            match cname.as_str() {
                                "task_struct" => {
                                    if !live_tasks.contains(&obj_va) {
                                        if let Some(rec) = inspect_dead_task(kernel, obj_va) {
                                            dead_tasks.push(rec);
                                        }
                                    }
                                }
                                "nsproxy" => {
                                    if let Some(rec) = inspect_nsproxy(
                                        kernel,
                                        obj_va,
                                        live_nsproxies.contains(&obj_va),
                                    ) {
                                        namespaces.push(rec);
                                    }
                                }
                                "dentry" => {
                                    let need_residual = vfs_residuals.len() < 2048;
                                    let (maybe_rec, maybe_hint) = inspect_dentry_residual(
                                        kernel,
                                        obj_va,
                                        d_name_name_off,
                                        d_name_len_off,
                                        d_inode_off,
                                        need_residual,
                                    );
                                    if let Some(h) = maybe_hint {
                                        if seen_hint_keys
                                            .insert((h.pod_uid.clone(), h.pod_name.clone()))
                                        {
                                            pod_hints.push(h);
                                        }
                                    }
                                    if need_residual {
                                        if let Some(rec) = maybe_rec {
                                            vfs_residuals.push(rec);
                                        }
                                    }
                                }
                                "kernfs_node_cache" => {
                                    let need_residual = vfs_residuals.len() < 2048;
                                    let (maybe_rec, maybe_hint) = inspect_kernfs_residual(
                                        kernel,
                                        obj_va,
                                        kn_name_off,
                                        need_residual,
                                    );
                                    if let Some(h) = maybe_hint {
                                        if seen_hint_keys
                                            .insert((h.pod_uid.clone(), h.pod_name.clone()))
                                        {
                                            pod_hints.push(h);
                                        }
                                    }
                                    if need_residual {
                                        if let Some(rec) = maybe_rec {
                                            vfs_residuals.push(rec);
                                        }
                                    }
                                }
                                "skbuff_head_cache" | "skbuff_fclone_cache"
                                    if residual_tls_skbs.len() < 512
                                        && !live_skbs.contains(&obj_va) =>
                                {
                                    if let Some(rec) =
                                        inspect_residual_tls_skb(kernel, obj_va, &skb_offs)
                                    {
                                        residual_tls_skbs.push(rec);
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            base_idx += take;
        }
    }

    Ok(SlabScanResult {
        dead_tasks,
        namespaces,
        vfs_residuals,
        pod_hints,
        residual_tls_skbs,
    })
}

struct SlabSkbOffsets {
    head: u64,
    tail: u64,
    end: u64,
    data_len: u64,
    network_header: Option<u64>,
    nr_frags: u64,
    frags: Option<u64>,
    page_size: u64,
    bv_page: u64,
    bv_len: u64,
    bv_offset: u64,
    frag_size: u64,
}

impl SlabSkbOffsets {
    fn from_kernel(kernel: &LinuxKernel) -> Self {
        Self {
            head: kernel.isf.field_offset("sk_buff", "head").unwrap_or(200),
            tail: kernel.isf.field_offset("sk_buff", "tail").unwrap_or(188),
            end: kernel.isf.field_offset("sk_buff", "end").unwrap_or(192),
            data_len: kernel
                .isf
                .field_offset("sk_buff", "data_len")
                .unwrap_or(116),
            network_header: kernel
                .isf
                .field_offset("sk_buff", "network_header")
                .or_else(|| {
                    kernel
                        .isf
                        .nested_offset("sk_buff", "headers.network_header")
                }),
            nr_frags: kernel
                .isf
                .field_offset("skb_shared_info", "nr_frags")
                .unwrap_or(1),
            frags: kernel.isf.field_offset("skb_shared_info", "frags"),
            page_size: kernel.isf.type_size("page").unwrap_or(64),
            bv_page: kernel.isf.field_offset("bio_vec", "bv_page").unwrap_or(0),
            bv_len: kernel.isf.field_offset("bio_vec", "bv_len").unwrap_or(8),
            bv_offset: kernel
                .isf
                .field_offset("bio_vec", "bv_offset")
                .unwrap_or(12),
            frag_size: kernel.isf.type_size("bio_vec").unwrap_or(16),
        }
    }
}

type ParsedIpTcpTuple = (Option<String>, Option<i64>, Option<String>, Option<i64>);

fn parse_ip_tcp_4tuple_at(buf: &[u8], off: usize) -> Option<ParsedIpTcpTuple> {
    let b0 = *buf.get(off)?;
    let ver = b0 >> 4;
    if ver == 4 {
        let ihl = ((b0 & 0x0f) as usize) * 4;
        if ihl < 20 || off + ihl + 4 > buf.len() {
            return None;
        }
        let tot_len = u16::from_be_bytes([buf[off + 2], buf[off + 3]]) as usize;
        if tot_len < ihl + 20 || tot_len > 16_800 || buf[off + 9] != 6 {
            return None;
        }
        let src = Ipv4Addr::new(buf[off + 12], buf[off + 13], buf[off + 14], buf[off + 15]);
        let dst = Ipv4Addr::new(buf[off + 16], buf[off + 17], buf[off + 18], buf[off + 19]);
        let sp = u16::from_be_bytes([buf[off + ihl], buf[off + ihl + 1]]) as i64;
        let dp = u16::from_be_bytes([buf[off + ihl + 2], buf[off + ihl + 3]]) as i64;
        if sp == 0 || dp == 0 {
            return None;
        }
        return Some((
            Some(src.to_string()),
            Some(sp),
            Some(dst.to_string()),
            Some(dp),
        ));
    }
    if ver == 6 && off + 44 <= buf.len() && buf[off + 6] == 6 {
        let src = Ipv6Addr::from(<[u8; 16]>::try_from(&buf[off + 8..off + 24]).ok()?);
        let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&buf[off + 24..off + 40]).ok()?);
        let src_s = src
            .to_ipv4_mapped()
            .map(|v| v.to_string())
            .unwrap_or_else(|| src.to_string());
        let dst_s = dst
            .to_ipv4_mapped()
            .map(|v| v.to_string())
            .unwrap_or_else(|| dst.to_string());
        let sp = u16::from_be_bytes([buf[off + 40], buf[off + 41]]) as i64;
        let dp = u16::from_be_bytes([buf[off + 42], buf[off + 43]]) as i64;
        if sp == 0 || dp == 0 {
            return None;
        }
        return Some((Some(src_s), Some(sp), Some(dst_s), Some(dp)));
    }
    None
}

fn inspect_residual_tls_skb(
    kernel: &LinuxKernel,
    obj_va: u64,
    offs: &SlabSkbOffsets,
) -> Option<ResidualTlsSkbRecord> {
    let skb_head = kernel.layer.read_u64(obj_va + offs.head).ok()?;
    if !is_kvaddr(skb_head) {
        return None;
    }
    let skb_tail = kernel.layer.read_u32(obj_va + offs.tail).ok()? as u64;
    let skb_end = kernel.layer.read_u32(obj_va + offs.end).ok()? as u64;
    if skb_tail < 40 || skb_tail > skb_end || skb_end > 65_536 {
        return None;
    }
    let read_lin = (skb_tail as usize).min(20_480);
    let mut buf = kernel.layer.read(skb_head, read_lin).ok()?;
    let data_len = kernel.layer.read_u32(obj_va + offs.data_len).unwrap_or(0);
    if data_len > 0 && data_len <= 65_536 && buf.len() < 20_480 {
        if let Some(f_off) = offs.frags {
            let shinfo = skb_head + skb_end;
            let nr_frags = kernel.layer.read_u8(shinfo + offs.nr_frags).unwrap_or(0) as usize;
            for fi in 0..nr_frags.min(8) {
                if buf.len() >= 20_480 {
                    break;
                }
                let f_va = shinfo + f_off + (fi as u64) * offs.frag_size;
                let bv_page = kernel.layer.read_u64(f_va + offs.bv_page).unwrap_or(0);
                let bv_len = kernel.layer.read_u32(f_va + offs.bv_len).unwrap_or(0) as usize;
                let bv_off = kernel.layer.read_u32(f_va + offs.bv_offset).unwrap_or(0) as u64;
                if is_kvaddr(bv_page)
                    && bv_page >= kernel.vmemmap_base
                    && bv_len > 0
                    && bv_len <= 32_768
                {
                    let pfn = (bv_page - kernel.vmemmap_base) / offs.page_size;
                    let phys = (pfn << 12) + bv_off;
                    let take = bv_len.min(20_480 - buf.len());
                    if let Ok(fb) = kernel.case.read_physical(phys, take) {
                        buf.extend_from_slice(&fb);
                    }
                }
            }
        }
    }

    if carve_tls_ciphertext_records(&buf, 1).is_empty() {
        return None;
    }

    let mut tuple = (None, None, None, None);
    if let Some(nh_off) = offs.network_header {
        if let Ok(nh) = kernel.layer.read_u16(obj_va + nh_off) {
            if let Some(t) = parse_ip_tcp_4tuple_at(&buf, nh as usize) {
                tuple = t;
            }
        }
    }
    if tuple.0.is_none() {
        let scan_end = buf.len().min(96);
        for off in 0..scan_end {
            if buf[off] == 0x45 {
                if let Some(t) = parse_ip_tcp_4tuple_at(&buf, off) {
                    tuple = t;
                    break;
                }
            }
        }
    }

    Some(ResidualTlsSkbRecord {
        skb_address: format!("{obj_va:#x}"),
        src_ip: tuple.0,
        src_port: tuple.1,
        dst_ip: tuple.2,
        dst_port: tuple.3,
        raw_bytes: buf,
    })
}

fn inspect_dead_task(kernel: &LinuxKernel, task_va: u64) -> Option<SlabDeadTaskRecord> {
    let pid_off = kernel.isf.field_offset("task_struct", "pid")?;
    let tgid_off = kernel.isf.field_offset("task_struct", "tgid")?;
    let comm_off = kernel.isf.field_offset("task_struct", "comm")?;
    let exit_code_off = kernel.isf.field_offset("task_struct", "exit_code");
    let start_off = kernel
        .isf
        .field_offset("task_struct", "start_boottime")
        .or_else(|| kernel.isf.field_offset("task_struct", "real_start_time"));
    let cgroups_off = kernel.isf.field_offset("task_struct", "cgroups");
    let nsproxy_off = kernel.isf.field_offset("task_struct", "nsproxy");

    let pid = kernel.layer.read_i32(task_va + pid_off).ok()? as i64;
    let tgid = kernel.layer.read_i32(task_va + tgid_off).ok()? as i64;
    if pid <= 0 || pid > 4_194_304 || tgid <= 0 || tgid > 4_194_304 {
        return None;
    }
    let comm = kernel.layer.read_cstring(task_va + comm_off, 16).ok()?;
    if comm.is_empty() || !comm.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        return None;
    }

    let exit_code = exit_code_off
        .and_then(|o| kernel.layer.read_i32(task_va + o).ok())
        .map(|v| v as i64);
    let term_signal = exit_code.map(|ec| ec & 0x7f).filter(|&s| s > 0);
    let exit_status = exit_code.map(|ec| (ec >> 8) & 0xff);
    let start_boottime_ns = start_off
        .and_then(|o| kernel.layer.read_u64(task_va + o).ok())
        .map(|v| v as i64);
    let cgroup_path = cgroups_off
        .and_then(|o| kernel.layer.read_u64(task_va + o).ok())
        .filter(|&v| is_kvaddr(v))
        .and_then(|css| read_cgroup_path(kernel, css));
    let _ns_va = nsproxy_off
        .and_then(|o| kernel.layer.read_u64(task_va + o).ok())
        .unwrap_or(0);

    // 9-field pointer decay audit
    let decay_fields = [
        "mm",
        "active_mm",
        "fs",
        "files",
        "nsproxy",
        "signal",
        "sighand",
        "cred",
        "real_parent",
    ];
    let mut audit_map = serde_json::Map::new();
    let mut live_fields_mask = 0i64;
    let mut zeroed_fields_count = 0i64;
    let mut sig_va_opt = None;
    let mut cred_va_opt = None;
    let mut real_parent_va_opt = None;
    let mut mm_va_opt = None;
    for (idx, fname) in decay_fields.iter().enumerate() {
        let ptr = kernel
            .isf
            .field_offset("task_struct", fname)
            .and_then(|o| kernel.layer.read_u64(task_va + o).ok())
            .unwrap_or(0);
        if is_kvaddr(ptr) {
            live_fields_mask |= 1i64 << idx;
            audit_map.insert((*fname).to_string(), serde_json::json!(format!("{ptr:#x}")));
            match *fname {
                "signal" => sig_va_opt = Some(ptr),
                "cred" => cred_va_opt = Some(ptr),
                "real_parent" => real_parent_va_opt = Some(ptr),
                "mm" => mm_va_opt = Some(ptr),
                _ => {}
            }
        } else {
            zeroed_fields_count += 1;
            audit_map.insert((*fname).to_string(), serde_json::json!("ZEROED"));
        }
    }
    let ppid = real_parent_va_opt
        .and_then(|rp| kernel.layer.read_i32(rp + tgid_off).ok())
        .filter(|&p| p > 0 && p <= 4_194_304)
        .map(|p| p as i64);
    let uid = cred_va_opt.and_then(|cv| {
        kernel
            .isf
            .field_offset("cred", "uid")
            .and_then(|o| kernel.layer.read_u32(cv + o).ok())
    });
    let euid = cred_va_opt.and_then(|cv| {
        kernel
            .isf
            .field_offset("cred", "euid")
            .and_then(|o| kernel.layer.read_u32(cv + o).ok())
    });
    let cap_effective = cred_va_opt.and_then(|cv| {
        kernel
            .isf
            .field_offset("cred", "cap_effective")
            .and_then(|o| kernel.layer.read_u64(cv + o).ok())
    });
    audit_map.insert(
        "cgroups".to_string(),
        serde_json::json!(if cgroup_path.is_some() {
            "INTACT"
        } else {
            "ZEROED"
        }),
    );
    audit_map.insert(
        "pid".to_string(),
        serde_json::json!(if pid > 0 { "INTACT" } else { "ZEROED" }),
    );

    let oom_score_adj = sig_va_opt.and_then(|sv| {
        kernel
            .isf
            .field_offset("signal_struct", "oom_score_adj")
            .and_then(|o| kernel.layer.read_u16(sv + o).ok())
            .map(|v| (v as i16) as i64)
    });
    let signal_tty_va = sig_va_opt
        .and_then(|sv| {
            kernel
                .isf
                .field_offset("signal_struct", "tty")
                .and_then(|o| kernel.layer.read_u64(sv + o).ok())
        })
        .filter(|&v| is_kvaddr(v))
        .map(|v| format!("{v:#x}"));

    let pod_uid = cgroup_path.as_deref().and_then(extract_pod_uid_from_cgroup);
    let container_id = cgroup_path
        .as_deref()
        .and_then(extract_container_id_from_cgroup);

    let fields_json = serde_json::Value::Object(audit_map).to_string();

    Some(SlabDeadTaskRecord {
        task_address: format!("{task_va:#x}"),
        host_pid: Some(pid),
        host_tgid: Some(tgid),
        ppid,
        comm: Some(comm),
        state: "EXIT_DEAD".to_string(),
        exit_code,
        term_signal,
        exit_status,
        oom_score_adj,
        signal_tty_va,
        live_fields_mask,
        zeroed_fields_count,
        start_boottime_ns,
        uid,
        euid,
        cap_effective,
        mm_address: mm_va_opt,
        pod_uid,
        pod_name: None,
        container_id,
        cgroup_path,
        fields_json,
    })
}

fn inspect_nsproxy(kernel: &LinuxKernel, ns_va: u64, is_live: bool) -> Option<SlabNamespaceRecord> {
    let uts_off = kernel.isf.field_offset("nsproxy", "uts_ns")?;
    let net_off = kernel.isf.field_offset("nsproxy", "net_ns");
    let mnt_off = kernel.isf.field_offset("nsproxy", "mnt_ns");

    let uts_va = kernel.layer.read_u64(ns_va + uts_off).ok()?;
    if !is_kvaddr(uts_va) {
        return None;
    }
    let nodename_off = kernel.isf.nested_offset("uts_namespace", "name.nodename")?;
    let nodename = kernel
        .layer
        .read_cstring(uts_va + nodename_off, 65)
        .ok()
        .filter(|s| !s.is_empty());
    let netns_inum = net_off
        .and_then(|o| kernel.layer.read_u64(ns_va + o).ok())
        .filter(|&v| is_kvaddr(v))
        .and_then(|v| {
            kernel
                .isf
                .nested_offset("net", "ns.inum")
                .and_then(|io| kernel.layer.read_u32(v + io).ok())
        })
        .map(|v| v as i64);
    let mntns_inum = mnt_off
        .and_then(|o| kernel.layer.read_u64(ns_va + o).ok())
        .filter(|&v| is_kvaddr(v))
        .and_then(|v| {
            kernel
                .isf
                .nested_offset("mnt_namespace", "ns.inum")
                .and_then(|io| kernel.layer.read_u32(v + io).ok())
        })
        .map(|v| v as i64);

    if nodename.is_none() && netns_inum.is_none() {
        return None;
    }

    let status = if is_live {
        "live"
    } else if netns_inum.is_some() {
        "ORPHAN_NETNS"
    } else {
        "residual"
    }
    .to_string();

    Some(SlabNamespaceRecord {
        nsproxy_address: format!("{ns_va:#x}"),
        nodename,
        netns_inum,
        mntns_inum,
        status,
    })
}

fn is_uuid_36_like(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (i, &ch) in b.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if ch != b'-' && ch != b'_' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn parse_pod_log_leaf(leaf: &str) -> Option<(String, String, String)> {
    let parts: Vec<&str> = leaf.rsplitn(3, '_').collect();
    if parts.len() != 3 {
        return None;
    }
    let uid_raw = parts[0];
    if !is_uuid_36_like(uid_raw) {
        return None;
    }
    let pod_name = parts[1].trim();
    let ns = parts[2].trim();
    if pod_name.is_empty() || ns.is_empty() {
        return None;
    }
    Some((
        ns.to_string(),
        pod_name.to_string(),
        uid_raw.replace('_', "-").to_ascii_lowercase(),
    ))
}

fn inspect_dentry_residual(
    kernel: &LinuxKernel,
    dentry_va: u64,
    d_name_name_off: Option<u64>,
    d_name_len_off: Option<u64>,
    d_inode_off: Option<u64>,
    need_residual: bool,
) -> (Option<VfsResidualRecord>, Option<PodPathHint>) {
    let Some(name_off) = d_name_name_off else {
        return (None, None);
    };
    let leaf_len = d_name_len_off
        .and_then(|lo| kernel.layer.read_u32(dentry_va + lo).ok())
        .unwrap_or(255);
    if !(1..=255).contains(&leaf_len) {
        return (None, None);
    }
    let name_ptr = match kernel.layer.read_u64(dentry_va + name_off) {
        Ok(v) if is_kvaddr(v) => v,
        _ => return (None, None),
    };
    let leaf = match kernel.layer.read_cstring(name_ptr, leaf_len as usize) {
        Ok(s) if !s.is_empty() => s,
        _ => return (None, None),
    };

    let unlinked = d_inode_off
        .and_then(|o| kernel.layer.read_u64(dentry_va + o).ok())
        .map(|ino| if !is_kvaddr(ino) { 1 } else { 0 })
        .unwrap_or(0);

    // 1. `/var/log/pods/<ns>_<pod_name>_<uid>` leaf or child path
    if let Some((ns, pod_name, uid)) = parse_pod_log_leaf(&leaf) {
        let resolved = resolve_dentry_path(kernel, dentry_va, None);
        let full_path = if resolved.len() > 1 {
            resolved
        } else {
            format!("/var/log/pods/{leaf}")
        };
        let hint = PodPathHint {
            pod_uid: uid,
            pod_namespace: Some(ns),
            pod_name: Some(pod_name),
            container_name: None,
            source: "slab_dentry_pod_logs".to_string(),
            path: full_path.clone(),
        };
        let rec = need_residual.then(|| VfsResidualRecord {
            inode_address: format!("{dentry_va:#x}"),
            fs_kind: "dentry_slab".to_string(),
            path: full_path,
            vfs_state: if unlinked == 1 { "unlinked" } else { "cached" }.to_string(),
            unlinked,
            size_bytes: None,
            cached_bytes: None,
            preview_text: None,
        });
        return (rec, Some(hint));
    }

    // 2. Cgroup Pod slice leaf (`kubepods-...-pod<uid>.slice` or `pod<uid>.slice`)
    if let Some(uid) = extract_pod_uid_from_cgroup(&leaf) {
        let resolved = resolve_dentry_path(kernel, dentry_va, None);
        let full_path = if resolved.len() > 1 { resolved } else { leaf };
        let hint = PodPathHint {
            pod_uid: uid,
            pod_namespace: None,
            pod_name: None,
            container_name: None,
            source: "slab_dentry_cgroup".to_string(),
            path: full_path.clone(),
        };
        let rec = need_residual.then(|| VfsResidualRecord {
            inode_address: format!("{dentry_va:#x}"),
            fs_kind: "dentry_slab".to_string(),
            path: full_path,
            vfs_state: if unlinked == 1 { "unlinked" } else { "cached" }.to_string(),
            unlinked,
            size_bytes: None,
            cached_bytes: None,
            preview_text: None,
        });
        return (rec, Some(hint));
    }

    // 3. Standalone UUID leaf (e.g. `/var/lib/kubelet/pods/<uid>`)
    if is_uuid_36_like(&leaf) {
        let resolved = resolve_dentry_path(kernel, dentry_va, None);
        if resolved.contains("/kubelet/pods/") || resolved.contains("/pods/") {
            let uid = leaf.replace('_', "-").to_ascii_lowercase();
            let hint = PodPathHint {
                pod_uid: uid,
                pod_namespace: None,
                pod_name: None,
                container_name: None,
                source: "slab_dentry_kubelet".to_string(),
                path: resolved.clone(),
            };
            let rec = need_residual.then(|| VfsResidualRecord {
                inode_address: format!("{dentry_va:#x}"),
                fs_kind: "dentry_slab".to_string(),
                path: resolved,
                vfs_state: if unlinked == 1 { "unlinked" } else { "cached" }.to_string(),
                unlinked,
                size_bytes: None,
                cached_bytes: None,
                preview_text: None,
            });
            return (rec, Some(hint));
        }
    }

    // 4. General VFS residual recording (bounded by `need_residual`)
    if !need_residual {
        return (None, None);
    }
    let path = resolve_dentry_path(kernel, dentry_va, None);
    if !(path.contains("/var/log/pods/")
        || path.contains("/kubelet/pods/")
        || path.contains("/tmp/")
        || path.contains("/dev/shm/"))
    {
        return (None, None);
    }
    let hint = parse_var_log_pods_path(&path).map(|(ns, pod, uid, container)| PodPathHint {
        pod_uid: uid,
        pod_namespace: Some(ns),
        pod_name: Some(pod),
        container_name: container,
        source: "dentry_var_log_pods".to_string(),
        path: path.clone(),
    });
    let rec = VfsResidualRecord {
        inode_address: format!("{dentry_va:#x}"),
        fs_kind: "dentry_slab".to_string(),
        path,
        vfs_state: if unlinked == 1 { "unlinked" } else { "cached" }.to_string(),
        unlinked,
        size_bytes: None,
        cached_bytes: None,
        preview_text: None,
    };
    (Some(rec), hint)
}

fn inspect_kernfs_residual(
    kernel: &LinuxKernel,
    kn_va: u64,
    kn_name_off: Option<u64>,
    need_residual: bool,
) -> (Option<VfsResidualRecord>, Option<PodPathHint>) {
    let Some(name_off) = kn_name_off else {
        return (None, None);
    };
    let name_ptr = match kernel.layer.read_u64(kn_va + name_off) {
        Ok(v) if is_kvaddr(v) => v,
        _ => return (None, None),
    };
    let kname = match kernel.layer.read_cstring(name_ptr, 128) {
        Ok(s) if !s.is_empty() => s,
        _ => return (None, None),
    };

    if let Some(uid) = extract_pod_uid_from_cgroup(&kname) {
        let path = read_kernfs_path(kernel, kn_va)
            .filter(|p| p.len() > 1)
            .unwrap_or_else(|| format!("/{kname}"));
        let hint = PodPathHint {
            pod_uid: uid,
            pod_namespace: None,
            pod_name: None,
            container_name: None,
            source: "kernfs_node_cache".to_string(),
            path: path.clone(),
        };
        let rec = need_residual.then(|| VfsResidualRecord {
            inode_address: format!("{kn_va:#x}"),
            fs_kind: "kernfs".to_string(),
            path,
            vfs_state: "cached".to_string(),
            unlinked: 0,
            size_bytes: None,
            cached_bytes: None,
            preview_text: None,
        });
        return (rec, Some(hint));
    }

    let is_container_leaf = kname.contains("cri-containerd-")
        || (kname.len() == 64 && kname.chars().all(|c| c.is_ascii_hexdigit()));
    if !is_container_leaf {
        return (None, None);
    }

    let Some(path) = read_kernfs_path(kernel, kn_va) else {
        return (None, None);
    };
    let Some(uid) = extract_pod_uid_from_cgroup(&path) else {
        return (None, None);
    };
    let hint = PodPathHint {
        pod_uid: uid,
        pod_namespace: None,
        pod_name: None,
        container_name: None,
        source: "kernfs_node_cache".to_string(),
        path: path.clone(),
    };
    let rec = need_residual.then(|| VfsResidualRecord {
        inode_address: format!("{kn_va:#x}"),
        fs_kind: "kernfs".to_string(),
        path,
        vfs_state: "cached".to_string(),
        unlinked: 0,
        size_bytes: None,
        cached_bytes: None,
        preview_text: None,
    });
    (rec, Some(hint))
}
