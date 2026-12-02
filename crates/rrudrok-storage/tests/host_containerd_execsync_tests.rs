use rrudrok_core::capture::DumpCase;
use rrudrok_core::control_socket::{
    CaptureScope, ControlCall, ControlConnection, ControlTrace, SocketHolder, UnixEndpointRecord,
    UnixName,
};
use rrudrok_core::elf_core::{ElfCore, PodTarget, PrStatus, ResidentThreadSpec, ResidentVmaSpec};
use rrudrok_core::isf::Isf;
use rrudrok_core::isolation::IsolationSnapshot;
use rrudrok_core::linux::LinuxKernel;
use rrudrok_core::paging::PageTable;
use rrudrok_kernel::carve::CapturePolicySummary;
use rrudrok_kernel::network::{KernelSocketRecord, NetworkScanResult};
use rrudrok_kernel::processes::{HostMountExposure, KernelFdRecord, ProcessRecord};
use rrudrok_kernel::slab::SlabScanResult;
use rrudrok_kernel::KernelAnalysisReport;
use rrudrok_runtime::analyze_target;
use rrudrok_storage::{write_analysis_outputs, AnalysisReader, QueryFilter, WriteParams};
use serde_json::json;
use std::collections::HashMap;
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
        let path = std::env::temp_dir().join(format!(
            "rrudrok_host_ctd_{tag}_{}_{id}",
            std::process::id()
        ));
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

fn write_u16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn write_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn write_i32(buf: &mut [u8], off: usize, v: i32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn write_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn push_uvarint(out: &mut Vec<u8>, mut v: usize) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn append_note(out: &mut Vec<u8>, name: &[u8], ntype: u32, desc: &[u8]) {
    let namesz = name.len() + 1;
    let mut n = name.to_vec();
    n.push(0);
    while n.len() % 4 != 0 {
        n.push(0);
    }
    let mut d = desc.to_vec();
    while d.len() % 4 != 0 {
        d.push(0);
    }
    out.extend_from_slice(&(namesz as u32).to_le_bytes());
    out.extend_from_slice(&(desc.len() as u32).to_le_bytes());
    out.extend_from_slice(&ntype.to_le_bytes());
    out.extend_from_slice(&n);
    out.extend_from_slice(&d);
}

fn write_elf_core_with_notes(path: &Path, notes: &[u8], segs: &[(u64, u32, &[u8])]) {
    let hdr_size = 64usize;
    let phdr_size = 56usize;
    let phnum = 1 + segs.len();
    let mut cursor = hdr_size + phnum * phdr_size;
    let note_off = cursor;
    cursor = (cursor + notes.len() + 0xfff) & !0xfff;

    let mut seg_offs = Vec::with_capacity(segs.len());
    for (_, _, bytes) in segs {
        seg_offs.push(cursor);
        cursor = (cursor + bytes.len() + 0xfff) & !0xfff;
    }

    let mut core = vec![0u8; cursor];
    core[0..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    write_u16(&mut core, 16, 4); // ET_CORE
    write_u16(&mut core, 18, 62); // EM_X86_64
    write_u32(&mut core, 20, 1);
    write_u64(&mut core, 32, hdr_size as u64);
    write_u16(&mut core, 52, 64);
    write_u16(&mut core, 54, 56);
    write_u16(&mut core, 56, phnum as u16);

    // PT_NOTE
    let note_ph = hdr_size;
    write_u32(&mut core, note_ph, 4);
    write_u64(&mut core, note_ph + 8, note_off as u64);
    write_u64(&mut core, note_ph + 32, notes.len() as u64);
    write_u64(&mut core, note_ph + 48, 4);
    core[note_off..note_off + notes.len()].copy_from_slice(notes);

    for (i, (vaddr, flags, bytes)) in segs.iter().enumerate() {
        let off = hdr_size + (i + 1) * phdr_size;
        let foff = seg_offs[i];
        let blen = bytes.len() as u64;
        write_u32(&mut core, off, 1); // PT_LOAD
        write_u32(&mut core, off + 4, *flags);
        write_u64(&mut core, off + 8, foff as u64);
        write_u64(&mut core, off + 16, *vaddr);
        write_u64(&mut core, off + 32, blen);
        write_u64(&mut core, off + 40, blen);
        write_u64(&mut core, off + 48, 0x1000);
        core[foff..foff + bytes.len()].copy_from_slice(bytes);
    }
    fs::write(path, core).unwrap();
}

fn build_abi_name_entry(buf: &mut Vec<u8>, base_va: u64, name: &str) -> u64 {
    let va = base_va + buf.len() as u64;
    buf.push(0x01); // exported bit
    let nb = name.as_bytes();
    assert!(nb.len() < 128);
    buf.push(nb.len() as u8);
    buf.extend_from_slice(nb);
    while buf.len() % 8 != 0 {
        buf.push(0);
    }
    va
}

#[allow(clippy::too_many_arguments)]
fn write_abi_type_hdr(
    seg: &mut [u8],
    off: usize,
    size: u64,
    ptr_bytes: u64,
    tflag: u8,
    align: u8,
    kind: u8,
    str_off: u32,
    ptr_to_this: i32,
) {
    write_u64(seg, off, size);
    write_u64(seg, off + 8, ptr_bytes);
    seg[off + 20] = tflag;
    seg[off + 21] = align;
    seg[off + 22] = align;
    seg[off + 23] = kind;
    write_u32(seg, off + 40, str_off);
    write_i32(seg, off + 44, ptr_to_this);
}

struct TypeBuilder {
    rodata_base: u64,
    ty_cur: usize,
    fld_cur: usize,
    typelinks_offs: Vec<i32>,
}

impl TypeBuilder {
    fn new(rodata_base: u64, ty_cur: usize, fld_cur: usize) -> Self {
        Self {
            rodata_base,
            ty_cur,
            fld_cur,
            typelinks_offs: Vec::new(),
        }
    }

    fn name_off(&self, va: u64) -> u32 {
        (va - self.rodata_base) as u32
    }

    fn alloc_type(&mut self, len: usize) -> usize {
        let o = self.ty_cur;
        self.ty_cur += (len + 15) & !15;
        o
    }

    fn add_struct(
        &mut self,
        seg: &mut [u8],
        nm_va: u64,
        size: u64,
        ptr_bytes: u64,
        fields: &[(u64, u64, u64)],
    ) -> (usize, u64) {
        let toff = self.alloc_type(80);
        write_abi_type_hdr(
            seg,
            toff,
            size,
            ptr_bytes,
            0x07,
            8,
            25,
            self.name_off(nm_va),
            0,
        );
        self.set_struct_fields(seg, toff, fields);
        let tva = self.rodata_base + toff as u64;
        self.typelinks_offs.push(toff as i32);
        (toff, tva)
    }

    fn set_struct_fields(&mut self, seg: &mut [u8], toff: usize, fields: &[(u64, u64, u64)]) {
        if fields.is_empty() {
            write_u64(seg, toff + 56, 0);
            write_u64(seg, toff + 64, 0);
            return;
        }
        let fbase = self.fld_cur;
        for (i, &(f_name_va, f_typ_va, f_off)) in fields.iter().enumerate() {
            let fo = fbase + i * 24;
            write_u64(seg, fo, f_name_va);
            write_u64(seg, fo + 8, f_typ_va);
            write_u64(seg, fo + 16, f_off);
        }
        self.fld_cur += fields.len() * 24 + 8;
        write_u64(seg, toff + 56, self.rodata_base + fbase as u64);
        write_u64(seg, toff + 64, fields.len() as u64);
    }

    fn add_ptr(&mut self, seg: &mut [u8], nm_va: u64, elem_va: u64) -> (usize, u64) {
        let po = self.alloc_type(64);
        write_abi_type_hdr(seg, po, 8, 8, 0x20, 8, 22, self.name_off(nm_va), 0);
        write_u64(seg, po + 48, elem_va);
        let pva = self.rodata_base + po as u64;
        self.typelinks_offs.push(po as i32);
        (po, pva)
    }
}

struct SyntheticContainerdOpts<'a> {
    go_version: &'a str,
    buildmode: &'a str,
    corrupt_runtime_g: bool,
    include_tier3_positive: bool,
}

fn build_synthetic_containerd_core(
    path: &Path,
    opts: &SyntheticContainerdOpts<'_>,
) -> HashMap<&'static str, u64> {
    let text_base: u64 = 0x40_0000;
    let rodata_base: u64 = 0x50_0000;
    let data_base: u64 = 0x60_0000;
    let small_span_va: u64 = 0x02a0_0000_0000; // <= 512B heapBitsInSpan (elemsize = 128)
    let large_span_va: u64 = 0x02b0_0000_0000; // > 512B mallocHeader (elemsize = 768)
    let stack_base: u64 = 0x00c0_0010_0000;

    let text_seg = vec![0xc3u8; 0x2000];
    let mut rodata = vec![0u8; 0x8000];
    let mut data_seg = vec![0u8; 0x4000];
    let mut small_heap = vec![0u8; 0x4000];
    let mut large_heap = vec![0u8; 0x4000];
    let mut stack_seg = vec![0u8; 0x8000];

    let mut addrs = HashMap::new();

    // 1. Go buildinfo in .rodata+0x0080 (read by identify_runtime)
    {
        let mut bi = vec![0u8; 32];
        bi[..14].copy_from_slice(b"\xff Go buildinf:");
        bi[14] = 8;
        bi[15] = 2;
        let ver = opts.go_version.as_bytes();
        push_uvarint(&mut bi, ver.len());
        bi.extend_from_slice(ver);
        let settings = format!(
            "path\tgithub.com/containerd/containerd/v2/cmd/containerd\n\
             mod\tgithub.com/containerd/containerd/v2\tv2.4.2\th1:test=\n\
             dep\tk8s.io/cri-api\tv0.34.0\th1:test=\n\
             build\t-compiler=gc\n\
             build\t-buildmode={}\n\
             build\tCGO_ENABLED=1\n",
            opts.buildmode
        );
        let mut sblk = Vec::new();
        sblk.extend_from_slice(&[
            0x30, 0x77, 0xaf, 0x0c, 0x92, 0xc0, 0xd4, 0x25, 0x22, 0xf6, 0x2b, 0x07, 0x88, 0xc3,
            0x0c, 0x15,
        ]);
        sblk.extend_from_slice(settings.as_bytes());
        sblk.extend_from_slice(&[
            0xf9, 0x32, 0x16, 0xf0, 0xfe, 0x40, 0xa2, 0x5c, 0x7b, 0x79, 0x36, 0x58, 0x7a, 0x5a,
            0x18, 0x0e,
        ]);
        push_uvarint(&mut bi, sblk.len());
        bi.extend_from_slice(&sblk);
        rodata[0x80..0x80 + bi.len()].copy_from_slice(&bi);
    }

    // 2. abi.Type string table starting at rodata+0x0400
    let mut abi_names = Vec::new();
    let abi_names_base = rodata_base + 0x0400;
    let mut reg_name = |s: &str| -> u64 { build_abi_name_entry(&mut abi_names, abi_names_base, s) };

    let nm_string = reg_name("string");
    let nm_uint32 = reg_name("uint32");
    let nm_int = reg_name("int");
    let nm_int64 = reg_name("int64");
    let nm_netconn = reg_name("net.Conn");
    let nm_slice_str = reg_name("[]string");
    let nm_poll_fd = reg_name("poll.FD");
    let nm_netfd = reg_name("net.netFD");
    let nm_ptr_netfd = reg_name("*net.netFD");
    let nm_net_conn_st = reg_name("net.conn");
    let nm_unixconn = reg_name("net.UnixConn");
    let nm_ptr_unixconn = reg_name("*net.UnixConn");
    let nm_unixaddr = reg_name("net.UnixAddr");
    let nm_ptr_unixaddr = reg_name("*net.UnixAddr");
    let nm_netaddr = reg_name("net.Addr");
    let nm_map_s = reg_name("map[uint32]*google.golang.org/grpc/internal/transport.ServerStream");
    let nm_h2 = reg_name("google.golang.org/grpc/internal/transport.http2Server");
    let nm_ptr_h2 = reg_name("*google.golang.org/grpc/internal/transport.http2Server");
    let nm_stream_inner = reg_name("google.golang.org/grpc/internal/transport.Stream");
    let nm_stream = reg_name("google.golang.org/grpc/internal/transport.ServerStream");
    let nm_ptr_stream = reg_name("*google.golang.org/grpc/internal/transport.ServerStream");
    let nm_srv_tr_iface = reg_name("transport.internalServerTransport");
    let fn_emb_stream = reg_name("Stream");
    let nm_exec_req = reg_name("k8s.io/cri-api/pkg/apis/runtime/v1.ExecSyncRequest");
    let nm_rt_g = reg_name("runtime.g");
    let nm_rt_m = reg_name("runtime.m");
    let nm_rt_mspan = reg_name("runtime.mspan");

    let fn_sysfd = reg_name("Sysfd");
    let fn_pfd = reg_name("pfd");
    let fn_laddr = reg_name("laddr");
    let fn_raddr = reg_name("raddr");
    let fn_name = reg_name("Name");
    let fn_net = reg_name("Net");
    let fn_fd = reg_name("fd");
    let fn_conn = reg_name("conn");
    let fn_active_streams = reg_name("activeStreams");
    let fn_id = reg_name("id");
    let fn_method = reg_name("method");
    let fn_st = reg_name("st");
    let fn_cid = reg_name("ContainerId");
    let fn_cmd = reg_name("Cmd");
    let fn_timeout = reg_name("Timeout");
    let fn_g_stack = reg_name("stack");
    let fn_g_m = reg_name("m");
    let fn_g_sched = reg_name("sched");
    let fn_g_syssp = reg_name("syscallsp");
    let fn_g_syspc = reg_name("syscallpc");
    let fn_g_stktopsp = reg_name("stktopsp");
    let fn_g_status = reg_name("atomicstatus");
    let fn_g_goid = reg_name("goid");
    let fn_g_wait = reg_name("waitreason");
    let fn_m_g0 = reg_name("g0");
    let fn_m_curg = reg_name("curg");
    let fn_ms_start = reg_name("startAddr");
    let fn_ms_npages = reg_name("npages");
    let fn_ms_free = reg_name("freeindex");
    let fn_ms_nelems = reg_name("nelems");
    let fn_ms_abits = reg_name("allocBits");
    let fn_ms_scls = reg_name("spanclass");
    let fn_ms_state = reg_name("state");
    let fn_ms_esize = reg_name("elemsize");
    let fn_ms_lim = reg_name("limit");
    let fn_ms_lty = reg_name("largeType");

    assert!(abi_names.len() < 0x1200);
    rodata[0x0400..0x0400 + abi_names.len()].copy_from_slice(&abi_names);

    let mut tb = TypeBuilder::new(rodata_base, 0x1800, 0x3000);

    let ty_string = tb.alloc_type(64);
    write_abi_type_hdr(
        &mut rodata,
        ty_string,
        16,
        8,
        0x07,
        8,
        24,
        tb.name_off(nm_string),
        0,
    );
    let ty_string_va = rodata_base + ty_string as u64;

    let ty_uint32 = tb.alloc_type(64);
    write_abi_type_hdr(
        &mut rodata,
        ty_uint32,
        4,
        0,
        0x07,
        4,
        9,
        tb.name_off(nm_uint32),
        0,
    );
    let ty_uint32_va = rodata_base + ty_uint32 as u64;

    let ty_int = tb.alloc_type(64);
    write_abi_type_hdr(
        &mut rodata,
        ty_int,
        8,
        0,
        0x07,
        8,
        2,
        tb.name_off(nm_int),
        0,
    );
    let ty_int_va = rodata_base + ty_int as u64;

    let ty_int64 = tb.alloc_type(64);
    write_abi_type_hdr(
        &mut rodata,
        ty_int64,
        8,
        0,
        0x07,
        6,
        8,
        tb.name_off(nm_int64),
        0,
    );
    let ty_int64_va = rodata_base + ty_int64 as u64;

    let ty_slice_str = tb.alloc_type(64);
    write_abi_type_hdr(
        &mut rodata,
        ty_slice_str,
        24,
        8,
        0x07,
        8,
        23,
        tb.name_off(nm_slice_str),
        0,
    );
    write_u64(&mut rodata, ty_slice_str + 48, ty_string_va);
    let ty_slice_str_va = rodata_base + ty_slice_str as u64;

    let ty_netconn = tb.alloc_type(80);
    write_abi_type_hdr(
        &mut rodata,
        ty_netconn,
        16,
        16,
        0x07,
        8,
        20,
        tb.name_off(nm_netconn),
        0,
    );
    let ty_netconn_va = rodata_base + ty_netconn as u64;

    let ty_netaddr = tb.alloc_type(80);
    write_abi_type_hdr(
        &mut rodata,
        ty_netaddr,
        16,
        16,
        0x07,
        8,
        20,
        tb.name_off(nm_netaddr),
        0,
    );
    let ty_netaddr_va = rodata_base + ty_netaddr as u64;

    let (_, ty_poll_fd_va) =
        tb.add_struct(&mut rodata, nm_poll_fd, 16, 0, &[(fn_sysfd, ty_int_va, 0)]);
    let (_, ty_unixaddr_va) = tb.add_struct(
        &mut rodata,
        nm_unixaddr,
        32,
        16,
        &[(fn_name, ty_string_va, 0), (fn_net, ty_string_va, 16)],
    );
    let (_, ty_ptr_unixaddr_va) = tb.add_ptr(&mut rodata, nm_ptr_unixaddr, ty_unixaddr_va);
    let (_, ty_netfd_va) = tb.add_struct(
        &mut rodata,
        nm_netfd,
        64,
        48,
        &[
            (fn_pfd, ty_poll_fd_va, 0),
            (fn_laddr, ty_netaddr_va, 16),
            (fn_raddr, ty_netaddr_va, 32),
        ],
    );
    let (_, ty_ptr_netfd_va) = tb.add_ptr(&mut rodata, nm_ptr_netfd, ty_netfd_va);
    let (_, ty_net_conn_st_va) = tb.add_struct(
        &mut rodata,
        nm_net_conn_st,
        8,
        8,
        &[(fn_fd, ty_ptr_netfd_va, 0)],
    );
    let (_, ty_unixconn_va) = tb.add_struct(
        &mut rodata,
        nm_unixconn,
        8,
        8,
        &[(fn_conn, ty_net_conn_st_va, 0)],
    );
    let (_, ty_ptr_unixconn_va) = tb.add_ptr(&mut rodata, nm_ptr_unixconn, ty_unixconn_va);

    let ty_srv_tr_iface = tb.alloc_type(80);
    write_abi_type_hdr(
        &mut rodata,
        ty_srv_tr_iface,
        16,
        16,
        0x07,
        8,
        20,
        tb.name_off(nm_srv_tr_iface),
        0,
    );
    let ty_srv_tr_iface_va = rodata_base + ty_srv_tr_iface as u64;

    let (ty_inner_stream_off, ty_inner_stream_va) =
        tb.add_struct(&mut rodata, nm_stream_inner, 48, 32, &[]);
    let (ty_stream_off, ty_stream_va) = tb.add_struct(&mut rodata, nm_stream, 80, 48, &[]);
    let (_, ty_ptr_stream_va) = tb.add_ptr(&mut rodata, nm_ptr_stream, ty_stream_va);

    // map[uint32]*ServerStream SwissMap ABI header
    let ty_map = tb.alloc_type(112);
    write_abi_type_hdr(
        &mut rodata,
        ty_map,
        8,
        8,
        0x20,
        8,
        21,
        tb.name_off(nm_map_s),
        0,
    );
    write_u64(&mut rodata, ty_map + 48, ty_uint32_va);
    write_u64(&mut rodata, ty_map + 56, ty_ptr_stream_va);
    write_u64(&mut rodata, ty_map + 64, ty_string_va);
    write_u64(&mut rodata, ty_map + 80, 136); // GroupSize: 8 + 8 * 16
    write_u64(&mut rodata, ty_map + 88, 16); // SlotSize: 4B u32 key + 4B pad + 8B ptr = 16
    write_u64(&mut rodata, ty_map + 96, 8); // ElemOff
    write_u32(&mut rodata, ty_map + 104, 1); // direct k/v
    let ty_map_va = rodata_base + ty_map as u64;
    tb.typelinks_offs.push(ty_map as i32);

    // http2Server (size 600 > 512 => mallocHeader span)
    let (_, ty_h2_va) = tb.add_struct(
        &mut rodata,
        nm_h2,
        600,
        32,
        &[
            (fn_conn, ty_netconn_va, 0),
            (fn_active_streams, ty_map_va, 16),
        ],
    );
    let (_, ty_ptr_h2_va) = tb.add_ptr(&mut rodata, nm_ptr_h2, ty_h2_va);
    tb.set_struct_fields(
        &mut rodata,
        ty_inner_stream_off,
        &[(fn_method, ty_string_va, 8), (fn_id, ty_uint32_va, 24)],
    );
    tb.set_struct_fields(
        &mut rodata,
        ty_stream_off,
        &[
            (fn_emb_stream, ty_inner_stream_va, 0),
            (fn_st, ty_srv_tr_iface_va, 48),
        ],
    );

    // ExecSyncRequest (size 48 <= 512 => heapBitsInSpan)
    let _ = tb.add_struct(
        &mut rodata,
        nm_exec_req,
        48,
        40,
        &[
            (fn_cid, ty_string_va, 0),
            (fn_cmd, ty_slice_str_va, 16),
            (fn_timeout, ty_int64_va, 40),
        ],
    );

    let atomic_off = if opts.corrupt_runtime_g { 152 } else { 144 };
    let _ = tb.add_struct(
        &mut rodata,
        nm_rt_g,
        456,
        128,
        &[
            (fn_g_stack, ty_int_va, 0),
            (fn_g_m, ty_int_va, 48),
            (fn_g_sched, ty_int_va, 56),
            (fn_g_syssp, ty_int_va, 104),
            (fn_g_syspc, ty_int_va, 112),
            (fn_g_stktopsp, ty_int_va, 128),
            (fn_g_status, ty_uint32_va, atomic_off),
            (fn_g_goid, ty_int64_va, 152),
            (fn_g_wait, ty_uint32_va, 176),
        ],
    );
    let _ = tb.add_struct(
        &mut rodata,
        nm_rt_m,
        256,
        192,
        &[(fn_m_g0, ty_int_va, 0), (fn_m_curg, ty_int_va, 184)],
    );
    let _ = tb.add_struct(
        &mut rodata,
        nm_rt_mspan,
        160,
        72,
        &[
            (fn_ms_start, ty_int_va, 24),
            (fn_ms_npages, ty_int_va, 32),
            (fn_ms_free, ty_uint32_va, 48),
            (fn_ms_nelems, ty_uint32_va, 50),
            (fn_ms_abits, ty_int_va, 64),
            (fn_ms_scls, ty_uint32_va, 98),
            (fn_ms_state, ty_uint32_va, 99),
            (fn_ms_esize, ty_int_va, 104),
            (fn_ms_lim, ty_int_va, 112),
            (fn_ms_lty, ty_int_va, 152),
        ],
    );

    tb.typelinks_offs.push(ty_string as i32);
    let typelinks_off = 0x3b00usize;
    let typelinks_va = rodata_base + typelinks_off as u64;
    for (idx, &t_off) in tb.typelinks_offs.iter().enumerate() {
        write_i32(&mut rodata, typelinks_off + idx * 4, t_off);
    }

    let itab_unixconn_va = rodata_base + 0x3e00;
    write_u64(&mut rodata, 0x3e00, ty_netconn_va);
    write_u64(&mut rodata, 0x3e08, ty_ptr_unixconn_va);
    let itab_unixaddr_va = rodata_base + 0x3e40;
    write_u64(&mut rodata, 0x3e40, ty_netaddr_va);
    write_u64(&mut rodata, 0x3e48, ty_ptr_unixaddr_va);
    let itab_srv_tr_va = rodata_base + 0x3e80;
    write_u64(&mut rodata, 0x3e80, ty_srv_tr_iface_va);
    write_u64(&mut rodata, 0x3e88, ty_ptr_h2_va);
    let itablinks_off = 0x3f00usize;
    let itablinks_va = rodata_base + itablinks_off as u64;
    write_u64(&mut rodata, itablinks_off, itab_unixconn_va);
    write_u64(&mut rodata, itablinks_off + 8, itab_unixaddr_va);

    // 3. pcHeader + pctab + gopclntab + gofunc at .rodata+0x4000
    let pch_off = 0x4000usize;
    let pch_va = rodata_base + pch_off as u64;
    rodata[pch_off..pch_off + 8].copy_from_slice(&[0xf1, 0xff, 0xff, 0xff, 0x00, 0x00, 0x01, 0x08]);
    let func_names = [
        b"github.com/containerd/containerd/v2/internal/cri/server.(*instrumentedService).ExecSync\0"
            .as_slice(),
        b"main.idleWorker\0".as_slice(),
    ];
    write_u64(&mut rodata, pch_off + 8, func_names.len() as u64);
    let funcname_rel = 0x100usize;
    let pctab_rel = 0x280usize;
    let pcln_rel = 0x400usize;
    let gofunc_off = pch_off + 0x800;
    let gofunc_va = rodata_base + gofunc_off as u64;
    write_u64(&mut rodata, pch_off + 32, funcname_rel as u64);
    write_u64(&mut rodata, pch_off + 56, pctab_rel as u64);
    write_u64(&mut rodata, pch_off + 64, pcln_rel as u64);

    let mut fname_offs = Vec::new();
    let mut fn_pos = pch_off + funcname_rel;
    for nm in func_names {
        fname_offs.push((fn_pos - (pch_off + funcname_rel)) as u32);
        rodata[fn_pos..fn_pos + nm.len()].copy_from_slice(nm);
        fn_pos += nm.len();
    }

    rodata[pch_off + pctab_rel + 4..pch_off + pctab_rel + 8]
        .copy_from_slice(&[0x82, 0x01, 0x40, 0x00]);
    rodata[pch_off + pctab_rel + 16..pch_off + pctab_rel + 19].copy_from_slice(&[0x02, 0x40, 0x00]);
    rodata[pch_off + pctab_rel + 24..pch_off + pctab_rel + 27].copy_from_slice(&[0x04, 0x40, 0x00]);

    write_u32(&mut rodata, gofunc_off, 2); // n = 2
    write_u32(&mut rodata, gofunc_off + 4, 2); // nbit = 2
    rodata[gofunc_off + 8] = 0b11; // stackid=0: both local slots live
    rodata[gofunc_off + 9] = 0b00; // stackid=1: dead/cleared slots

    let pcln_off = pch_off + pcln_rel;
    let func_entries = [
        (0x000u32, fname_offs[0], 16u32),
        (0x040u32, fname_offs[1], 24u32),
    ];
    for (idx, (eoff, fnoff, sm_off)) in func_entries.iter().enumerate() {
        write_u32(&mut rodata, pcln_off + idx * 8, *eoff);
        write_u32(
            &mut rodata,
            pcln_off + idx * 8 + 4,
            0x80 + (idx as u32) * 0x80,
        );
        let fbase = pcln_off + 0x80 + idx * 0x80;
        write_u32(&mut rodata, fbase, *eoff);
        write_u32(&mut rodata, fbase + 4, *fnoff);
        write_u32(&mut rodata, fbase + 8, 0);
        write_u32(&mut rodata, fbase + 16, 4);
        write_u32(&mut rodata, fbase + 28, 2);
        rodata[fbase + 41] = 1; // TOPFRAME
        rodata[fbase + 43] = 2; // nfuncdata
        write_u32(&mut rodata, fbase + 48, *sm_off);
        write_u32(&mut rodata, fbase + 52, u32::MAX);
        write_u32(&mut rodata, fbase + 56, 0);
    }
    write_u32(&mut rodata, pcln_off + func_entries.len() * 8, 0x100);
    write_u32(&mut rodata, pcln_off + func_entries.len() * 8 + 4, 0);

    // 4. moduledata in .data (data_base+0x0000)
    write_u64(&mut data_seg, 0, pch_va);
    write_u64(&mut data_seg, 176, text_base);
    write_u64(&mut data_seg, 184, text_base + 0x100);
    write_u64(&mut data_seg, 208, data_base);
    write_u64(&mut data_seg, 216, data_base + 0x1000);
    write_u64(&mut data_seg, 224, data_base + 0x1000);
    write_u64(&mut data_seg, 232, data_base + 0x4000);
    write_u64(&mut data_seg, 296, rodata_base);
    write_u64(&mut data_seg, 304, rodata_base + 0x6000);
    write_u64(&mut data_seg, 312, rodata_base);
    write_u64(&mut data_seg, 320, gofunc_va);
    write_u64(&mut data_seg, 360, typelinks_va);
    write_u64(&mut data_seg, 368, tb.typelinks_offs.len() as u64);
    write_u64(&mut data_seg, 384, itablinks_va);
    write_u64(&mut data_seg, 392, 2);

    // 5. small_span (<=512B heapBitsInSpan) & large_span (>512B mallocHeader)
    let mut small_slot = 0usize;
    let alloc_small = |slot: &mut usize, small_heap: &mut [u8], data: &[u8]| -> u64 {
        let off = *slot * 128;
        *slot += 1;
        assert!(off + data.len() <= small_heap.len());
        small_heap[off..off + data.len()].copy_from_slice(data);
        small_span_va + off as u64
    };
    let put_str_slot = |slot: &mut usize, small_heap: &mut [u8], s: &str| -> (u64, u64) {
        let mut buf = [0u8; 128];
        let b = s.as_bytes();
        buf[..b.len()].copy_from_slice(b);
        (alloc_small(slot, small_heap, &buf), b.len() as u64)
    };
    let build_exec_req =
        |slot: &mut usize, small_heap: &mut [u8], cid: &str, cmd: &[&str], timeout: u64| -> u64 {
            let (cid_p, cid_l) = put_str_slot(slot, small_heap, cid);
            let mut slice_buf = [0u8; 64];
            for (i, arg) in cmd.iter().enumerate() {
                let (ap, al) = put_str_slot(slot, small_heap, arg);
                write_u64(&mut slice_buf, i * 16, ap);
                write_u64(&mut slice_buf, i * 16 + 8, al);
            }
            let slice_va = alloc_small(slot, small_heap, &slice_buf);
            let mut req_buf = [0u8; 64];
            write_u64(&mut req_buf, 0, cid_p);
            write_u64(&mut req_buf, 8, cid_l);
            write_u64(&mut req_buf, 16, slice_va);
            write_u64(&mut req_buf, 24, cmd.len() as u64);
            write_u64(&mut req_buf, 32, cmd.len() as u64);
            write_u64(&mut req_buf, 40, timeout);
            alloc_small(slot, small_heap, &req_buf)
        };

    let (sock_path_p, sock_path_l) = put_str_slot(
        &mut small_slot,
        &mut small_heap,
        "/run/containerd/containerd.sock",
    );
    let (unix_net_p, unix_net_l) = put_str_slot(&mut small_slot, &mut small_heap, "unix");
    let mut ua_buf = [0u8; 32];
    write_u64(&mut ua_buf, 0, sock_path_p);
    write_u64(&mut ua_buf, 8, sock_path_l);
    write_u64(&mut ua_buf, 16, unix_net_p);
    write_u64(&mut ua_buf, 24, unix_net_l);
    let ua_va = alloc_small(&mut small_slot, &mut small_heap, &ua_buf);

    let mut build_unix_conn = |fd: u64| -> u64 {
        let mut fd_buf = [0u8; 64];
        write_u64(&mut fd_buf, 0, fd);
        write_u64(&mut fd_buf, 16, itab_unixaddr_va);
        write_u64(&mut fd_buf, 24, ua_va);
        let netfd_va = alloc_small(&mut small_slot, &mut small_heap, &fd_buf);
        let uc_buf = netfd_va.to_le_bytes();
        alloc_small(&mut small_slot, &mut small_heap, &uc_buf)
    };

    let uc_fd42_va = build_unix_conn(42);
    let uc_fd43_va = build_unix_conn(43);
    let uc_fd44_va = build_unix_conn(44);
    let uc_fd45_va = build_unix_conn(45);

    let h2_a_va = large_span_va + 8;
    let h2_kubelet_va = large_span_va + 768 + 8;
    let h2_shared_va = large_span_va + 2 * 768 + 8;
    let h2_noclient_va = large_span_va + 3 * 768 + 8;

    let (method_p, method_l) = put_str_slot(
        &mut small_slot,
        &mut small_heap,
        "/runtime.v1.RuntimeService/ExecSync",
    );
    let build_stream = |slot: &mut usize, small_heap: &mut [u8], sid: u32, h2_va: u64| -> u64 {
        let mut s = [0u8; 80];
        write_u64(&mut s, 8, method_p);
        write_u64(&mut s, 16, method_l);
        write_u32(&mut s, 24, sid);
        write_u64(&mut s, 48, itab_srv_tr_va);
        write_u64(&mut s, 56, h2_va);
        alloc_small(slot, small_heap, &s)
    };

    let build_h2_in_large = |large_heap: &mut [u8],
                             small_slot: &mut usize,
                             small_heap: &mut [u8],
                             large_idx: usize,
                             uc_va: u64,
                             streams: &[(u32, u64)]| {
        let mut grp = [0u8; 136];
        grp[0..8].fill(0x80);
        for (i, &(sid, s_va)) in streams.iter().enumerate() {
            grp[i] = 0x11;
            let soff = 8 + i * 16;
            write_u32(&mut grp, soff, sid);
            write_u64(&mut grp, soff + 8, s_va);
        }
        let grp_off = (4 + large_idx) * 768;
        write_u64(large_heap, grp_off, ty_string_va);
        large_heap[grp_off + 8..grp_off + 8 + 136].copy_from_slice(&grp);
        let actual_grp_va = large_span_va + grp_off as u64 + 8;

        let mut hdr = [0u8; 32];
        write_u64(&mut hdr, 0, streams.len() as u64);
        write_u64(&mut hdr, 16, actual_grp_va);
        write_u64(&mut hdr, 24, 0);
        let map_va = alloc_small(small_slot, small_heap, &hdr);

        let slot_off = large_idx * 768;
        write_u64(large_heap, slot_off, ty_h2_va);
        write_u64(large_heap, slot_off + 8, itab_unixconn_va);
        write_u64(large_heap, slot_off + 16, uc_va);
        write_u64(large_heap, slot_off + 24, map_va);
    };

    let req_t3_va = if opts.include_tier3_positive {
        let req = build_exec_req(
            &mut small_slot,
            &mut small_heap,
            "ctr-b-target-0011223344556677",
            &["/tmp/c-loader", "--run"],
            10,
        );
        addrs.insert("req_t3", req);
        req
    } else {
        0
    };
    let st_t3_va = if opts.include_tier3_positive {
        build_stream(&mut small_slot, &mut small_heap, 7, h2_a_va)
    } else {
        0
    };

    let req_conc_va = build_exec_req(
        &mut small_slot,
        &mut small_heap,
        "ctr-b-conc-8899aabbccddeeff",
        &["/bin/sh", "-c", "sleep 60"],
        30,
    );
    let st_conc_va = build_stream(&mut small_slot, &mut small_heap, 11, h2_a_va);

    let req_kub_va = build_exec_req(
        &mut small_slot,
        &mut small_heap,
        "ctr-probe-1111222233334444",
        &["/bin/sh", "-c", "true"],
        5,
    );
    let st_kub_va = build_stream(&mut small_slot, &mut small_heap, 9, h2_kubelet_va);

    let req_shared_va = build_exec_req(
        &mut small_slot,
        &mut small_heap,
        "ctr-shared-5555666677778888",
        &["/usr/bin/id"],
        5,
    );
    let st_shared_va = build_stream(&mut small_slot, &mut small_heap, 13, h2_shared_va);

    let req_noclient_va = build_exec_req(
        &mut small_slot,
        &mut small_heap,
        "ctr-unkpeer-9999aaaabbbbcccc",
        &["/bin/cat", "/etc/hostname"],
        5,
    );
    let st_noclient_va = build_stream(&mut small_slot, &mut small_heap, 15, h2_noclient_va);

    let req_stale_va = build_exec_req(
        &mut small_slot,
        &mut small_heap,
        "ctr-stale-deadbeef00001111",
        &["/usr/bin/whoami"],
        1,
    );
    addrs.insert("req_stale", req_stale_va);

    let mut h2_a_streams = vec![(11u32, st_conc_va)];
    if opts.include_tier3_positive {
        h2_a_streams.push((7u32, st_t3_va));
    }
    build_h2_in_large(
        &mut large_heap,
        &mut small_slot,
        &mut small_heap,
        0,
        uc_fd42_va,
        &h2_a_streams,
    );
    build_h2_in_large(
        &mut large_heap,
        &mut small_slot,
        &mut small_heap,
        1,
        uc_fd43_va,
        &[(9u32, st_kub_va)],
    );
    build_h2_in_large(
        &mut large_heap,
        &mut small_slot,
        &mut small_heap,
        2,
        uc_fd44_va,
        &[(13u32, st_shared_va)],
    );
    build_h2_in_large(
        &mut large_heap,
        &mut small_slot,
        &mut small_heap,
        3,
        uc_fd45_va,
        &[(15u32, st_noclient_va)],
    );

    // 6. mheap_.allspans + allgs in .bss
    let small_mspan_va = data_base + 0x2000;
    let large_mspan_va = data_base + 0x2100;
    write_u64(&mut data_seg, 0x1100, data_base + 0x1200);
    write_u64(&mut data_seg, 0x1108, 2);
    write_u64(&mut data_seg, 0x1110, 2);
    write_u64(&mut data_seg, 0x1200, small_mspan_va);
    write_u64(&mut data_seg, 0x1208, large_mspan_va);

    write_u64(&mut data_seg, 0x2000 + 24, small_span_va);
    write_u64(&mut data_seg, 0x2000 + 32, 2);
    write_u16(&mut data_seg, 0x2000 + 48, small_slot as u16);
    write_u16(&mut data_seg, 0x2000 + 50, 128);
    data_seg[0x2000 + 98] = 10 << 1;
    data_seg[0x2000 + 99] = 1;
    write_u64(&mut data_seg, 0x2000 + 104, 128);
    write_u64(&mut data_seg, 0x2000 + 112, small_span_va + 0x4000);

    write_u64(&mut data_seg, 0x2100 + 24, large_span_va);
    write_u64(&mut data_seg, 0x2100 + 32, 2);
    write_u16(&mut data_seg, 0x2100 + 48, 8);
    write_u16(&mut data_seg, 0x2100 + 50, 20);
    data_seg[0x2100 + 98] = 30 << 1;
    data_seg[0x2100 + 99] = 1;
    write_u64(&mut data_seg, 0x2100 + 104, 768);
    write_u64(&mut data_seg, 0x2100 + 112, large_span_va + 20 * 768);

    // 7. Goroutines & stacks
    let mut g_specs: Vec<(u64, u64, u64, u64)> = vec![
        (102, text_base + 0x004, req_kub_va, st_kub_va),
        (103, text_base + 0x004, req_conc_va, st_conc_va),
        (104, text_base + 0x004, req_shared_va, st_shared_va),
        (105, text_base + 0x004, req_noclient_va, st_noclient_va),
        (106, text_base + 0x044, req_stale_va, 0),
    ];
    if opts.include_tier3_positive {
        g_specs.insert(0, (101, text_base + 0x004, req_t3_va, st_t3_va));
    }

    let g_array_off = 0x2800usize;
    let g_structs_off = 0x2900usize;
    for (idx, &(goid, pc, p0, p1)) in g_specs.iter().enumerate() {
        let stk_off = idx * 0x1000;
        let slo = stack_base + stk_off as u64;
        let shi = slo + 0x1000;
        let sp = slo + 0x400;
        write_u64(&mut stack_seg, stk_off + 0x428, p0);
        write_u64(&mut stack_seg, stk_off + 0x430, p1);

        let goff = g_structs_off + idx * 0x200;
        let gva = data_base + goff as u64;
        write_u64(&mut data_seg, goff, slo);
        write_u64(&mut data_seg, goff + 8, shi);
        write_u64(&mut data_seg, goff + 56, sp);
        write_u64(&mut data_seg, goff + 64, pc);
        write_u64(&mut data_seg, goff + 72, gva);
        write_u32(&mut data_seg, goff + 144, 4);
        write_u64(&mut data_seg, goff + 152, goid);
        write_u64(&mut data_seg, g_array_off + idx * 8, gva);
    }
    write_u64(&mut data_seg, 0x2700, data_base + g_array_off as u64);
    write_u64(&mut data_seg, 0x2708, g_specs.len() as u64);
    write_u64(&mut data_seg, 0x2710, g_specs.len() as u64);

    let mut notes = Vec::new();
    let mut prps = vec![0u8; 136];
    write_i32(&mut prps, 24, 906);
    write_i32(&mut prps, 28, 1);
    prps[40..50].copy_from_slice(b"containerd");
    prps[56..75].copy_from_slice(b"/usr/bin/containerd");
    append_note(&mut notes, b"CORE", 3, &prps);

    let mut prst = vec![0u8; 336];
    write_i32(&mut prst, 32, 906);
    append_note(&mut notes, b"CORE", 1, &prst);

    let mut nt_file = Vec::new();
    let file_entries = [
        (
            text_base,
            text_base + 0x2000,
            0u64,
            b"/usr/bin/containerd\0".as_slice(),
        ),
        (
            rodata_base,
            rodata_base + 0x8000,
            1u64,
            b"/usr/bin/containerd\0".as_slice(),
        ),
        (
            data_base,
            data_base + 0x4000,
            2u64,
            b"/usr/bin/containerd\0".as_slice(),
        ),
    ];
    nt_file.extend_from_slice(&(file_entries.len() as u64).to_le_bytes());
    nt_file.extend_from_slice(&4096u64.to_le_bytes());
    for (s, e, pgoff, _) in file_entries {
        nt_file.extend_from_slice(&s.to_le_bytes());
        nt_file.extend_from_slice(&e.to_le_bytes());
        nt_file.extend_from_slice(&pgoff.to_le_bytes());
    }
    for (_, _, _, nm) in file_entries {
        nt_file.extend_from_slice(nm);
    }
    append_note(&mut notes, b"CORE", 0x4649_4c45, &nt_file);

    write_elf_core_with_notes(
        path,
        &notes,
        &[
            (text_base, 5, &text_seg),
            (rodata_base, 4, &rodata),
            (data_base, 6, &data_seg),
            (small_span_va, 6, &small_heap),
            (large_span_va, 6, &large_heap),
            (stack_base, 6, &stack_seg),
        ],
    );

    addrs
}

fn mk_sock_fd(pkey: &str, pid: i64, fd: i64, sk: &str) -> KernelFdRecord {
    KernelFdRecord {
        process_key: pkey.into(),
        host_pid: pid,
        fd,
        file_address: format!("0xf{fd}"),
        kind: "socket".into(),
        path: format!("socket:[{fd}]"),
        inode_address: None,
        inode_number: None,
        sk_address: Some(sk.into()),
        filesystem_magic: None,
        unlinked: None,
        superblock_address: None,
        mapping_address: None,
        ..Default::default()
    }
}

#[allow(clippy::arc_with_non_send_sync)]
fn build_synthetic_kernel(base: &Path, phys_ram: &[u8]) -> (PathBuf, PathBuf, Arc<LinuxKernel>) {
    let kdump_dir = base.join("kdump");
    fs::create_dir_all(&kdump_dir).unwrap();

    let mut lime = vec![0u8; 32];
    write_u32(&mut lime, 0, 0x4c69_4d45);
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
            "boot_id": "boot-ctd-1",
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
        boot_id: "boot-ctd-1".into(),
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
fn host_containerd_w1_three_tier_attribution_and_negative_controls() {
    let td = TempDir::new("w1_3tier");
    let pod_a = "11111111-1111-1111-1111-111111111111";
    let pod_b = "22222222-2222-2222-2222-222222222222";
    let pod_c1 = "33333333-3333-3333-3333-333333333333";
    let pod_c2 = "44444444-4444-4444-4444-444444444444";
    let pod_w = "55555555-5555-5555-5555-555555555555";

    let ctd_core_path = td.path.join("containerd.906.core");
    let _addrs = build_synthetic_containerd_core(
        &ctd_core_path,
        &SyntheticContainerdOpts {
            go_version: "go1.26.8",
            buildmode: "pie",
            corrupt_runtime_g: false,
            include_tier3_positive: true,
        },
    );

    let daemon_target = PodTarget {
        target_id: "daemon:containerd:906".into(),
        host_pid: 906,
        starttime_ticks: 5,
        pod_uid: None,
        pod_name: None,
        pod_namespace: None,
        container_id: None,
        container_name: None,
        cgroup: None,
        executable: Some("/usr/bin/containerd".into()),
        args: vec!["/usr/bin/containerd".into()],
        capture_status: "complete".into(),
        core_sha256: None,
        begin_ns: None,
        end_ns: None,
        core_path: ctd_core_path.clone(),
        manifest_path: td.path.join("daemon.core"),
        manifest_mappings: vec![],
    };
    let mut daemon_rt = analyze_target(&daemon_target);
    assert_eq!(
        daemon_rt.status, "complete",
        "issues={:?}",
        daemon_rt.runtime_issues
    );
    assert_eq!(daemon_rt.runtime, "go");
    assert_eq!(daemon_rt.version.as_deref(), Some("go1.26.8"));
    let core_parsed = ElfCore::open(&ctd_core_path).unwrap();
    let vma_avail = core_parsed.summarize_vma_availability();

    let phys_ram = vec![0u8; 0x8000];
    let (_, isf_path, kernel) = build_synthetic_kernel(&td.path, &phys_ram);
    daemon_rt.records.push(rrudrok_runtime::EvidenceRecordItem {
        record_id: "runtime:core:daemon:containerd:906:host_daemon_provenance".into(),
        target_id: "daemon:containerd:906".into(),
        input_id: "core:daemon:containerd:906".into(),
        kind: "host_daemon_provenance".into(),
        detail_file: None,
        json_pointer: None,
        payload: json!({
            "target_role": "host_daemon",
            "memory_source": "daemon_core",
            "core_path": ctd_core_path.to_string_lossy(),
            "input_id": "core:daemon:containerd:906",
            "process_identity": {
                "process_key": "p:906",
                "host_pid": 906,
                "comm": "containerd",
                "exe_path": "/usr/bin/containerd",
            },
            "capture_window": {
                "started_at": kernel.case.started_at(),
                "finished_at": kernel.case.finished_at(),
                "capture_policy": kernel.case.capture_policy(),
            },
            "vma_availability": vma_avail,
        }),
    });

    let mut report = empty_report(kernel);
    report.processes = vec![
        ProcessRecord {
            process_key: "p:906".into(),
            host_pid: 906,
            host_tgid: 906,
            ppid: 1,
            comm: "containerd".into(),
            starttime_ticks: 5,
            exe_path: Some("/usr/bin/containerd".into()),
            argv: vec!["/usr/bin/containerd".into()],
            ..Default::default()
        },
        ProcessRecord {
            process_key: "p:101".into(),
            host_pid: 101,
            host_tgid: 101,
            ppid: 1,
            comm: "pod-a-caller".into(),
            starttime_ticks: 50,
            pod_uid: Some(pod_a.into()),
            host_mounts: vec![HostMountExposure {
                mountpoint: "/run/containerd/containerd.sock".into(),
                source_path: "/run/containerd/containerd.sock".into(),
                devname: Some("tmpfs".into()),
                exposure_kind: "runtime_socket".into(),
            }],
            ..Default::default()
        },
        ProcessRecord {
            process_key: "p:60".into(),
            host_pid: 60,
            host_tgid: 60,
            ppid: 1,
            comm: "k3s-server".into(),
            starttime_ticks: 6,
            ..Default::default()
        },
        ProcessRecord {
            process_key: "p:121".into(),
            host_pid: 121,
            host_tgid: 121,
            ppid: 1,
            comm: "shared-a".into(),
            starttime_ticks: 60,
            pod_uid: Some(pod_c1.into()),
            ..Default::default()
        },
        ProcessRecord {
            process_key: "p:122".into(),
            host_pid: 122,
            host_tgid: 122,
            ppid: 1,
            comm: "shared-b".into(),
            starttime_ticks: 61,
            pod_uid: Some(pod_c2.into()),
            ..Default::default()
        },
        ProcessRecord {
            process_key: "p:130".into(),
            host_pid: 130,
            host_tgid: 130,
            ppid: 1,
            comm: "wire-caller".into(),
            starttime_ticks: 65,
            pod_uid: Some(pod_w.into()),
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
            container_id: Some("ctr-b-target-0011223344556677".into()),
            exe_path: Some("/host/lab/c-loader".into()),
            argv: Vec::new(), // KernelDump excluded user stack -> filled from PodDump stack_argv
            is_shim_exec_child: true,
            ..Default::default()
        },
        ProcessRecord {
            process_key: "p:302".into(),
            host_pid: 302,
            host_tgid: 302,
            ppid: 301,
            comm: "memfd-child".into(),
            parent_comm: Some("c-loader".into()),
            starttime_ticks: 105,
            pod_uid: Some(pod_b.into()),
            container_id: Some("ctr-b-target-0011223344556677".into()),
            exe_path: Some("/memfd:stage2 (deleted)".into()),
            exe_unlinked: true,
            argv: vec!["/memfd:stage2".into()],
            ..Default::default()
        },
        ProcessRecord {
            process_key: "p:311".into(),
            host_pid: 311,
            host_tgid: 311,
            ppid: 300,
            comm: "sleep".into(),
            parent_comm: Some("containerd-shim-runc-v2".into()),
            starttime_ticks: 110,
            pod_uid: Some(pod_b.into()),
            container_id: Some("ctr-b-conc-8899aabbccddeeff".into()),
            exe_path: Some("/bin/sleep".into()),
            argv: vec!["/bin/sleep".into(), "60".into()],
            is_shim_exec_child: true,
            ..Default::default()
        },
        ProcessRecord {
            process_key: "p:312".into(),
            host_pid: 312,
            host_tgid: 312,
            ppid: 300,
            comm: "sleep".into(),
            parent_comm: Some("containerd-shim-runc-v2".into()),
            starttime_ticks: 111,
            pod_uid: Some(pod_b.into()),
            container_id: Some("ctr-b-conc-8899aabbccddeeff".into()),
            exe_path: Some("/bin/sleep".into()),
            argv: vec!["/bin/sleep".into(), "60".into()],
            is_shim_exec_child: true,
            ..Default::default()
        },
        ProcessRecord {
            process_key: "p:330".into(),
            host_pid: 330,
            host_tgid: 330,
            ppid: 300,
            comm: "env".into(),
            parent_comm: Some("containerd-shim-runc-v2".into()),
            starttime_ticks: 112,
            pod_uid: Some(pod_b.into()),
            container_id: Some("ctr-wire-only-778899".into()),
            exe_path: Some("/usr/bin/env".into()),
            argv: vec!["/usr/bin/env".into()],
            is_shim_exec_child: true,
            ..Default::default()
        },
    ];

    report.network.sockets = vec![
        KernelSocketRecord {
            sock_address: "0x2001".into(),
            family: "AF_UNIX".into(),
            protocol: "unix".into(),
            state: "CONNECTED".into(),
            unix_path: Some("/run/containerd/containerd.sock".into()),
            peer_sk_address: Some("0x2002".into()),
            owner_pids: vec![906],
            ..Default::default()
        },
        KernelSocketRecord {
            sock_address: "0x2002".into(),
            family: "AF_UNIX".into(),
            protocol: "unix".into(),
            state: "CONNECTED".into(),
            peer_sk_address: Some("0x2001".into()),
            owner_pids: vec![101],
            ..Default::default()
        },
        KernelSocketRecord {
            sock_address: "0x2003".into(),
            family: "AF_UNIX".into(),
            protocol: "unix".into(),
            state: "CONNECTED".into(),
            unix_path: Some("/run/containerd/containerd.sock".into()),
            peer_sk_address: Some("0x2004".into()),
            owner_pids: vec![906],
            ..Default::default()
        },
        KernelSocketRecord {
            sock_address: "0x2004".into(),
            family: "AF_UNIX".into(),
            protocol: "unix".into(),
            state: "CONNECTED".into(),
            peer_sk_address: Some("0x2003".into()),
            owner_pids: vec![60],
            ..Default::default()
        },
        KernelSocketRecord {
            sock_address: "0x2005".into(),
            family: "AF_UNIX".into(),
            protocol: "unix".into(),
            state: "CONNECTED".into(),
            unix_path: Some("/run/containerd/containerd.sock".into()),
            peer_sk_address: Some("0x2006".into()),
            owner_pids: vec![906],
            ..Default::default()
        },
        KernelSocketRecord {
            sock_address: "0x2006".into(),
            family: "AF_UNIX".into(),
            protocol: "unix".into(),
            state: "CONNECTED".into(),
            peer_sk_address: Some("0x2005".into()),
            owner_pids: vec![121, 122],
            ..Default::default()
        },
        KernelSocketRecord {
            sock_address: "0x2007".into(),
            family: "AF_UNIX".into(),
            protocol: "unix".into(),
            state: "CONNECTED".into(),
            unix_path: Some("/run/containerd/containerd.sock".into()),
            peer_sk_address: None,
            owner_pids: vec![906],
            ..Default::default()
        },
        KernelSocketRecord {
            sock_address: "0x3002".into(),
            family: "AF_UNIX".into(),
            protocol: "unix".into(),
            state: "CONNECTED".into(),
            unix_path: Some("/run/containerd/containerd.sock".into()),
            peer_sk_address: Some("0x3001".into()),
            owner_pids: vec![906],
            ..Default::default()
        },
        KernelSocketRecord {
            sock_address: "0x3001".into(),
            family: "AF_UNIX".into(),
            protocol: "unix".into(),
            state: "CONNECTED".into(),
            peer_sk_address: Some("0x3002".into()),
            owner_pids: vec![130],
            ..Default::default()
        },
    ];

    report.fds = vec![
        mk_sock_fd("p:906", 906, 42, "0x2001"),
        mk_sock_fd("p:906", 906, 43, "0x2003"),
        mk_sock_fd("p:906", 906, 44, "0x2005"),
        mk_sock_fd("p:906", 906, 45, "0x2007"),
        mk_sock_fd("p:101", 101, 7, "0x2002"),
        mk_sock_fd("p:60", 60, 8, "0x2004"),
        mk_sock_fd("p:121", 121, 9, "0x2006"),
        mk_sock_fd("p:122", 122, 9, "0x2006"),
        mk_sock_fd("p:130", 130, 10, "0x3001"),
    ];

    let scope = CaptureScope {
        capture_id: "cap1".into(),
        node_name: "n1".into(),
        boot_id: "boot-ctd-1".into(),
    };
    report.control_trace = ControlTrace {
        scope: scope.clone(),
        connections: vec![ControlConnection {
            id: "conn:wire1".into(),
            scope,
            endpoints: vec![
                UnixEndpointRecord {
                    socket: 0x3002,
                    peer: Some(0x3001),
                    name: UnixName::from_bytes(b"/run/containerd/containerd.sock".to_vec()),
                    ..Default::default()
                },
                UnixEndpointRecord {
                    socket: 0x3001,
                    peer: Some(0x3002),
                    ..Default::default()
                },
            ],
            holders: vec![SocketHolder {
                socket: 0x3001,
                process_key: "p:130".into(),
                host_pid: 130,
                fds: vec![10],
                comm: "wire-caller".into(),
                pod_uid: Some(pod_w.into()),
                pod_name: Some("wire-pod".into()),
                caller_role: "workload".into(),
                ..Default::default()
            }],
            server_socket: Some(0x3002),
            candidate_paths: vec!["/run/containerd/containerd.sock".into()],
            status: "complete".into(),
            ..Default::default()
        }],
        evidence: vec![],
        calls: vec![ControlCall {
            id: "call:wire1".into(),
            connection_id: "conn:wire1".into(),
            stream_id: 1,
            method: Some("/runtime.v1.RuntimeService/ExecSync".into()),
            request: Some(json!({
                "container_id": "ctr-wire-only-778899",
                "cmd": ["/usr/bin/env"],
                "timeout": 5
            })),
            response: Some(json!({ "exit_code": 0 })),
            exit_code: Some(0),
            target_container_id: Some("ctr-wire-only-778899".into()),
            target_pod: None,
            status: "complete".into(),
            ..Default::default()
        }],
        diagnostics: vec![],
    };

    let p301_core_path = td.path.join("p301.core");
    fs::write(&p301_core_path, b"\x7fELF").unwrap();
    let pod_c_loader_target = PodTarget {
        target_id: "301:100".into(),
        host_pid: 301,
        starttime_ticks: 100,
        pod_uid: Some(pod_b.into()),
        pod_name: Some("pod-b".into()),
        pod_namespace: Some("default".into()),
        container_id: Some("ctr-b-target-0011223344556677".into()),
        container_name: Some("target".into()),
        cgroup: None,
        executable: Some("/tmp/c-loader".into()),
        args: vec!["/tmp/c-loader".into(), "--run".into()],
        capture_status: "complete".into(),
        core_sha256: None,
        begin_ns: None,
        end_ns: None,
        core_path: p301_core_path,
        manifest_path: td.path.join("pod_manifest.json"),
        manifest_mappings: vec![],
    };
    let c_loader_rt = rrudrok_runtime::TargetAnalysisResult {
        target_id: "301:100".into(),
        engine: "runtime".into(),
        runtime: "native".into(),
        version: None,
        status: "complete".into(),
        records: vec![rrudrok_runtime::EvidenceRecordItem {
            record_id: "runtime:core:301:100:stack_vector".into(),
            target_id: "301:100".into(),
            input_id: "core:301:100".into(),
            kind: "native_process_vector".into(),
            detail_file: None,
            json_pointer: None,
            payload: json!({
                "argc": 2,
                "argv": ["/tmp/c-loader", "--run"],
                "basis": "elf_core_initial_stack_vector",
            }),
        }],
        ..Default::default()
    };

    let out_dir = td.path.join("out");
    write_analysis_outputs(&WriteParams {
        out_dir: &out_dir,
        run_id: "run-ctd-w1",
        kernel_report: &report,
        isf_path: &isf_path,
        pod_manifests: &[],
        pod_targets: &[pod_c_loader_target],
        pod_core_dirs: &[],
        runtime_results: &[daemon_rt, c_loader_rt],
        verify_hashes: false,
        started_at: "2026-11-17T00:00:00Z",
        finished_at: "2026-11-17T00:00:02Z",
    })
    .unwrap();

    let reader = AnalysisReader::open(&out_dir).unwrap();
    let f = QueryFilter {
        limit: Some(0),
        ..Default::default()
    };

    // 1. Check host containerd daemon persisted with Go runtime & goroutines in Schema v13
    let procs = reader
        .processes(&f, None, None, None, None, false, false)
        .unwrap()
        .items;
    let daemon_proc = procs
        .iter()
        .find(|p| p.process_key == "p:906")
        .expect("missing host containerd process p:906");
    assert_eq!(daemon_proc.host_pid, 906);
    assert_eq!(daemon_proc.runtime_family.as_deref(), Some("go"));

    // 2. Wire-confirmed CRI ExecSync call persisted directly into v13 `sessions`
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
            .is_some_and(|d| d.to_string().contains("ctr-wire-only-778899"))),
        "missing wire-confirmed CRI session: {cri_sessions:?}"
    );

    // 3. Verify daemon Go runtime recovered ExecSyncRequest objects in `runtime_objects`
    let objs = reader
        .runtime_objects(&f, Some("ExecSyncRequest"), None, None, true, None, true)
        .unwrap()
        .items;
    assert!(
        !objs.is_empty(),
        "expected recovered Go ExecSyncRequest runtime_objects from host containerd core"
    );

    // 4. Verify Pod B shim -> c-loader (301) -> memfd stage2 (302) process tree & activities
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
        acts.iter()
            .any(|a| (a.verb == "exec" || a.verb == "write")
                && a.object_label.contains("/memfd:stage2")),
        "expected unlinked/memfd activity for /memfd:stage2 (got {acts:?})"
    );
    assert!(
        !acts.iter().any(|a| a.basis == "mm_exe_file"),
        "bare mm_exe_file execute rows must not be emitted"
    );
    let _ = (pod_a, pod_b);
}

#[test]
fn raw_standalone_lime_and_resident_vma_availability_with_hole() {
    let td = TempDir::new("raw_lime");
    let mut ram = vec![0u8; 0x30_0000];
    let banner = b"Linux version 6.8.0-raw-test (gcc)\0";
    ram[0x20_0000..0x20_0000 + banner.len()].copy_from_slice(banner);
    write_u64(&mut ram, 0x20_2000, 0xffff_8880_0000_0000);

    // Kernel PML4 @ 0x20_1000
    write_u64(&mut ram, 0x20_1000 + 511 * 8, 0x20_3003);
    write_u64(&mut ram, 0x20_3000 + 510 * 8, 0x20_4003);
    write_u64(&mut ram, 0x20_4000 + 8, 0x20_5003);
    write_u64(&mut ram, 0x20_5000, 0x20_0003);
    write_u64(&mut ram, 0x20_5008, 0x20_1003);
    write_u64(&mut ram, 0x20_5010, 0x20_2003);

    // Direct map: 0xffff_8880_0000_0000 => PML4[273] -> PDPT @ 0x20_6000 -> 1GB huge page @ phys 0
    write_u64(&mut ram, 0x20_1000 + 273 * 8, 0x20_6003);
    write_u64(&mut ram, 0x20_6000, 0x0000_0083);

    // User PML4 @ 0x21_0000: map 0x40_0000 -> 0x22_0000 and 0x54_0000 -> 0x22_1000 (0x54_1000 unmapped)
    write_u64(&mut ram, 0x21_0000, 0x21_1007);
    write_u64(&mut ram, 0x21_1000, 0x21_2007);
    write_u64(&mut ram, 0x21_2000 + 2 * 8, 0x21_3007);
    write_u64(&mut ram, 0x21_3000, 0x22_0007);
    write_u64(&mut ram, 0x21_3000 + 0x140 * 8, 0x22_1007);
    ram[0x22_0000..0x22_0004].copy_from_slice(b"\x7fELF");
    ram[0x22_1000..0x22_1008].copy_from_slice(b"RESIDENT");

    let lime_path = td.path.join("standalone.lime");
    let mut lime = vec![0u8; 32];
    write_u32(&mut lime, 0, 0x4c69_4d45);
    write_u32(&mut lime, 4, 1);
    write_u64(&mut lime, 8, 0);
    write_u64(&mut lime, 16, (ram.len() as u64) - 1);
    lime.extend_from_slice(&ram);
    fs::write(&lime_path, lime).unwrap();

    let isf_path = td.path.join("raw_isf.json");
    fs::write(
        &isf_path,
        json!({
            "symbols": {
                "linux_banner": { "address": 0xffff_ffff_8020_0000u64 },
                "init_top_pgt": { "address": 0xffff_ffff_8020_1000u64 },
                "page_offset_base": { "address": 0xffff_ffff_8020_2000u64 }
            },
            "user_types": {},
            "base_types": {},
            "enums": {}
        })
        .to_string(),
    )
    .unwrap();

    let case = Arc::new(DumpCase::open(&lime_path, false).unwrap());
    assert!(case.is_raw_lime_only());
    let isf = Arc::new(Isf::load(&isf_path).unwrap());
    let kernel = LinuxKernel::initialize_from_raw_lime(Arc::clone(&case), isf).unwrap();
    assert_eq!(
        kernel.read_kernel_banner().as_deref(),
        Some("Linux version 6.8.0-raw-test (gcc)")
    );

    let pt = PageTable::new(Arc::clone(&case), 0x21_0000);
    let (core, avail) = ElfCore::from_resident_process_memory(
        lime_path.clone(),
        &pt,
        906,
        1,
        "containerd",
        "/usr/bin/containerd",
        &[
            ResidentVmaSpec {
                start: 0x40_0000,
                end: 0x40_1000,
                file_offset: 0,
                flags: 5,
                path: "/usr/bin/containerd".into(),
            },
            ResidentVmaSpec {
                start: 0x54_0000,
                end: 0x54_2000,
                file_offset: 0,
                flags: 6,
                path: "[heap]".into(),
            },
        ],
        &[ResidentThreadSpec {
            tid: 906,
            prstatus: PrStatus {
                pid: 906,
                rip: 0x40_0010,
                rsp: 0x54_0100,
                fs_base: 0x54_0800,
                ..Default::default()
            },
        }],
        &[],
    )
    .unwrap();

    assert_eq!(avail.total_vma_bytes, 12288);
    assert_eq!(avail.available_bytes, 8192);
    assert_eq!(avail.unavailable_bytes, 4096);
    assert_eq!(avail.unmapped_bytes, 4096);
    assert_eq!(
        core.read_virt(0x54_0000, 8).as_deref(),
        Some(b"RESIDENT".as_slice())
    );
    assert!(core.read_virt(0x54_1000, 8).is_none());

    let avml_path = td.path.join("compressed.lime");
    fs::write(&avml_path, b"AVML0123456789abcdef0123456789ab").unwrap();
    let err = DumpCase::open(&avml_path, false).err().unwrap().to_string();
    assert!(err.contains("Compressed AVML"), "unexpected error: {err}");
}

#[test]
fn node_status_counts_requested_targets_and_kernel_warnings() {
    let td = TempDir::new("daemon_node_status");
    let (_, isf_path, kernel) = build_synthetic_kernel(&td.path, &[0; 4096]);
    for (index, (source, status, kernel_warning, expected)) in [
        ("resident_kernel_lime", "complete", false, "complete"),
        ("resident_kernel_lime", "partial", false, "complete"),
        (
            "resident_kernel_lime",
            "unavailable_by_capture_policy",
            false,
            "complete",
        ),
        ("resident_kernel_lime", "complete", true, "partial"),
        ("daemon_core", "partial", false, "partial"),
        ("daemon_core", "failed", false, "partial"),
    ]
    .into_iter()
    .enumerate()
    {
        let mut report = empty_report(Arc::clone(&kernel));
        report.processes.push(ProcessRecord {
            process_key: "p:906".into(),
            host_pid: 906,
            host_tgid: 906,
            comm: "containerd".into(),
            ..Default::default()
        });
        if kernel_warning {
            report.scan_warnings.push("incomplete test scan".into());
        }
        let target_id = "daemon:containerd:906";
        let result = rrudrok_runtime::TargetAnalysisResult {
            target_id: target_id.into(),
            status: status.into(),
            records: vec![rrudrok_runtime::EvidenceRecordItem {
                record_id: "daemon_provenance".into(),
                target_id: target_id.into(),
                input_id: "lime:primary".into(),
                kind: "host_daemon_provenance".into(),
                detail_file: None,
                json_pointer: None,
                payload: json!({"memory_source": source}),
            }],
            ..Default::default()
        };
        let summary = write_analysis_outputs(&WriteParams {
            out_dir: &td.path.join(index.to_string()),
            run_id: "daemon-status",
            kernel_report: &report,
            isf_path: &isf_path,
            pod_manifests: &[],
            pod_targets: &[],
            pod_core_dirs: &[],
            runtime_results: &[result],
            verify_hashes: false,
            started_at: "2026-12-02T00:00:00Z",
            finished_at: "2026-12-02T00:00:01Z",
        })
        .unwrap();
        assert_eq!(
            summary.overall_status, expected,
            "{source} {status}, kernel warning={kernel_warning}"
        );
    }
}

#[test]
fn unsupported_go_version_and_corrupted_runtime_g_abi_are_gated() {
    let td = TempDir::new("abi_gate");

    let unsupported_core = td.path.join("ctd_go122.core");
    build_synthetic_containerd_core(
        &unsupported_core,
        &SyntheticContainerdOpts {
            go_version: "go1.22.5",
            buildmode: "exe",
            corrupt_runtime_g: false,
            include_tier3_positive: true,
        },
    );
    let r1 = analyze_target(&PodTarget {
        target_id: "daemon:containerd:122".into(),
        host_pid: 122,
        starttime_ticks: 1,
        pod_uid: None,
        pod_name: None,
        pod_namespace: None,
        container_id: None,
        container_name: None,
        cgroup: None,
        executable: Some("/usr/bin/containerd".into()),
        args: vec!["/usr/bin/containerd".into()],
        capture_status: "complete".into(),
        core_sha256: None,
        begin_ns: None,
        end_ns: None,
        core_path: unsupported_core,
        manifest_path: td.path.join("unused"),
        manifest_mappings: vec![],
    });
    assert_eq!(r1.status, "unsupported");
    assert!(r1.goroutines.is_empty());

    let bad_abi_core = td.path.join("ctd_bad_abi.core");
    build_synthetic_containerd_core(
        &bad_abi_core,
        &SyntheticContainerdOpts {
            go_version: "go1.26.8",
            buildmode: "pie",
            corrupt_runtime_g: true,
            include_tier3_positive: true,
        },
    );
    let r2 = analyze_target(&PodTarget {
        target_id: "daemon:containerd:907".into(),
        host_pid: 907,
        starttime_ticks: 1,
        pod_uid: None,
        pod_name: None,
        pod_namespace: None,
        container_id: None,
        container_name: None,
        cgroup: None,
        executable: Some("/usr/bin/containerd".into()),
        args: vec!["/usr/bin/containerd".into()],
        capture_status: "complete".into(),
        core_sha256: None,
        begin_ns: None,
        end_ns: None,
        core_path: bad_abi_core,
        manifest_path: td.path.join("unused2"),
        manifest_mappings: vec![],
    });
    assert!(
        r2.goroutines.is_empty(),
        "corrupted runtime.g ABI must block goroutine unwinding, got: {:?}",
        r2.goroutines
    );
    assert!(
        r2.runtime_issues.iter().any(|i| {
            i.message
                .contains("Runtime private ABI offset mismatch on runtime.g.atomicstatus")
        }),
        "missing ABI mismatch issue: {:?}",
        r2.runtime_issues
    );
}
