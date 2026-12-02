use crate::capture::{DumpCase, RangeStatus};
use crate::isf::Isf;
use crate::paging::PageTable;
use anyhow::{bail, Context, Result};
use std::collections::HashSet;
use std::sync::Arc;

pub struct LinuxKernel {
    pub case: Arc<DumpCase>,
    pub isf: Arc<Isf>,
    pub layer: PageTable,
    pub relocation: u64,
    pub root_pgt_physical: u64,
    pub banner_physical: u64,
    pub direct_base: u64,
    pub vmemmap_base: u64,
}

const KERNEL_PHYS_MASK: u64 = ((1 << 52) - 1) & !4095;

impl LinuxKernel {
    pub fn initialize(case: Arc<DumpCase>, isf: Arc<Isf>) -> Result<Self> {
        let captured = case.source_symbols();
        let has_manifest_hints = case.kernel_banner().is_some()
            && captured.contains_key("linux_banner")
            && captured.contains_key("init_task")
            && case.page_offset_base().is_some();
        if !has_manifest_hints {
            return Self::initialize_from_raw_lime(case, isf);
        }

        let banner = case
            .kernel_banner()
            .context("Missing kernel_banner in manifest.source")?
            .to_string();
        let cap_banner = *captured
            .get("linux_banner")
            .context("Missing linux_banner in manifest.source.symbols")?;
        let cap_init_task = *captured
            .get("init_task")
            .context("Missing init_task in manifest.source.symbols")?;

        let isf_banner = isf
            .symbol_addr("linux_banner")
            .context("Missing linux_banner in ISF")?;
        let isf_init_task = isf
            .symbol_addr("init_task")
            .context("Missing init_task in ISF")?;

        let rel_banner = cap_banner.wrapping_sub(isf_banner);
        let rel_init = cap_init_task.wrapping_sub(isf_init_task);
        if rel_banner != rel_init {
            bail!("Captured symbols disagree with ISF relocation");
        }
        let relocation = rel_banner;
        if relocation % 4096 != 0 {
            bail!("Unaligned kernel relocation: {relocation:#x}");
        }

        let root_name = ["init_top_pgt", "init_level4_pgt", "swapper_pg_dir"]
            .into_iter()
            .find(|n| isf.symbol_addr(n).is_some())
            .context("ISF has no supported kernel page-table symbol")?;
        let root_symbol = isf.symbol_addr(root_name).unwrap();
        let direct_base = case
            .page_offset_base()
            .context("Missing page_offset_base in manifest.source")?;

        let mut needle = banner.as_bytes().to_vec();
        needle.push(0);
        let nlen = needle.len();
        let alignment = 0x200000u64;
        let residue = (isf_banner.wrapping_sub(0xFFFFFFFF80000000)) % alignment;

        let mut seen = HashSet::new();
        let mut accepted: Option<(u64, u64)> = None;

        for r in &case.ranges {
            if r.status != RangeStatus::Selected {
                continue;
            }
            let mut pos = r.start + (residue.wrapping_sub(r.start) % alignment);
            while pos + (nlen as u64) <= r.end {
                if let Some(slice) = case.slice_physical(pos, nlen) {
                    if slice == needle.as_slice() {
                        let root = pos.wrapping_add(root_symbol).wrapping_sub(isf_banner);
                        if root > 0 && root % 4096 == 0 && seen.insert(root) {
                            let pt = PageTable::new(Arc::clone(&case), root);
                            if Self::verify_root(
                                &pt,
                                &isf,
                                relocation,
                                isf_banner,
                                pos,
                                root_symbol,
                                root,
                                direct_base,
                                &needle,
                            ) {
                                if accepted.is_some() {
                                    bail!("Multiple valid kernel page tables found");
                                }
                                accepted = Some((root, pos));
                            }
                        }
                    }
                }
                pos += alignment;
            }
        }

        let (root_pgt_physical, banner_physical) =
            accepted.context("Cannot uniquely validate a four-level kernel page table")?;
        let layer = PageTable::new(Arc::clone(&case), root_pgt_physical);

        let vmemmap_base = isf
            .symbol_addr("vmemmap_base")
            .and_then(|a| layer.read_u64(a.wrapping_add(relocation)).ok())
            .unwrap_or(0xffffea0000000000);

        Ok(Self {
            case,
            isf,
            layer,
            relocation,
            root_pgt_physical,
            banner_physical,
            direct_base,
            vmemmap_base,
        })
    }

    pub fn initialize_from_raw_lime(case: Arc<DumpCase>, isf: Arc<Isf>) -> Result<Self> {
        let isf_banner = isf
            .symbol_addr("linux_banner")
            .context("Missing linux_banner in ISF")?;
        let root_name = ["init_top_pgt", "init_level4_pgt", "swapper_pg_dir"]
            .into_iter()
            .find(|n| isf.symbol_addr(n).is_some())
            .context("ISF has no supported kernel page-table symbol")?;
        let root_symbol = isf.symbol_addr(root_name).unwrap();

        let prefix = b"Linux version ";
        let alignment = 0x200000u64;
        let residue = (isf_banner.wrapping_sub(0xFFFFFFFF80000000)) % alignment;

        let mut seen = HashSet::new();
        let mut accepted: Option<(u64, u64, u64, u64)> = None;

        for r in &case.ranges {
            if r.status != RangeStatus::Selected {
                continue;
            }
            let mut pos = r.start + (residue.wrapping_sub(r.start) % alignment);
            while pos + (prefix.len() as u64) <= r.end {
                if let Some(hdr) = case.slice_physical(pos, prefix.len()) {
                    if hdr == prefix {
                        let max_read = ((r.end - pos) as usize).min(256);
                        if let Some(raw_banner) = case.slice_physical(pos, max_read) {
                            if let Some(nul) = raw_banner.iter().position(|&b| b == 0) {
                                let needle = &raw_banner[..=nul];
                                if nul > prefix.len()
                                    && raw_banner[..nul]
                                        .iter()
                                        .all(|&b| matches!(b, b'\n' | 0x20..=0x7e))
                                {
                                    let root =
                                        pos.wrapping_add(root_symbol).wrapping_sub(isf_banner);
                                    if root > 0 && root % 4096 == 0 && seen.insert(root) {
                                        let pt = PageTable::new(Arc::clone(&case), root);
                                        for text_va in
                                            Self::find_kernel_text_vas_for_phys(&case, root, pos)
                                        {
                                            let relocation = text_va.wrapping_sub(isf_banner);
                                            if relocation % 4096 != 0 {
                                                continue;
                                            }
                                            let direct_base = isf
                                                .symbol_addr("page_offset_base")
                                                .and_then(|sym| {
                                                    pt.read_u64(sym.wrapping_add(relocation)).ok()
                                                })
                                                .or_else(|| case.page_offset_base())
                                                .unwrap_or(0xffff888000000000);
                                            if Self::verify_root(
                                                &pt,
                                                &isf,
                                                relocation,
                                                isf_banner,
                                                pos,
                                                root_symbol,
                                                root,
                                                direct_base,
                                                needle,
                                            ) {
                                                if accepted.is_some() {
                                                    bail!("Multiple valid kernel page tables found in raw LiME");
                                                }
                                                accepted =
                                                    Some((root, pos, relocation, direct_base));
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                pos += alignment;
            }
        }

        let (root_pgt_physical, banner_physical, relocation, direct_base) = accepted.context(
            "Cannot uniquely derive kernel KASLR/page table from raw LiME using supplied ISF",
        )?;
        let layer = PageTable::new(Arc::clone(&case), root_pgt_physical);
        let vmemmap_base = isf
            .symbol_addr("vmemmap_base")
            .and_then(|a| layer.read_u64(a.wrapping_add(relocation)).ok())
            .unwrap_or(0xffffea0000000000);

        Ok(Self {
            case,
            isf,
            layer,
            relocation,
            root_pgt_physical,
            banner_physical,
            direct_base,
            vmemmap_base,
        })
    }

    fn find_kernel_text_vas_for_phys(case: &DumpCase, root: u64, phys: u64) -> Vec<u64> {
        let mut out = Vec::new();
        let target_page = phys & !4095;
        let off_in_page = phys & 4095;
        let Ok(pml4e) = case.read_u64_phys(root + 511 * 8) else {
            return out;
        };
        if pml4e & 1 == 0 {
            return out;
        }
        let pdpt_phys = pml4e & KERNEL_PHYS_MASK;
        for pdpt_idx in 510u64..=511u64 {
            let Ok(pdpte) = case.read_u64_phys(pdpt_phys + pdpt_idx * 8) else {
                continue;
            };
            if pdpte & 1 == 0 {
                continue;
            }
            if pdpte & (1 << 7) != 0 {
                let page_base = pdpte & KERNEL_PHYS_MASK & !((1 << 30) - 1);
                if (target_page & !((1 << 30) - 1)) == page_base {
                    let va = 0xffff_ff80_0000_0000u64 | (pdpt_idx << 30) | (phys & ((1 << 30) - 1));
                    out.push(va);
                }
                continue;
            }
            let pd_phys = pdpte & KERNEL_PHYS_MASK;
            for pd_idx in 0u64..512u64 {
                let Ok(pde) = case.read_u64_phys(pd_phys + pd_idx * 8) else {
                    continue;
                };
                if pde & 1 == 0 {
                    continue;
                }
                if pde & (1 << 7) != 0 {
                    let page_base = pde & KERNEL_PHYS_MASK & !((1 << 21) - 1);
                    if (target_page & !((1 << 21) - 1)) == page_base {
                        let va = 0xffff_ff80_0000_0000u64
                            | (pdpt_idx << 30)
                            | (pd_idx << 21)
                            | (phys & ((1 << 21) - 1));
                        out.push(va);
                    }
                    continue;
                }
                let pt_phys = pde & KERNEL_PHYS_MASK;
                for pt_idx in 0u64..512u64 {
                    let Ok(pte) = case.read_u64_phys(pt_phys + pt_idx * 8) else {
                        continue;
                    };
                    if pte & 1 != 0 && (pte & KERNEL_PHYS_MASK) == target_page {
                        let va = 0xffff_ff80_0000_0000u64
                            | (pdpt_idx << 30)
                            | (pd_idx << 21)
                            | (pt_idx << 12)
                            | off_in_page;
                        out.push(va);
                    }
                }
            }
        }
        out
    }

    pub fn read_kernel_banner(&self) -> Option<String> {
        if let Some(b) = self.case.kernel_banner() {
            return Some(b.to_string());
        }
        self.symbol_va("linux_banner")
            .and_then(|va| self.layer.read_cstring(va, 256).ok())
            .filter(|s| !s.is_empty())
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_root(
        pt: &PageTable,
        isf: &Isf,
        relocation: u64,
        isf_banner: u64,
        banner_phys: u64,
        root_symbol: u64,
        root: u64,
        direct_base: u64,
        needle: &[u8],
    ) -> bool {
        let banner_va = isf_banner.wrapping_add(relocation);
        if pt.translate(banner_va).ok() != Some(banner_phys) {
            return false;
        }
        if pt.read(banner_va, needle.len()).ok().as_deref() != Some(needle) {
            return false;
        }
        if pt.translate(root_symbol.wrapping_add(relocation)).ok() != Some(root) {
            return false;
        }
        if pt.translate(direct_base.wrapping_add(root)).ok() != Some(root) {
            return false;
        }
        if let Some(init_addr) = isf.symbol_addr("init_task") {
            let init_va = init_addr.wrapping_add(relocation);
            if let (Some(pid_off), Some(comm_off)) = (
                isf.field_offset("task_struct", "pid"),
                isf.field_offset("task_struct", "comm"),
            ) {
                if pt.read_i32(init_va + pid_off).ok() != Some(0) {
                    return false;
                }
                let comm = pt.read_cstring(init_va + comm_off, 16).unwrap_or_default();
                if comm != "swapper" && comm != "swapper/0" {
                    return false;
                }
            }
        }
        true
    }

    #[inline]
    pub fn symbol_va(&self, name: &str) -> Option<u64> {
        self.isf
            .symbol_addr(name)
            .map(|a| a.wrapping_add(self.relocation))
    }

    pub fn text_bounds(&self) -> Option<(u64, u64)> {
        let stext = self.symbol_va("_stext")?;
        let etext = self.symbol_va("_etext")?;
        if etext > stext {
            Some((stext, etext))
        } else {
            None
        }
    }

    pub fn resolve_symbol(&self, va: u64) -> Option<String> {
        let static_va = va.wrapping_sub(self.relocation);
        let (name, delta) = self.isf.resolve_address(static_va, 0x2000)?;
        if delta == 0 {
            Some(name)
        } else {
            Some(format!("{name}+{delta:#x}"))
        }
    }

    pub fn task_regs_offset(&self) -> u64 {
        if let (Some(top), Some(base)) = (
            self.isf.symbol_addr("__top_init_kernel_stack"),
            self.isf.symbol_addr("init_stack"),
        ) {
            let diff = top.wrapping_sub(base);
            if (4096..=65536).contains(&diff) {
                return diff;
            }
        }
        let pt_regs_size = self.isf.type_size("pt_regs").unwrap_or(168);
        16384u64.saturating_sub(pt_regs_size)
    }

    #[inline]
    pub fn init_task_va(&self) -> Result<u64> {
        self.symbol_va("init_task").context("Missing init_task")
    }

    #[inline]
    pub fn field_off(&self, ty: &str, field: &str) -> Result<u64> {
        self.isf
            .field_offset(ty, field)
            .with_context(|| format!("Missing ISF field {ty}.{field}"))
    }

    #[inline]
    pub fn read_ptr(&self, struct_va: u64, ty: &str, field: &str) -> Result<u64> {
        let off = self.field_off(ty, field)?;
        self.layer.read_u64(struct_va + off)
    }

    #[inline]
    pub fn read_u64_field(&self, struct_va: u64, ty: &str, field: &str) -> Result<u64> {
        let off = self.field_off(ty, field)?;
        self.layer.read_u64(struct_va + off)
    }

    #[inline]
    pub fn read_u32_field(&self, struct_va: u64, ty: &str, field: &str) -> Result<u32> {
        let off = self.field_off(ty, field)?;
        self.layer.read_u32(struct_va + off)
    }

    #[inline]
    pub fn read_i32_field(&self, struct_va: u64, ty: &str, field: &str) -> Result<i32> {
        let off = self.field_off(ty, field)?;
        self.layer.read_i32(struct_va + off)
    }

    #[inline]
    pub fn read_u16_field(&self, struct_va: u64, ty: &str, field: &str) -> Result<u16> {
        let off = self.field_off(ty, field)?;
        self.layer.read_u16(struct_va + off)
    }

    pub fn read_task_prstatus(&self, task_va: u64, tid: i32) -> Option<crate::elf_core::PrStatus> {
        let stack_off = self.isf.field_offset("task_struct", "stack")?;
        let stack_va = self.layer.read_u64(task_va + stack_off).ok()?;
        if stack_va < 0xffff_8000_0000_0000 {
            return None;
        }
        let regs_va = stack_va.saturating_add(self.task_regs_offset());
        let reg = |name: &str, fallback: u64| -> u64 {
            let off = self.isf.field_offset("pt_regs", name).unwrap_or(fallback);
            self.layer.read_u64(regs_va + off).unwrap_or(0)
        };
        let fs_base = self
            .isf
            .nested_offset("task_struct", "thread.fsbase")
            .and_then(|off| self.layer.read_u64(task_va + off).ok())
            .unwrap_or(0);
        Some(crate::elf_core::PrStatus {
            pid: tid,
            sig: 0,
            r15: reg("r15", 0),
            r14: reg("r14", 8),
            r13: reg("r13", 16),
            r12: reg("r12", 24),
            rbp: reg("bp", 32),
            rbx: reg("bx", 40),
            r11: reg("r11", 48),
            r10: reg("r10", 56),
            r9: reg("r9", 64),
            r8: reg("r8", 72),
            rax: reg("ax", 80),
            rcx: reg("cx", 88),
            rdx: reg("dx", 96),
            rsi: reg("si", 104),
            rdi: reg("di", 112),
            orig_rax: reg("orig_ax", 120),
            rip: reg("ip", 128),
            cs: reg("cs", 136),
            eflags: reg("flags", 144),
            rsp: reg("sp", 152),
            ss: reg("ss", 160),
            fs_base,
            gs_base: 0,
            ..Default::default()
        })
    }

    pub fn read_mm_auxv(&self, mm_va: u64) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        if mm_va < 0xffff_8000_0000_0000 {
            return out;
        }
        let Some(auxv_off) = self.isf.field_offset("mm_struct", "saved_auxv") else {
            return out;
        };
        let Ok(bytes) = self.layer.read(mm_va + auxv_off, 46 * 16) else {
            return out;
        };
        for chunk in bytes.chunks_exact(16) {
            let a = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
            let b = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
            if a == 0 {
                break;
            }
            out.push((a, b));
        }
        out
    }
}
