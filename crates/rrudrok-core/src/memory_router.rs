use crate::capture::DumpCase;
use crate::elf_core::ElfCore;
use crate::linux::LinuxKernel;
use crate::paging::PageTable;
use anyhow::{bail, Result};
use std::collections::HashMap;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemorySpace {
    Physical,
    KernelVirtual,
    ProcessVirtual,
    UserVirtualViaKernel,
}

impl MemorySpace {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "physical" => Some(Self::Physical),
            "kernel_virtual" | "kernel" => Some(Self::KernelVirtual),
            "process_virtual" | "process" => Some(Self::ProcessVirtual),
            "user_virtual_via_kernel" | "user_via_kernel" => Some(Self::UserVirtualViaKernel),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Physical => "physical",
            Self::KernelVirtual => "kernel_virtual",
            Self::ProcessVirtual => "process_virtual",
            Self::UserVirtualViaKernel => "user_virtual_via_kernel",
        }
    }
}

pub struct MemoryRouter {
    pub kernel: Arc<LinuxKernel>,
    cores: HashMap<i64, Arc<ElfCore>>,
    process_pgds: HashMap<i64, u64>,
}

impl MemoryRouter {
    pub fn new(kernel: Arc<LinuxKernel>) -> Self {
        Self {
            kernel,
            cores: HashMap::new(),
            process_pgds: HashMap::new(),
        }
    }

    pub fn register_core(&mut self, host_pid: i64, core: Arc<ElfCore>) {
        self.cores.insert(host_pid, core);
    }

    pub fn register_process_pgd(&mut self, host_pid: i64, pgd_phys: u64) {
        self.process_pgds.insert(host_pid, pgd_phys);
    }

    pub fn case(&self) -> &DumpCase {
        &self.kernel.case
    }

    pub fn read(
        &self,
        space: MemorySpace,
        address: u64,
        size: usize,
        host_pid: Option<i64>,
        target_id: Option<&str>,
        mm_pgd: Option<u64>,
    ) -> Result<Vec<u8>> {
        if size == 0 {
            return Ok(Vec::new());
        }
        match space {
            MemorySpace::Physical => self.kernel.case.read_physical(address, size),
            MemorySpace::KernelVirtual => self.kernel.layer.read(address, size),
            MemorySpace::ProcessVirtual => {
                let pid = host_pid
                    .or_else(|| target_id.and_then(|t| t.split(':').next()?.parse::<i64>().ok()));
                let Some(pid) = pid else {
                    bail!("process_virtual requires host_pid or target_id");
                };
                if let Some(core) = self.cores.get(&pid) {
                    if let Some(bytes) = core.read_virt(address, size) {
                        return Ok(bytes);
                    }
                    if let Some(seg) = core.segment_at(address) {
                        if seg.p_filesz < seg.p_memsz {
                            bail!(
                                "Address {address:#x} falls in policy/unwritten ELF PT_LOAD tail"
                            );
                        }
                    }
                    bail!("Address {address:#x} ({size} bytes) is not captured in ELF core for pid {pid}");
                }
                if let Some(&pgd) = self.process_pgds.get(&pid) {
                    let pt = PageTable::new(Arc::clone(&self.kernel.case), pgd);
                    return pt.read(address, size);
                }
                bail!("No process core or mm_struct.pgd registered for pid {pid}");
            }
            MemorySpace::UserVirtualViaKernel => {
                let pgd = mm_pgd
                    .or_else(|| host_pid.and_then(|pid| self.process_pgds.get(&pid).copied()));
                let Some(pgd) = pgd else {
                    bail!("user_virtual_via_kernel requires mm_pgd or registered host_pid pgd");
                };
                let pt = PageTable::new(Arc::clone(&self.kernel.case), pgd);
                pt.read(address, size)
            }
        }
    }
}
