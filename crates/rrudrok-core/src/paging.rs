use crate::capture::DumpCase;
use anyhow::{bail, Result};
use lru::LruCache;
use std::collections::BTreeMap;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};

const MASK_48: u64 = (1 << 48) - 1;
const PHYS_MASK: u64 = ((1 << 52) - 1) & !4095;

#[derive(Clone, Copy, Debug)]
pub enum PageMapResult {
    Mapped { phys: u64, page_size: u64 },
    Unmapped { step_size: u64 },
}

pub struct PageTable {
    pub case: Arc<DumpCase>,
    pub dtb: u64,
    observed: Option<BTreeMap<u64, u64>>,
    cache: Mutex<LruCache<u64, PageMapResult>>,
}

impl PageTable {
    pub fn new(case: Arc<DumpCase>, dtb: u64) -> Self {
        Self {
            case,
            dtb: dtb & PHYS_MASK,
            observed: None,
            cache: Mutex::new(LruCache::new(NonZeroUsize::new(4096).unwrap())),
        }
    }

    /// Kernel virtual pages whose translation was observed during extraction.
    pub fn from_observations(case: Arc<DumpCase>, dtb: u64, pages: BTreeMap<u64, u64>) -> Self {
        Self {
            observed: Some(pages),
            ..Self::new(case, dtb)
        }
    }

    pub fn clone_with_dtb(&self, dtb: u64) -> Self {
        Self::new(Arc::clone(&self.case), dtb)
    }

    #[inline]
    pub fn is_canonical(va: u64) -> bool {
        let masked = va & MASK_48;
        let bit47 = (masked >> 47) & 1;
        let canonical = if bit47 == 1 {
            masked | !MASK_48
        } else {
            masked
        };
        va == canonical
    }

    #[inline]
    pub fn translate_page(&self, va: u64) -> Result<PageMapResult> {
        if !Self::is_canonical(va) {
            return Ok(PageMapResult::Unmapped { step_size: 4096 });
        }
        let page_va = va & !4095;
        if let Some(observed) = &self.observed {
            return Ok(match observed.get(&page_va) {
                Some(&phys) => PageMapResult::Mapped {
                    phys,
                    page_size: 4096,
                },
                None => PageMapResult::Unmapped { step_size: 4096 },
            });
        }
        if let Ok(mut guard) = self.cache.lock() {
            if let Some(&cached) = guard.get(&page_va) {
                return Ok(cached);
            }
        }
        let res = self.walk_4level(page_va)?;
        if let Ok(mut guard) = self.cache.lock() {
            guard.put(page_va, res);
        }
        Ok(res)
    }

    fn walk_4level(&self, page_va: u64) -> Result<PageMapResult> {
        let pml4_idx = (page_va >> 39) & 0x1ff;
        let pml4_e = self.case.read_u64_phys(self.dtb + pml4_idx * 8)?;
        if pml4_e & 1 == 0 {
            return Ok(PageMapResult::Unmapped {
                step_size: 1u64 << 39,
            });
        }

        let pdpt_base = pml4_e & PHYS_MASK;
        let pdpt_idx = (page_va >> 30) & 0x1ff;
        let pdpt_e = self.case.read_u64_phys(pdpt_base + pdpt_idx * 8)?;
        if pdpt_e & 1 == 0 {
            return Ok(PageMapResult::Unmapped {
                step_size: 1u64 << 30,
            });
        }
        if pdpt_e & 0x80 != 0 {
            // 1 GiB huge page
            let phys = (pdpt_e & PHYS_MASK & !((1 << 30) - 1)) | (page_va & ((1 << 30) - 1));
            return Ok(PageMapResult::Mapped {
                phys: phys & !4095,
                page_size: 1 << 30,
            });
        }

        let pd_base = pdpt_e & PHYS_MASK;
        let pd_idx = (page_va >> 21) & 0x1ff;
        let pd_e = self.case.read_u64_phys(pd_base + pd_idx * 8)?;
        if pd_e & 1 == 0 {
            return Ok(PageMapResult::Unmapped {
                step_size: 1u64 << 21,
            });
        }
        if pd_e & 0x80 != 0 {
            // 2 MiB huge page
            let phys = (pd_e & PHYS_MASK & !((1 << 21) - 1)) | (page_va & ((1 << 21) - 1));
            return Ok(PageMapResult::Mapped {
                phys: phys & !4095,
                page_size: 1 << 21,
            });
        }

        let pt_base = pd_e & PHYS_MASK;
        let pt_idx = (page_va >> 12) & 0x1ff;
        let pt_e = self.case.read_u64_phys(pt_base + pt_idx * 8)?;
        if pt_e & 1 == 0 {
            return Ok(PageMapResult::Unmapped { step_size: 4096 });
        }

        let phys = pt_e & PHYS_MASK;
        Ok(PageMapResult::Mapped {
            phys,
            page_size: 4096,
        })
    }

    #[inline]
    pub fn translate(&self, va: u64) -> Result<u64> {
        match self.translate_page(va)? {
            PageMapResult::Mapped { phys, .. } => Ok(phys | (va & 4095)),
            PageMapResult::Unmapped { .. } => bail!("Unmapped virtual address {va:#x}"),
        }
    }

    pub fn read(&self, mut va: u64, size: usize) -> Result<Vec<u8>> {
        if size == 0 {
            return Ok(Vec::new());
        }
        // Fast path: within single 4 KiB page
        let page_off = (va & 4095) as usize;
        if page_off + size <= 4096 {
            let phys = self.translate(va)?;
            if let Some(s) = self.case.slice_physical(phys, size) {
                return Ok(s.to_vec());
            }
            return self.case.read_physical(phys, size);
        }
        let mut out = Vec::with_capacity(size);
        let mut rem = size;
        while rem > 0 {
            let off = (va & 4095) as usize;
            let chunk = rem.min(4096 - off);
            let phys = self.translate(va)?;
            if let Some(s) = self.case.slice_physical(phys, chunk) {
                out.extend_from_slice(s);
            } else {
                let bytes = self.case.read_physical(phys, chunk)?;
                out.extend_from_slice(&bytes);
            }
            va = va.wrapping_add(chunk as u64);
            rem -= chunk;
        }
        Ok(out)
    }

    #[inline]
    pub fn read_u64(&self, va: u64) -> Result<u64> {
        let page_off = (va & 4095) as usize;
        if page_off + 8 <= 4096 {
            let phys = self.translate(va)?;
            return self.case.read_u64_phys(phys);
        }
        let bytes = self.read(va, 8)?;
        Ok(u64::from_le_bytes(bytes.try_into().unwrap()))
    }

    #[inline]
    pub fn read_u32(&self, va: u64) -> Result<u32> {
        let page_off = (va & 4095) as usize;
        if page_off + 4 <= 4096 {
            let phys = self.translate(va)?;
            if let Some(s) = self.case.slice_physical(phys, 4) {
                return Ok(u32::from_le_bytes(s.try_into().unwrap()));
            }
        }
        let bytes = self.read(va, 4)?;
        Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
    }

    #[inline]
    pub fn read_i32(&self, va: u64) -> Result<i32> {
        Ok(self.read_u32(va)? as i32)
    }

    #[inline]
    pub fn read_u16(&self, va: u64) -> Result<u16> {
        let page_off = (va & 4095) as usize;
        if page_off + 2 <= 4096 {
            let phys = self.translate(va)?;
            if let Some(s) = self.case.slice_physical(phys, 2) {
                return Ok(u16::from_le_bytes(s.try_into().unwrap()));
            }
        }
        let bytes = self.read(va, 2)?;
        Ok(u16::from_le_bytes(bytes.try_into().unwrap()))
    }

    #[inline]
    pub fn read_u8(&self, va: u64) -> Result<u8> {
        let phys = self.translate(va)?;
        if let Some(s) = self.case.slice_physical(phys, 1) {
            return Ok(s[0]);
        }
        let bytes = self.read(va, 1)?;
        Ok(bytes[0])
    }

    pub fn read_cstring(&self, va: u64, max_len: usize) -> Result<String> {
        if va == 0 {
            return Ok(String::new());
        }
        let mut buf = Vec::with_capacity(max_len.min(256));
        let mut cur = va;
        while buf.len() < max_len {
            let off = (cur & 4095) as usize;
            let chunk = (max_len - buf.len()).min(4096 - off);
            let phys = match self.translate(cur) {
                Ok(p) => p,
                Err(_) if !buf.is_empty() => break,
                Err(e) => return Err(e),
            };
            let slice = if let Some(s) = self.case.slice_physical(phys, chunk) {
                s
            } else {
                let bytes = self.case.read_physical(phys, chunk)?;
                if let Some(nul) = bytes.iter().position(|&b| b == 0) {
                    buf.extend_from_slice(&bytes[..nul]);
                    return Ok(String::from_utf8_lossy(&buf).into_owned());
                }
                buf.extend_from_slice(&bytes);
                cur = cur.wrapping_add(chunk as u64);
                continue;
            };
            if let Some(nul) = slice.iter().position(|&b| b == 0) {
                buf.extend_from_slice(&slice[..nul]);
                return Ok(String::from_utf8_lossy(&buf).into_owned());
            }
            buf.extend_from_slice(slice);
            cur = cur.wrapping_add(chunk as u64);
        }
        Ok(String::from_utf8_lossy(&buf).into_owned())
    }
}
